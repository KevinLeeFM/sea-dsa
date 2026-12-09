#!/usr/bin/env python3
"""Run exact Option 1 module trials with disposable inputs and full root receipts."""

import argparse
from collections import Counter
from contextlib import contextmanager
import fcntl
import gzip
import hashlib
import inspect
import json
import marshal
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile

from sweep_census import OPTION, STUDY, encode, read, sha, write
from sweep_inputs import LLVM, LEGACY_PRODUCER, checked_manifest, compile_catalog, preflight, proof_module

WORKTREE = OPTION / "sea-dsa"
ADAPTER = WORKTREE / "tools/seatypist/checked_value_flow.py"
PAIRED = WORKTREE / "tools/seatypist/paired.py"
OBSERVER = OPTION / "sea-dsa-build-multiroot/bin/seadsa-query-matrix"
FORMALIZATION = Path(os.environ.get("SEATYPIST_FORMALIZATION_ROOT",
                                    STUDY.parent / "main-routed-release/formalization")).resolve()
CORE = FORMALIZATION / ".lake/build/bin/module-inference-release"
FLOW_SCHEMA = "seatypist-ordinary-value-flow-v1"
SCRATCH = STUDY / "tmp/option1-work"
RUNNER_SHA256 = sha(Path(__file__).resolve())

class SweepHold(RuntimeError):
    """The current trial cannot start within the existing storage allocation."""


@contextmanager
def case_allocation(destination, uid, requested_slot, reserve):
    """Share the eight delegated lanes and reserve a whole case under one budget lock."""
    directory = OPTION / "leases"
    directory.mkdir(exist_ok=True)
    identity = hashlib.sha256((str(destination.resolve()) + "\0" + uid).encode()).hexdigest()
    case_locks = directory / "cases"
    case_locks.mkdir(exist_ok=True)
    with (case_locks / identity).open("a+") as case_lock, (directory / "storage.lock").open("a+") as guard:
        try:
            fcntl.flock(case_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise SweepHold(f"The same case and result namespace already has an active trial: {uid}") from error
        with (directory / f"slot-{requested_slot}.lock").open("a+") as lease:
            fcntl.flock(guard, fcntl.LOCK_EX)
            try:
                try:
                    fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError as error:
                    raise SweepHold(f"Option 1 worker slot {requested_slot} is in use") from error
                peers = 0
                for slot in range(1, 9):
                    if slot == requested_slot:
                        continue
                    with (directory / f"slot-{slot}.lock").open("a+") as peer:
                        try:
                            fcntl.flock(peer, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        except BlockingIOError:
                            peer.seek(0)
                            peers += json.load(peer)["reserved_bytes"]
                try:
                    before = preflight(reserve + peers)
                except RuntimeError as error:
                    raise SweepHold(str(error)) from error
                lease.seek(0)
                lease.truncate()
                lease.write(encode({"id": uid, "reserved_bytes": reserve, "owner_pid": os.getpid()}))
                lease.flush()
            finally:
                fcntl.flock(guard, fcntl.LOCK_UN)
            try:
                yield before, peers
            finally:
                fcntl.flock(guard, fcntl.LOCK_EX)
                lease.seek(0)
                lease.truncate(0)
                lease.flush()
                fcntl.flock(lease, fcntl.LOCK_UN)


def run(argv, work, timeout, storage_checkpoint=None):
    # A deadline covers the child tree, including the producer and LLVM observer.
    # File-backed stderr cannot block a child that fails while writing diagnostics.
    env = {**os.environ, "TMPDIR": str(work), "PYTHONDONTWRITEBYTECODE": "1", "LC_ALL": "C"}
    with tempfile.TemporaryFile(dir=work) as diagnostics:
        with subprocess.Popen(argv, cwd=work, start_new_session=True, env=env,
                              stdout=subprocess.PIPE, stderr=diagnostics) as child:
            try:
                if storage_checkpoint is None:
                    data, _ = child.communicate(timeout=timeout)
                else:
                    # The whole-module comparison is uncapped in time. Enforce
                    # the shared storage checkpoint while matrices are growing.
                    from artifacts import usage
                    while True:
                        try:
                            data, _ = child.communicate(timeout=30)
                            break
                        except subprocess.TimeoutExpired:
                            actual = usage()
                            if actual >= storage_checkpoint:
                                raise SweepHold(f"Study storage checkpoint reached at {actual} bytes")
            except BaseException:
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                child.wait()
                raise
            diagnostics.seek(max(0, diagnostics.tell() - 4000))
            return child.returncode, data, diagnostics.read().decode(errors="replace")


def module_layout(module, work):
    disassembler = LLVM / "llvm-dis"
    wanted = re.compile(r'^target (datalayout|triple) = "([^"]*)"\s*$')

    def scan(stream):
        captures = {}
        for line in stream:
            if "target " in line and (match := wanted.fullmatch(line)):
                field, value = match.groups()
                if field in captures and captures[field] != value:
                    raise ValueError("Ambiguous LLVM module target identity")
                captures[field] = value
        return captures.get("datalayout", ""), captures.get("triple", "")

    with module.open("rb") as stream:
        magic = stream.read(4)
    if magic not in (b"BC\xc0\xde", b"\xde\xc0\x17\x0b"):
        with module.open(encoding="utf-8", errors="surrogateescape") as textual_ir:
            return scan(textual_ir)
    with tempfile.TemporaryFile(dir=work) as diagnostics:
        with subprocess.Popen([disassembler, module, "-o", "-"], stdout=subprocess.PIPE,
                              stderr=diagnostics, encoding="utf-8", errors="replace") as dis:
            result = scan(dis.stdout)
            if dis.wait():
                diagnostics.seek(max(0, diagnostics.tell() - 2000))
                raise ValueError("LLVM layout reader rejected exact input: " + diagnostics.read().decode(errors="replace"))
            return result


def ordered_roots(module, work):
    status, data, diagnostic = run([LEGACY_PRODUCER, module, "--list-functions"], work, 300)
    if status:
        raise RuntimeError(f"Original ordered LLVM root inventory failed ({status}): {diagnostic}")
    payload = json.loads(data)
    if payload.get("status") != "listed":
        raise ValueError("Original ordered LLVM root inventory rejected: " + str(payload.get("reason")))
    roots = payload["functions"]
    names = [root["name"] for root in roots]
    if len(set(names)) != len(names):
        raise ValueError("Ordered LLVM root inventory has duplicate identities")
    content = (encode(payload) + "\n").encode()
    return names, hashlib.sha256(content).hexdigest()


@contextmanager
def exact_input(item, direct, work):
    if direct is not None:
        direct = direct.resolve(strict=True)
        if sha(direct) != item["sha256"]:
            raise ValueError("Candidate input differs from frozen complete SHA-256")
        # Preserve inode access if an existing rebuild owner retires this candidate.
        # On separate devices, read the original without moving or deleting it.
        staged = work / ("input.ll" if direct.suffix == ".ll" else "input.bc")
        try:
            os.link(direct, staged)
        except OSError:
            staged = direct
        yield staged, {"method": "stable-original-bytes", "path": str(direct),
                       "input_sha256": item["sha256"], "bytes": staged.stat().st_size}
        return
    if item.get("historical_proof_context"):
        with proof_module(item, work, compile_catalog(item["repo"])) as replay:
            yield replay
        return
    if any(route["method"] == "protocol-native" for route in item.get("replay", ())):
        from sweep_protocol import verify_native_projection
        yield verify_native_projection(item, work)
        return
    raise FileNotFoundError("No exact raw artifact or automated source replay has been selected")


def process_roots(item, module, anchors, roots, layout, triple, work, stage, deadline):
    terminal = Counter()
    coverage = Counter()
    facts = []
    envelopes = []
    adapter_tool_hashes = {field: anchors[field] for field in ("producer", "core", "llvm_dis")}
    tool_io = work / "adapter.json"
    attempt_log = stage / "root-outcomes.jsonl.gz"
    with attempt_log.open("wb") as stream, gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=0) as packed:
        for number, name in enumerate(roots):
            tool_io.unlink(missing_ok=True)
            argv = [sys.executable, "-B", work / "checked_value_flow.py", module, name, tool_io,
                    "--producer", LEGACY_PRODUCER,
                    "--core", CORE, "--formalization-root", FORMALIZATION, "--llvm-dis", LLVM / "llvm-dis",
                    "--deadline", str(deadline)]
            try:
                status, _, diagnostic = run(argv, work, deadline + 45)
            except subprocess.TimeoutExpired:
                status, diagnostic = 124, "Option 1 adapter process tree reached its deadline"
            if status or not tool_io.is_file():
                record = {"schema": FLOW_SCHEMA, "input_sha256": item["sha256"], "root": name,
                          "admission": {"status": "adapter_error", "exit_code": status, "reason": diagnostic},
                          "coverage": {"status": "uncovered", "reason": diagnostic}, "exclusions": []}
            else:
                record = read(tool_io)
                if (record["schema"] != FLOW_SCHEMA or record["input_sha256"] != item["sha256"] or
                    record["root"] != name or record["tool_sha256"] != adapter_tool_hashes):
                    raise ValueError("Adapter returned a different run identity")
                if record["coverage"]["status"] == "covered":
                    if (record["admission"]["status"] != "admitted" or
                        record["admission"]["precision"] != "certifiedExactUpperBound" or
                        record["data_layout"] != layout or record["target_triple"] != triple):
                        raise ValueError("Covered adapter receipt is missing its checked original scope")
                elif record["exclusions"]:
                    raise ValueError("Uncovered root cannot emit an exclusion")
                if any(fact["function"] != name for fact in record["exclusions"]):
                    raise ValueError("Adapter returned an exclusion for a different root")
                if record["exclusions"]:
                    envelopes.append(record.copy())
                    facts.extend(record["exclusions"])
            terminal[record["admission"]["status"]] += 1
            coverage[record["coverage"]["status"]] += 1
            record["ordered_root_index"] = number
            packed.write((encode(record) + "\n").encode())
    if sum(terminal.values()) != len(roots) or sum(coverage.values()) != len(roots):
        raise ValueError("Root outcomes did not reconcile")
    return terminal, coverage, facts, envelopes


def name_digest(names):
    return hashlib.sha256("".join(json.dumps(name, ensure_ascii=True) + "\n" for name in names).encode()).hexdigest()


def match_historical(item, roots, root_sha, paired=None):
    expected = [old for old in item["historical_results"] if old["status"] == "paired"]
    comparisons = []
    for old in expected:
        comparison = {"source": old["source"], "roots_match": len(roots) == old["root_count"]}
        if old.get("ordered_roots_sha256"):
            comparison["ordered_roots_sha_match"] = root_sha == old["ordered_roots_sha256"]
        if paired:
            count = paired["pipelines"]["seadsa"]["queries"]
            comparison["query_count_matches"] = old["query_count"] == count
        comparisons.append(comparison)
    proof = item.get("historical_proof_context", {}).get("observed_tool_and_input_identity")
    if proof:
        comparisons.append({"source": "independently verified historical proof registration",
                            "ordered_roots_sha_match": root_sha == proof["ordered_llvm_roots_sha256"]})
    return comparisons


def snapshot_script(original, local, expected):
    local.write_bytes(original.read_bytes())
    if sha(local) != expected:
        raise ValueError(f"The selected tool changed while its case snapshot was staged: {original}")
    return local


def conduct(item, direct, observer, deadline, reservation_mib, pair, destination, allocation, *, root_replay=None):
    fresh_tools = {"producer": sha(LEGACY_PRODUCER), "core": sha(CORE), "adapter": sha(ADAPTER),
                   "llvm_dis": sha(LLVM / "llvm-dis"), "runner": RUNNER_SHA256}
    if root_replay is not None:
        fresh_tools["root_replay"] = sha(Path(inspect.getfile(root_replay)))
        fresh_tools["loaded_root_replay_bytecode"] = hashlib.sha256(marshal.dumps(root_replay.__code__)).hexdigest()
    if pair:
        fresh_tools.update(observer=sha(observer), paired=sha(PAIRED))
    root_id = hashlib.sha256(item["id"].encode()).hexdigest()
    case = destination / root_id
    if case.exists():
        old = read(case / "result.json")
        if (old.get("tool_sha256") != fresh_tools or old["input_sha256"] != item["sha256"]
            or old["paired_requested"] != pair):
            raise ValueError("An existing case directory names a different tool or input identity; use a new run")
        return old
    SCRATCH.mkdir(exist_ok=True, parents=True)
    with (tempfile.TemporaryDirectory(dir=SCRATCH, prefix="case-") as pending,
          tempfile.TemporaryDirectory(dir=destination, prefix=".publish-") as staging):
        work = Path(pending)
        stage = Path(staging) / "compact"
        stage.mkdir()
        record = {"case_id": item["id"], "input_sha256": item["sha256"], "tool_sha256": fresh_tools,
                  "paired_requested": pair, "storage_reservation_bytes": reservation_mib * 1024**2}
        try:
            record["aggregate_study_bytes_at_start"], record["peer_reservations_bytes_at_start"] = allocation
            adapter_path = snapshot_script(ADAPTER, work / "checked_value_flow.py", fresh_tools["adapter"])
            if pair:
                paired_path = snapshot_script(PAIRED, work / "paired.py", fresh_tools["paired"])
            with exact_input(item, direct, work) as (source, proof):
                record["source_replay"] = proof
                if sha(source) != item["sha256"]:
                    raise ValueError("Reconstructed native module differs")
                names, roster_sha = ordered_roots(source, work)
                layout, triple = module_layout(source, work)
                record.update(root_count=len(names), ordered_roots_sha256=roster_sha, data_layout=layout, target_triple=triple,
                              producer_ordered_names_sha256=name_digest(names),
                              producer_sorted_names_sha256=name_digest(sorted(names)))
                replay = root_replay or process_roots
                root_result = replay(item, source, fresh_tools, names, layout, triple, work, stage, deadline)
                frontend_control = stage / "frontend-controls.json"
                if frontend_control.is_file():
                    record["frontend_controls_sha256"] = sha(frontend_control)
                terminal, coverage, facts, *root_envelopes = root_result
                envelopes = root_envelopes[0] if root_envelopes else []
                if [fact for envelope in envelopes for fact in envelope["exclusions"]] != facts:
                    raise ValueError("Every guided exclusion needs an original checked root envelope")
                record.update(admission=terminal, bridge_coverage=coverage, checked_facts=len(facts),
                              root_outcomes_sha256=sha(stage / "root-outcomes.jsonl.gz"))
                facts_path = stage / "facts.json"
                sidecar = {"schema": FLOW_SCHEMA, "input_sha256": item["sha256"], "data_layout": layout,
                           "exclusions": facts}
                if envelopes:
                    sidecar["root_envelopes"] = envelopes
                write(facts_path, sidecar)
                record["sidecar_sha256"] = sha(facts_path)
                pair_result = None
                if pair:
                    from artifacts import report_threshold
                    output = stage / "comparison.json"
                    code, _, diagnostic = run([sys.executable, "-B", paired_path, "--observer", observer,
                                                "--input", source, "--facts", facts_path, "--output", output,
                                                "--scratch", work], work, None, storage_checkpoint=report_threshold())
                    if code or not output.is_file():
                        raise RuntimeError(f"Paired observer failed ({code}): {diagnostic}")
                    pair_result = read(output)
                    if (pair_result["input_sha256"] != item["sha256"] or
                        pair_result["facts_sha256"] != record["sidecar_sha256"] or
                        pair_result["observer_sha256"] != fresh_tools["observer"]):
                        raise ValueError("Paired arms returned different input, observer or checked sidecar identity")
                    if any(result["definitions"] != len(names) for result in pair_result["pipelines"].values()):
                        raise ValueError("Paired evaluator definition counts differ from ordered producer LLVM roots")
                    if any(result["sorted_definition_names_sha256"] != record["producer_sorted_names_sha256"]
                           for result in pair_result["pipelines"].values()):
                        raise ValueError("Paired evaluator definition NAME set differs from producer LLVM roots")
                    if sha(paired_path) != fresh_tools["paired"]:
                        raise ValueError("Paired driver source changed while evaluating")
                    record["paired_result_sha256"] = sha(output)
                    record["pipelines"] = pair_result["pipelines"]
                    if item["repo"] in ("firedancer", "coreMQTT", "s2n-tls"):
                        from sweep_source import map_firedancer, map_protocol
                        firedancer = item["repo"] == "firedancer"
                        mapper = map_firedancer if firedancer else map_protocol
                        try:
                            source_binding = mapper(item, source, names)
                        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                            record["source_map_gap"] = str(error)
                        else:
                            mapping = stage / ("source-map.json" if firedancer else "source-map.json.gz")
                            if firedancer:
                                write(mapping, source_binding)
                            else:
                                write(mapping, [source_binding], compressed=True)
                            record["source_map_sha256"] = sha(mapping)
                record["historical_inventory_comparison"] = match_historical(item, names, roster_sha, pair_result)
                if sha(source) != item["sha256"] or sha(adapter_path) != fresh_tools["adapter"]:
                    raise ValueError("Original input or adapter changed while replaying")
                failures = sum(terminal[label] for label in ("adapter_error", "driver_error", "driver-error", "timeout", "invalid", "unselectable", "not_replayed"))
                record["incomplete_producer_roots"] = failures
                record["status"] = "paired" if pair and failures == 0 else (
                    "paired_with_producer_gaps" if pair else "producer_stage_complete")
        except BaseException as error:
            record.update(status="failed", error_type=type(error).__name__, reason=str(error)[-3000:])
            if isinstance(error, (KeyboardInterrupt, SystemExit, SweepHold)):
                raise
        write(stage / "result.json", record)
        os.replace(stage, case)
        return record


def main():
    global ADAPTER, PAIRED
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("ids", nargs="*")
    parser.add_argument("--ids-file", type=Path, help="One exact registered ID per line")
    parser.add_argument("--ready", type=Path)
    parser.add_argument("--observer", type=Path, default=OBSERVER)
    parser.add_argument("--adapter", type=Path, default=ADAPTER)
    parser.add_argument("--paired-driver", type=Path, default=PAIRED)
    parser.add_argument("--deadline", type=int, default=300)
    parser.add_argument("--slot", type=int, choices=range(1, 9), default=1)
    parser.add_argument("--reservation-mib", type=int, required=True)
    parser.add_argument("--producer-only", action="store_true")
    providers = parser.add_mutually_exclusive_group()
    providers.add_argument("--prepared-rejections", action="store_true", help="Check each prepared root for constructor or i32 flag rejections")
    providers.add_argument("--calibrated-i1", action="store_true", help="Use the qualified exact i1 flag replay provider")
    args = parser.parse_intermixed_args()
    if not args.destination.resolve().is_relative_to(OPTION) or min(args.deadline, args.reservation_mib) < 1:
        parser.error("select a positive deadline and a result destination inside Option 1")
    ADAPTER = args.adapter.resolve(strict=True)
    PAIRED = args.paired_driver.resolve(strict=True)
    items = checked_manifest(args.revision)
    uids = list(args.ids)
    if args.ids_file:
        uids.extend(line.strip() for line in args.ids_file.read_text().splitlines() if line.strip())
    if not uids or len(set(uids)) != len(uids) or any(uid not in items for uid in uids):
        parser.error("supply unique IDs from the frozen manifest")
    paths = {}
    if args.ready:
        for candidate in read(args.ready):
            if candidate["sha256"] != items[candidate["id"]]["sha256"]:
                raise ValueError("Ready certificate disagrees with the frozen manifest")
            paths.setdefault(candidate["id"], STUDY / candidate["relative_path"])
    args.destination.mkdir(exist_ok=True, parents=True)
    failures = False
    replay = None
    if args.calibrated_i1:
        from frontend_replay import checked_roots
        replay = checked_roots
    elif args.prepared_rejections:
        from ordinary_flag_replay import checked_roots
        replay = checked_roots
    for uid in uids:
        try:
            with case_allocation(args.destination, uid, args.slot, args.reservation_mib * 1024**2) as allocation:
                result = conduct(items[uid], paths.get(uid), args.observer.resolve(), args.deadline,
                                 args.reservation_mib, not args.producer_only, args.destination, allocation, root_replay=replay)
        except SweepHold as error:
            print(json.dumps({"case_id": uid, "status": "held", "reason": str(error)}), flush=True)
            return 73
        failures |= result["status"] == "failed"
        print(json.dumps({k: result[k] for k in ("case_id", "status", "admission", "bridge_coverage", "checked_facts", "reason") if k in result}),
              flush=True)
    return int(failures)


def stop(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, stop)
    sys.exit(main())
