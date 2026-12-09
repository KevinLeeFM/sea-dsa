#!/usr/bin/env python3
"""Pair the exact Stellar application while retaining independently checked root provenance."""
import argparse
import base64
from collections import Counter
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys

import checked_value_flow as bridge
from recover_stellar import LLVM, OPTION, STELLAR, STUDY, read, sha, write
from stellar_scope import original_scope_dispositions

sys.path.insert(0, str(STUDY / "tools"))
import sweep_run as sweep_runner  # noqa: E402
from root_records import RootRecords  # noqa: E402
from sweep_run import (  # noqa: E402
    ADAPTER, FLOW_SCHEMA, case_allocation, checked_manifest, conduct, encode, name_digest, process_roots,
)

APP_ID = "stellar-core:linux-tests-native-ir:src/stellar-core"
APP_SHA = "05f6530e7d166b8ead0639220d28c9c69ca27a266f2dde28d308bcadbb086ec3"
APP = STELLAR / "builds/linux-tests-native-ir/src/stellar-core.0.0.preopt.bc"
CHECKPOINT = STELLAR / "work-tmp/tmp/case-3u0pkgqc"
CERTIFICATES = STUDY / "results/repository-census/stellar-core"
CTOR_REASON = "retained dynamic global constructors require an explicit initialization model"
ROOT_READER = STUDY / "tools/root-server/root-server"
PREVIOUS_APP_CASE = OPTION / "stellar-application-r1" / hashlib.sha256(APP_ID.encode()).hexdigest()
PREVIOUS_SCOPE_RUNNER = "23de1f825f8da3f9d5b41d4332e28165c5d7f20f4c731786713651942230c813"


def certificate_index(root_count, original_roster):
    evidence, allowed = {}, {}
    ambient_path = CERTIFICATES / "primary-app-redundant-root-certificate.json"
    ambient = read(ambient_path)
    mask = base64.b64decode(ambient["root_indices_little_endian_bitmask_base64"], validate=True)
    if len(mask) != (root_count + 7) // 8:
        raise ValueError("certificate has a different exact root index range")
    members = {index for index in range(root_count) if mask[index // 8] & (1 << (index % 8))}
    if len(members) != ambient["certified_roots_count"]:
        raise ValueError("ambient root membership cardinality differs")
    inputs = [(ambient_path, ambient, ambient["probe"]["binary_sha256"], members)]
    for name in ("local-linkage", "singleton-comdat"):
        path = CERTIFICATES / f"primary-app-{name}-certificate.json.gz"
        with gzip.open(path, "rt") as stream:
            proof = json.load(stream)
        indices = {item["root_index"] for item in proof["qualifying_root_deltas"]}
        if len(indices) != proof["qualifying_roots"] or any(index >= root_count for index in indices):
            raise ValueError("root-projection certificate has a different membership cardinality")
        inputs.append((path, proof, proof["compiler"]["binary_sha256"], indices))
    for path, proof, reader, indices in inputs:
        if (proof["input_sha256"] != APP_SHA or
            proof["selectable_function_roster_sha256"] != original_roster):
            raise ValueError("root certificate differs from exact input or exact root roster")
        identity = sha(path)
        evidence[path.name] = {"sha256": identity, "reader_sha256": reader, "members": len(indices)}
        allowed[identity] = reader, indices
    return evidence, allowed


def check_checkpoint(roots, anchors):
    original = read(CHECKPOINT / "input.json")
    if original["sha256"] != APP_SHA or any(
            original[label] != anchors[label] for label in ("producer", "core")):
        raise ValueError("historical checkpoint has different tool or input identity")
    roster = (CHECKPOINT / "functions.json")
    stored = read(roster)["functions"]
    identity = read(CHECKPOINT / "functions-identity.json")
    if (roots != [row["name"] for row in stored] or sha(roster) != identity["output_sha256"]
        or identity["identity"]["input_sha256"] != APP_SHA
        or identity["identity"]["reader_sha256"] != anchors["producer"]):
        raise ValueError("historical checkpoint names or ordered reader roster differ")
    certificates, allowed = certificate_index(len(roots), identity["output_sha256"])
    reader = sha(ROOT_READER)
    checkpoints = RootRecords(CHECKPOINT)
    db_hash = sha(checkpoints.path)
    matching, counts, constructor_hashes = {}, Counter(), set()
    try:
        for index, data in checkpoints.db.execute("SELECT root_index, record FROM receipts ORDER BY root_index"):
            row = json.loads(checkpoints.unpack(data))
            if (row["function"] != roots[index] or row["input_sha256"] != APP_SHA
                or row["status"] != "unsupported" or row["exit"] != 0
                or row["reason"] != CTOR_REASON or not stored[index]["selectable"]):
                raise ValueError(f"nonreusable checkpoint row {index}")
            key = row.get("certificate_sha256")
            if key:
                expected_reader, eligible = allowed[key]
                if index not in eligible or row["frontend_executable_sha256"] != expected_reader:
                    raise ValueError(f"root {index} lies outside its checked proof class")
            elif row["frontend_executable_sha256"] != reader:
                raise ValueError(f"root {index} differs from the directly validated reader")
            constructor_hashes.add(row["retained_constructor_sha256"])
            matching[index] = (row, hashlib.sha256(data).hexdigest())
            counts[row["stage"]] += 1
        if db_hash != sha(checkpoints.path):
            raise ValueError("old checkpoint changed during proof reuse")
    finally:
        checkpoints.close()
    for checksum in constructor_hashes:
        if sha(CHECKPOINT / "constructor-evidence" / (checksum + ".ll")) != checksum:
            raise ValueError("retained constructor witness changed")
    return matching, {"checkpoint_sha256": db_hash, "roster_sha256": identity["output_sha256"],
                      "constructor_witnesses": sorted(constructor_hashes), "certificates": certificates,
                      "direct_reader_sha256": reader, "reused_proof_classes": counts}


def use_previous_app_roots(item, module, anchors, roots, layout, triple, work, stage, deadline):
    previous = read(PREVIOUS_APP_CASE / "result.json")
    raw = PREVIOUS_APP_CASE / "root-outcomes.jsonl.gz"
    summary = read(PREVIOUS_APP_CASE / "app-producer-reuse.json")
    facts = read(PREVIOUS_APP_CASE / "facts.json")
    root_tools = ("adapter", "producer", "core", "llvm_dis")
    if (previous["status"] != "producer_stage_complete" or previous["paired_requested"] or
        previous["case_id"] != item["id"] or previous["input_sha256"] != item["sha256"] or
        sha(module) != APP_SHA or previous["data_layout"] != layout or previous["target_triple"] != triple or
        previous["producer_ordered_names_sha256"] != name_digest(roots) or
        previous["tool_sha256"]["root_replay"] != PREVIOUS_SCOPE_RUNNER or
        any(previous["tool_sha256"][kind] != anchors[kind] for kind in root_tools) or
        sha(raw) != previous["root_outcomes_sha256"] or
        summary["checkpoint_sha256"] != sha(CHECKPOINT / "root-rejections.sqlite") or
        facts["input_sha256"] != APP_SHA or facts["exclusions"] or previous["checked_facts"]):
        raise ValueError("prior application scope and producer evidence differs from this paired invocation")
    for name, certificate in summary["certificates"].items():
        if sha(CERTIFICATES / name) != certificate["sha256"]:
            raise ValueError("prior actual constructor certificate changed")
    terminal, coverage = Counter(), Counter()
    total = 0
    with gzip.open(raw, "rt") as source:
        for total, line in enumerate(source, start=1):
            row = json.loads(line)
            if (total > len(roots) or row["root"] != roots[total - 1] or
                row["ordered_root_index"] != total - 1 or row["input_sha256"] != APP_SHA or
                row["exclusions"] or row["coverage"]["status"] != "uncovered"):
                raise ValueError("prior application root outcome outside the current exact roster")
            terminal[row["admission"]["status"]] += 1
            coverage[row["coverage"]["status"]] += 1
    if total != len(roots) or terminal != previous["admission"] or coverage != previous["bridge_coverage"]:
        raise ValueError("prior application disposition does not reconcile")
    replayed = stage / "root-outcomes.jsonl.gz"
    shutil.copyfile(raw, replayed)
    if sha(replayed) != previous["root_outcomes_sha256"]:
        raise ValueError("paired application root evidence failed exact copy validation")
    write(stage / "app-producer-reuse.json", {**summary, "previous_case": str(PREVIOUS_APP_CASE.relative_to(OPTION)),
          "previous_result_sha256": sha(PREVIOUS_APP_CASE / "result.json")})
    return terminal, coverage, [], []


def app_roots(item, module, anchors, roots, layout, triple, work, stage, deadline):
    if item["id"] != APP_ID or item["sha256"] != APP_SHA or sha(module) != APP_SHA:
        raise ValueError("reuse is authorized only for the exact pinned Stellar application")
    if sha(Path(bridge.__file__)) != anchors["adapter"] or Path(bridge.__file__).resolve() != ADAPTER.resolve():
        raise ValueError("root syntax check differs from the active adapter")
    reused, proof = check_checkpoint(roots, anchors)
    pending = [name for index, name in enumerate(roots) if index not in reused]
    uncovered = original_scope_dispositions(module, pending, work)
    next_roots = [name for name in pending if name not in uncovered]
    residual = {}
    facts, envelopes = [], []
    if next_roots:
        partial = work / "residual"
        partial.mkdir(exist_ok=True)
        _, _, facts, envelopes = process_roots(item, module, anchors, next_roots, layout, triple,
                                               work, partial, deadline)
        with gzip.open(partial / "root-outcomes.jsonl.gz", "rt") as compressed:
            residual = {row["root"]: row for line in compressed if (row := json.loads(line))}
        if set(residual) != set(next_roots):
            raise ValueError("fresh producer outcome identities differ from open app roots")
    coverage, terminal = Counter(), Counter()
    with (stage / "root-outcomes.jsonl.gz").open("wb") as stream:
        with gzip.GzipFile(fileobj=stream, mode="wb", filename="", mtime=0) as compact:
            for index, name in enumerate(roots):
                common = {"schema": FLOW_SCHEMA, "input_sha256": APP_SHA, "root": name,
                          "exclusions": [], "ordered_root_index": index}
                if index in reused:
                    row, body = reused[index]
                    record = {**common, "admission": {"status": "unsupported", "reason": CTOR_REASON},
                              "coverage": {"status": "uncovered", "reason": CTOR_REASON},
                              "reused_original_root_sha256": body, "reused_stage": row["stage"],
                              "reused_reader_sha256": row["frontend_executable_sha256"],
                              "reused_certificate_sha256": row.get("certificate_sha256")}
                elif name in uncovered:
                    record = {**common, "admission": {"status": "not_replayed"},
                              "coverage": {"status": "uncovered", **uncovered[name]}}
                else:
                    record = {**residual[name], "ordered_root_index": index}
                terminal[record["admission"]["status"]] += 1
                coverage[record["coverage"]["status"]] += 1
                compact.write((encode(record) + "\n").encode())
    write(stage / "app-producer-reuse.json", {**proof, "raw_input_sha256": APP_SHA,
          "root_count": len(roots), "verified_checkpoint_receipts_reused": len(reused),
          "scope_exclusions_with_missing_producer": len(uncovered), "fresh_producer_roots": len(residual)})
    return terminal, coverage, facts, envelopes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observer", type=Path, required=True)
    parser.add_argument("--paired-driver", type=Path)
    parser.add_argument("--adapter", type=Path, help="Exact checked adapter for saved producer evidence")
    parser.add_argument("--revision", type=Path, default=OPTION / "census-20261208-r2")
    parser.add_argument("--destination", type=Path, default=OPTION / "stellar-application-r1")
    parser.add_argument("--reservation-mib", type=int, required=True)
    parser.add_argument("--slot", type=int, choices=range(1, 9), default=6)
    parser.add_argument("--deadline", type=int, default=300)
    parser.add_argument("--producer-only", action="store_true")
    parser.add_argument("--fresh-producer-proof", action="store_true")
    args = parser.parse_args()
    if args.adapter:
        sweep_runner.ADAPTER = args.adapter.resolve(strict=True)
    if args.paired_driver:
        sweep_runner.PAIRED = args.paired_driver.resolve(strict=True)
        if sweep_runner.PAIRED.name == "resume_stellar_arms.py":
            baseline = OPTION / "shared-observer/stellar-app-paired-f300b098.py"
            os.environ["STELLAR_EXACT_PAIR_DRIVER"] = str(baseline.resolve(strict=True))
    observer = args.observer.resolve(strict=True)
    if not args.destination.resolve().is_relative_to(OPTION):
        parser.error("choose a result destination inside Option 1")
    args.destination.mkdir(exist_ok=True)
    item = checked_manifest(args.revision)[APP_ID]
    use_previous = (not args.fresh_producer_proof and not args.producer_only and
                    (PREVIOUS_APP_CASE / "result.json").is_file())
    if use_previous and args.destination.resolve() == PREVIOUS_APP_CASE.parent.resolve():
        parser.error("choose a separate result destination for the full paired application")
    with case_allocation(args.destination, APP_ID, args.slot, args.reservation_mib * 1024**2) as lease:
        result = conduct(item, APP, observer, args.deadline, args.reservation_mib,
                         not args.producer_only, args.destination, lease,
                         root_replay=use_previous_app_roots if use_previous else app_roots)
    print(json.dumps(result, sort_keys=True))
    return int(result["status"] == "failed")


if __name__ == "__main__":
    sys.exit(main())
