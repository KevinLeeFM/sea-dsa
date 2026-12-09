#!/usr/bin/env python3
"""Reconstruct and pair frozen cvc5 and Z3 inputs within the Option 1 lease."""

import argparse
from contextlib import contextmanager
import hashlib
from pathlib import Path
import runpy
from subprocess import CalledProcessError, TimeoutExpired
import sys
import tempfile

from sweep_census import OPTION, STUDY, encode, read, sha, write
from sweep_inputs import checked_manifest
from sweep_run import OBSERVER, case_allocation, conduct, run
import sweep_run


Z3 = STUDY / "z3"
CVC5 = STUDY / "mandatory/cvc5"


def verify(path, item):
    if sha(path) != item["sha256"]:
        raise ValueError(f"Reconstruction differs from original digest: {item['id']}")


@contextmanager
def cvc5_input(item, work):
    recipe, = item["replay"]
    raw = STUDY / recipe["path"]
    if raw.is_file():
        verify(raw, item)
        yield raw, {"method": "retained-exact-cvc5", "original_path": recipe["path"]}
        return
    source = STUDY / recipe["recipe"]
    if sha(source) != recipe["recipe_sha256"]:
        raise ValueError("Frozen cvc5 recipe changed")
    with tempfile.TemporaryDirectory(dir=CVC5 / "work", prefix="option1-replay-") as name:
        module = Path(name) / "module.bc"
        code, _, error = run([sys.executable, "-B", CVC5 / "replay-input.py", source, module], work, 900)
        if code:
            raise RuntimeError(f"Original cvc5 recipe exited {code}: {error}")
        verify(module, item)
        yield module, {"method": "cvc5-original-member-recipe", "recipe": recipe["recipe"],
                       "recipe_sha256": recipe["recipe_sha256"],
                       "replay_program_sha256": sha(CVC5 / "replay-input.py")}


def original_small_z3(item, work):
    if str(Z3) not in sys.path:
        sys.path.insert(0, str(Z3))
    replay = runpy.run_path(str(Z3 / "replay-empty-graphs.py"))
    stored = Z3 / "inputs" / item["configuration"] / item["target"] / "recipe.json"
    if stored.is_file() or item["id"] == "z3:linux-release:nla_throttle_example":
        recipe = replay["original_command"](item)
    elif item["configuration"] == "linux-release" and item["target"] == "xor_solver":
        path = STUDY / "results/repository-census/z3/xor-solver-original-path-controls.json"
        recipe = read(path)["original_recipe"]
    else:
        old = STUDY / "results/repository-census/z3/small-release-graph-source-attribution.json"
        matches = [row["original_recipe"] for row in read(old)["cases"]
                   if row["id"] == item["id"] and row["status"] == "graph_arms_measured"]
        if len(matches) != 1:
            raise FileNotFoundError("No exact retained single-member recipe for this Z3 input")
        recipe = matches[0]
    member, module = work / "member.bc", work / "module.bc"
    rewrite = replay["replace_output"]
    build = rewrite(recipe["compile"], recipe["original_member"], member)
    link = rewrite(recipe["link"], recipe["original_member"], member)
    link = rewrite(link, link[link.index("-o") + 1], module)
    pinned = replay["R"]
    pinned["command"](build, cwd=recipe["cwd"], capture_output=True, timeout=120)
    pinned["command"](link, cwd=recipe["cwd"], capture_output=True, timeout=120)
    verify(module, item)
    return module, {"method": "z3-original-single-member-recipe",
                    "basis": recipe["basis"], "recipe_sha256": recipe.get("original_recipe_sha256"),
                    "replay_program_sha256": sha(Z3 / "replay-empty-graphs.py"),
                    "tracked_source": recipe["tracked_source"], "ordered_member_sha256": [sha(member)]}


@contextmanager
def z3_input(item, work):
    if item["id"] == "z3:linux-release:lp_tst":
        for raw in sorted((Z3 / "tmp").glob("original-z3-rebuild-*/linux-release-lp_tst.bc")):
            if sha(raw) == item["sha256"]:
                yield raw, {"method": "retained-exact-z3-link",
                            "original_path": str(raw.relative_to(STUDY))}
                return
    try:
        candidate = original_small_z3(item, work)
    except FileNotFoundError:
        recipes = runpy.run_path(str(Z3 / "rebuild-registered.py"))
        module = work / "native.bc"
        receipt = work / "native.json"
        code = recipes["original_host"](item, receipt, False, module)
        details = read(receipt)
        if code or not details["verified_original"]:
            attempted = details.get("original_shared_dependency", {}).get("compiler_member_replay")
            observed = " Reproduced member signatures: " + encode(attempted) if attempted else ""
            raise ValueError("Rebuilt different Z3 LLVM SHA-256: " + details["rebuilt_sha256"] + observed)
        verify(module, item)
        candidate = module, {
            "method": "z3-original-cmake-member-link",
            "replay_program_sha256": sha(Z3 / "rebuild-registered.py"),
            "frozen_compiler_database_sha256": details["original_compile_database_sha256"],
            "native_cmake_rule": details["native_cmake_rule"],
            "ordered_link_member_count": details["ordered_link_member_count"],
            "ordered_link_member_ledger_sha256": hashlib.sha256(
                encode(details["ordered_link_members"]).encode()).hexdigest(),
            "full_replay_receipt_sha256": sha(receipt)}
    yield candidate


def backfill_exact_z3(study, item, module, result_path, output, work):
    """Attempt native debug attribution before the temporary paired input is retired."""
    mapper = Path(__file__).resolve().with_name("z3_source_backfill.py")
    if not mapper.is_file():
        mapper = OPTION / "sea-dsa/tools/seatypist/study/z3_source_backfill.py"
    output.parent.mkdir(parents=True, exist_ok=True)
    staging = work / "source-attribution.json"
    try:
        code, _, error = run([sys.executable, "-B", mapper, study, result_path, module, staging],
                             work, 300)
        if code:
            raise ValueError(error[-2500:] or f"Source attribution exited {code}")
        note = read(staging)
        if note["relations"]:
            write(output, note)
        else:
            write(output.with_suffix(".unmapped.json"), {
                "id": item["id"], "input_sha256": item["sha256"], "status": "no-native-debug-source-joins",
                "original_result_sha256": note["original_result_sha256"],
                "original_comparison_sha256": note["original_comparison_sha256"],
                "unmapped_roots": note["unmapped_roots"], "observed_mapping_gaps": note["observed_mapping_gaps"],
            })
    except (OSError, RuntimeError, ValueError, TimeoutExpired) as error:
        write(output.with_suffix(".unmapped.json"), {
            "id": item["id"], "input_sha256": item["sha256"], "status": "native-debug-source-attribution-failed",
            "original_result_sha256": sha(result_path), "diagnostic": str(error)[-2500:],
        })



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("ids", nargs="*")
    parser.add_argument("--ids-file", type=Path)
    parser.add_argument("--reservation-mib", type=int, required=True)
    parser.add_argument("--slot", type=int, default=5)
    parser.add_argument("--source-backfill", type=Path, help="record exact native Z3 debug joins before input cleanup")
    parser.add_argument("--deadline", type=int, default=300)
    parser.add_argument("--observer", type=Path, default=OBSERVER)
    parser.add_argument("--adapter", type=Path, default=sweep_run.ADAPTER)
    parser.add_argument("--paired-driver", type=Path, default=sweep_run.PAIRED)
    parser.add_argument("--reuse-cvc5-root-certificate", action="store_true")
    parser.add_argument("--reuse-cvc5-prior-proof", action="store_true")
    parser.add_argument("--reuse-preempted-cvc5-cli", action="store_true")
    parser.add_argument("--reuse-handoff-cvc5", action="store_true")
    parser.add_argument("--certify-permanent-constructor", action="store_true")
    args = parser.parse_intermixed_args()
    sweep_run.ADAPTER = args.adapter.resolve(strict=True)
    sweep_run.PAIRED = args.paired_driver.resolve(strict=True)
    observer = args.observer.resolve(strict=True)
    if not args.destination.resolve().is_relative_to(OPTION):
        parser.error("destination must remain inside Option 1")
    if args.source_backfill and not args.source_backfill.resolve().is_relative_to(OPTION):
        parser.error("source backfill must remain inside Option 1")
    args.destination.mkdir(parents=True, exist_ok=True)
    catalog = checked_manifest(args.revision)
    ids = args.ids
    if args.ids_file:
        ids.extend(line.strip() for line in args.ids_file.read_text().splitlines() if line.strip())
    if not ids or len(set(ids)) != len(ids) or any(
            uid not in catalog or catalog[uid]["repo"] not in {"z3", "cvc5"} for uid in ids):
        parser.error("select distinct frozen Z3 or cvc5 IDs")
    for uid in ids:
        item = catalog[uid]
        with case_allocation(args.destination, uid, args.slot, args.reservation_mib * 1024**2) as allocation:
            case_key = hashlib.sha256(uid.encode()).hexdigest()
            try:
                with tempfile.TemporaryDirectory(dir=OPTION / "work", prefix="smt-replay-") as name:
                    work = Path(name)
                    source = cvc5_input if item["repo"] == "cvc5" else z3_input
                    with source(item, work) as (module, replay):
                        callback = None
                        if args.reuse_cvc5_root_certificate and uid == "cvc5:unrestricted:cvc5-owned":
                            from smt_root_reuse import cvc5_roots
                            callback = cvc5_roots
                        elif args.reuse_cvc5_prior_proof and uid == "cvc5:unrestricted:cvc5-owned":
                            from smt_root_reuse import cvc5_prior_proof
                            callback = cvc5_prior_proof
                        elif args.certify_permanent_constructor and uid in (
                                "cvc5:unrestricted:cvc5parser-owned", "z3:linux-release:lp_tst"):
                            from smt_root_reuse import permanent_ctor_roots
                            callback = permanent_ctor_roots
                        elif args.reuse_preempted_cvc5_cli and uid == "cvc5:unrestricted:cvc5-bin-owned":
                            from smt_root_reuse import preempted_cvc5_cli
                            callback = preempted_cvc5_cli
                        elif args.reuse_handoff_cvc5 and uid == "cvc5:unrestricted:cvc5-owned":
                            from smt_handoff import replay_full_cvc5
                            callback = replay_full_cvc5
                        result = conduct(item, module, observer, args.deadline, args.reservation_mib,
                                         True, args.destination, allocation, root_replay=callback)
                        if (args.source_backfill and item["repo"] == "z3" and result["status"] == "paired"):
                            result_path = args.destination / case_key / "result.json"
                            output = args.source_backfill / f"{case_key}.json"
                            if not output.exists():
                                backfill_exact_z3(STUDY, item, module, result_path, output, work)
                    receipt = args.destination / case_key / "reconstruction.json"
                    write(receipt, {"case_id": uid, "input_sha256": item["sha256"], **replay})
            except (RuntimeError, ValueError, OSError, CalledProcessError, TimeoutExpired) as error:
                diagnostic = getattr(error, "stderr", None)
                if isinstance(diagnostic, bytes):
                    diagnostic = diagnostic.decode(errors="replace")
                result = {"case_id": uid, "input_sha256": item["sha256"],
                          "status": "reconstruction_failed", "reason": (diagnostic or str(error))[-2500:]}
                write(args.destination / (case_key + ".failure.json"), result)
            print(encode({key: result[key] for key in ("case_id", "status", "admission",
                         "bridge_coverage", "checked_facts", "reason") if key in result}), flush=True)


if __name__ == "__main__":
    main()
