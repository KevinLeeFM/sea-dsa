#!/usr/bin/env python3
"""Reconcile all frozen Z3/cvc5 roots of measurement with replay obligations."""

import argparse
from collections import Counter, defaultdict
import hashlib
from pathlib import Path

from sweep_census import OPTION, STUDY, read, sha, write
from sweep_inputs import checked_manifest


def route(item, surviving_small):
    repo, uid = item["repo"], item["id"]
    profile, target = item["configuration"], item["target"]
    if repo == "cvc5":
        recipe, = item["replay"]
        if (STUDY / recipe["path"]).is_file() and sha(STUDY / recipe["path"]) == item["sha256"]:
            return "present-exact-module", None
        return "original-cmake-member-recipe", recipe["recipe"]
    if uid == "z3:linux-release:lp_tst" and any(
            sha(path) == item["sha256"] for path in
            (STUDY / "z3/tmp").glob("original-z3-rebuild-*/linux-release-lp_tst.bc")):
        return "present-exact-module", None
    if uid in surviving_small:
        return "previously-byte-verified-source", surviving_small[uid]["recipe_receipt"]
    if uid == "z3:linux-release:xor_solver":
        return "pending-original-command-drift", "Old native compiler reconstruction differs from original SHA"
    if uid.startswith("z3:linux-release:xor_solver:rebuild-"):
        return "separately-registered-rebuild", "Distinct rebuilt input preserves its own SHA"
    if profile == "wasm-js":
        return "requires-original-toolchain", "Emscripten 3.1.73 native selector, Node 20.18.0 and exact generated sysroot"
    if target == "z3jl":
        return "requires-original-toolchain", "Original Julia 1.11.7 and CxxWrap headers"
    if profile.startswith("cross-"):
        return "native-replay-candidate", "Authenticate candidate GCC13 cross SDK then match original final SHA"
    if profile.startswith("linux-"):
        return "native-replay-candidate", "Original pinned LLVM 18 CMake target compiler-member order"
    recipe = STUDY / "z3/inputs" / profile / target / "recipe.json"
    if recipe.is_file():
        return "original-member-recipe", str(recipe.relative_to(STUDY))
    return "missing-original-replay", None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    pinned = checked_manifest(args.revision)
    small = {row["id"]: row for row in read(OPTION / "z3-small-original-replay-plan.json")["rows"]}
    outcomes = []
    for uid, item in pinned.items():
        if item["repo"] not in {"cvc5", "z3"}:
            continue
        key = hashlib.sha256(uid.encode()).hexdigest()
        trials = []
        for cohort in OPTION.glob("sweep-smt-*"):
            report = cohort / key / "result.json"
            if not report.is_file():
                report = cohort / (key + ".failure.json")
            if not report.is_file():
                continue
            result = read(report)
            if result["case_id"] != uid or result["input_sha256"] != item["sha256"]:
                raise ValueError("Existing Option 1 trial identity differs: " + uid)
            trials.append({"receipt": str(report.relative_to(OPTION)), "sha256": sha(report),
                           "status": result["status"],
                           "observer_sha256": result.get("tool_sha256", {}).get("observer"),
                           "reason": result.get("reason")})
        method, evidence = route(item, small)
        outcomes.append({"id": uid, "repo": item["repo"], "sha256": item["sha256"],
                         "configuration": item["configuration"], "replay_status": method,
                         "replay_evidence_or_condition": evidence, "option1_trials": trials,
                         "independent_pair_observations": sum(trial["status"] == "paired" for trial in trials)})
    counts = Counter(row["repo"] for row in outcomes)
    if counts != {"z3": 192, "cvc5": 6}:
        raise ValueError("Frozen Z3/cvc5 study scope differs")
    by_hash = defaultdict(list)
    for row in outcomes:
        by_hash[row["sha256"]].append(row)
    for aliases in by_hash.values():
        direct = [row for row in aliases if any(
            trial["status"] == "paired" for trial in row["option1_trials"])]
        for row in aliases:
            matches = [{"case_id": other["id"], "pair": trial} for other in direct
                       if other != row for trial in other["option1_trials"]
                       if trial["status"] == "paired"]
            if matches and row not in direct:
                row["same_bytes_as_paired_cases"] = matches
    result = {"manifest_sha256": read(args.revision / "summary.json")["registered_manifest"]["sha256"],
              "registered_exact_input_counts": counts, "z3_originals": 191,
              "z3_registered_rebuilds_separate_from_original": 1,
              "unique_complete_bitcode_sha256": len(by_hash), "distinct_exact_pairs": Counter(
                  row["repo"] for row in outcomes if row["independent_pair_observations"]),
              "independent_pair_observations": {
                  repo: sum(row["independent_pair_observations"] for row in outcomes if row["repo"] == repo)
                  for repo in counts},
              "same_bytes_as_paired_scope": "Frozen exact byte identity only. These links are not additional experiments.",
              "reconstruction_status": Counter(row["replay_status"] for row in outcomes),
              "cases": outcomes}
    write(args.output, result)
    print({key: value for key, value in result.items() if key != "cases"})


if __name__ == "__main__":
    main()
