#!/usr/bin/env python3
"""Map already paired Firedancer LLVM roots to their original pinned source definitions."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from sweep_census import OPTION, STUDY, read, rows, sha, write
from sweep_inputs import checked_manifest
from sweep_run import case_allocation, name_digest
from sweep_source import map_firedancer


def current_options(run, manifest):
    for p in sorted(run.glob("*/result.json")):
        result = read(p)
        uid = result["case_id"]
        if result["status"].startswith("paired") and uid.startswith("firedancer/") and result["input_sha256"] == manifest[uid]["sha256"]:
            yield p, result


def backfill(manifest, run, output, ready, slot):
    facts = Counter()
    with case_allocation(output, "firedancer/retained-debug-root-bindings", slot, 64 * 1024**2):
        for result_path, original in current_options(run, manifest):
            uid = original["case_id"]
            item = manifest[uid]
            comparison = result_path.with_name("comparison.json")
            check = read(comparison)
            if check["input_sha256"] != item["sha256"] or sha(comparison) != original["paired_result_sha256"]:
                raise ValueError(f"Original paired matrix hash differs for {uid}")
            expected = {arm.get("sorted_definition_names_sha256") for arm in check["pipelines"].values()}
            if expected == {None}:
                facts["wait_for_evaluator_roster"] += 1
                continue
            receipt_path = output / f"{hashlib.sha256(uid.encode()).hexdigest()}.json"
            if receipt_path.is_file():
                facts["already_verified"] += 1
                continue
            if uid not in ready:
                facts["exact_raw_input_unavailable"] += 1
                continue
            root_path = result_path.with_name("root-outcomes.jsonl.gz")
            if sha(root_path) != original["root_outcomes_sha256"]:
                raise ValueError(f"Original producer receipt differs for {uid}")
            roots = [r["root"] for _, r in rows(root_path)]
            if expected != {name_digest(sorted(roots))}:
                raise ValueError(f"Original producer and consumer root names differ for {uid}")
            source = ready[uid]
            try:
                if sha(source) != item["sha256"]:
                    raise ValueError("Frozen compiler module differs")
                mapped = map_firedancer(item, source, roots)
                if sha(source) != item["sha256"]:
                    raise ValueError("Frozen compiler module changed while mapping")
            except (OSError, ValueError) as error:
                facts["source_reader_gap"] += 1
                write(receipt_path, {"id": uid, "input_sha256": item["sha256"], "status": "reader_gap",
                                     "original_result_sha256": sha(result_path), "reason": str(error)})
                continue
            mapped.update(status="mapped", original_result_sha256=sha(result_path),
                          original_comparison_sha256=sha(comparison))
            write(receipt_path, mapped)
            facts["mapped"] += 1
            facts["production_root_occurrences"] += len(mapped["relations"])
    return facts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", type=Path)
    parser.add_argument("run", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--ready", type=Path, required=True)
    parser.add_argument("--slot", type=int, choices=range(1, 9), required=True)
    args = parser.parse_args()
    if not args.output.resolve().is_relative_to(OPTION):
        parser.error("retain source bindings inside the current Option 1 study")
    manifest = checked_manifest(args.revision)
    paths = {}
    for record in read(args.ready):
        if record["sha256"] != manifest[record["id"]]["sha256"]:
            raise ValueError("Frozen ready input digest differs")
        paths.setdefault(record["id"], STUDY / record["relative_path"])
    args.output.mkdir(exist_ok=True, parents=True)
    counts = backfill(manifest, args.run, args.output, paths, args.slot)
    print(json.dumps(dict(counts), sort_keys=True))


if __name__ == "__main__":
    main()
