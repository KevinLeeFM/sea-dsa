#!/usr/bin/env python3
"""Compare each original producer root with calibrated per-root i1 flag replay."""

import argparse
import hashlib
import json
from pathlib import Path

from frontend_replay import checked_roots
from sweep_census import OPTION, read, rows, sha, write
from sweep_inputs import checked_manifest
from sweep_run import OBSERVER, case_allocation, conduct


def parity(item, destination, slot):
    uid = item["id"]
    paths = [destination / name for name in ("full", "per-root-i1")]
    results = []
    for directory, callback in zip(paths, (None, checked_roots), strict=True):
        directory.mkdir(parents=True, exist_ok=True)
        with case_allocation(directory, uid, slot, 192 * 1024**2) as reservation:
            result = conduct(item, None, OBSERVER, 120, 192, True, directory, reservation, root_replay=callback)
        if result["status"] != "paired":
            raise RuntimeError(f"Native parity input did not complete: {uid}: {result.get('reason', result['status'])}")
        results.append(result)
    key = hashlib.sha256(uid.encode()).hexdigest()
    left, right = [directory / key for directory in paths]
    ordinary, accelerated = results
    if any(ordinary[k] != accelerated[k] for k in (
        "input_sha256", "ordered_roots_sha256", "producer_sorted_names_sha256", "root_count",
        "checked_facts", "sidecar_sha256", "paired_result_sha256"
    )):
        raise ValueError(f"Full and reduced-cost pair matrices/identities differ: {uid}")
    controls = read(right / "frontend-controls.json")
    compared = 0
    probes = 0
    for (_, actual), (_, candidate) in zip(rows(left / "root-outcomes.jsonl.gz"), rows(right / "root-outcomes.jsonl.gz"), strict=True):
        for field in ("root", "input_sha256", "ordered_root_index", "exclusions", "coverage"):
            if actual[field] != candidate[field]:
                raise ValueError(f"Producer data differs for {uid}/{actual['root']}: {field}")
        for field in ("status", "exit_code", "precision", "reason"):
            if actual["admission"].get(field) != candidate["admission"].get(field):
                raise ValueError(f"Producer outcome differs for {uid}/{actual['root']}: {field}")
        probes += "frontend_rejection" in candidate
        compared += 1
    if compared != ordinary["root_count"] or probes != controls["certified_per_root_i1_rejections"] or not probes:
        raise ValueError(f"Native parity did not exercise the calibrated path: {uid}")
    receipt = {"case_id": uid, "input_sha256": ordinary["input_sha256"], "root_roster_sha256": ordinary["ordered_roots_sha256"],
               "compared_original_roots": compared, "accelerated_i1_roots": probes,
               "whole_paired_comparison_sha256": ordinary["paired_result_sha256"],
               "full_result_sha256": sha(left / "result.json"), "accelerated_result_sha256": sha(right / "result.json"),
               "probe_controls_sha256": sha(right / "frontend-controls.json"), "tools": accelerated["tool_sha256"]}
    write(destination / f"{key}.parity.json", receipt)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("id")
    parser.add_argument("--slot", type=int, choices=range(1, 9), required=True)
    args = parser.parse_args()
    if not args.destination.resolve().is_relative_to(OPTION):
        parser.error("keep native calibration receipts inside the Option 1 workspace")
    print(json.dumps(parity(checked_manifest(args.revision)[args.id], args.destination, args.slot), sort_keys=True))


if __name__ == "__main__":
    main()
