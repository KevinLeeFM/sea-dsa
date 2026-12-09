#!/usr/bin/env python3
"""Bind historical Option 1 matrices to exact evaluator names using one independent BasicAA replay."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from sweep_census import OPTION, STUDY, read, rows, sha, write
from sweep_inputs import checked_manifest
from sweep_run import SCRATCH, case_allocation, exact_input, name_digest

ORIGINAL_OBSERVER = OPTION / "sea-dsa-build/bin/seadsa-query-matrix"


def reader(observer, module, work):
    inventory = hashlib.sha256()
    names = []
    queries = 0
    with tempfile.TemporaryFile(dir=work) as diagnostic:
        with subprocess.Popen([observer, "-query-aa=basic", "-sea-dsa=butd-cs", module],
                              cwd=work, stdout=subprocess.PIPE, stderr=diagnostic) as process:
            while raw := process.stdout.readline():
                header = json.loads(raw)
                if "queries" in header:
                    if (header != {"definitions": len(names), "queries": queries} or
                        len(set(names)) != len(names) or process.stdout.read(1) or process.wait()):
                        raise ValueError("Observer name/query replay is not a complete definition inventory")
                    return {"definitions": len(names), "queries": queries,
                            "inventory_sha256": inventory.hexdigest(),
                            "sorted_definition_names_sha256": name_digest(sorted(names))}
                names.append(header["function"])
                inventory.update(json.dumps(header, sort_keys=True).encode() + b"\n")
                for size in range(1, len(header["locations"])):
                    answers = process.stdout.readline()
                    if len(answers) != size + 1 or answers[-1:] != b"\n" or answers[:-1].translate(None, b"mNMP"):
                        raise ValueError("Incomplete raw BasicAA answer row")
                    queries += size
            raise ValueError(f"BasicAA did not complete the exact observer population ({process.wait()})")


def audit_early(manifest, run, output, ready, slot):
    output.mkdir(exist_ok=True)
    provenance = sha(ORIGINAL_OBSERVER)
    count = 0
    SCRATCH.mkdir(exist_ok=True, parents=True)
    for path in sorted(run.glob("*/result.json")):
        source = read(path)
        if not source["status"].startswith("paired") or source["tool_sha256"]["observer"] != provenance:
            continue
        comparison = read(path.with_name("comparison.json"))
        basic = comparison["pipelines"]["seadsa"]
        if basic.get("sorted_definition_names_sha256"):
            continue
        uid = source["case_id"]
        item = manifest[uid]
        outfile = output / f"{path.parent.name}.json"
        if outfile.is_file():
            continue
        with case_allocation(output, uid, slot, 128 * 1024**2):
            with tempfile.TemporaryDirectory(dir=SCRATCH, prefix="root-roster-") as folder:
                scratch = Path(folder)
                with exact_input(item, ready.get(uid), scratch) as (module, replay):
                    patterns = reader(ORIGINAL_OBSERVER, module, scratch)
                    root_names = [root["root"] for _, root in rows(path.with_name("root-outcomes.jsonl.gz"))]
                    if (sha(module) != source["input_sha256"] or
                        patterns["sorted_definition_names_sha256"] != name_digest(sorted(root_names)) or
                        any(patterns[key] != basic[key] for key in ("definitions", "queries", "inventory_sha256"))):
                        raise ValueError(f"Historical pair replay differs for {uid}")
            write(outfile, {"id": uid, "input_sha256": source["input_sha256"], "observer_sha256": provenance,
                            "original_result_sha256": sha(path), "comparison_sha256": sha(path.with_name("comparison.json")),
                            "source_replay": replay, "reconciled": patterns})
            count += 1
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", type=Path)
    parser.add_argument("run", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--ready", required=True, type=Path)
    parser.add_argument("--slot", required=True, type=int)
    args = parser.parse_args()
    if not args.output.resolve().is_relative_to(OPTION) or args.slot not in range(1, 9):
        parser.error("select an allocated slot and a directory under Option 1")
    manifest = checked_manifest(args.revision)
    ready = {}
    for record in read(args.ready):
        if record["sha256"] != manifest[record["id"]]["sha256"]:
            raise ValueError("Ready manifest hash differs")
        ready.setdefault(record["id"], STUDY / record["relative_path"])
    print(json.dumps({"completed_basicaa_backfills": audit_early(manifest, args.run, args.output, ready, args.slot)}))


if __name__ == "__main__":
    main()
