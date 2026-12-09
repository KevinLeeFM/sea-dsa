#!/usr/bin/env python3
"""Repeat exact LP queries while retaining rows only for preselected functions."""

import argparse
from collections import Counter
from contextlib import nullcontext
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

from sweep_census import OPTION, STUDY, encode, read, sha, write
from smt_sweep import z3_input
from sweep_inputs import checked_manifest
from sweep_run import case_allocation


INPUT = "2cf9b3534ebe689dc2114e6a26eb48803b575d8fa8fe7de4e062a1377a02e04c"
CASE = OPTION / "sweep-smt-shared-20261208/f4902bc8fbe2a867ba0ff696e41c052b45c3f09f364b91a401e513af29715bc6"


def capture(command, selected, target, work):
    answers, inventory = hashlib.sha256(), hashlib.sha256()
    definitions = queries = selected_queries = 0
    names = []
    with tempfile.TemporaryFile(dir=work) as errors, gzip.open(target, "wb", compresslevel=1) as keep:
        env = {**os.environ, "LC_ALL": "C", "TMPDIR": str(work)}
        with subprocess.Popen(command, cwd=work, stdout=subprocess.PIPE, stderr=errors, env=env) as child:
            try:
                for line in child.stdout:
                    header = json.loads(line)
                    if "queries" in header:
                        if header != {"definitions": definitions, "queries": queries} or child.stdout.read(1):
                            raise ValueError("Incomplete or trailing full LP query matrix")
                        break
                    current = header["function"]
                    names.append(current)
                    ordered = encode(header).encode() + b"\n"
                    inventory.update(json.dumps(header, sort_keys=True).encode() + b"\n")
                    definitions += 1
                    keep_function = current in selected
                    if keep_function:
                        keep.write(ordered)
                    for count in range(1, len(header["locations"])):
                        row = child.stdout.readline().rstrip(b"\n")
                        if len(row) != count or row.translate(None, b"NmPM"):
                            raise ValueError("Malformed full LP answer row")
                        answers.update(row + b"\n")
                        queries += count
                        if keep_function:
                            keep.write(row + b"\n")
                            selected_queries += count
                else:
                    raise ValueError("Observer returned no complete LP summary")
                if child.wait():
                    errors.seek(0)
                    raise ValueError(errors.read().decode(errors="replace")[-1200:])
            except BaseException:
                if child.poll() is None:
                    child.kill()
                raise
    if len(set(names)) != definitions or not selected.issubset(set(names)):
        raise ValueError("Selected LP roots were missing or ambiguous")
    return {"definitions": definitions, "queries": queries, "selected_queries": selected_queries,
            "inventory_sha256": inventory.hexdigest(), "answer_sha256": answers.hexdigest()}


def differences(first, second):
    changed = Counter()
    functions = []
    with gzip.open(first, "rb") as left, gzip.open(second, "rb") as right:
        for line in left:
            if line != right.readline():
                raise ValueError("Selected query coordinates differ")
            header = json.loads(line)
            current = Counter()
            for count in range(1, len(header["locations"])):
                a = left.readline().rstrip(b"\n")
                b = right.readline().rstrip(b"\n")
                if len(a) != count or len(b) != count:
                    raise ValueError("Incomplete selected alias-answer row")
                if a != b:
                    current.update(chr(x) + chr(y) for x, y in zip(a, b) if x != y)
            if current:
                changed.update(current)
                functions.append(header["function"])
        if right.read(1):
            raise ValueError("Unexpected extra selected query data")
    return {"changed_selected_queries": sum(changed.values()), "transitions": changed,
            "selected_functions_with_changes": functions}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--slot", type=int, required=True)
    parser.add_argument("--mode", choices=("seadsa", "combined", "default-seadsa"), default="seadsa")
    parser.add_argument("--input", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if not output.is_relative_to(OPTION) or output.exists():
        parser.error("select a new compact output under Option 1")
    folders = STUDY / "z3/tmp"
    retained = [path for path in folders.glob("original-z3-rebuild-*/linux-release-lp_tst.bc")
                if sha(path) == INPUT]
    source = args.input.resolve(strict=True) if args.input else (retained[0] if retained else None)
    if source is not None and sha(source) != INPUT:
        raise ValueError("Repeat input must match the complete frozen LP digest")
    observer = OPTION / "shared-observer/seadsa-query-matrix"
    facts = CASE / "facts.json"
    case = read(CASE / "result.json")
    audit = read(OPTION / "lp-raw-transition-audit.json")
    mode = audit["measurements"][args.mode]
    selected = set(mode["stock_to_llvm_only"]["affected_functions"]) | set(
        mode["withheld_to_guided"]["affected_functions"])
    if (audit["source_case_result_sha256"] != sha(CASE / "result.json")
            or case["input_sha256"] != INPUT or case["tool_sha256"]["observer"] != sha(observer)
            or case["sidecar_sha256"] != sha(facts) or read(facts)["exclusions"]):
        raise ValueError("Observed LP input/evaluator/empty facts identity differs")
    receipt = {"input_sha256": INPUT, "original_case_result_sha256": sha(CASE / "result.json"),
               "observer_sha256": sha(observer), "empty_facts_sha256": sha(facts),
               "selected_functions": sorted(selected), "pipeline": args.mode, "arms": {}}
    with (
        case_allocation(output.parent, "calibration:lp-repeat:" + args.mode, args.slot,
                        (128 if source is not None else 768) * 1024**2),
        tempfile.TemporaryDirectory(dir=OPTION / "work", prefix="lp-novel-variation-") as directory,
    ):
        work = Path(directory)
        if source is not None:
            original = nullcontext((source, {"method": "retained-frozen-module"}))
        else:
            frozen = checked_manifest(OPTION / "census-20261208-r2")["z3:linux-release:lp_tst"]
            original = z3_input(frozen, work)
        with original as (module, reconstruction):
            receipt["reconstruction"] = reconstruction
            expected = mode["query_denominator_each_arm"]
            inventory = case["pipelines"][args.mode]["inventory_sha256"]
            receipt["overlay_validation_controls"] = {}
            for arm in ("llvm-only", "guided"):
                report = work / (arm + "-overlay-validation.json")
                command = [observer, "-query-aa=basic", "-sea-dsa=butd-cs", "-query-shared-module-aa",
                           module, "-use-value-flow", "-value-flow-report=" + str(report)]
                if arm == "guided":
                    command.append("-value-flow-facts=" + str(facts))
                observed = capture(command, set(), work / "guard-control.gz", work)
                if observed["queries"] != expected or observed["inventory_sha256"] != inventory:
                    raise ValueError("Overlay validation control has a different full query inventory")
                receipt["overlay_validation_controls"][arm] = {
                    "command": list(map(str, command)), "run": observed,
                    "report_sha256": sha(report), "report": read(report),
                    "scope": "Independent preparation and overlay guard control, outside the AA repeat statistics"}
                write(output, receipt)
            for arm in ("stock", "llvm-only", "guided"):
                command = [observer, "-query-aa=" + args.mode, "-sea-dsa=butd-cs",
                           "-query-shared-module-aa", module]
                if arm != "stock":
                    command.append("-use-value-flow")
                if arm == "guided":
                    command.append("-value-flow-facts=" + str(facts))
                left, right = work / "first.gz", work / "second.gz"
                runs = [capture(command, selected, path, work) for path in (left, right)]
                if any(run["queries"] != expected or run["definitions"] != case["root_count"]
                       or run["inventory_sha256"] != inventory for run in runs):
                    raise ValueError("The repeated full query populations differ")
                receipt["arms"][arm] = {"command": list(map(str, command)), "runs": runs,
                                        **differences(left, right)}
                write(output, receipt)


if __name__ == "__main__":
    main()
