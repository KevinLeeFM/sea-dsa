#!/usr/bin/env python3
"""Independently compare complete raw matrices and supplier reports."""

import argparse
from contextlib import nullcontext
import hashlib
import json
from pathlib import Path
import tempfile
from time import monotonic

from smt_sweep import cvc5_input
from sweep_census import OPTION, encode, read, sha, write
from sweep_inputs import checked_manifest
from sweep_run import case_allocation, module_layout, run


FIXTURES = OPTION / "sea-dsa/tools/seatypist/fixtures"


def matrix(data):
    lines = iter(data.splitlines())
    inventory, answers = hashlib.sha256(), hashlib.sha256()
    definitions = queries = 0
    for line in lines:
        row = json.loads(line)
        if "queries" in row:
            if row != {"definitions": definitions, "queries": queries} or next(lines, None) is not None:
                raise ValueError("Incomplete or trailing evaluator matrix")
            return {"definitions": definitions, "queries": queries,
                    "raw_sha256": hashlib.sha256(data).hexdigest(),
                    "inventory_sha256": inventory.hexdigest(), "answer_sha256": answers.hexdigest()}
        inventory.update(encode(row).encode() + b"\n")
        definitions += 1
        for count in range(1, len(row["locations"])):
            block = next(lines)
            if len(block) != count or block.translate(None, b"NmPM"):
                raise ValueError("Malformed alias answer row")
            answers.update(block + b"\n")
            queries += count
    raise ValueError("Evaluator summary is missing")


def supplier_decisions(report):
    # A verified envelope can add diagnostics for an ineligible load, and list
    # facts outside the candidates. Preserve those reports, but assess whether
    # the overlay's actual supplier decision changes.
    return [{key: value for key, value in row.items() if key != "outside_candidates"}
            for row in report["loads"] if row["coverage"] != "ineligible-load"]


def compare_withheld(without, guided):
    return {
        "same_alias_answers_as_fact_withheld": (
            without["inventory_sha256"] == guided["inventory_sha256"]
            and without["answer_sha256"] == guided["answer_sha256"]),
        "same_supplier_decisions_as_fact_withheld": (
            supplier_decisions(without["supplier_evidence"]) ==
            supplier_decisions(guided["supplier_evidence"])),
        "same_supplier_report_as_fact_withheld": without["supplier_evidence"] == guided["supplier_evidence"],
    }


def case(observer, source, work, known_facts=None):
    facts = work / "facts.json"
    module_digest = sha(source)
    if known_facts:
        write(facts, read(known_facts))
    else:
        if source.suffix == ".ll":
            layout = next(line.split('"')[1] for line in source.read_text().splitlines()
                          if line.startswith("target datalayout"))
        else:
            layout, _ = module_layout(source, work)
        write(facts, {"schema": "seatypist-ordinary-value-flow-v1",
                      "input_sha256": module_digest, "data_layout": layout, "exclusions": []})
    result = {"input_sha256": module_digest, "facts_sha256": sha(facts), "runs": {}}
    for pipeline in ("basic", "seadsa", "combined", "default-seadsa"):
        arms = ("stock",) if pipeline == "basic" else ("stock", "llvm-only", "guided")
        for arm in arms:
            arms_results = {}
            for shared in (False, True):
                name = "shared" if shared else "per_function"
                command = [observer, "-query-aa=" + pipeline, "-sea-dsa=butd-cs", source,
                           f"-query-shared-module-aa={'true' if shared else 'false'}"]
                evidence = work / (name + ".supplier.json")
                evidence.unlink(missing_ok=True)
                if arm != "stock":
                    command.extend(["-use-value-flow", "-value-flow-report=" + str(evidence)])
                if arm == "guided":
                    command.append("-value-flow-facts=" + str(facts))
                started = monotonic()
                code, data, errors = run(command, work, 150)
                if code:
                    raise ValueError(f"{pipeline} {arm} {name} exited {code}: {errors}")
                observation = matrix(data)
                observation["seconds"] = monotonic() - started
                if arm != "stock":
                    observation["supplier_evidence"] = read(evidence)
                arms_results[name] = observation
            first, second = arms_results["per_function"], arms_results["shared"]
            keys = ("definitions", "queries", "inventory_sha256", "answer_sha256", "supplier_evidence")
            result["runs"][pipeline + "/" + arm] = {
                **arms_results, "matrix_and_supplier_parity": all(
                    first.get(key) == second.get(key) for key in keys),
                "raw_byte_parity": first["raw_sha256"] == second["raw_sha256"]}
        if pipeline != "basic":
            without = result["runs"][pipeline + "/llvm-only"]["shared"]
            guided = result["runs"][pipeline + "/guided"]["shared"]
            result["runs"][pipeline + "/guided"].update(compare_withheld(without, guided))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--slot", type=int, required=True)
    parser.add_argument("--input-manifest", type=Path, default=OPTION / "census-20261208-r2")
    parser.add_argument("--observer", type=Path, default=OPTION / "shared-observer/seadsa-query-matrix")
    parser.add_argument("--output", type=Path, default=OPTION / "shared-observer/parity.json")
    parser.add_argument("--include-native", action="store_true")
    args = parser.parse_args()
    observer, output = args.observer.resolve(), args.output.resolve()
    suites = {name: FIXTURES / (name + ".ll") for name in (
        "cross-kind", "two-compatible", "same-slot-overwrite", "incoming", "different-nested", "copied-cell")}
    if args.include_native:
        suites["exact-cvc5-proof-checker"] = None
    receipt = {"observer_sha256": sha(observer), "cases": {}}
    with (
        case_allocation(output.parent, "calibration:shared-option1-parity", args.slot, 256 * 1024**2),
        tempfile.TemporaryDirectory(dir=OPTION / "work", prefix="shared-observer-parity-") as directory,
    ):
        work = Path(directory)
        for name, source in suites.items():
            if source:
                use_input = nullcontext((source, {"method": "original-fixture-text"}))
            else:
                item = checked_manifest(args.input_manifest)["cvc5:unrestricted:proof-checker-tu"]
                use_input = cvc5_input(item, work)
            known = OPTION / "text-adapter/calibration/cross-kind.json" if name == "cross-kind" else None
            with use_input as (module, replay):
                try:
                    found = case(observer, module, work, known)
                    receipt["cases"][name] = {**found, "replay": replay}
                except (RuntimeError, ValueError, OSError, StopIteration) as error:
                    receipt["cases"][name] = {"error": str(error), "replay": replay}
            write(output, receipt)
            print(name, "error" if "error" in receipt["cases"][name] else "complete", flush=True)
    receipt["all_modes_parity"] = all(
        bool(result.get("runs")) and all(
            row["matrix_and_supplier_parity"] and row.get("same_alias_answers_as_fact_withheld", True)
            and row.get("same_supplier_decisions_as_fact_withheld", True)
            for row in result["runs"].values()) for result in receipt["cases"].values())
    write(output, receipt)
    return 0 if receipt["all_modes_parity"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
