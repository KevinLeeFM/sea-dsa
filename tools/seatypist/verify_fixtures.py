#!/usr/bin/env python3
"""Check the adapter, one fixture at a time, with the original checked producer."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
EXPECT = {
    "atomic-load": ("admitted", "uncovered", 0, 0),
    "base-gep": ("admitted", "uncovered", 0, 0),
    "byte-reload": ("admitted", "covered", 0, 0),
    "closed-root": ("admitted", "covered", 2, 1),
    "copied-cell": ("admitted", "uncovered", 0, 0),
    "cross-kind": ("admitted", "covered", 2, 1),
    "dead-typed-conflict": ("admission_rejected", "uncovered", 0, 0),
    "different-nested": ("admitted", "covered", 4, 4),
    "incoming": ("admitted", "covered", 0, 0),
    "integer-overwrite": ("admission_rejected", "uncovered", 0, 0),
    "same-slot-overwrite": ("admitted", "covered", 0, 2),
    "two-compatible": ("admitted", "covered", 0, 2),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("llvm-as", "llvm-dis", "producer", "core", "formalization-root", "scratch-parent"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    summaries = []
    with tempfile.TemporaryDirectory(prefix="ordinary-flow-fixtures-", dir=args.scratch_parent) as tmp:
        work = Path(tmp)
        for name, expected in EXPECT.items():
            source = HERE / "fixtures" / (name + ".ll")
            bitcode = work / (name + ".bc")
            sidecar = work / (name + ".json")
            # A stable cwd and path keep the embedded source_filename stable.
            subprocess.run([args.llvm_as, source.relative_to(HERE), "-o", bitcode],
                           cwd=HERE, check=True)
            subprocess.run([sys.executable, HERE / "checked_value_flow.py", bitcode,
                            name.replace("-", "_"), sidecar, "--producer", args.producer,
                            "--core", args.core, "--formalization-root", args.formalization_root,
                            "--llvm-dis", args.llvm_dis, "--deadline", "45"], check=True)
            result = json.loads(sidecar.read_bytes())
            admission, coverage = result["admission"], result["coverage"]
            facts = result["exclusions"]
            observed = (admission["status"], coverage["status"], len(facts),
                        coverage.get("same_shallow_pointer_pairs_retained", 0))
            if observed != expected:
                raise AssertionError(f"{name}: {observed} != {expected}: {coverage}")
            if any(fact["store"]["access"] == fact["load"]["access"] for fact in facts):
                raise AssertionError(f"{name}: incompatible export for a same-kind pair")
            if name == "closed-root" and coverage["original_definition_count"] != 2:
                raise AssertionError("closed-root fixture did not retain its original sibling")
            if name == "byte-reload" and coverage["byte_exempt_loads"] != 1:
                raise AssertionError("byte-exempt load was missed")
            summaries.append({"fixture": name, "input_sha256": result["input_sha256"],
                              "admission": admission, "coverage": coverage,
                              "exclusions": facts, "independent_llvm_exclusions": len(facts),
                              "checked_incremental_exclusions": 0,
                              "checked_artifacts": result.get("checked_artifacts"),
                              "tool_sha256": result["tool_sha256"]})
    json.dump({"schema": 1, "results": summaries}, sys.stdout, indent=2, sort_keys=True)
    print()


if __name__ == "__main__":
    main()
