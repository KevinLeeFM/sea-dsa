"""Screen exact original LLVM roots against the checked bridge's necessary scope."""
from collections import Counter
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys

import checked_value_flow as bridge

OPTION = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(OPTION))
from sweep_run import FLOW_SCHEMA, encode, process_roots, sha, write  # noqa: E402
from sweep_inputs import LLVM  # noqa: E402


def original_scope_dispositions(module, names, work, adapter=bridge):
    """Apply the adapter's exact original-root grammar once to pending root bodies."""
    pending = set(names)
    results = {}
    pattern = re.compile(rf"^define [^@]+@({adapter.NAME})\(")
    active, lines = None, []
    top_asm = False
    with (work / "app-disassembly-stderr").open("w+") as diagnostic:
        with subprocess.Popen([LLVM / "llvm-dis", module, "-o", "-"], stdout=subprocess.PIPE,
                              stderr=diagnostic, text=True, encoding="utf-8") as child:
            for line in child.stdout:
                if line.startswith("module asm"):
                    top_asm = True
                if active is None:
                    header = pattern.match(line)
                    if header and header[1] in pending:
                        active = header[1]
                        lines = [line]
                    continue
                lines.append(line)
                if line.strip() != "}":
                    continue
                canonical = adapter.canonical_lines("".join(lines))
                digest = hashlib.sha256("\n".join(canonical).encode()).hexdigest()
                try:
                    adapter.original_scope(canonical, active)
                except adapter.Uncovered as error:
                    results[active] = {"reason": str(error), "original_root_ir_sha256": digest}
                active, lines = None, []
            if child.wait() or active:
                diagnostic.seek(0)
                raise ValueError("LLVM exact original root scope scan failed: " + diagnostic.read()[-2000:])
    if top_asm:
        return {name: {"reason": "original module has unchecked assembly"} for name in names}
    return results



def scoped_roots(item, module, anchors, roots, layout, triple, work, stage, deadline):
    snapshot = work / "checked_value_flow.py"
    if sha(snapshot) != anchors["adapter"] or sha(LLVM / "llvm-dis") != anchors["llvm_dis"]:
        raise ValueError("original root scope check differs from the active adapter or LLVM reader")
    name = "_seatypist_scope_snapshot"
    spec = importlib.util.spec_from_file_location(name, snapshot)
    adapter = importlib.util.module_from_spec(spec)
    sys.modules[name] = adapter
    try:
        spec.loader.exec_module(adapter)
        if triple != adapter.TRIPLE or layout not in (adapter.LAYOUT, adapter.MINILL_LAYOUT):
            omitted = {name: {"reason": "uncovered original LLVM target"} for name in roots}
        else:
            omitted = original_scope_dispositions(module, roots, work, adapter)
    finally:
        sys.modules.pop(name)
    eligible = [name for name in roots if name not in omitted]
    ordinary = {}
    facts, envelopes = [], []
    if eligible:
        partial = work / "eligible-roots"
        partial.mkdir()
        _, _, facts, envelopes = process_roots(item, module, anchors, eligible, layout,
                                               triple, work, partial, deadline)
        with gzip.open(partial / "root-outcomes.jsonl.gz", "rt") as source:
            ordinary = {row["root"]: row for line in source if (row := json.loads(line))}
        if set(ordinary) != set(eligible):
            raise ValueError("ordinary producer outcome does not cover all eligible original roots")
    terminal, coverage = Counter(), Counter()
    with (stage / "root-outcomes.jsonl.gz").open("wb") as stream:
        with gzip.GzipFile(fileobj=stream, mode="wb", filename="", mtime=0) as compact:
            for index, name in enumerate(roots):
                if name in omitted:
                    row = {"schema": FLOW_SCHEMA, "input_sha256": item["sha256"], "root": name,
                           "admission": {"status": "not_replayed"},
                           "coverage": {"status": "uncovered", **omitted[name]}, "exclusions": []}
                else:
                    row = ordinary[name]
                row["ordered_root_index"] = index
                terminal[row["admission"]["status"]] += 1
                coverage[row["coverage"]["status"]] += 1
                compact.write((encode(row) + "\n").encode())
    write(stage / "original-bridge-scope.json", {"input_sha256": item["sha256"],
          "route": "exact-original-llvm-necessary-bridge-scope", "adapter_sha256": anchors["adapter"],
          "original_llvm_root_count": len(roots), "bridge_ineligible_solver_not_replayed": len(omitted),
          "full_checked_producer_attempts": len(ordinary)})
    return terminal, coverage, facts, envelopes
