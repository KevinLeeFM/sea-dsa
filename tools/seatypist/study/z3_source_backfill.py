#!/usr/bin/env python3
"""Join measured Z3 roots to pinned source using original or parity-checked debug data."""
import argparse
from collections import Counter
import gzip
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

from z3_lp_source_witness import checked, pinned_file, read, sha


class PinnedProductionDefinitions(dict):
    """Produce denominator IDs only for requested, verified tracked file contents."""

    def __init__(self, checkout, census, revision, source_origin, is_native):
        super().__init__()
        self.checkout = checkout
        self.census = census
        self.revision = revision
        self.source_origin = source_origin
        self.is_native = is_native
        self.blobs = {}
        self.tracked = set(subprocess.check_output([
            "git", "-C", str(checkout), "ls-tree", "-r", "-z", "--name-only", revision,
        ], text=True).rstrip("\0").split("\0"))

    def __missing__(self, path):
        definitions = []
        if path in self.tracked and self.source_origin(path) == "production" and self.is_native(Path(path)):
            source, blob = pinned_file(self.checkout, self.revision, path)
            self.blobs[path] = blob
            is_c = path.endswith((".c", ".c.pre"))
            grammar = self.census["PARSERS"][is_c]
            tree = grammar.parse(source)
            query = self.census["QueryCursor"](self.census["QUERIES"][is_c])
            found = query.captures(tree.root_node)
            for kind, category in (("function", "definition"), ("lambda", "lambda")):
                for node in found.get(category, []):
                    line, column = (coordinate + 1 for coordinate in node.start_point)
                    definitions.append({
                        "id": f"z3:{self.revision}:{path}:{line}:{column}:{kind}",
                        "name": self.census["definition_name"](node),
                        "kind": kind,
                        "line": line,
                        "end_line": node.end_point.row + 1,
                    })
        self[path] = definitions
        return definitions


def pair_identity(result_path, module):
    result = read(result_path)
    checked(result["status"] == "paired" and result["case_id"].startswith("z3:"),
            "Expected a complete, paired Z3 result")
    module_sha = sha(module)
    checked(result["input_sha256"] == module_sha, "Exact paired input SHA differs")
    root_file = result_path.with_name("root-outcomes.jsonl.gz")
    checked(sha(root_file) == result["root_outcomes_sha256"], "Paired root receipt differs")
    with gzip.open(root_file, "rt") as source:
        roots = []
        for line in source:
            row = json.loads(line)
            checked(row["input_sha256"] == module_sha and row["ordered_root_index"] == len(roots),
                    "Paired root ledger order or input SHA differs")
            roots.append(row["root"])
    checked(len(roots) == len(set(roots)) == result["root_count"], "Invalid complete root roster")
    return result, set(roots)


def direct_relations(module, result, roots, debug, definitions):
    seen = set()
    relations = []
    gaps = Counter()
    for row in debug["map_module"](module, result["case_id"], definitions):
        root = row["symbol"]
        checked(root not in seen, f"Duplicate linked root {root}")
        seen.add(root)
        if row["status"] == "unambiguous-debug-source-range":
            relations.append(relation(row))
        else:
            gaps[row["status"]] += 1
    checked(seen == roots, "LLVM definition inventory disagrees with paired root roster")
    return relations, gaps


def relation(row):
    return {"root": row["symbol"], "source_id": row["source_definition_id"],
            "source_path": row["path"], "debug_line": row["line"], "debug_name": row["debug_name"]}


def supplying_members(llvm_nm, members):
    for path, row in members:
        checked(sha(path) == row["sha256"], f"Original link member changed: {path}")
    argv = [llvm_nm, "--defined-only", "--print-file-name", *(path for path, _ in members)]
    providers = {}
    with subprocess.Popen(argv, text=True, stdout=subprocess.PIPE) as process:
        for line in process.stdout:
            path, separator, symbol_record = line.partition(": ")
            if not separator or not symbol_record.strip():
                continue
            fields = symbol_record.split()
            checked(len(fields) == 3, f"Unrecognized LLVM member symbol: {line.rstrip()}")
            _, kind, symbol = fields
            providers.setdefault(symbol, []).append((Path(path).resolve(), kind))
        checked(process.wait() == 0, "Original compiler symbol inventory failed")
    return providers


def companion_relations(z3, result, roots, llvm, debug, definitions, recipe_path, source_paths, work):
    """Require closed native-link membership and stripped same-compiler root IR parity."""
    recipe = read(recipe_path)
    checked(recipe["verified_original"] and recipe["input_id"] == result["case_id"]
            and recipe["frozen_sha256"] == recipe["rebuilt_sha256"] == result["input_sha256"],
            "Compiler membership receipt does not describe the exact paired input")
    compile_db = z3 / "build" / result["case_id"].split(":")[1] / "compile_commands.json"
    checked(sha(compile_db) == recipe["original_compile_database_sha256"], "Original compile database SHA differs")
    members = [(Path(row["path"]), row) for row in recipe["ordered_link_members"]]
    args = recipe["command"]
    checked(len(members) == recipe["ordered_link_member_count"] and
            Path(args[0]).resolve() == (llvm / "bin/llvm-link").resolve() and
            args[-2] == "-o" and args[1:-2] == [str(path) for path, _ in members],
            "Expected a plain ordered original LLVM link")
    providers = supplying_members(llvm / "bin/llvm-nm", members)
    members = {path.resolve(): row for path, row in members}
    entries = {}
    for row in read(compile_db):
        path = Path(row["file"]).resolve()
        if path.is_relative_to(definitions.checkout.resolve()):
            relative = str(path.relative_to(definitions.checkout.resolve()))
            entries.setdefault(relative, []).append(row)

    helpers = runpy.run_path(str(z3 / "backfill-source-symbols.py"))
    evidence = []
    relations = []
    gaps = Counter()
    for source in source_paths:
        entry, = entries[source]
        _, blob = pinned_file(definitions.checkout, definitions.revision, source)
        member = (Path(entry["directory"]) / entry["output"]).resolve()
        checked(member in members, f"No original selected member for {source}")
        with tempfile.TemporaryDirectory(dir=work) as scratch:
            scratch = Path(scratch)
            companion = scratch / "debug.bc"
            helpers["add_debug"](entry, companion)
            original_ir, debug_ir = (scratch / name for name in ("original.ll", "debug.ll"))
            helpers["stripped_ir"](member, original_ir)
            helpers["stripped_ir"](companion, debug_ir)
            decode = debug["decode_llvm_string"]
            original = helpers["root_fingerprints"](original_ir, decode)
            compared = helpers["root_fingerprints"](debug_ir, decode)
            for row in debug["map_module"](companion, result["case_id"], definitions):
                root = row["symbol"]
                supplier = providers.get(root, [])
                if root not in roots or len(supplier) != 1 or supplier[0][0] != member:
                    gaps["no-unique-matched-measured-member-definition"] += 1
                elif root not in original or original[root] != compared.get(root):
                    gaps["member-companion-stripped-ir-differed"] += 1
                elif row["status"] != "unambiguous-debug-source-range":
                    gaps[row["status"]] += 1
                else:
                    relations.append({**relation(row), "compile_unit": source,
                                      "matching_member_root_ir_sha256": original[root]})
            evidence.append({"compile_entry": entry, "source_git_blob": blob,
                            "member_sha256": members[member]["sha256"], "companion_sha256": sha(companion)})
    proof = {"members": evidence, "compiled_with": "-gline-tables-only",
             "link_recipe_sha256": sha(recipe_path), "compile_database_sha256": sha(compile_db)}
    return relations, gaps, proof


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("study", type=Path)
    parser.add_argument("result", type=Path)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--recipe", type=Path)
    parser.add_argument("--source", action="append", default=[])
    parser.add_argument("--slot", type=int)
    args = parser.parse_args()
    if bool(args.recipe) != bool(args.source) or (args.source and args.slot is None):
        parser.error("Compiler companions require --recipe, --source, and an allocated --slot")
    z3 = args.study.absolute() / "z3"
    sys.path.insert(0, str(z3))
    os.environ["PWD"] = str(z3)
    from collect import LLVM, REVISION, has_native_definitions, source_origin
    census = runpy.run_path(str(z3 / "census-status.py"))
    debug = runpy.run_path(str(z3 / "llvm-source-map.py"))
    os.environ["LD_LIBRARY_PATH"] = str(LLVM / "lib")
    result, roots = pair_identity(args.result, args.input)
    definitions = PinnedProductionDefinitions(z3 / "source", census, REVISION, source_origin, has_native_definitions)
    method = {"kind": "exact-native-debug", "debug_mapper_sha256": sha(z3 / "llvm-source-map.py")}
    if args.source:
        from sweep_run import case_allocation
        with case_allocation(args.output.parent, result["case_id"] + ":source", args.slot, 64 * 1024**2):
            relations, gaps, proof = companion_relations(
                z3, result, roots, LLVM, debug, definitions, args.recipe, args.source, z3 / "tmp")
        method = {"kind": "exact-native-link-same-compiler-debug-companion", **proof}
    else:
        relations, gaps = direct_relations(args.input, result, roots, debug, definitions)
    measured = [row["root"] for row in relations]
    checked(len(measured) == len(set(measured)), "Expected unique output join per measured root")
    payload = {"schema": "z3-verified-debug-source-joins-v1", "status": "mapped",
               "id": result["case_id"], "input_sha256": result["input_sha256"],
               "original_result_sha256": sha(args.result), "original_comparison_sha256": result["paired_result_sha256"],
               "root_outcomes_sha256": result["root_outcomes_sha256"], "source_revision": REVISION,
               "census_script_sha256": sha(z3 / "census-status.py"), "tracked_git_blobs": definitions.blobs,
               "method": method, "llvm_dis_sha256": sha(LLVM / "bin/llvm-dis"), "relations": relations,
               "unmapped_roots": len(roots) - len(measured), "observed_mapping_gaps": gaps}
    args.output.parent.mkdir(exist_ok=True, parents=True)
    pending = args.output.with_suffix(".new")
    pending.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    pending.replace(args.output)


if __name__ == "__main__":
    main()
