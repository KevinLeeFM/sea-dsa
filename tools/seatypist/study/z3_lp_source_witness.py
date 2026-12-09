#!/usr/bin/env python3
"""Bind explicit static-matrix instantiations in the original LP link to source."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
from collections import defaultdict
import re
import runpy
import subprocess
import sys

TU = "src/math/lp/static_matrix.cpp"
HEADER = "src/math/lp/static_matrix_def.h"
CASE = "z3:linux-release:lp_tst"
RATIONAL = "rational"
PAIR = "lp::numeric_pair<rational>"
PIVOT_PARAMS = "unsigned int, lp::row_cell<lp::empty_struct>&, unsigned int"
PIVOTS = {"pivot_row_to_row_given_cell", "pivot_row_to_row_given_cell_with_sign"}
# Match exact overloads in the object. A source method may supply two explicit specializations.
METHODS = {
    "pivot_row_to_row_given_cell": (PIVOT_PARAMS, "", (RATIONAL, PAIR)),
    "pivot_row_to_row_given_cell_with_sign": (PIVOT_PARAMS + ", int", "", (RATIONAL, PAIR)),
    "get_domain": ("", "", (RATIONAL, PAIR)),
    "is_correct": ("", " const", (RATIONAL,)),
    "get_balance": ("", " const", (RATIONAL,)),
    "get_elem": ("unsigned int, unsigned int", " const", (RATIONAL, PAIR)),
    "get_max_abs_in_column": ("unsigned int", " const", (RATIONAL,)),
    "get_max_abs_in_row": ("unsigned int", " const", (RATIONAL,)),
    "get_min_abs_in_column": ("unsigned int", " const", (RATIONAL,)),
    "get_min_abs_in_row": ("unsigned int", " const", (RATIONAL,)),
    "init_row_columns": ("unsigned int, unsigned int", "", (RATIONAL,)),
    "clear": ("", "", (RATIONAL,)),
    "set": ("unsigned int, unsigned int, rational const&", "", (RATIONAL, PAIR)),
    "init_empty_matrix": ("unsigned int, unsigned int", "", (PAIR,)),
    "add_rows": ("rational const&, unsigned int, unsigned int", "", (RATIONAL, PAIR)),
    "remove_element": (
        "std::vector<lp::row_cell<rational>, std_allocator<lp::row_cell<rational>>>&, lp::row_cell<rational>&",
        "", (PAIR,),
    ),
}


def sha(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def checked(condition, explanation):
    if not condition:
        raise ValueError(explanation)


def read(path):
    return json.loads(path.read_text())


def pinned_file(checkout, revision, path):
    prefix = ["git", "-C", str(checkout)]
    data = subprocess.check_output([*prefix, "show", f"{revision}:{path}"])
    checked(data == (checkout / path).read_bytes(), f"Working source differs from pinned {path}")
    blob = subprocess.check_output([*prefix, "rev-parse", f"{revision}:{path}"], text=True).strip()
    return data, blob


def candidates_in(members, llvm_nm):
    providers = defaultdict(list)
    argv = [llvm_nm, "--defined-only", "--print-file-name", *members]
    with subprocess.Popen(argv, text=True, stdout=subprocess.PIPE) as process:
        for line in process.stdout:
            member, separator, details = line.partition(": ")
            if not separator or not details.strip():
                continue
            parts = details.split()
            if len(parts) != 3:
                raise ValueError(f"Cannot parse member symbol: {line.rstrip()}")
            _, qualifier, symbol = parts
            if symbol.startswith(("_ZN2lp13static_matrixI", "_ZNK2lp13static_matrixI")) and any(
                f"{len(method)}{method}E" in symbol for method in METHODS
            ):
                providers[symbol].append((Path(member).resolve(), qualifier))
        checked(process.wait() == 0, "Could not enumerate original link-member definitions")
    return providers


def source_witness(study, result_path, module, output):
    z3 = study / "z3"
    sys.path.insert(0, str(z3))
    old_environment = os.environ.get("PWD")
    os.environ["PWD"] = str(z3)
    from collect import LLVM, REVISION, source_origin
    try:
        parser = runpy.run_path(str(z3 / "census-status.py"))
    finally:
        if old_environment is None:
            os.environ.pop("PWD")
        else:
            os.environ["PWD"] = old_environment

    native_sha = sha(module)
    result_sha = sha(result_path)
    result = read(result_path)
    case_key = hashlib.sha256(CASE.encode()).hexdigest()
    checked((result["case_id"], result["status"], result["input_sha256"]) ==
            (CASE, "paired", native_sha), "Paired LP result identity differs")
    root_path = result_path.with_name("root-outcomes.jsonl.gz")
    checked(sha(root_path) == result["root_outcomes_sha256"], "Expected paired root receipt differs")
    with gzip.open(root_path, "rt") as stream:
        roots = {row["root"] for row in map(json.loads, stream) if row["input_sha256"] == native_sha}
    checked(len(roots) == result["root_count"], "Expected complete paired LP root set")

    recipe_path = z3 / "evidence/registered-rebuild" / f"{case_key}.json"
    recipe = read(recipe_path)
    checked((recipe["input_id"], recipe["verified_original"], recipe["rebuilt_sha256"],
             recipe["frozen_sha256"]) == (CASE, True, native_sha, native_sha),
            "Original LP recipe identity differs")
    build = z3 / "build/linux-release"
    db_path = build / "compile_commands.json"
    checked(sha(db_path) == recipe["original_compile_database_sha256"], "Compile database differs")
    checkout = z3 / "source"
    file, header_blob = pinned_file(checkout, REVISION, HEADER)
    implementation, translation_unit_blob = pinned_file(checkout, REVISION, TU)
    command, = [row for row in read(db_path) if Path(row["file"]).resolve() == (checkout / TU).resolve()]
    compiler_member = (Path(command["directory"]) / command["output"]).resolve()
    members = recipe["ordered_link_members"]
    checked(len(members) == recipe["ordered_link_member_count"], "Original link members differ")
    member, = [row for row in members if Path(row["path"]).resolve() == compiler_member]
    checked(member["sha256"] == sha(compiler_member), "Original compiler object differs")
    checked(source_origin(HEADER) == source_origin(TU) == "production", "Source origin differs")

    tree = parser["PARSERS"][False].parse(file)
    captures = parser["QueryCursor"](parser["QUERIES"][False]).captures(tree.root_node)
    llvm_nm = LLVM / "bin/llvm-nm"
    cxxfilt = LLVM / "bin/llvm-cxxfilt"
    os.environ["LD_LIBRARY_PATH"] = str(LLVM / "lib")
    member_paths = [Path(row["path"]) for row in members]
    checked([str(path) for path in member_paths] == recipe["command"][1:-2],
            "Verified linker argument list differs from the ordered member ledger")
    checked(Path(recipe["command"][0]).name == "llvm-link" and recipe["command"][-2] == "-o",
            "Expected a plain LLVM link of the original 344 members")
    for path, entry in zip(member_paths, members, strict=True):
        checked(sha(path) == entry["sha256"], f"Original link input changed: {path}")
    providers = candidates_in(member_paths, llvm_nm)
    candidate_names = sorted(providers)
    demangled = subprocess.check_output([cxxfilt, *candidate_names], text=True).splitlines()
    abi_names = dict(zip(demangled, candidate_names, strict=True))
    checked(len(abi_names) == len(candidate_names), "Expected distinct demangled names")
    relations = []
    gaps = []
    for method, (parameter, suffix, specializations) in METHODS.items():
        definition, = [node for node in captures["definition"] if
                       parser["definition_name"](node).endswith(f"::{method}")]
        line, column = (coordinate + 1 for coordinate in definition.start_point)
        source_id = f"z3:{REVISION}:{HEADER}:{line}:{column}:function"
        for argument_type in specializations:
            spell = "mpq" if argument_type == RATIONAL else "numeric_pair<mpq>"
            token = f"static_matrix<mpq,{spell}>::{method}("
            instantiations = [idx for idx, sentence in enumerate(implementation.decode().splitlines(), 1)
                              if sentence.lstrip().startswith("template ")
                              and token in re.sub(r"\s+", "", sentence)]
            instantiation_line, = instantiations
            name = f"lp::static_matrix<rational, {argument_type}>::{method}({parameter}){suffix}"
            root = abi_names.get(name)
            if root not in roots or providers[root] != [(compiler_member, "W")]:
                checked(method not in PIVOTS, f"Mandatory pivot witness no longer matches: {name}")
                gaps.append({"demangled": name, "root": root,
                             "measured": root in roots,
                             "possible_defining_members": len(providers.get(root, ()))})
                continue
            relations.append({
                "root": root, "source_id": source_id, "source_path": HEADER,
                "source_line": line, "source_column": column, "source_end_line": definition.end_point.row + 1,
                "demangled": name, "instantiation_line_in_translation_unit": instantiation_line,
                "native_linkage": "unique weak definition across all authenticated link members",
            })
    payload = {
        "schema": "z3-build-proven-explicit-instantiation-source-joins-v1",
        "status": "mapped", "input_sha256": native_sha, "id": CASE,
        "original_result_sha256": result_sha, "original_comparison_sha256": result["paired_result_sha256"],
        "root_outcomes_sha256": result["root_outcomes_sha256"], "native_link_recipe_sha256": sha(recipe_path),
        "native_compile_entry": command, "native_compile_database_sha256": sha(db_path),
        "compiler_member_sha256": member["sha256"], "verified_link_member_count": len(members),
        "source_revision": REVISION,
        "tracked_git_blobs": {HEADER: header_blob, TU: translation_unit_blob},
        "llvm_nm_sha256": sha(llvm_nm), "llvm_cxxfilt_sha256": sha(cxxfilt), "relations": relations,
        "uncredited_explicit_instantiations": gaps,
        "confirmed_llvm_roots": len(relations),
        "confirmed_distinct_lexical_production_definitions": len({row["source_id"] for row in relations}),
    }
    output.parent.mkdir(exist_ok=True, parents=True)
    pending = output.with_suffix(".new")
    pending.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    pending.replace(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("study", type=Path)
    parser.add_argument("paired_result", type=Path)
    parser.add_argument("module", type=Path)
    parser.add_argument("output", type=Path)
    opts = parser.parse_args()
    source_witness(opts.study.absolute(), opts.paired_result, opts.module, opts.output)


if __name__ == "__main__":
    main()
