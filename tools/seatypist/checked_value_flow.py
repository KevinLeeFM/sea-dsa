#!/usr/bin/env python3
"""Check ordinary whole-cell flow exclusions on an exact LLVM module."""

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile


SCHEMA = "seatypist-ordinary-value-flow-v1"
THEOREM = "SeaTypist.Draft.Inference.Proof.inferCheckedModule_no_confused_value_flow"
SUBJECT = "SeaTypist.Draft.Inference.inferCheckedModule"
PRODUCER_SHA256 = "60b7eb8ccd7e40150b4c23ee3bdc66d26d389588ef5bc5236f67e42f3bf91c33"
CORE_SHA256 = "fb6636daefe0c8eebaa240280abcb77527c80c6d072115630ab00b48bfb679f0"
LLVM_DIS_SHA256 = "d06db012b9ad15ecce7dafaf5a7d78e8ef6e3fad8402b4eed3745259f1b3df7b"
LLVM_OPT_SHA256 = "67ebe8635087b5ebe22d8f085d5e5857e431f86be9ed76576e59b86b9743c0fb"
BITCODE_MAGICS = (b"BC\xc0\xde", b"\xde\xc0\x17\x0b")
TRIPLE = "x86_64-unknown-linux-gnu"
LAYOUT = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
# The frontend records a MiniLL target without the explicit i128 alignment.
# The covered source fragment has no i128 operations, types or storage.
MINILL_LAYOUT = LAYOUT.replace("-i128:128", "")
LLVM_TYPES = {"i8": "i8", "i16": "i16", "i32": "i32", "i64": "i64",
              "float": "f32", "double": "f64", "ptr": "ptr"}
WIDTH = {"i8": 8, "i16": 16, "i32": 32, "i64": 64, "f32": 32, "f64": 64, "ptr": 64}
NAME = r"[-A-Za-z$._0-9]+"
VALUE = rf"%{NAME}"
STORAGE = "|".join(LLVM_TYPES)
LOAD = re.compile(rf"({VALUE}) = load ({STORAGE}), ptr ({VALUE}), align ([0-9]+)")
STORE = re.compile(rf"store ({STORAGE}) ([^,]+), ptr ({VALUE}), align ([0-9]+)")
ALLOCA = re.compile(rf"({VALUE}) = alloca ({STORAGE}), align ([0-9]+)")
PURE = re.compile(rf"{VALUE} = (?:phi|select|icmp|fcmp|add|sub|mul|and|or|xor|"
                  r"zext|sext|trunc|fptosi|fptoui|sitofp|uitofp|fadd|fsub|fmul) .+")


class Uncovered(ValueError):
    """The original and checked program are outside the verified bridge."""


@dataclass(frozen=True)
class Access:
    op: str
    kind: str
    name: str
    pointer: str
    align: int
    block: int
    index: int

    def coordinate(self):
        return {"block_index": self.block, "instruction_index": self.index}


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def require(condition, message):
    if not condition:
        raise Uncovered(message)


def read_json(path):
    return json.loads(path.read_bytes())


def run(command, deadline, cwd=None):
    with subprocess.Popen(command, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          start_new_session=True) as child:
        try:
            out, err = child.communicate(timeout=deadline)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGKILL)
            out, err = child.communicate()
            return 124, out, err
        return child.returncode, out, err


def canonical_lines(ir):
    # Full-line module and predecessor comments do not affect ordinals or IR.
    lines = []
    for raw in ir.splitlines():
        line = raw.strip()
        if not line or line.startswith(";"):
            continue
        if re.match(rf"^{NAME}:\s+; preds =", line):
            line = line.split(";", 1)[0].rstrip()
        lines.append(line)
    return lines


def root_definition(lines, root):
    pattern = rf"define [^@]+@{re.escape(root)}\("
    starts = [index for index, line in enumerate(lines) if re.match(pattern, line)]
    require(len(starts) == 1, "root requires one unquoted LLVM definition")
    start = starts[0]
    try:
        end = lines.index("}", start)
    except ValueError as error:
        raise Uncovered("original root definition is incomplete") from error
    return lines[start:end + 1]


def target(lines, field):
    values = []
    for line in lines:
        match = re.fullmatch(rf'target {field} = "([^"]+)"', line)
        if match:
            values.append(match[1])
    require(len(values) == 1, "missing or ambiguous original target " + field)
    return values[0]


def original_scope(lines, root):
    """Accept a closed root with no calls, globals or unmodeled memory effects."""
    header = (rf"define (?:dso_local )?(?:noundef )?(?:i1|{STORAGE}) "
              rf"@{re.escape(root)}\(([^()]*)\) \{{")
    blocks, accesses = [], []
    parameter_names = []
    closed = False
    seen_root = False
    for line in lines:
        if not seen_root:
            match = re.fullmatch(header, line)
            if match:
                seen_root = True
                if match[1]:
                    for parameter in match[1].split(", "):
                        parts = re.fullmatch(rf"(?:i1|{STORAGE}) (?:noundef )?({VALUE})", parameter)
                        require(parts, "uncovered function parameter")
                        parameter_names.append(parts[1])
            else:
                raise Uncovered("root signature, linkage or attributes are outside the checked bridge")
            continue
        require(not closed, "module has additional definitions or metadata")
        if line == "}":
            closed = True
            continue
        if re.fullmatch(rf"{NAME}:", line):
            blocks.append([])
            continue
        if not blocks:
            blocks.append([])
        block, index = len(blocks) - 1, len(blocks[-1])
        require(not any(char in line for char in ('@', '!', '"')),
                "uncovered global, metadata, or quoted operand in root")
        blocks[-1].append(line)
        if load := LOAD.fullmatch(line):
            result, storage, pointer, align = load.groups()
            accesses.append(Access("load", LLVM_TYPES[storage], result, pointer,
                                   int(align), block, index))
        elif store := STORE.fullmatch(line):
            storage, value, pointer, align = store.groups()
            accesses.append(Access("store", LLVM_TYPES[storage], value, pointer,
                                   int(align), block, index))
        else:
            require(ALLOCA.fullmatch(line) or PURE.fullmatch(line)
                    or line.startswith(("br ", "ret ")),
                    "uncovered instruction: " + line)
    require(closed and blocks, "root is absent or outside covered ordinary LLVM syntax")
    return blocks, accesses, parameter_names


def binding_map(reply, root, blocks, parameters):
    bindings = {}
    for row in reply["source_bounds"]:
        origin = row.get("original_source", {})
        source = row.get("source")
        operand = row.get("llvm")
        if origin.get("function") != root or row.get("function") != root or not operand:
            continue
        require(row.get("prepared_source") == origin and operand not in bindings,
                "ambiguous original operand coordinate")
        if origin["kind"] == "argument":
            require(parameters[origin["argument_index"]] == operand, "argument coordinate mismatch")
        else:
            require(origin["kind"] == "instruction", "uncovered source origin")
            line = blocks[origin["block_index"]][origin["instruction_index"]]
            require(line.startswith(operand + " = "), "instruction coordinate mismatch")
        require(source not in {bound["source"] for bound in bindings.values()},
                "multiple original operands map to one source binding")
        bindings[operand] = row
    return bindings


def checked_accesses(program, root, blocks, accesses, bindings):
    require(program["version"] == "minill-functions-v1"
            and program["target"] == {"data_layout": MINILL_LAYOUT, "triple": TRIPLE}
            and not program["functions"] and not program["globals"],
            "unexpected translated module or target")
    function = program["function"]
    require(function["name"] == root and len(function["blocks"]) == len(blocks),
            "translated root or block structure differs")
    for block_index, mini_block in enumerate(function["blocks"]):
        actual = [access for access in accesses if access.block == block_index]
        translated = [inst for inst in mini_block["instructions"]
                      if inst["op"] in ("store", "load", "loadomni")]
        require(len(actual) == len(translated), "memory instruction count differs")
        for access, mini in zip(actual, translated):
            pointer = bindings.get(access.pointer)
            require(pointer is not None, "missing pointer operand binding")
            require(mini["op"] == access.op and mini.get("align") == access.align
                    and mini["type"] == {"kind": access.kind}
                    and mini["address"] == {"kind": "local", "name": pointer["source"]},
                    "memory instruction, kind, alignment or access operand differs")
            if access.op == "load":
                require(mini["result"] == bindings[access.name]["source"], "load result differs")
            elif access.name.startswith("%"):
                require(mini["value"] == {"kind": "local", "name": bindings[access.name]["source"]},
                        "store value differs")


def witness(bound):
    """Construct one actual finite layout in a small closed-type fragment."""
    kind = bound["kind"]
    if kind in {"int", "float", "bits"}:
        width = bound["width"]
        if kind == "bits" and width == 0:
            return []
        if width > 0:
            return [{"kind": "int" if kind == "bits" else kind, "width": width}]
    if kind == "top":
        return []
    if kind == "ptr":
        target = witness(bound["target"])
        if target is not None:
            return [{"kind": "ptr", "target": target}]
    if kind == "prod":
        left, right = witness(bound["left"]), witness(bound["right"])
        if left is not None and right is not None:
            return left + right
    return None


def shallow_type(cell):
    if cell["kind"] == "ptr":
        return "ptr"
    prefix = "i" if cell["kind"] == "int" else "f"
    return prefix + str(cell["width"])


def endpoint(access, bindings):
    pointer = bindings[access.pointer]
    return {**access.coordinate(), "access": access.kind, "pointer_operand": access.pointer,
            "pointer_origin": pointer["original_source"], "source_binding": pointer["source"],
            "bound": pointer["bound"]}


def original_llvm(input_path, llvm_dis, output, deadline):
    with input_path.open("rb") as stream:
        bitcode = stream.read(4) in BITCODE_MAGICS
    if bitcode:
        argv = [llvm_dis, input_path, "-o", "-"]
    else:
        verifier = llvm_dis.with_name("opt")
        fingerprint = digest(verifier)
        require(fingerprint == LLVM_OPT_SHA256, "original textual LLVM verifier differs")
        output["llvm_text_reader_sha256"] = fingerprint
        argv = [verifier, "-passes=verify", "-S", input_path, "-o", "-"]
    status, ir, error = run(argv, deadline)
    require(status == 0, "original exact LLVM could not be read: " + error.decode(errors="replace"))
    return canonical_lines(ir.decode())


def exclusions_for(root, accesses, bindings):
    exclusions = []
    compatible = 0
    for load in (access for access in accesses if access.op == "load" and access.kind != "i8"):
        load_bound = bindings[load.pointer]["bound"]
        target = witness(load_bound["target"]) if load_bound["kind"] == "ptr" else None
        if target is not None:
            require(target and shallow_type(target[0]) == load.kind,
                    "bound contradicts the modeled load's own universal access premise")
        for store in (access for access in accesses if access.op == "store"):
            if store.kind == load.kind:
                compatible += 1
                continue
            if target is None or WIDTH[store.kind] != WIDTH[load.kind]:
                continue
            exclusions.append({"function": root, "store": endpoint(store, bindings),
                               "load": endpoint(load, bindings), "store_access": store.kind,
                               "proof": "counterexample-all-access-at",
                               "failed_endpoint": "load", "bit_offset": 0,
                               "layout_witness": target,
                               "llvm_comparator": "different-shallow-access-kind"})
    return exclusions, compatible


def admitted_exclusions(input_path, root, reply, evidence, output, llvm_dis, deadline):
    identity = read_json(evidence / "identity.json")
    result = read_json(evidence / "result.json")
    native = read_json(evidence / "native-response.json")
    snapshots = [evidence / name for name in ("input.ll", "input.bc") if (evidence / name).is_file()]
    require(len(snapshots) == 1 and identity["input_sha256"] == output["input_sha256"]
            == digest(input_path) == digest(snapshots[0]),
            "checked snapshot does not match original LLVM bytes")
    require(identity["harness_sha256"] == PRODUCER_SHA256 and identity["native_sha256"] == CORE_SHA256
            and identity["function"] == root and identity["analysis_performed"]
            and identity["analysis_input_sha256"] == digest(evidence / "analysis.ll")
            and identity["prepared_input_sha256"] == digest(evidence / "prepared.ll")
            and identity["inference_request_sha256"] == digest(evidence / "inference-request.json"),
            "inconsistent checked-run identity")
    for record in (reply, result, native):
        require(record["status"] == "admitted" and record["precision"] == "certifiedExactUpperBound"
                and record["analysis_scope"] == "module" and record["entry_function"] == root
                and record["termination"] == "converged" and record["callable_subject"] == SUBJECT
                and record["config"]["pointer_bits"] == 64
                and record["solver_evidence"] == identity["solver_evidence"],
                "no exact complete checked result")
    output["checked_artifacts"] = {name: digest(evidence / name) for name in (
        "identity.json", "minill.json", "source-map.json", "inference-request.json", "result.json",
        "native-response.json", "translation.json")}
    prep = identity["function_preparation"]
    singleton = {"declarations": [], "definitions": [root], "globals": []}
    require(prep["verified"] and root in prep["before"]["definitions"]
            and prep["analysis_after"] == singleton,
            "checked root has additional retained code, globals, or declarations")
    original = original_llvm(input_path, llvm_dis, output, deadline)
    prepared = canonical_lines((evidence / "prepared.ll").read_text())
    analysis = canonical_lines((evidence / "analysis.ll").read_text())
    original_layout = target(original, "datalayout")
    require(original_layout in (LAYOUT, MINILL_LAYOUT) and all(
        target(lines, "triple") == TRIPLE and target(lines, "datalayout") in (LAYOUT, MINILL_LAYOUT)
        for lines in (original, prepared, analysis)), "uncovered LLVM target")
    output["data_layout"] = original_layout
    output["target_triple"] = TRIPLE
    require(read_json(evidence / "translation.json")["source_target"] ==
            {"data_layout": target(analysis, "datalayout"), "triple": TRIPLE},
            "frontend source target differs")
    root_lines = root_definition(original, root)
    require(root_lines == root_definition(prepared, root) == root_definition(analysis, root),
            "prepared or translated root differs from original IR")
    require(not any(line.startswith("module asm") for line in original),
            "original module has unchecked assembly")
    blocks, accesses, parameters = original_scope(root_lines, root)
    bindings = binding_map(reply, root, blocks, parameters)
    checked_accesses(read_json(evidence / "minill.json"), root, blocks, accesses, bindings)
    exclusions, compatible = exclusions_for(root, accesses, bindings)
    output["coverage"] = {"status": "covered", "scope": "closed-original-root",
        "original_definition_count": len(prep["before"]["definitions"]),
        "checked_definition_count": 1, "ordinary_loads": sum(
        access.op == "load" and access.kind != "i8" for access in accesses),
        "byte_exempt_loads": sum(access.op == "load" and access.kind == "i8" for access in accesses),
        "ordinary_stores": sum(access.op == "store" for access in accesses),
        "same_shallow_kind_pairs_retained": compatible,
        "same_shallow_pointer_pairs_retained": (
            sum(access.kind == "ptr" and access.op == "load" for access in accesses)
            * sum(access.kind == "ptr" and access.op == "store" for access in accesses)),
        "unknown_suppliers_retained": True}
    output["exclusions"] = exclusions


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("root")
    parser.add_argument("output", type=Path)
    parser.add_argument("--producer", type=Path, required=True)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--formalization-root", type=Path, required=True)
    parser.add_argument("--llvm-dis", type=Path, required=True)
    parser.add_argument("--deadline", type=int, default=300)
    args = parser.parse_args()
    source = args.input.resolve(strict=True)
    producer, core, form, llvm_dis = (path.resolve(strict=True) for path in (
        args.producer, args.core, args.formalization_root, args.llvm_dis))
    output = {"schema": SCHEMA, "input_sha256": digest(source), "root": args.root,
              "theorem": THEOREM, "admission": {}, "data_layout": None, "target_triple": None,
              "coverage": {"status": "uncovered"}, "exclusions": [],
              "tool_sha256": {"producer": digest(producer), "core": digest(core),
                              "llvm_dis": digest(llvm_dis)}}
    if output["tool_sha256"] != {"producer": PRODUCER_SHA256, "core": CORE_SHA256,
                                  "llvm_dis": LLVM_DIS_SHA256}:
        parser.error("producer, checked core, or LLVM reader differs from the pinned toolchain")
    with tempfile.TemporaryDirectory(prefix="checked-flow-", dir=args.output.resolve().parent) as tmp:
        evidence = Path(tmp)
        command = [producer, source, args.root, f"--formalization-root={form}", f"--core={core}",
                   f"--evidence={evidence}"]
        status, raw, err = run(command, args.deadline, cwd=evidence)
        try:
            reply = json.loads(raw)
        except ValueError:
            reply = {}
        terminal = "timeout" if status == 124 else reply.get("status", "driver_error")
        output["admission"] = {"status": terminal, "exit_code": status,
                               "precision": reply.get("precision"), "reason": reply.get("reason"),
                               "stdout_sha256": hashlib.sha256(raw).hexdigest()}
        if status or terminal != "admitted":
            output["coverage"]["reason"] = reply.get("reason") or err.decode(errors="replace")[-1000:]
        else:
            try:
                admitted_exclusions(source, args.root, reply, evidence, output, llvm_dis, args.deadline)
            except (Uncovered, KeyError, TypeError, IndexError, FileNotFoundError) as error:
                output["coverage"]["reason"] = str(error)
    with tempfile.NamedTemporaryFile(mode="w", dir=args.output.resolve().parent, delete=False) as stream:
        json.dump(output, stream, indent=2, sort_keys=True)
        stream.write("\n")
    Path(stream.name).replace(args.output)


if __name__ == "__main__":
    main()
