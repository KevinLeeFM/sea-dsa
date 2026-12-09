"""Replay protocol LLVM projections from original native-selected, SHA-verified members."""

import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess

from sweep_census import STUDY, encode, sha
from sweep_inputs import LLVM


def record_payload(path):
    if path.suffix == ".gz":
        with gzip.open(path, "rb") as stream:
            raw = stream.read()
    else:
        raw = path.read_bytes()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def protocol_recipe(item):
    route = next(r for r in item["replay"] if r["method"] == "protocol-native")
    if not route["recipe"]:
        raise FileNotFoundError("Original native-selected replay recipe is unavailable")
    path = STUDY / route["recipe"]
    recipe, checksum = record_payload(path)
    if (checksum != route["recipe_sha256"] or recipe["input_id"] != item["id"]
        or recipe["input_sha256"] != item["sha256"] or recipe["revision"] != item["revision"]):
        raise ValueError("Original native protocol recipe or registered input digest differs")
    if not recipe.get("compiler_members") or not recipe.get("llvm_link_argv"):
        raise ValueError("Compact native recipe lacks exact replayable member order")
    return path, checksum, recipe


def compiler_member(ref):
    if "record_sha256" not in ref:
        return ref
    path = Path(ref["path"])
    if not path.resolve().is_relative_to((STUDY / "mandatory/protocol").resolve()):
        raise ValueError("Protocol member recipe path left authorized study roots")
    with gzip.open(path, "rt") as stream:
        recipe = json.loads(stream.readline())
        if stream.readline():
            raise ValueError("Protocol member recipe is not a single immutable row")
    if (hashlib.sha256(encode(recipe).encode()).hexdigest() != ref["record_sha256"]
        or recipe["sha256"] != ref["bitcode_sha256"]
        or recipe["bytes"] != ref["bitcode_bytes"]
        or recipe["object"] != ref["object"]):
        raise ValueError("Protocol member recipe differs from native projection")
    return recipe


def verify_native_projection(item, work):
    path, recipe_hash, recipe = protocol_recipe(item)
    root = STUDY / "mandatory/protocol/work" / item["repo"] / "source"
    revision = subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"], text=True).strip()
    if revision != item["revision"]:
        raise ValueError("Protocol source checkout differs from the original pin")
    members = [compiler_member(ref) for ref in recipe["compiler_members"]]
    ordered = [m["ordinary_argv"][-1] for m in members]
    argv = recipe["llvm_link_argv"]
    if (argv[:-2] != [str(LLVM / "llvm-link"), *ordered] or argv[-2] != "-o"
        or sha(LLVM / "llvm-link") != recipe["llvm_link_sha256"]):
        raise ValueError("Observed LLVM link tool or exact member selection differs")
    emitted = []
    retained = 0
    env = {**os.environ, "TMPDIR": str(work), "LC_ALL": "C"}
    for ordinal, member in enumerate(members):
        selected = member["ordinary_argv"]
        if selected[0] != str(LLVM / "clang") or selected[-2] != "-o":
            raise ValueError("Original Clang member lacks a supported exact compiler command")
        artifact = Path(selected[-1])
        if artifact.is_file():
            retained += 1
        else:
            current_cwd = Path(member["cwd"])
            compile_cwd = current_cwd if current_cwd.is_dir() else work
            artifact = work / f"member-{ordinal}.bc"
            attempt = subprocess.run([*selected[:-1], artifact], cwd=compile_cwd, env=env,
                                     capture_output=True, text=True, timeout=180)
            if attempt.returncode:
                raise RuntimeError(f"Compiler member {ordinal} rejected ({attempt.returncode}): {attempt.stderr[-1800:]}")
        if not artifact.is_file() or artifact.stat().st_size != member["bytes"] or sha(artifact) != member["sha256"]:
            raise ValueError(f"Native-selected compiler member {ordinal} differs from its frozen LLVM SHA")
        emitted.append(artifact)
    output = work / "input.bc"
    linked = subprocess.run([argv[0], *emitted, "-o", output], cwd=work, env=env,
                            capture_output=True, text=True, timeout=300)
    if linked.returncode:
        raise RuntimeError(f"Exact original LLVM linker rejected ({linked.returncode}): {linked.stderr[-1800:]}")
    if not output.is_file() or sha(output) != item["sha256"] or output.stat().st_size != recipe["input_bytes"]:
        raise ValueError("Whole native-selected LLVM module differs from the registered input")
    return output, {"method": "protocol-native-selected-member-projection", "recipe": path.relative_to(STUDY).as_posix(),
                    "recipe_sha256": recipe_hash, "native_artifact_sha256": recipe["native_artifact_sha256"],
                    "native_scope": recipe["ir_scope"], "retained_exact_members_used": retained,
                    "compiler_members": len(members), "compiled_members": len(members) - retained,
                    "input_sha256": item["sha256"], "bytes": recipe["input_bytes"]}
