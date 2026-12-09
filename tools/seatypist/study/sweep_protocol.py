"""Replay protocol LLVM projections from original native-selected, SHA-verified members."""

import gzip
import hashlib
import json
import os
import shlex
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



def generated_coremqtt_inputs(item, members, source, work, env):
    if item["repo"] != "coreMQTT":
        return None, []
    profile = source.parent / "profiles" / item["configuration"]
    original = (profile / "unit-test").resolve()
    generated = work / "generated-coremqtt"
    virtual_files = []
    test_sources = []
    need_mocks = False
    for member in members:
        for argument in member["ordinary_argv"]:
            raw = argument.removeprefix("-I")
            candidate = Path(raw)
            if not candidate.is_absolute() or not candidate.resolve().is_relative_to(original):
                continue
            if candidate.name.endswith("_runner.c") and not candidate.is_file():
                test_sources.append(candidate)
            need_mocks |= "mocks" in candidate.resolve().relative_to(original).parts and not candidate.exists()
    if not test_sources and not need_mocks:
        return None, []
    generated.mkdir()
    sources = source / "test/unit-test"
    unity = sources / "CMock/vendor/unity/auto/generate_test_runner.rb"
    project = source / "tools/cmock/project.yml"

    def generate(tool, arguments):
        attempt = subprocess.run(["ruby", tool, *arguments], cwd=generated, env=env,
                                 capture_output=True, text=True, timeout=30)
        if attempt.returncode:
            raise RuntimeError(f"Pinned Ruby generator rejected ({attempt.returncode}): {attempt.stderr[-1800:]}")

    for target in sorted(set(test_sources)):
        source_file = sources / (target.name.removesuffix("_runner.c") + ".c")
        generate(unity, [project, source_file, target.name])
        virtual_files.append((target, generated / target.name))
    if need_mocks:
        cmock = sources / "CMock/lib/cmock.rb"
        for name in ("core_mqtt_serializer.h", "core_mqtt_state.h", "private/core_mqtt_serializer_private.h"):
            generate(cmock, ["-o" + str(project), source / "source/include" / name])
        for output in sorted((generated / "mocks").iterdir()):
            if output.is_file():
                virtual_files.append((original / "mocks" / output.name, output))
    overlay = generated / "overlay.json"
    overlay.write_text(json.dumps({"version": 0, "use-external-names": False, "roots": [
        {"type": "file", "name": str(original_path), "external-contents": str(output)}
        for original_path, output in virtual_files
    ]}))
    return overlay, [{"original_path": str(original_path), "sha256": sha(output)}
                     for original_path, output in virtual_files]

def frontend_command(argv, cwd, env, virtual):
    if not virtual:
        return argv
    old_path, local_path = virtual
    staged = [local_path if str(arg) == old_path else arg for arg in argv]
    dry_run = subprocess.run([*staged, "-###"], cwd=cwd, env=env, capture_output=True, text=True, timeout=30)
    candidates = []
    if not dry_run.returncode:
        for line in dry_run.stderr.splitlines():
            words = shlex.split(line)
            if len(words) > 1 and words[1] == "-cc1":
                candidates.append(words)
    if len(candidates) != 1 or candidates[0].count(local_path) != 1:
        raise ValueError("Cannot identify the original driver-generated cc1 command for virtual input")
    return [old_path if arg == local_path else arg for arg in candidates[0]]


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
    overlay, generated = generated_coremqtt_inputs(item, members, root, work, env)
    virtual_paths = {r["name"]: r["external-contents"] for r in json.loads(overlay.read_text())["roots"]} if overlay else {}
    for ordinal, member in enumerate(members):
        selected = member["ordinary_argv"]
        if selected[0] != str(LLVM / "clang") or selected[-2] != "-o":
            raise ValueError("Original Clang member lacks a supported exact compiler command")
        artifact = Path(selected[-1])
        if artifact.is_file() and artifact.stat().st_size == member["bytes"] and sha(artifact) == member["sha256"]:
            retained += 1
        else:
            current_cwd = Path(member["cwd"])
            compile_cwd = current_cwd if current_cwd.is_dir() else work
            artifact = work / f"member-{ordinal}.bc"
            command = [*selected[:-1], artifact]
            if overlay is not None:
                command.extend(["-ivfsoverlay", overlay])
            virtual_inputs = [(arg, virtual_paths[arg]) for arg in selected[:-2] if arg in virtual_paths]
            if len(virtual_inputs) > 1:
                raise ValueError("Multiple generated main input paths in one compiler invocation")
            command = frontend_command(command, compile_cwd, env, virtual_inputs[0] if virtual_inputs else None)
            attempt = subprocess.run(command, cwd=compile_cwd, env=env,
                                     capture_output=True, text=True, timeout=180)
            if attempt.returncode:
                raise RuntimeError(f"Compiler member {ordinal} rejected ({attempt.returncode}): {attempt.stderr[-1800:]}")
        digest = sha(artifact) if artifact.is_file() else None
        if digest != member["sha256"] or artifact.stat().st_size != member["bytes"]:
            raise ValueError(f"Native-selected compiler member {ordinal} differs from its frozen LLVM SHA: "
                             f"expected {member['sha256']}, observed {digest}")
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
                    "replay_tool_sha256": sha(Path(__file__)),
                    "native_scope": recipe["ir_scope"], "retained_exact_members_used": retained,
                    "compiler_members": len(members), "compiled_members": len(members) - retained,
                    "generated_original_prerequisites": generated,
                    "input_sha256": item["sha256"], "bytes": recipe["input_bytes"]}
