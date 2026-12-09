#!/usr/bin/env python3
"""Rebuild retained coreMQTT and s2n compiler receipts at their original paths."""

import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from frontend_replay import checked_roots as calibrated_roots
from sweep_census import OPTION, STUDY, sha, write
from sweep_inputs import LLVM, checked_manifest
from sweep_protocol import compiler_member, protocol_recipe
from sweep_run import OBSERVER, SCRATCH, case_allocation, conduct

ROOT = STUDY / "mandatory/protocol/work"
REPOSITORIES = {"coreMQTT": "coremqtt", "s2n-tls": "s2n"}


@contextmanager
def vacant_profile(path):
    """Refuse occupied profiles and clean only the physical directory created here."""
    locks = OPTION / "leases" / "protocol-original-profiles" / path.parent.parent.name
    locks.mkdir(parents=True, exist_ok=True)
    with (locks / path.name).open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        path.mkdir()
        created = path.stat()
        try:
            yield
        finally:
            current = path.lstat()
            if (created.st_dev, created.st_ino) != (current.st_dev, current.st_ino) or path.is_symlink():
                raise ValueError(f"Temporary replay directory changed ownership: {path}")
            shutil.rmtree(path)


def execute(argv, cwd, env, timeout):
    process = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    if process.returncode:
        raise RuntimeError(f"Original-path tool exited {process.returncode}: {process.stderr[-1500:]}")


def setup(item):
    path, recipe_hash, recipe = protocol_recipe(item)
    repo = item["repo"]
    if repo not in REPOSITORIES:
        raise ValueError("Restoration is limited to a pinned protocol repository")
    source = (ROOT / repo / "source").resolve(strict=True)
    profile_root = (ROOT / repo / "profiles").resolve(strict=True)
    profile = profile_root / item["configuration"]
    if profile.parent != profile_root or profile.name != item["configuration"]:
        raise ValueError("Restoration is limited to one vacant profile")
    pinned = subprocess.check_output(["git", "-C", source, "rev-parse", "HEAD"], text=True).strip()
    if pinned != item["revision"]:
        raise ValueError("Protocol source differs from the frozen recipe revision")
    members = [compiler_member(ref) for ref in recipe["compiler_members"]]
    outputs = []
    generated = set()
    for member in members:
        argv = member["ordinary_argv"]
        output = Path(argv[-1])
        if (argv[0] != str(LLVM / "clang") or argv[-2] != "-o" or Path(member["cwd"]) != profile
            or output.resolve().parent != profile / "study-bitcode/members" or output.suffix != ".bc"):
            raise ValueError("Prior member lacks an exact output under the original protocol profile")
        outputs.append(output)
        generated.update(Path(arg) for arg in argv[1:-2] if arg.startswith(str(profile / "unit-test") + "/")
                         and Path(arg).suffix == ".c")
    link = recipe["llvm_link_argv"]
    if (link[:-2] != [str(LLVM / "llvm-link"), *map(str, outputs)] or link[-2] != "-o"
        or sha(LLVM / "llvm-link") != recipe["llvm_link_sha256"]):
        raise ValueError("Frozen native-selected LLVM member order or linking tool differs")
    return source, profile, members, sorted(generated), path, recipe_hash, recipe


def generate(source, directory, generated, env):
    """Use the generator invocations and working directory in the pinned CMake functions."""
    test = source / "test/unit-test"
    cmock = test / "CMock"
    config = source / "tools/cmock/project.yml"
    directory.mkdir()
    outputs = set(generated)
    for output in generated:
        if output.parent == directory and output.name.endswith("_runner.c"):
            original = test / (output.name.removesuffix("_runner.c") + ".c")
            execute(["ruby", cmock / "vendor/unity/auto/generate_test_runner.rb", config, original, output.name],
                    directory, env, 30)
        elif output.parent != directory / "mocks" or not output.name.startswith("mock_"):
            raise ValueError(f"Unrecognized original generated source: {output}")
    # The CMake library producers make the headers available before building any unit target.
    for name in ("core_mqtt_serializer.h", "core_mqtt_state.h", "private/core_mqtt_serializer_private.h"):
        execute(["ruby", cmock / "lib/cmock.rb", "-o" + str(config), source / "source/include" / name],
                directory, env, 30)
    outputs.update(p for p in (directory / "mocks").iterdir() if p.is_file())
    return [{"path": str(path), "bytes": path.stat().st_size, "sha256": sha(path)} for path in sorted(outputs)]


def recover(item, work, receipt):
    source, profile, members, generated, path, recipe_hash, recipe = setup(item)
    receipt.update(recipe=str(path.relative_to(STUDY)), recipe_sha256=recipe_hash,
                   original_native_artifact_sha256=recipe["native_artifact_sha256"],
                   original_profile=str(profile), clang_sha256=sha(LLVM / "clang"),
                   llvm_link_sha256=recipe["llvm_link_sha256"], members=[])
    env = {**os.environ, "TMPDIR": str(work), "LC_ALL": "C"}
    output = work / "input.bc"
    with vacant_profile(profile):
        if item["repo"] == "coreMQTT":
            receipt["generated"] = generate(source, profile / "unit-test", generated, env)
        elif generated:
            raise ValueError("The exact s2n route expects only tracked C compiler inputs")
        (profile / "study-bitcode/members").mkdir(parents=True)
        for member in members:
            argv = member["ordinary_argv"]
            file = Path(argv[-1])
            execute(argv, profile, env, 180)
            measured = {"object": member["object"], "ordinary_argv_sha256": hashlib.sha256(
                (json.dumps(argv, separators=(",", ":")) + "\n").encode()).hexdigest(),
                "output_path": str(file), "observed_sha256": sha(file), "expected_sha256": member["sha256"],
                "observed_bytes": file.stat().st_size, "expected_bytes": member["bytes"]}
            receipt["members"].append(measured)
            if measured["observed_sha256"] != measured["expected_sha256"] or measured["observed_bytes"] != measured["expected_bytes"]:
                raise ValueError(f"Original-path LLVM member differs: {member['object']}")
        execute([*recipe["llvm_link_argv"][:-1], output], profile, env, 300)
        receipt.update(observed_sha256=sha(output), observed_bytes=output.stat().st_size)
        if receipt["observed_sha256"] != item["sha256"] or receipt["observed_bytes"] != recipe["input_bytes"]:
            raise ValueError("Original-path whole LLVM module differs from frozen input")
    receipt["restored_profile_removed"] = not profile.exists()
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--ids-file", type=Path, required=True)
    parser.add_argument("--slot", choices=range(1, 9), type=int, required=True)
    parser.add_argument("--repo", choices=REPOSITORIES, default="coreMQTT")
    args = parser.parse_args()
    manifest = checked_manifest(args.manifest)
    prefix = REPOSITORIES[args.repo]
    destination = OPTION / f"{prefix}-original-path-pairs"
    evidence = OPTION / f"{prefix}-original-path-receipts"
    for directory in (destination, evidence, SCRATCH):
        directory.mkdir(parents=True, exist_ok=True)
    reservation = 256
    for uid in args.ids_file.read_text().splitlines():
        item = manifest[uid]
        if item["repo"] != args.repo:
            raise ValueError(f"Unexpected repository in the exact recovery queue: {uid}")
        with case_allocation(destination, uid, args.slot, reservation * 1024**2) as allocation:
            receipt = {"case_id": uid, "expected_sha256": item["sha256"], "revision": item["revision"]}
            try:
                with tempfile.TemporaryDirectory(dir=SCRATCH, prefix=f"{prefix}-original-") as pending:
                    module = recover(item, Path(pending), receipt)
                    result = conduct(item, module, OBSERVER, 120, reservation, True, destination, allocation,
                                     root_replay=calibrated_roots)
                    receipt["status"] = result["status"]
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
                receipt.update(status="replay_failed", error_type=type(error).__name__, reason=str(error)[-1800:])
            write(evidence / (hashlib.sha256(uid.encode()).hexdigest() + ".json"), receipt)
            print(json.dumps({key: receipt[key] for key in ("case_id", "status")}), flush=True)


if __name__ == "__main__":
    main()
