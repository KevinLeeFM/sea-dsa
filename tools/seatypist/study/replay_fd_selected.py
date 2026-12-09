#!/usr/bin/env python3
"""Recover ordinary LLVM from pinned Firedancer native LLD selections or mold maps."""

import argparse
import csv
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import signal
import subprocess
import sys
import tempfile

from sweep_census import OPTION, RESULTS, STUDY, read, sha, write
from sweep_inputs import LLVM, checked_manifest
from sweep_run import OBSERVER, SCRATCH, case_allocation, conduct

FD = STUDY / "firedancer"
SOURCE = FD / "source"
LEGACY = Path("/home/k323lee/llvm-project/build/bin")
MOLD = FD / "toolchains/mold/usr/bin/mold"
NOARCH = "linux_clang_noarch64"
ORDINARY = NOARCH + "-ordinary-compiler-output"
LLD_PROJECTION = NOARCH + "-ordinary-native-projected"
MOLD_PROJECTION = "linux_clang_icelake-mold-ordinary-map"
GENERATOR_RECEIPTS = RESULTS / "repository-census/firedancer/generated-buildinfo-replays"
STAMP = re.compile(rb"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d [+-]\d{4}")


@lru_cache(maxsize=12)
def hashed_tool(path, signature):
    return sha(path)


def tool_digest(path):
    identity = path.stat()
    signature = (identity.st_dev, identity.st_ino, identity.st_size, identity.st_mtime_ns)
    return hashed_tool(path, signature)


def command(arguments, cwd, env, timeout=300):
    with subprocess.Popen(arguments, cwd=cwd, env=env, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, start_new_session=True) as process:
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.communicate()
            raise
        if process.returncode:
            raise RuntimeError(f"Native replay command exited {process.returncode}: {stderr[-1700:]}")
    return stdout


def native_wrapper():
    config = read(Path(os.environ["FD_SELECTED_SETUP"]))
    argv = sys.argv[2:]
    driver = [str(LEGACY / "clang"), *argv]
    if "-o" not in argv or "-E" in argv or "-fsyntax-only" in argv:
        os.execv(driver[0], driver)
    output = Path(argv[argv.index("-o") + 1])
    if any(arg.startswith("-flto") for arg in argv):
        raise ValueError("The original native link must not contain capture-specific LTO")
    if "-c" in argv:
        for argument in argv:
            p = Path(argument)
            saved = config["buildinfo"].get(p.name) if p.name.endswith(".buildinfo.c") else None
            if saved:
                actual = p.read_bytes()
                updated, count = STAMP.subn(saved["timestamp"].encode(), actual)
                if count != 1 or hashlib.sha256(updated).hexdigest() != saved["source_sha256"]:
                    raise ValueError("Private native buildinfo payload does not match its frozen source SHA")
                p.write_bytes(updated)
    elif config["linker"] == "lld":
        driver.extend([f"--ld-path={LEGACY / 'ld.lld'}", "-Wl,--threads=1", "-Wl,--trace",
                       f"-Wl,--why-extract={output}.native.tsv"])
    else:
        driver.extend(["-Wl,--trace", f"-Wl,--Map={output}.native.map"])
    record = Path(str(output) + ".selected-command.json")
    record.write_text(json.dumps(driver) + "\n")
    os.execv(driver[0], driver)


def restore_buildinfo(item):
    if item["configuration"] != LLD_PROJECTION or item["target"].endswith(("fd_gzip_pack", "fd_zstd_pack")):
        return {}
    leaf = Path(item["target"]).name + ".buildinfo"
    historical = "firedancer/" + ORDINARY + "/bin/" + leaf + ".o"
    key = hashlib.sha256(historical.encode()).hexdigest()
    path = GENERATOR_RECEIPTS / (key + ".json")
    record = read(path)
    if (record["case_id"] != historical or not record["matched"]
        or record["compiler_sha256"] != tool_digest(LEGACY / "clang")
        or record["recipe_sha256"] != sha(SOURCE / "config/everything.mk")):
        raise ValueError("Original generated member receipt differs")
    return {leaf + ".c": record}


def source_view(work):
    view = work / "source"
    view.mkdir()
    for child in SOURCE.iterdir():
        local = view / child.name
        if child.name in ("src", "contrib", "config"):
            subprocess.run(["cp", "-a", "--reflink=auto", child, local], check=True)
        elif child.name != "build":
            local.symlink_to(child.resolve(), target_is_directory=child.is_dir())
    (view / "build").mkdir()
    return view


def strip_flags(argv):
    keep = []
    iterator = iter(argv)
    for arg in iterator:
        if arg in ("-MF", "-MT", "-MQ", "-o"):
            next(iterator)
        elif arg not in ("-MD", "-MMD", "-MP", "-c") and not arg.startswith(("-flto", "-Wl,", "-fuse-ld=")):
            keep.append(arg)
    return keep


def ordered_members(argv, prefix, selected, mold):
    ordered = []
    seen = set()
    for arg in argv:
        name = arg.removeprefix("-Wl,")
        if (name.startswith(prefix) and name.endswith(".o") and name not in seen
            and (name in selected or (not mold and arg == name))):
            ordered.append(name)
            seen.add(name)
    orphaned = {name for name in selected if name.startswith(prefix) and name not in seen}
    if orphaned or not ordered:
        raise ValueError(f"Native local selected operands disagree with original command order: {sorted(orphaned)}")
    return ordered


def materialize(item, manifest, work, receipt):
    if item["configuration"] not in (LLD_PROJECTION, MOLD_PROJECTION):
        raise ValueError("Not a registered ordinary native projection or mold input")
    mold = item["configuration"] == MOLD_PROJECTION
    profile, machine = ("linux_clang_icelake-mold-native", "linux_clang_icelake") if mold else (NOARCH, NOARCH)
    prefix = f"build/{profile}/"
    target = prefix + item["target"]
    subprocess.run(["git", "-C", SOURCE, "diff", "--quiet", "--no-ext-diff", "HEAD", "--"], check=True)
    if subprocess.check_output(["git", "-C", SOURCE, "rev-parse", "HEAD"], text=True).strip() != item["revision"]:
        raise ValueError("Native replayer is bound to a different pinned source")
    tree = source_view(work)
    saved = restore_buildinfo(item)
    setup = work / "native-setup.json"
    write(setup, {"linker": "mold" if mold else "lld", "buildinfo": saved})
    wrapper = work / "native-compiler"
    executable = shlex.quote(sys.executable)
    script = shlex.quote(str(Path(__file__).resolve()))
    wrapper.write_text(f'#!/bin/sh\nexec {executable} -B {script} --native-wrapper "$@"\n')
    wrapper.chmod(0o700)
    env = dict(os.environ, TMPDIR=str(work), LC_ALL="C", PYTHONDONTWRITEBYTECODE="1",
               GIT_WORK_TREE=str(SOURCE), GIT_DIR=str(SOURCE / ".git"), GIT_OPTIONAL_LOCKS="0",
               FD_SELECTED_SETUP=str(setup))
    if mold:
        env["PATH"] = str(MOLD.parent) + os.pathsep + env["PATH"]
    make = ["make", "-j1", "VERBOSE=1", f"MACHINE={machine}", "EXTRAS=" + ("mold" if mold else ""),
            f"BUILDDIR={profile}", f"CC={wrapper}", f"LD={wrapper}", f"AR={LEGACY / 'llvm-ar'}", target]
    command(make, tree, env)
    native = tree / target
    native_temporary = Path(str(native) + ".tmp")
    link = read(Path(str(native_temporary) + ".selected-command.json"))
    if mold:
        selection = Path(str(native_temporary) + ".native.map")
        live = set(re.findall(re.escape(prefix) + r'obj/[^\s():]+\.o', selection.read_text()))
    else:
        selection = Path(str(native_temporary) + ".native.tsv")
        with selection.open(newline="") as stream:
            reader = csv.DictReader(stream, delimiter="\t")
            if reader.fieldnames != ["reference", "extracted", "symbol"]:
                raise ValueError("Unexpected original LLD extraction format")
            live = {row["extracted"] for row in reader}
    selected = ordered_members(link, prefix, live, mold)
    paths = []
    identities = []
    receipt.update(native_elf_sha256=sha(native), native_trace_sha256=sha(selection),
                   native_link_argv=link, native_linker_sha256=tool_digest(MOLD if mold else LEGACY / "ld.lld"),
                   clang_sha256=tool_digest(LEGACY / "clang"),
                   llvm_link_sha256=tool_digest(LLVM / "llvm-link"), native_link_selected_members=selected,
                   ordered_members=identities, buildinfo=saved)
    for index, operand in enumerate(selected):
        compiler = tree / (operand + ".selected-command.json")
        if not compiler.is_file() and operand.endswith(".buildinfo.o"):
            compiler = tree / (operand + ".new.selected-command.json")
        argv = read(compiler)
        identity = {"operand": operand, "native_object_sha256": sha(tree / operand)}
        identities.append(identity)
        if not any(arg.endswith((".c", ".cc", ".cpp", ".cxx")) for arg in argv):
            identity["disposition"] = "native-only"
            continue
        out = work / f"{index:04d}.bc"
        normalized = strip_flags(argv)
        if not mold:
            normalized.append("-fdebug-compilation-dir=.")
        # The original mold capture emitted debug paths from the pinned source checkout.
        # Its compile-only replay sends every generated byte to the disposable directory.
        compile_cwd = SOURCE if mold else tree
        command([*normalized, "-c", "-emit-llvm", "-o", out], compile_cwd, env)
        expected = manifest.get("firedancer/" + ORDINARY + "/" + operand.removeprefix(prefix)) if not mold else None
        bitcode_sha256 = sha(out)
        identity.update(sha256=bitcode_sha256,
                        original_member_id=expected["id"] if expected else None,
                        registered_member_sha256=expected["sha256"] if expected else None)
        if expected and bitcode_sha256 != expected["sha256"]:
            raise ValueError(f"Native-selected ordinary member {operand} differs from original SHA: "
                             f"expected {expected['sha256']}, observed {bitcode_sha256}")
        paths.append(out)
    if not paths:
        raise ValueError("No native-selected project C compiler module emitted LLVM")
    output = work / "selected.bc"
    command([LLVM / "llvm-link", *paths, "-o", output], tree, env)
    observed = sha(output)
    receipt.update(observed_sha256=observed, matched_frozen=observed == item["sha256"])
    return output


def main():
    if sys.argv[1:2] == ["--native-wrapper"]:
        native_wrapper()
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", type=Path)
    parser.add_argument("ids", nargs="+")
    parser.add_argument("--slot", type=int, choices=range(1, 9), required=True)
    parser.add_argument("--reservation-mib", type=int, default=768)
    args = parser.parse_intermixed_args()
    manifest = checked_manifest(args.revision)
    destination = OPTION / "fd-selected-native-pairs"
    evidence = OPTION / "fd-selected-native-replay-receipts"
    for directory in (destination, evidence, SCRATCH):
        directory.mkdir(parents=True, exist_ok=True)
    for uid in args.ids:
        item = manifest[uid]
        with case_allocation(destination, uid, args.slot, args.reservation_mib * 1024**2) as allocation:
            with tempfile.TemporaryDirectory(dir=SCRATCH, prefix="selected-fd-") as directory:
                receipt = {"case_id": uid, "expected_sha256": item["sha256"]}
                try:
                    module = materialize(item, manifest, Path(directory), receipt)
                    if receipt["matched_frozen"]:
                        result = conduct(item, module, OBSERVER, 120, args.reservation_mib, True, destination, allocation)
                        receipt.update(status=result["status"], paired_input_sha256=result["input_sha256"])
                    else:
                        receipt["status"] = "changed_original_reconstruction"
                except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                    receipt.update(status="replay_failed", reason=str(error)[-1800:])
                write(evidence / (hashlib.sha256(uid.encode()).hexdigest() + ".json"), receipt)
                print(json.dumps({k: receipt[k] for k in ("case_id", "status", "expected_sha256")}), flush=True)


if __name__ == "__main__":
    main()
