#!/usr/bin/env python3
"""Rebuild the two frozen production inputs with previous exact admissions."""
import argparse
from pathlib import Path
import os
import shutil
import subprocess
import tempfile

from sweep_census import OPTION, STUDY, read, sha
from sweep_inputs import LLVM, checked_manifest
import sweep_run
from sweep_run import case_allocation, conduct


def reconstruct(tag, recipe, source, scratch):
    commands = recipe["source_replay"]
    module = scratch / "input.bc"
    if tag == "gzip":
        members = []
        for member in commands["ordinary_member_commands"]:
            command = list(member["argv"])
            out = command.index("-o") + 1
            path = scratch / Path(command[out]).name
            command[out] = str(path)
            subprocess.run(command, cwd=source, check=True)
            if path.stat().st_size != member["bytes"] or sha(path) != member["member_sha256"]:
                raise ValueError("regenerated gzip member differs from the frozen input recipe")
            members.append(path)
        subprocess.run([LLVM / "llvm-link", *members, "-o", module], cwd=source, check=True)
    else:
        env = dict(os.environ, TMPDIR=str(scratch), RUSTUP_HOME=str(scratch / "rustup"),
                   CARGO_HOME=str(scratch / "cargo"))
        rustup = shutil.which("rustup")
        if rustup is None:
            raise FileNotFoundError("rustup is unavailable")
        subprocess.run([rustup, *commands["install"][1:]], cwd=scratch, env=env,
                       check=True, timeout=300)
        compiler = Path(subprocess.check_output([rustup, "which", "--toolchain", "1.79.0", "rustc"],
                                                env=env, text=True).strip())
        if sha(compiler) != commands["rustc_sha256"]:
            raise ValueError("Rust compiler digest differs")
        args = commands["ordinary_rustc_argv"][4:]
        if sha(source / args[args.index("--emit=llvm-bc") + 1]) != commands["pinned_rust_source_sha256"]:
            raise ValueError("Rust source digest differs")
        subprocess.run([compiler, *args[:-1], module], cwd=source, env=env, check=True)
    if sha(module) != recipe["input_sha256"]:
        raise ValueError(f"{tag} did not reproduce the registered input")
    return module


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--slot", type=int, choices=range(1, 9), required=True)
    parser.add_argument("--observer", type=Path, required=True)
    parser.add_argument("--adapter", type=Path, default=sweep_run.ADAPTER)
    parser.add_argument("--paired-driver", type=Path, default=sweep_run.PAIRED)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--deadline", type=int, default=300)
    parser.add_argument("--previous-pairs", type=Path)
    parser.add_argument("--output", type=Path, default=OPTION / "fd-previously-admitted-pairs")
    parser.add_argument("cases", nargs="+", choices=["gzip", "rust"])
    args = parser.parse_args()
    sweep_run.ADAPTER = args.adapter.resolve(strict=True)
    sweep_run.PAIRED = args.paired_driver.resolve(strict=True)
    items = checked_manifest(args.manifest)
    source = STUDY / "firedancer/source"
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=source, text=True).strip()
    if args.deadline <= 0:
        parser.error("the root deadline must be positive")
    provider = None
    if args.previous_pairs:
        from retry_roots import retry_provider
        provider = retry_provider(args.previous_pairs.resolve(strict=True))
    dest = args.output.resolve()
    dest.mkdir(exist_ok=True)
    for tag in args.cases:
        recipe = read(STUDY / "results/repository-census/firedancer" / (tag + "-mixed-copy-source-replay.json"))
        row = items[recipe["input_id"]]
        if revision != row["revision"] or recipe["input_sha256"] != row["sha256"]:
            raise ValueError("registry, recipe or source revision differs")
        with case_allocation(dest, row["id"], args.slot, 1536 * 1024**2) as lease:
            with tempfile.TemporaryDirectory(dir=STUDY / "tmp", prefix="flow-admitted-") as tmp:
                module = reconstruct(tag, recipe, source, Path(tmp))
                result = conduct(row, module, args.observer.resolve(), args.deadline, 1536, True, dest, lease, root_replay=provider)
        print(row["id"], result["status"], result.get("checked_facts"), flush=True)


if __name__ == "__main__":
    main()

