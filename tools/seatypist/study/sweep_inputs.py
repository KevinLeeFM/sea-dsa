#!/usr/bin/env python3
"""Locate exact original bytes and materialize protocol proof replays on demand."""
import argparse
from collections import defaultdict
from contextlib import contextmanager
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from sweep_census import OPTION, STUDY, RESULTS, PINS, origin, rows, sha, read, write

sys.path.insert(0, str(STUDY / "tools"))
from artifacts import usage
from input_inventory import inventory, inventory_digest
from location_records import location_digest
from observe import observe

LLVM = Path(os.environ.get("SEATYPIST_LLVM_BIN",
                           STUDY.parent / "project/experiment/build/toolchains/llvm18/usr/lib/llvm-18/bin")).resolve()
LEGACY_PRODUCER = STUDY / "tools/producer23/seatypist-infer"
LEGACY_EVALUATOR = STUDY / "tools/streamed-graphs/study-pairs"


def checked_manifest(revision):
    info = read(revision / "summary.json")
    manifest = revision / info["registered_manifest"]["path"]
    if sha(manifest) != info["registered_manifest"]["sha256"]:
        raise ValueError("The frozen input manifest SHA-256 differs")
    return {item["id"]: item for _, item in rows(manifest)}


def stable_sources():
    paths = (
        ("firedancer", STUDY / "firedancer/ordinary/replay"),
        ("stellar-core", STUDY / "stellar-core/builds"),
        ("cvc5", STUDY / "mandatory/cvc5/work/inputs"),
        ("s2n-tls", STUDY / "mandatory/protocol/work/s2n-tls/profiles/host-shared-fuzz-llvm18-gcc13-path/study-bitcode"),
        ("coreMQTT", STUDY / "mandatory/protocol/work/coreMQTT/profiles"),
    )
    for repo, directory in paths:
        for path in sorted(directory.rglob("*.bc")):
            if repo == "stellar-core" and not path.is_relative_to(directory / "linux-gperftools-shared-native-ir"):
                continue
            if not path.is_symlink():
                yield repo, path


def locate_ready(manifest):
    by_digest = defaultdict(list)
    for item in manifest.values():
        by_digest[(item["repo"], item["sha256"])].append(item["id"])
    for repo, path in stable_sources():
        before = path.stat()
        checksum = sha(path)
        after = path.stat()
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns
        ):
            continue
        for uid in by_digest[(repo, checksum)]:
            yield {"id": uid, "sha256": checksum, "bytes": after.st_size, "relative_path": origin(path)["path"]}


@lru_cache(maxsize=2)
def compile_catalog(repo):
    path = RESULTS / "repository-census" / repo / "proof-compiler-stages.jsonl.gz"
    result = {}
    for number, proof in rows(path):
        if proof["pinned_revision"] != PINS[repo]:
            raise ValueError(f"Proof source pin differs: {repo}:{number}")
        for role, stage in proof["compile_stages"].items():
            make = stage["make_argv"]
            for item in stage.get("ordinary_clang_tus", []):
                if item["status"] != "ordinary_llvm_tu":
                    continue
                uid = f'{repo}/pinned-proof-clang-tu/{item["identity"]}'
                candidate = {"input": item, "cwd": make[make.index("-C") + 1], "line": number, "role": role}
                old = result.setdefault(uid, candidate)
                if old["input"] != item:
                    raise ValueError(f"Conflicting authenticated proof compiler context: {uid}")
    return path, result


def preflight(required):
    budget = read(STUDY / "decisions.json")["budget"]["max_bytes"]
    actual = usage()
    if required <= 0 or actual + required >= budget:
        raise RuntimeError(f"Study storage guard: usage={actual}, required={required}, budget={budget}")
    return actual


@contextmanager
def proof_module(item, work, catalog):
    path, contexts = catalog
    proof = item["historical_proof_context"]
    context = contexts[item["id"]]
    compiler = context["input"]
    expected = item["sha256"]
    if compiler["bitcode_sha256"] != expected or proof["observed_tool_and_input_identity"]["sha256"] != expected:
        raise ValueError(f'Proof registration SHA differs: {item["id"]}')
    source = STUDY / "mandatory/protocol/work" / item["repo"] / "source" / compiler["source"]
    source_root = STUDY / "mandatory/protocol/work" / item["repo"] / "source"
    revision = subprocess.run(["git", "-C", source_root, "rev-parse", "HEAD"], check=True, capture_output=True, text=True)
    if revision.stdout.strip() != item["revision"] or sha(source) != compiler["source_sha256"]:
        raise ValueError(f"Original proof compiler input differs: {source}")
    preflight(max(16 * 1024**2, compiler["bitcode_bytes"] * 4))
    output = work / "input.bc"
    argv = compiler["clang_argv"]
    if argv[-2] != "-o" or argv[0] != str(LLVM / "clang"):
        raise ValueError("Unexpected original proof compiler command")
    command = [*argv[:-1], str(output)]
    run = subprocess.run(command, cwd=context["cwd"], capture_output=True, text=True,
                         env={**os.environ, "TMPDIR": str(work), "LC_ALL": "C"}, timeout=120)
    if run.returncode or not output.is_file():
        raise RuntimeError(f"Proof LLVM reproduction failed ({run.returncode}): {run.stderr[-1700:]}")
    if output.stat().st_size != compiler["bitcode_bytes"] or sha(output) != expected:
        raise ValueError(f'Proof LLVM replay did not reproduce full bytes: {item["id"]}')
    yield output, {
        "method": "protocol-proof-compiler",
        "recipe": origin(path, context["line"]),
        "recipe_sha256": sha(path),
        "role": context["role"],
        "cwd": context["cwd"],
        "command": [*argv[:-1], "<scratch>/input.bc"],
        "compiler_sha256": sha(Path(argv[0])),
        "source_sha256": sha(source),
        "input_sha256": expected,
        "bytes": output.stat().st_size,
    }


def verify_proof_rosters(module, item, work):
    old = item["historical_proof_context"]["observed_tool_and_input_identity"]
    if sha(LEGACY_PRODUCER) != old["producer"] or sha(LEGACY_EVALUATOR) != old["evaluator"]:
        raise ValueError("Historical proof inventory tools differ")
    listed = inventory(work, "functions.json", [LEGACY_PRODUCER, module, "--list-functions"], item["sha256"])
    locations = observe(module, work / "inventory", "inventory", evaluator=LEGACY_EVALUATOR)
    roots_sha = inventory_digest(work / "functions.json")
    locations_sha = location_digest(work / "inventory")
    if (locations["exit"] or roots_sha != old["ordered_llvm_roots_sha256"]
        or locations_sha != old["baseline_independent_locations_sha256"]
        or locations["functions"] != len(listed["functions"])):
        raise ValueError(f'Unchanged legacy proof root or location inventory differs: {item["id"]}')
    return {
        "input_id": item["id"], "input_sha256": item["sha256"],
        "ordered_roots_sha256": roots_sha, "typed_locations_sha256": locations_sha,
        "root_count": len(listed["functions"]), "queries": locations["expected_queries"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", type=Path)
    commands = parser.add_subparsers(required=True, dest="command")
    ready = commands.add_parser("ready")
    ready.add_argument("receipt", type=Path)
    proof = commands.add_parser("proof-smoke")
    proof.add_argument("receipt", type=Path)
    args = parser.parse_args()
    if not args.receipt.resolve().is_relative_to(OPTION) or args.receipt.exists():
        parser.error("write a new receipt inside the Option 1 directory")
    if args.command == "ready":
        ready = list(locate_ready(checked_manifest(args.revision)))
        write(args.receipt, ready)
        print(json.dumps({"authenticated_module_paths": len({r["relative_path"] for r in ready}), "registered_ids": len({r["id"] for r in ready})}))
    else:
        all_items = checked_manifest(args.revision)
        output = []
        for repo in ("coreMQTT", "s2n-tls"):
            catalog = compile_catalog(repo)
            candidates = (c for uid, c in catalog[1].items() if uid in all_items)
            minimum = min(candidates, key=lambda card: card["input"]["bitcode_bytes"])
            uid = f'{repo}/pinned-proof-clang-tu/{minimum["input"]["identity"]}'
            item = all_items[uid]
            with tempfile.TemporaryDirectory(dir=OPTION, prefix="proof-smoke-") as transient:
                work = Path(transient)
                with proof_module(item, work, catalog) as (stream, receipt):
                    receipt.update(verify_proof_rosters(stream, item, work))
            output.append(receipt)
        write(args.receipt, output)
        print(json.dumps({row["input_id"]: [row["bytes"], row["root_count"], row["queries"]] for row in output}))


if __name__ == "__main__":
    main()
