#!/usr/bin/env python3
"""Recover exact or separately registered Stellar LLVM modules from pinned native outputs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

OPTION = Path(__file__).resolve().parents[3]
STUDY = OPTION.parent
STELLAR = STUDY / "stellar-core"
sys.path.insert(0, str(OPTION))
from sweep_run import SweepHold, case_allocation, checked_manifest, conduct  # noqa: E402

LLVM = STELLAR / "deps/usr/lib/llvm-18/bin"
KINDS = {"translation-unit", "static-library", "executable", "shared-library"}
PROFILE_BUILDS = {
    "linux-tests-native-ir": "linux-tests-native-ir",
    "linux-tests-native-ir-replay": "linux-tests-native-ir",
    "linux-gperftools-shared-native-ir": "linux-gperftools-shared-native-ir",
}


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read(path):
    return json.loads(path.read_text())


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            json.dump(value, stream, sort_keys=True, separators=(",", ":"))
            stream.write("\n")
            stream.flush()
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def run(argv, work):
    completed = subprocess.run(argv, cwd=work, capture_output=True, text=True, timeout=300)
    if completed.returncode:
        raise RuntimeError(f"native validation failed ({completed.returncode}): "
                           f"{argv}: {completed.stderr[-2500:]}")
    return completed.stdout


def intact_native(item):
    profile = PROFILE_BUILDS.get(item["configuration"])
    if item["kind"] not in KINDS or profile is None:
        return None
    native = STELLAR / "builds" / profile / item["target"]
    if not native.is_file():
        return None
    if item["kind"] in {"executable", "shared-library"}:
        for physical in (native, native.parent / ".libs" / native.name):
            modules = tuple(physical.parent.glob(physical.name + ".*.*.preopt.bc"))
            if len(modules) == 1 and physical.is_file():
                return physical, modules[0]
        return None
    return native, None


def materialize(item, work):
    native, module = intact_native(item)
    evidence = {"native_sha256": sha(native), "native_bytes": native.stat().st_size,
                "native_path": str(native.relative_to(STUDY)),
                "kind": item["kind"], "native_profile": PROFILE_BUILDS[item["configuration"]]}
    if item["kind"] == "static-library":
        members = run([LLVM / "llvm-ar", "t", native], work).splitlines()
        if not members:
            raise ValueError("native archive has no members")
        module = work / "archive.bc"
        extraction = [LLVM / "llvm-link", native, "-o", module]
        try:
            run(extraction, work)
        except RuntimeError:
            extraction[1:1] = ["--ignore-non-bitcode", "-v"]
            run(extraction, work)
        evidence.update(archive_members=members, extraction_argv=list(map(str, extraction)),
                        skipped_non_bitcode="--ignore-non-bitcode" in extraction)
    elif item["kind"] == "translation-unit":
        module = native
    else:
        with native.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                raise ValueError("native paired executable or shared object is not ELF")
        evidence["elf_note"] = run([LLVM / "llvm-readelf", "-h", "-d", native], work)
    run([LLVM / "opt", "-passes=verify", "-disable-output", module], work)
    symbols = run([LLVM / "llvm-nm", "--defined-only", "--format=just-symbols", module], work)
    if not symbols.strip():
        raise ValueError("captured input has no defined LLVM symbols")
    actual = sha(module)
    evidence.update(input_sha256=actual, expected_sha256=item["sha256"],
                    input_bytes=module.stat().st_size, defined_symbols=len(symbols.splitlines()),
                    exact=actual == item["sha256"])
    return module, evidence


def registration(item, receipt, all_items):
    if receipt["exact"]:
        return item
    actual = receipt["input_sha256"]
    uid = f"{item['id']}:rebuild-{actual[:16]}"
    registered = all_items.get(uid)
    if registered:
        if registered["sha256"] != actual:
            raise ValueError("new SHA prefix collides with an existing registration")
        return registered
    if receipt["native_profile"] != item["configuration"]:
        # A compatibility candidate can validate a frozen byte identity, but
        # a different byte sequence needs its authentic original build profile.
        raise ValueError("changed bytes came from a different physical native configuration")
    return {**item, "id": uid, "sha256": actual, "rebuild_of": item["id"],
            "historical_results": [], "replay": [{"method": "pinned-native-archive-recovery"}]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", type=Path, default=OPTION / "census-20261208-r2")
    parser.add_argument("--ready", type=Path, default=OPTION / "stellar-existing-inputs.json")
    parser.add_argument("--destination", type=Path, default=OPTION / "stellar-recovered-pairs")
    parser.add_argument("--observer", type=Path, required=True)
    parser.add_argument("--reservation-mib", type=int, default=640)
    parser.add_argument("--deadline", type=int, default=120)
    parser.add_argument("--slot", type=int, default=6)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--id", action="append")
    parser.add_argument("--prepare-only", action="store_true")
    args = parser.parse_args()
    args.observer = args.observer.resolve(strict=True)
    if not args.destination.resolve().is_relative_to(OPTION):
        parser.error("result destination must be in the Option 1 study")
    items = checked_manifest(args.revision)
    existing = {row["id"] for row in read(args.ready)}
    cohort = [row for uid, row in items.items()
              if row["repo"] == "stellar-core" and uid not in existing
              and (not args.id or uid in args.id) and intact_native(row)]
    if not cohort:
        parser.error("no selected unqueued materialized native inputs")
    revision = run(["git", "-C", STELLAR / "sources", "rev-parse", "HEAD"], OPTION).strip()
    args.destination.mkdir(exist_ok=True)
    failures = False
    cohort.sort(key=lambda row: (intact_native(row)[0].stat().st_size, row["id"]))
    for item in cohort[:args.limit]:
        uid = item["id"]
        receipt_name = hashlib.sha256(uid.encode()).hexdigest() + ".json"
        receipt_path = args.destination / "native-recovery" / receipt_name
        if item["revision"] != revision:
            raise ValueError(f"frozen source revision differs for {uid}")
        record = {"original_case_id": uid, "revision": revision, "frozen_sha256": item["sha256"]}
        try:
            with case_allocation(args.destination, uid, args.slot, args.reservation_mib * 1024**2) as allocation:
                with tempfile.TemporaryDirectory(dir=OPTION / "work", prefix="stellar-native-") as tmp:
                    module, proof = materialize(item, Path(tmp))
                    record["source_replay"] = proof
                    entry = registration(item, proof, items)
                    record["case_id"] = entry["id"]
                    if entry["id"] != uid:
                        write(args.destination / "registrations" / receipt_name,
                              {"case": entry, "rebuild_of": uid, "frozen_sha256": item["sha256"],
                               "source_replay": proof})
                    record["status"] = "native-ready"
                    if not args.prepare_only:
                        paired = conduct(entry, module, args.observer, args.deadline,
                                         args.reservation_mib, True, args.destination, allocation)
                        record["status"] = paired["status"]
                        record["pair_reason"] = paired.get("reason")
        except SweepHold as error:
            print(json.dumps({"case_id": uid, "status": "held", "reason": str(error)}), flush=True)
            return 73
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            record.update(status="native-recovery-open", reason=str(error))
        write(receipt_path, record)
        print(json.dumps({key: record[key] for key in ("case_id", "status", "reason") if key in record}), flush=True)
        failures |= record["status"] in {"native-recovery-open", "failed"}
    return int(failures)


if __name__ == "__main__":
    sys.exit(main())
