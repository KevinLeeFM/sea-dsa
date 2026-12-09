#!/usr/bin/env python3
"""Run disjoint Stellar native target cohorts through one delegated worker."""
import argparse
import json
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile

from recover_stellar import OPTION, STELLAR, STUDY, checked_manifest, read, sha, write
from stellar_recovery_status import scan_results

HERE = Path(__file__).resolve().parent
OBSERVER = OPTION / "shared-observer/seadsa-query-matrix"
OBSERVED_SHA = "57401a1a4eae781c64869ddc630e7344c0479379db4836159751a1806271387f"
PAIR = OPTION / "shared-observer/stellar-slot6-paired.py"
PAIR_SHA = "f300b0983f9f93ffa843d92e0d39d8d362397675fd9e93f4b5ad3110d178b65e"
ADAPTER = OPTION / "shared-observer/stellar-slot6-adapter.py"
REVISION = OPTION / "census-20261208-r2"
READY = OPTION / "stellar-existing-inputs.json"
OUT = OPTION / "stellar-slot6-native-pairs"
PROFILES = ("linux-prod-native-ir", "linux-libsodium-shared-native-ir", "linux-no-spdlog",
            "linux-thread-jitter", "linux-aarch64-sodium", "linux-aarch64-emulated")


def command(argv):
    result = subprocess.run(argv, cwd=STUDY).returncode
    if result == 73:
        raise SystemExit(73)
    return result


def pin(path, original, expected=None):
    if not path.is_file():
        body = original.read_bytes()
        with path.open("xb") as output:
            output.write(body)
    actual = sha(path)
    if expected is not None and actual != expected:
        raise ValueError(f"native schedule expects the calibrated tool bytes: {path}")
    return actual


def current_missing(manifest):
    existing = {row["id"] for row in read(READY)}
    folders = sorted(path for path in OPTION.glob("stellar-*") if path.is_dir())
    pairs, _, changed = scan_results(manifest, folders)
    rebuilt = {entry["original_id"] for entry in changed.values()
               if entry.get("status") in {"paired", "paired_with_producer_gaps"}}
    already_attempted = {
        row["original_case_id"]
        for p in (OUT / "native-recovery").glob("*.json")
        if (row := read(p))["status"] != "held"
    }
    return {key: row for key, row in manifest.items() if row["repo"] == "stellar-core"
            and key not in existing and key not in pairs and key not in already_attempted
            and key not in rebuilt and row["configuration"] != "linux-tests-native-ir-replay"}


def cohort(manifest, common, route, profile=None, dry=False):
    flags = [*common, *(["--" + route] if route else []),
             *(["--profile", profile] if profile else [])]
    todo = current_missing(manifest)
    available = subprocess.check_output([*flags, "--list-native-ready"], cwd=STUDY, text=True)
    targets = [uid for uid in available.splitlines() if uid in todo]
    print(json.dumps({"stage": route or "materialized-native-output", "profile": profile,
                      "available_exact_targets": len(targets)}), flush=True)
    if not targets or dry:
        return 0
    with tempfile.NamedTemporaryFile("w", dir=OPTION / "work", prefix="stellar-slot6-case-ids-") as queue:
        queue.write("\n".join(targets) + "\n")
        queue.flush()
        return command([*flags, "--ids-file", queue.name])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", action="append", choices=PROFILES)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if not args.dry_run:
        pin(PAIR, OPTION / "shared-observer/paired.py", PAIR_SHA)
        pin(ADAPTER, HERE / "checked_value_flow.py")
    if sha(OBSERVER) != OBSERVED_SHA:
        raise ValueError("native continuation observer differs from the calibrated shared observer")
    pinned_pair = PAIR if not args.dry_run else OPTION / "shared-observer/paired.py"
    pinned_adapter = ADAPTER if not args.dry_run else HERE / "checked_value_flow.py"
    items = checked_manifest(REVISION)
    common = [sys.executable, "-B", HERE / "recover_stellar.py", "--observer", OBSERVER,
              "--paired-driver", pinned_pair, "--adapter", pinned_adapter, "--destination", OUT,
              "--revision", REVISION, "--ready", READY, "--slot", "6",
              "--reservation-mib", "448", "--scope-preflight"]
    failures = cohort(items, common, None, dry=args.dry_run) != 0
    failures |= cohort(items, common, "vendor-checks", "linux-tests-native-ir", args.dry_run) != 0
    for profile in args.profile or PROFILES:
        build = STELLAR / "builds" / profile
        owned_before = (build / ".option1-restored-profile").is_file()
        record = OPTION / "stellar-restored-profiles" / (profile + ".json")
        if not (build / ".option1-restored-profile").is_file() or not record.is_file():
            print(json.dumps({"stage": "restore-native-profile", "profile": profile}), flush=True)
            if args.dry_run:
                continue
            status = command([sys.executable, "-B", HERE / "rebuild_stellar_profile.py",
                              profile, "--reservation-mib", "768"])
            if status:
                failures = True
                continue
        failed = cohort(items, common, "vendor-checks", profile, args.dry_run) != 0
        failed |= cohort(items, common, "generated-checks", profile, args.dry_run) != 0
        failed |= cohort(items, common, None, profile, args.dry_run) != 0
        failures |= failed
        if not args.dry_run and not failed and not owned_before:
            marker = build / ".option1-restored-profile"
            if not marker.is_file() or build.is_symlink():
                raise ValueError(f"refusing to retire directory without native scheduler ownership: {build}")
            size = sum(path.stat().st_blocks * 512 for path in build.rglob("*")
                       if path.is_file() and not path.is_symlink())
            shutil.rmtree(build)
            write(OUT / "released-profiles" / (profile + ".json"),
                  {"profile": profile, "released_file_blocks_bytes": size,
                   "profile_build_receipt_sha256": sha(record)})
    if not args.dry_run:
        command([sys.executable, "-B", HERE / "stellar_recovery_status.py"])
    return int(failures)


if __name__ == "__main__":
    sys.exit(main())
