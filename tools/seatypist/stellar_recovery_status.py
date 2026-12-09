#!/usr/bin/env python3
"""Reconcile signed Stellar originals with retained Option 1 evidence."""
import argparse
from collections import Counter, defaultdict
import gzip
import json
from pathlib import Path
import sys
import tempfile

from recover_stellar import OPTION, checked_manifest, intact_native, read, ready_vendor_rule, sha

FULL_PAIR = {"paired", "paired_with_producer_gaps"}
APP_ID = "stellar-core:linux-tests-native-ir:src/stellar-core"
RESTORABLE = {"linux-prod-native-ir", "linux-no-spdlog", "linux-thread-jitter",
              "linux-aarch64-sodium", "linux-aarch64-emulated", "linux-libsodium-shared-native-ir"}


def source_route(item):
    if intact_native(item):
        return "materialized-native-output"
    if ready_vendor_rule(item):
        return "generated-vendor-rule-with-native-prerequisite"
    profile = item["configuration"]
    if profile in RESTORABLE:
        return "recorded-profile-restoration-required"
    if profile.endswith(("-exact-ordinary", "-native-ir-replay")):
        return "exact-alternate-build-context-required"
    if profile.startswith("rust-"):
        return "pinned-rust-toolchain-context-required"
    return "additional-specific-native-context-required"


def scan_results(stellar, directories):
    exact, native, changed = {}, {}, {}
    for directory in directories:
        for path in (directory / "registrations").glob("*.json"):
            candidate = read(path)
            original = stellar.get(candidate["rebuild_of"])
            if original and candidate["frozen_sha256"] == original["sha256"]:
                child = candidate["case"]
                changed[child["id"]] = {"original_id": original["id"], "input_sha256": child["sha256"],
                                        "registration": str(path.relative_to(OPTION))}
        for path in directory.glob("*/result.json"):
            row = read(path)
            uid = row["case_id"]
            if uid in changed and changed[uid]["input_sha256"] == row["input_sha256"]:
                changed[uid]["status"] = row["status"]
            if uid in stellar and row["input_sha256"] == stellar[uid]["sha256"] and row["status"] in FULL_PAIR:
                exact[uid] = row, path
        for path in (directory / "native-recovery").glob("*.json"):
            row = read(path)
            item = stellar.get(row["original_case_id"])
            if item and row["frozen_sha256"] == item["sha256"]:
                native[row["original_case_id"]] = row
    return exact, native, changed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", type=Path, default=OPTION / "census-20261208-r2")
    parser.add_argument("--ready", type=Path, default=OPTION / "stellar-existing-inputs.json")
    parser.add_argument("--output", type=Path, default=OPTION / "stellar-recovery-status.json.gz")
    args = parser.parse_args()
    destination = args.output.resolve()
    if not destination.is_relative_to(OPTION):
        parser.error("receipt belongs inside Option 1")
    items = checked_manifest(args.revision)
    stellar = {uid: row for uid, row in items.items() if row["repo"] == "stellar-core"}
    initially_ready = {row["id"]: row for row in read(args.ready)}
    if any(stellar[uid]["sha256"] != row["sha256"] for uid, row in initially_ready.items()):
        raise ValueError("ready catalog differs from signed Stellar input bytes")
    remaining = {uid: row for uid, row in stellar.items() if uid not in initially_ready}
    folders = sorted(path for path in OPTION.glob("stellar-*") if path.is_dir())
    pairs, native, changed = scan_results(stellar, folders)
    counts = Counter()
    open_duplicate_keys = defaultdict(list)
    by_configuration = defaultdict(Counter)
    results = []
    for uid, item in sorted(remaining.items()):
        if uid in pairs:
            row, path = pairs[uid]
            status = row["status"]
            record = {"id": uid, "input_sha256": item["sha256"], "status": status,
                      "receipt": str(path.relative_to(OPTION)),
                      "roots": row["root_count"], "admission": row["admission"],
                      "queries": row["pipelines"]["seadsa"]["queries"],
                      "checked_facts": row["checked_facts"]}
        else:
            status = "original-pair-open"
            if uid in native:
                row = native[uid]
                replay = row.get("source_replay", {})
                if row["status"] == "native-ready" and replay.get("exact"):
                    status = "exact-native-complete-measurement-open"
                elif replay and not replay.get("exact"):
                    status = "unmatched-frozen-native-bytes"
            record = {"id": uid, "status": status, "source_route": source_route(item)}
        if status not in FULL_PAIR:
            open_duplicate_keys[(item["configuration"], item["sha256"])].append(uid)
        results.append(record)
        counts[status] += 1
        by_configuration[item["configuration"]][status] += 1
    duplicates = [{"configuration": profile, "input_sha256": digest, "original_target_ids": names}
                  for (profile, digest), names in sorted(open_duplicate_keys.items()) if len(names) > 1]
    app = {"id": APP_ID, "classification": "separate-initial-ready-input"}
    if APP_ID in pairs:
        row, path = pairs[APP_ID]
        app.update(status=row["status"], receipt=str(path.relative_to(OPTION)),
                   queries=row["pipelines"]["seadsa"]["queries"])
    else:
        app["status"] = "full-alias-measurement-open"
    summary = {"signed_revision": str(args.revision.resolve().relative_to(OPTION)),
               "initial_ready_count": len(initially_ready), "initial_ready_sha256": sha(args.ready),
               "signed_original_stellar_ids": len(stellar), "additional_original_ids": len(remaining),
               "counts": counts, "by_configuration": dict(by_configuration),
               "additional_originals": results, "changed_rebuild_registrations": changed,
               "open_same_configuration_byte_identical_groups": duplicates,
               "exact_original_application": app}
    data = gzip.compress((json.dumps(summary, sort_keys=True, separators=(",", ":")) + "\n").encode(), mtime=0)
    with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as stream:
        temp = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            temp.replace(destination)
        finally:
            temp.unlink(missing_ok=True)
    print(dict(counts))
    return 0


if __name__ == "__main__":
    sys.exit(main())
