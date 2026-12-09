#!/usr/bin/env python3
"""Pair the exact Stellar application while retaining independently checked root provenance."""
import argparse
import base64
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

import checked_value_flow as bridge
from recover_stellar import LLVM, OPTION, STELLAR, STUDY, read, sha, write

sys.path.insert(0, str(STUDY / "tools"))
from root_records import RootRecords  # noqa: E402
from sweep_run import (  # noqa: E402
    ADAPTER, FLOW_SCHEMA, case_allocation, checked_manifest, conduct, encode, process_roots,
)

APP_ID = "stellar-core:linux-tests-native-ir:src/stellar-core"
APP_SHA = "05f6530e7d166b8ead0639220d28c9c69ca27a266f2dde28d308bcadbb086ec3"
APP = STELLAR / "builds/linux-tests-native-ir/src/stellar-core.0.0.preopt.bc"
CHECKPOINT = STELLAR / "work-tmp/tmp/case-3u0pkgqc"
CERTIFICATES = STUDY / "results/repository-census/stellar-core"
CTOR_REASON = "retained dynamic global constructors require an explicit initialization model"
ROOT_READER = STUDY / "tools/root-server/root-server"


def certificate_index(root_count, original_roster):
    evidence, allowed = {}, {}
    ambient_path = CERTIFICATES / "primary-app-redundant-root-certificate.json"
    ambient = read(ambient_path)
    mask = base64.b64decode(ambient["root_indices_little_endian_bitmask_base64"], validate=True)
    if len(mask) != (root_count + 7) // 8:
        raise ValueError("certificate has a different exact root index range")
    members = {index for index in range(root_count) if mask[index // 8] & (1 << (index % 8))}
    if len(members) != ambient["certified_roots_count"]:
        raise ValueError("ambient root membership cardinality differs")
    inputs = [(ambient_path, ambient, ambient["probe"]["binary_sha256"], members)]
    for name in ("local-linkage", "singleton-comdat"):
        path = CERTIFICATES / f"primary-app-{name}-certificate.json.gz"
        with gzip.open(path, "rt") as stream:
            proof = json.load(stream)
        indices = {item["root_index"] for item in proof["qualifying_root_deltas"]}
        if len(indices) != proof["qualifying_roots"] or any(index >= root_count for index in indices):
            raise ValueError("root-projection certificate has a different membership cardinality")
        inputs.append((path, proof, proof["compiler"]["binary_sha256"], indices))
    for path, proof, reader, indices in inputs:
        if (proof["input_sha256"] != APP_SHA or
            proof["selectable_function_roster_sha256"] != original_roster):
            raise ValueError("root certificate differs from exact input or exact root roster")
        identity = sha(path)
        evidence[path.name] = {"sha256": identity, "reader_sha256": reader, "members": len(indices)}
        allowed[identity] = reader, indices
    return evidence, allowed


def check_checkpoint(roots, anchors):
    original = read(CHECKPOINT / "input.json")
    if original["sha256"] != APP_SHA or any(
            original[label] != anchors[label] for label in ("producer", "core")):
        raise ValueError("historical checkpoint has different tool or input identity")
    roster = (CHECKPOINT / "functions.json")
    stored = read(roster)["functions"]
    identity = read(CHECKPOINT / "functions-identity.json")
    if (roots != [row["name"] for row in stored] or sha(roster) != identity["output_sha256"]
        or identity["identity"]["input_sha256"] != APP_SHA
        or identity["identity"]["reader_sha256"] != anchors["producer"]):
        raise ValueError("historical checkpoint names or ordered reader roster differ")
    certificates, allowed = certificate_index(len(roots), identity["output_sha256"])
    reader = sha(ROOT_READER)
    checkpoints = RootRecords(CHECKPOINT)
    db_hash = sha(checkpoints.path)
    matching, counts, constructor_hashes = {}, Counter(), set()
    try:
        for index, data in checkpoints.db.execute("SELECT root_index, record FROM receipts ORDER BY root_index"):
            row = json.loads(checkpoints.unpack(data))
            if (row["function"] != roots[index] or row["input_sha256"] != APP_SHA
                or row["status"] != "unsupported" or row["exit"] != 0
                or row["reason"] != CTOR_REASON or not stored[index]["selectable"]):
                raise ValueError(f"nonreusable checkpoint row {index}")
            key = row.get("certificate_sha256")
            if key:
                expected_reader, eligible = allowed[key]
                if index not in eligible or row["frontend_executable_sha256"] != expected_reader:
                    raise ValueError(f"root {index} lies outside its checked proof class")
            elif row["frontend_executable_sha256"] != reader:
                raise ValueError(f"root {index} differs from the directly validated reader")
            constructor_hashes.add(row["retained_constructor_sha256"])
            matching[index] = (row, hashlib.sha256(data).hexdigest())
            counts[row["stage"]] += 1
        if db_hash != sha(checkpoints.path):
            raise ValueError("old checkpoint changed during proof reuse")
    finally:
        checkpoints.close()
    for checksum in constructor_hashes:
        if sha(CHECKPOINT / "constructor-evidence" / (checksum + ".ll")) != checksum:
            raise ValueError("retained constructor witness changed")
    return matching, {"checkpoint_sha256": db_hash, "roster_sha256": identity["output_sha256"],
                      "constructor_witnesses": sorted(constructor_hashes), "certificates": certificates,
                      "direct_reader_sha256": reader, "reused_proof_classes": counts}


def original_scope_dispositions(module, names, work):
    """Apply the adapter's exact original-root grammar once to pending root bodies."""
    pending = set(names)
    results = {}
    pattern = re.compile(rf"^define [^@]+@({bridge.NAME})\(")
    active, lines = None, []
    top_asm = False
    with (work / "app-disassembly-stderr").open("w+") as diagnostic:
        with subprocess.Popen([LLVM / "llvm-dis", module, "-o", "-"], stdout=subprocess.PIPE,
                              stderr=diagnostic, text=True, encoding="utf-8") as child:
            for line in child.stdout:
                if line.startswith("module asm"):
                    top_asm = True
                if active is None:
                    header = pattern.match(line)
                    if header and header[1] in pending:
                        active = header[1]
                        lines = [line]
                    continue
                lines.append(line)
                if line.strip() != "}":
                    continue
                canonical = bridge.canonical_lines("".join(lines))
                digest = hashlib.sha256("\n".join(canonical).encode()).hexdigest()
                try:
                    bridge.original_scope(canonical, active)
                except bridge.Uncovered as error:
                    results[active] = {"reason": str(error), "original_root_ir_sha256": digest}
                active, lines = None, []
            if child.wait() or active:
                diagnostic.seek(0)
                raise ValueError("LLVM exact original root scope scan failed: " + diagnostic.read()[-2000:])
    if top_asm:
        return {name: {"reason": "original module has unchecked assembly"} for name in names}
    return results


def app_roots(item, module, anchors, roots, layout, triple, work, stage, deadline):
    if item["id"] != APP_ID or item["sha256"] != APP_SHA or sha(module) != APP_SHA:
        raise ValueError("reuse is authorized only for the exact pinned Stellar application")
    if sha(Path(bridge.__file__)) != anchors["adapter"] or Path(bridge.__file__).resolve() != ADAPTER.resolve():
        raise ValueError("root syntax check differs from the active adapter")
    reused, proof = check_checkpoint(roots, anchors)
    pending = [name for index, name in enumerate(roots) if index not in reused]
    uncovered = original_scope_dispositions(module, pending, work)
    next_roots = [name for name in pending if name not in uncovered]
    residual = {}
    facts, envelopes = [], []
    if next_roots:
        partial = work / "residual"
        partial.mkdir(exist_ok=True)
        _, _, facts, envelopes = process_roots(item, module, anchors, next_roots, layout, triple,
                                               work, partial, deadline)
        with gzip.open(partial / "root-outcomes.jsonl.gz", "rt") as compressed:
            residual = {row["root"]: row for line in compressed if (row := json.loads(line))}
        if set(residual) != set(next_roots):
            raise ValueError("fresh producer outcome identities differ from open app roots")
    coverage, terminal = Counter(), Counter()
    with (stage / "root-outcomes.jsonl.gz").open("wb") as stream:
        with gzip.GzipFile(fileobj=stream, mode="wb", filename="", mtime=0) as compact:
            for index, name in enumerate(roots):
                common = {"schema": FLOW_SCHEMA, "input_sha256": APP_SHA, "root": name,
                          "exclusions": [], "ordered_root_index": index}
                if index in reused:
                    row, body = reused[index]
                    record = {**common, "admission": {"status": "unsupported", "reason": CTOR_REASON},
                              "coverage": {"status": "uncovered", "reason": CTOR_REASON},
                              "reused_original_root_sha256": body, "reused_stage": row["stage"],
                              "reused_reader_sha256": row["frontend_executable_sha256"],
                              "reused_certificate_sha256": row.get("certificate_sha256")}
                elif name in uncovered:
                    record = {**common, "admission": {"status": "not_replayed"},
                              "coverage": {"status": "uncovered", **uncovered[name]}}
                else:
                    record = {**residual[name], "ordered_root_index": index}
                terminal[record["admission"]["status"]] += 1
                coverage[record["coverage"]["status"]] += 1
                compact.write((encode(record) + "\n").encode())
    write(stage / "app-producer-reuse.json", {**proof, "raw_input_sha256": APP_SHA,
          "root_count": len(roots), "independent_receipts_reused": len(reused),
          "scope_exclusions_with_missing_producer": len(uncovered), "fresh_producer_roots": len(residual)})
    return terminal, coverage, facts, envelopes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observer", type=Path, required=True)
    parser.add_argument("--revision", type=Path, default=OPTION / "census-20261208-r2")
    parser.add_argument("--destination", type=Path, default=OPTION / "stellar-application-r1")
    parser.add_argument("--reservation-mib", type=int, required=True)
    parser.add_argument("--deadline", type=int, default=300)
    parser.add_argument("--producer-only", action="store_true")
    args = parser.parse_args()
    observer = args.observer.resolve(strict=True)
    if not args.destination.resolve().is_relative_to(OPTION):
        parser.error("choose a result destination inside Option 1")
    args.destination.mkdir(exist_ok=True)
    item = checked_manifest(args.revision)[APP_ID]
    with case_allocation(args.destination, APP_ID, 6, args.reservation_mib * 1024**2) as lease:
        result = conduct(item, APP, observer, args.deadline, args.reservation_mib,
                         not args.producer_only, args.destination, lease, root_replay=app_roots)
    print(json.dumps(result, sort_keys=True))
    return int(result["status"] == "failed")


if __name__ == "__main__":
    sys.exit(main())
