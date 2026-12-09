#!/usr/bin/env python3
"""Freeze the inherited coverage obligations for the Option 1 sweep."""

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

SCRIPT_DIR = Path(__file__).resolve().parent
study_override = os.environ.get("SEATYPIST_STUDY_ROOT")
if study_override:
    STUDY = Path(study_override).resolve(strict=True)
elif SCRIPT_DIR.parents[3].name == "option1":
    STUDY = SCRIPT_DIR.parents[4]
else:
    raise RuntimeError("Set SEATYPIST_STUDY_ROOT to the existing case-study workspace")
OPTION = STUDY / "option1"
RESULTS = STUDY / "results"
REPOS = ("firedancer", "stellar-core", "z3", "nki-library", "s2n-tls", "cvc5", "coreMQTT", "sel4")
PINS = {
    "firedancer": "37c658197b29deada95ea95a1afb04f7baea28fa",
    "stellar-core": "a1f4383b588f56c01c72fe3318eb9d87fe09053e",
    "z3": "e8b932052ece3e2e2d6e2b6acd49f916b5309fb7",
    "nki-library": "ad2f1b921d8e5949fa3b9a186e5f9130269353dc",
    "s2n-tls": "68870e98739af98256026311fcdd35dee985fb53",
    "cvc5": "3c7bf3e8de9492898539f0a8a3b1eea481de1f34",
    "coreMQTT": "1d2a3eac563466663454ccabd15facb2ec29ebb8",
    "sel4": "3f13ac3275134286fb8f0cca1dc59e237deef45f",
}
HASH = re.compile(r"[0-9a-f]{64}")


def sha(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def encode(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def read(path):
    return json.loads(path.read_bytes())


def rows(path):
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt") as source:
        for index, line in enumerate(source, 1):
            if line.strip():
                yield index, json.loads(line)


def relative(path):
    return path.relative_to(STUDY).as_posix()


def origin(path, index=None):
    result = {"path": relative(path)}
    if index is not None:
        result["line"] = index
    return result


def write(path, records, compressed=False):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as staged:
        pending = Path(staged.name)
        try:
            if compressed:
                with gzip.GzipFile(filename="", mode="wb", fileobj=staged, mtime=0, compresslevel=6) as packed:
                    for item in records:
                        packed.write((encode(item) + "\n").encode())
            else:
                staged.write((json.dumps(records, sort_keys=True, indent=2) + "\n").encode())
            staged.flush()
            os.fsync(staged.fileno())
            os.replace(pending, path)
        finally:
            pending.unlink(missing_ok=True)


def check_hash(value, label):
    if not isinstance(value, str) or not HASH.fullmatch(value):
        raise ValueError(f"{label} lacks a full SHA-256")


def historical_result(record, source, frozen=False):
    state = record.get("status")
    data = {
        "status": state,
        "source": source,
        "root_count": record.get("roots" if frozen else "functions"),
        "query_count": record.get("queries"),
        "producer_statuses": record.get("producer" if frozen else "producer_roots"),
        "ordered_roots_sha256": record.get("function_roster_sha256"),
        "typed_locations_sha256": record.get("typed_location_roster_sha256"),
        "tool_sha256": record.get("tool_sha256"),
        "producer_diagnostics": record.get("unsupported_root_diagnostics"),
    }
    if state == "paired":
        statuses = data["producer_statuses"]
        if (not isinstance(statuses, dict) or any(type(n) is not int or n < 0 for n in statuses.values())
            or sum(statuses.values()) != data["root_count"] or type(data["query_count"]) is not int
            or data["query_count"] < 0):
            raise ValueError(f"Incomplete historic result counts: {source}")
    return {key: value for key, value in data.items() if value is not None}


class Census:
    def __init__(self):
        self.inputs = {}
        self.references = set()
        self.targets = []
        self.source_status = {}

    def input(self, card, source, replay=None):
        repo = card["repo"]
        uid = card["id"]
        revision = card.get("revision") or PINS[repo]
        if revision != PINS[repo]:
            raise ValueError(f"{uid}: immutable source pin differs")
        value = {key: card[key] for key in ("id", "repo", "configuration", "target", "kind", "sha256")}
        check_hash(value["sha256"], uid)
        value["revision"] = revision
        value["sources"] = []
        value["replay"] = []
        value["historical_results"] = []
        prior = self.inputs.setdefault(uid, value)
        for field in ("id", "repo", "configuration", "target", "kind", "sha256", "revision"):
            if prior[field] != value[field]:
                raise ValueError(f"{uid}: conflicting {field}: {prior[field]!r}, {value[field]!r}")
        if source not in prior["sources"]:
            prior["sources"].append(source)
        self.references.add(source["path"])
        if replay and replay not in prior["replay"]:
            prior["replay"].append(replay)
        return prior

    def historical(self, item, record, source, frozen=False):
        check = record.get("sha256" if frozen else "input_sha256")
        if check != item["sha256"]:
            raise ValueError(f"Result SHA differs from registered input: {source}")
        item["historical_results"].append(historical_result(record, source, frozen))
        self.references.add(source["path"])

    def native_main(self):
        path = RESULTS / "first-batch.jsonl.gz"
        for number, card in rows(path):
            if card["kind"] == "modeled-c-port":
                self.targets.append({"repo": "stellar-core", "category": "historical-modeled-control", "record": card,
                                     "source": origin(path, number)})
                continue
            record = self.input(card, origin(path, number), {"method": "repository-source-replay"})
            self.historical(record, card, origin(path, number), frozen=True)
        registrations = set()
        for path in sorted((RESULTS / "new-inputs").glob("*/*/registration.json")):
            card = read(path)["case"]
            self.input(card, origin(path), {"method": "registered-source-replay", "registration": relative(path)})
            registrations.add(card["id"])
        result_paths = list((RESULTS / "primary").glob("*/*/result.json"))
        result_paths.extend((RESULTS / "new-inputs").glob("*/*/result.json"))
        for path in sorted(result_paths):
            result = read(path)
            card = result["case"]
            if path.is_relative_to(RESULTS / "new-inputs") and card["id"] not in registrations:
                raise ValueError(f"Measured rebuild lacks registration: {path}")
            record = self.input(card, origin(path))
            self.historical(record, result, origin(path))

    def historical_aliases(self):
        for path in sorted((RESULTS / "primary").glob("*/aliases*.json")):
            current = read(path)
            candidates = current.get("aliases", [current])
            self.references.add(relative(path))
            for row in candidates:
                alias = row["alias"]
                uid, canonical_id = alias["id"], row["canonical_case_id"]
                alias_item, canonical = self.inputs[uid], self.inputs[canonical_id]
                if (alias_item["sha256"] != canonical["sha256"] or alias_item["sha256"] != row["input_sha256"]
                    or row["independent_queries_created"] or row["independent_query_cases_created"]
                    or not any(item["status"] == "paired" for item in canonical["historical_results"])):
                    raise ValueError(f"Historical alias does not resolve to an exact completed input: {uid}")
                alias_item["historical_exact_alias"] = {
                    "canonical_id": canonical_id, "source": origin(path),
                    "ordered_roots_sha256": row["function_roster_sha256"],
                    "typed_locations_sha256": row["typed_location_roster_sha256"],
                }

    def protocol(self):
        for repo in ("s2n-tls", "coreMQTT"):
            durable = RESULTS / "repository-census" / repo
            old = RESULTS / "mandatory/protocol" / repo
            work = STUDY / "mandatory/protocol" / repo
            path = durable / "proof-clang-tu-paired-inputs.jsonl.gz"
            for number, card in rows(path):
                record = self.input(card, origin(path, number), {"method": "protocol-proof-compiler", "flags_id": card["compiled_flags_identity"]})
                record["historical_proof_context"] = {
                    key: card[key] for key in ("canonical_input_id", "proof_contexts", "observed_tool_and_input_identity", "status")
                }
                if card["sha256"] != card["observed_tool_and_input_identity"]["sha256"]:
                    raise ValueError(f"Proof context's independent input digest differs: {card['id']}")
            for path in sorted(old.rglob("result.json")):
                result = read(path)
                case = result.get("case")
                if case is None:
                    self.targets.append({"repo": repo, "category": "historical-control", "source": origin(path)})
                    continue
                uid = case["input_id"]
                checksum = result["input_sha256"]
                if uid in self.inputs:
                    record = self.inputs[uid]
                else:
                    configured = case["profile"]
                    card = {"id": uid, "repo": repo, "revision": case["revision"], "sha256": checksum,
                            "configuration": configured, "target": case["target"], "kind": "native-compiler-projection"}
                    suffix = path.relative_to(old).parents[1]
                    recipes = [work / suffix / name for name in ("replay.json", "replay.json.gz")]
                    replay = next((relative(p) for p in recipes if p.is_file()), None)
                    record = self.input(card, origin(path), {"method": "protocol-native", "recipe": replay,
                                                             "recipe_sha256": case.get("replay_sha256")})
                self.historical(record, result, origin(path))
            # Capture is a registration even when an older pair never reached
            # its final result file. Keep these exact native contexts pending.
            original_capture = sorted((work / "results").rglob("replay.json"))
            original_capture.extend(sorted((work / "results").rglob("replay.json.gz")))
            for recipe in original_capture:
                if "pinned-proof-clang-tu" in recipe.parts:
                    continue
                if recipe.suffix == ".gz":
                    with gzip.open(recipe, "rb") as stream:
                        raw = stream.read()
                else:
                    raw = recipe.read_bytes()
                capture = json.loads(raw)
                checksum = capture.get("input_sha256")
                uid = capture.get("input_id")
                if not checksum or not uid or not capture.get("compiler_members") or not capture.get("llvm_link_argv"):
                    self.references.add(relative(recipe))
                    self.targets.append({"repo": repo, "category": "native-replay-without-exact-llvm-recipe",
                                         "status": capture.get("status"), "target": capture.get("target"),
                                         "source": origin(recipe)})
                    continue
                if capture["repo"] != repo:
                    raise ValueError(f"Native capture identifies different pinned repository: {recipe}")
                card = {"id": uid, "repo": repo, "revision": capture["revision"], "configuration": capture["profile"],
                        "target": capture["target"], "kind": "native-compiler-projection", "sha256": checksum}
                self.input(card, origin(recipe), {"method": "protocol-native", "recipe": relative(recipe),
                                                  "recipe_sha256": hashlib.sha256(raw).hexdigest()})

    def cvc5(self):
        work = STUDY / "mandatory/cvc5"
        manifest = work / "evidence/unrestricted/linked-inputs.jsonl"
        names = {}
        for number, card in rows(manifest):
            label = Path(card["path"]).stem
            item = self.input({"id": card["id"], "repo": "cvc5", "revision": card["revision"],
                               "configuration": card["profile"], "target": card.get("target") or label,
                               "kind": card["scope"], "sha256": card["sha256"]}, origin(manifest, number),
                              {"method": "cvc5-source-replay", **{k: relative(work / card[k]) for k in ("path", "recipe", "functions_path")},
                               "recipe_sha256": card["recipe_sha256"], "functions_sha256": card["functions_sha256"],
                               "function_count": card["function_count"]})
            if label in names:
                raise ValueError(f"Ambiguous registered cvc5 case: {label}")
            names[label] = item
        for path in sorted((RESULTS / "mandatory/cvc5/cases").glob("*/result.json")):
            result = read(path)
            self.historical(names[path.parent.name], result, origin(path))

    def sel4(self):
        old = RESULTS / "mandatory/sel4"
        work = STUDY / "mandatory/sel4"
        for path in sorted(old.rglob("result.json")):
            rel = path.relative_to(old)
            if "graph-audit" in rel.parts:
                self.targets.append({"repo": "sel4", "category": "historical-control", "source": origin(path)})
                continue
            result = read(path)
            check = result.get("input_sha256")
            if not check:
                self.targets.append({"repo": "sel4", "category": "registered-build-without-llvm", "source": origin(path)})
                continue
            group = rel.parts[0]
            target = "/".join(rel.parts[1:-1])
            uid = "sel4/" + group + "/" + target
            metadata = path.with_name("replay-metadata.json")
            if not metadata.is_file():
                metadata = work / rel.with_name("replay-metadata.json")
            if metadata.is_file():
                body = read(metadata)
                if body.get("input_sha256") != check or body.get("kernel_revision", PINS["sel4"]) != PINS["sel4"]:
                    raise ValueError(f"seL4 replay identity differs: {metadata}")
            item = self.input({"id": uid, "repo": "sel4", "configuration": group, "target": target,
                               "kind": "native-compiler-projection", "sha256": check}, origin(path),
                              {"method": "sel4-source-replay", "metadata": relative(metadata) if metadata.is_file() else None})
            self.historical(item, result, origin(path))

    def published_targets(self):
        path = RESULTS / "unmatched-build-targets.json.gz"
        with gzip.open(path, "rt") as source:
            unmet = json.load(source)
        self.references.add(relative(path))
        registered_configs = defaultdict(list)
        for key, row in self.inputs.items():
            registered_configs[(row["repo"], row["configuration"], row["target"])].append(key)
        for repo, entries in unmet.items():
            for profile, target in entries:
                ids = registered_configs[(repo, profile, target)]
                self.targets.append({"repo": repo, "configuration": profile, "target": target, "category": "historical-unmatched-target",
                                     "registered_input_ids": ids, "source": origin(path)})
        path = RESULTS / "repository-census/nki-library/approved-source-inventory.json.gz"
        with gzip.open(path, "rt") as source:
            nki = json.load(source)
        denominator = sum(item["origin"] == "production" for item in nki["definitions"])
        if nki["decision"]["disposition"] != "approved technical exclusion" or denominator != 7135:
            raise ValueError("Historical NKI technical exclusion differs")
        self.references.add(relative(path))
        self.targets.append({"repo": "nki-library", "category": "approved-technical-exclusion",
                             "production_definitions": denominator, "original_decision": nki["decision"], "source": origin(path)})
        registries = {
            "coreMQTT": ("repository-census/coreMQTT/target-reconciliation.jsonl.gz", "repository-census/coreMQTT/proof-compiler-stages.jsonl.gz"),
            "s2n-tls": ("repository-census/s2n-tls/target-reconciliation.jsonl.gz", "repository-census/s2n-tls/proof-compiler-stages.jsonl.gz"),
            "sel4": ("repository-census/sel4/targets.jsonl.gz", "repository-census/sel4/profiles.jsonl",
                     "repository-census/sel4/library-profiles.jsonl"),
        }
        for path in sorted((RESULTS / "target-outcomes/firedancer").glob("*/result.json")):
            self.references.add(relative(path))
            row = read(path)
            self.targets.append({"repo": "firedancer", "category": "target-outcome",
                                 "status": row["status"], "identity": row["case"],
                                 "primary_id": row.get("input_id"), "ordinary_id": row.get("ordinary_input_id"),
                                 "source": origin(path)})
        registries["cvc5"] = ("mandatory/cvc5/evidence/unrestricted/configured-native-target-reconciliation.jsonl",)
        for repo, lists in registries.items():
            for entry in lists:
                path = STUDY / entry if entry.startswith("mandatory/") else RESULTS / entry
                self.references.add(relative(path))
                for number, row in rows(path):
                    self.targets.append({"repo": repo, "category": path.name.split(".")[0], "record": row, "source": origin(path, number)})

        status_paths = {
            "firedancer": ("firedancer/census-status.json", "results/repository-census/firedancer/additional-production-coverage.json"),
            "stellar-core": ("stellar-core/census-status.json", "results/repository-census/stellar-core/paired-source-coverage-summary.json"),
            "z3": ("z3/census-status.json",),
            "cvc5": ("mandatory/cvc5/evidence/unrestricted/case-audit.json", "mandatory/cvc5/evidence/unrestricted/full-cvc5-original-progress.json"),
            "coreMQTT": ("results/repository-census/coreMQTT/census-status.json",),
            "s2n-tls": ("results/repository-census/s2n-tls/census-status.json", "results/repository-census/s2n-tls/native-production-source-gap-summary.json"),
            "sel4": ("results/repository-census/sel4/census-status.json",),
        }
        for repo, names in status_paths.items():
            for name in names:
                path = STUDY / name
                if path.is_file():
                    self.references.add(name)
                    self.source_status.setdefault(repo, []).append(name)

    def summarize(self, directory):
        by_repo = defaultdict(Counter)
        diagnostic = defaultdict(Counter)
        for item in self.inputs.values():
            counts = by_repo[item["repo"]]
            counts["registered"] += 1
            old = [row for row in item["historical_results"] if row["status"] == "paired"]
            if not old:
                if item.get("historical_proof_context", {}).get("status") == "paired_exact_equivalent":
                    counts["historic_equivalent_proof_contexts"] += 1
                elif item.get("historical_exact_alias"):
                    counts["historic_equivalent_native_contexts"] += 1
                else:
                    counts["without_historic_pair"] += 1
                continue
            values = {(r["root_count"], r["query_count"]) for r in old}
            if len(values) != 1:
                counts["historic_roster_count_disagreement"] += 1
            else:
                counts["historic_root_occurrences"] += old[0]["root_count"]
                counts["historic_query_occurrences"] += old[0]["query_count"]
            counts["historic_paired"] += 1
            counts["with_historic_root_and_query_roster_digest"] += bool(
                any(r.get("ordered_roots_sha256") and r.get("typed_locations_sha256") for r in old)
                or item.get("historical_proof_context", {}).get("observed_tool_and_input_identity"))
            for outcome, count in old[-1]["producer_statuses"].items():
                diagnostic[item["repo"]][outcome] += count
        targets = defaultdict(Counter)
        for row in self.targets:
            targets[row["repo"]][row["category"]] += 1
        directory.mkdir(exist_ok=True)
        manifest = directory / "inputs.jsonl.gz"
        target_manifest = directory / "target-obligations.jsonl.gz"
        write(manifest, (self.inputs[uid] for uid in sorted(self.inputs)), compressed=True)
        write(target_manifest, self.targets, compressed=True)
        summary = {
            "schema": 1, "created_utc": datetime.now(timezone.utc).isoformat(),
            "scope": "inherited registered LLVM identities and explicit target obligations, before Option 1 measurement",
            "historical_producer_scope": "Prior copy experiment only. No new producer admission or fact count is inferred.",
            "registered_manifest": {"path": manifest.name, "sha256": sha(manifest)},
            "target_manifest": {"path": target_manifest.name, "sha256": sha(target_manifest)},
            "repositories": {repo: {"revision": PINS[repo], "input_counts": by_repo[repo], "historical_producer": diagnostic[repo],
                                    "explicit_target_obligations": targets[repo], "historical_source_census": self.source_status.get(repo, [])} for repo in REPOS},
            "metadata_files": {path: sha(STUDY / path) for path in sorted(self.references)},
        }
        write(directory / "summary.json", summary)
        return summary


def publish_lineage(parent, revision, census):
    old_manifest = parent / "inputs.jsonl.gz"
    old = {row["id"]: row for _, row in rows(old_manifest)}
    new = census.inputs
    identity = ("id", "repo", "revision", "configuration", "target", "kind", "sha256")
    changed = sorted(uid for uid, previous in old.items() if uid not in new or
                     any(previous[field] != new[uid][field] for field in identity))
    if changed:
        raise ValueError(f"Revision changed earlier immutable input identities: {changed[:8]}")
    old_targets = parent / "target-obligations.jsonl.gz"
    expected = Counter(encode(row) for _, row in rows(old_targets))
    found = Counter(encode(row) for row in census.targets)
    if expected - found:
        raise ValueError("New revision did not preserve all earlier target obligation rows")
    added = [new[uid] for uid in sorted(new.keys() - old.keys())]
    more_targets = found - expected
    target_records = [json.loads(row) for row, occurrences in sorted(more_targets.items())
                      for _ in range(occurrences)]
    old_source = read(parent / "summary.json")["metadata_files"]
    new_source = read(revision / "summary.json")["metadata_files"]
    source_tags = ("lexical", "census-status", "production-", "source-coverage", "source-gap")
    source_changes = [name for name, sha256 in old_source.items()
                      if any(tag in name for tag in source_tags) and new_source.get(name) != sha256]
    additions_file = revision / "exact-additions.jsonl.gz"
    targets_file = revision / "target-obligation-additions.jsonl.gz"
    write(additions_file, added, compressed=True)
    write(targets_file, target_records, compressed=True)
    old_hashes = {row["sha256"] for row in old.values()}
    new_hashes = {row["sha256"] for row in added}
    write(revision / "lineage.json", {
        "parent_relative": parent.name,
        "parent_inputs_sha256": sha(old_manifest),
        "current_inputs_sha256": sha(revision / "inputs.jsonl.gz"),
        "parent_registered": len(old), "current_registered": len(new),
        "exact_additions": len(added), "distinct_hashes_in_additions": len(new_hashes),
        "novel_hashes": len(new_hashes - old_hashes),
        "changed_parent_input_identities": len(changed), "changed_source_identity_ledgers": source_changes,
        "target_obligation_additions": len(target_records),
        "by_configuration": Counter(row["configuration"] for row in added),
        "exact_additions_sha256": sha(additions_file), "target_obligation_additions_sha256": sha(targets_file),
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", type=Path)
    parser.add_argument("--parent", type=Path, help="Earlier immutable revision to reconcile and extend")
    args = parser.parse_args()
    if not args.revision.resolve().is_relative_to(OPTION):
        parser.error("write census revisions only in the Option 1 directory")
    if args.revision.exists():
        parser.error("use a fresh directory for each census revision")
    census = Census()
    census.native_main()
    census.historical_aliases()
    census.protocol()
    census.cvc5()
    census.sel4()
    census.published_targets()
    summary = census.summarize(args.revision)
    if args.parent:
        publish_lineage(args.parent, args.revision, census)
    print(json.dumps(summary["repositories"], sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
