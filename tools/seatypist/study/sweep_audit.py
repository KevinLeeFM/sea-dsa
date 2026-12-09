#!/usr/bin/env python3
"""Reconcile a whole Option 1 input census against immutable compact case results."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

from sweep_census import HASH, OPTION, REPOS, RESULTS, STUDY, read, rows, sha, write
from sweep_source import native_protocol_links, original_links, sel4_observer_links
from sweep_inputs import checked_manifest
from sweep_run import name_digest

PIPELINES = {"seadsa", "combined", "default-seadsa"}
ERRORS = {"adapter_error", "driver_error", "driver-error", "timeout", "invalid", "unselectable", "not_replayed"}


def supplier_changes(arms):
    columns = {}
    for label in sorted(PIPELINES):
        withheld = arms.get(label + "/llvm-only")
        guided = arms.get(label + "/guided")
        if not withheld or not guided:
            columns[label] = {"complete_supplier_receipts": False}
            continue

        def load_sites(report):
            found = {}
            for load in report["loads"]:
                key = tuple(load[field] for field in ("function", "block_index", "instruction_index"))
                if key in found:
                    raise ValueError("Duplicate ordinary supplier report site")
                found[key] = load
            return found

        one = load_sites(withheld)
        two = load_sites(guided)
        columns[label] = {
            "complete_supplier_receipts": True,
            "llvm_only_overlay_valid": withheld["valid"],
            "guided_overlay_valid": guided["valid"],
            "llvm_only_reported_loads": len(one),
            "guided_reported_loads": len(two),
            "loads_with_different_supplier_observations": sum(one.get(k) != two.get(k) for k in one.keys() | two.keys()),
        }
    return columns


def audit_case(path, item, roster_backfills):
    result = read(path)
    uid, expected = item["id"], item["sha256"]
    if (result["case_id"], result["input_sha256"]) != (uid, expected) or (
        path.parent.name != hashlib.sha256(uid.encode()).hexdigest()
    ):
        raise ValueError(f"Case identity differs: {path}")
    record = {"result": path.relative_to(STUDY).as_posix(), "result_sha256": sha(path), "status": result["status"]}
    if not result["status"].startswith("paired"):
        return {**record, "reason": result.get("reason")}
    ledger, sidecar, matrix = (path.with_name(name) for name in ("root-outcomes.jsonl.gz", "facts.json", "comparison.json"))
    for p, key in ((ledger, "root_outcomes_sha256"), (sidecar, "sidecar_sha256"), (matrix, "paired_result_sha256")):
        if sha(p) != result[key]:
            raise ValueError(f"Case evidence digest differs: {p}")
    names, facts = [], []
    certified_frontend_rejections = 0
    admissions, coverage, reasons = Counter(), Counter(), Counter()
    for index, root in rows(ledger):
        if root["input_sha256"] != expected or root["ordered_root_index"] != index - 1:
            raise ValueError(f"Root does not match the frozen module and ordered output: {ledger}:{index}")
        admission = root["admission"]
        scope = root["coverage"]["status"]
        admissions[admission["status"]] += 1
        coverage[scope] += 1
        if admission.get("reason"):
            reasons[admission["reason"].partition(" at function ")[0].splitlines()[0]] += 1
        names.append(root["root"])
        certified_frontend_rejections += "frontend_rejection" in root
        if root["exclusions"] and (scope != "covered" or admission["status"] != "admitted" or
                                   admission["precision"] != "certifiedExactUpperBound"):
            raise ValueError(f"Uncovered root supplies exclusions: {ledger}:{index}")
        if any(fact["function"] != root["root"] for fact in root["exclusions"]):
            raise ValueError(f"Wrong function on checked fact: {ledger}:{index}")
        facts.extend(root["exclusions"])
    if (len(set(names)) != len(names) or len(names) != result["root_count"]
        or admissions != result["admission"] or coverage != result["bridge_coverage"]):
        raise ValueError(f"Ordered producer results do not reconcile: {path}")
    if "frontend_controls_sha256" in result:
        recorded = path.with_name("frontend-controls.json")
        if sha(recorded) != result["frontend_controls_sha256"]:
            raise ValueError(f"Frontend control receipt differs: {path}")
        control = read(recorded)
        count_fields = {"certified_per_root_i1_rejections", "certified_per_root_i32_rejections",
                        "certified_per_root_constructor_rejections", "fresh_exact_translation_rejections"}
        present = count_fields.intersection(control)
        if present:
            from_reader = sum(control[field] for field in present)
            if from_reader != certified_frontend_rejections or control["full_producer_roots"] + from_reader != len(names):
                raise ValueError(f"Certified frontend/probe counts disagree with the full root ledger: {path}")
    payload = read(sidecar)
    submitted = ([fact for envelope in payload["root_envelopes"] for fact in envelope["exclusions"]]
                 if "root_envelopes" in payload else payload["exclusions"])
    if payload["input_sha256"] != expected or payload["data_layout"] != result["data_layout"] or submitted != facts or payload["exclusions"] != facts or len(facts) != result["checked_facts"]:
        raise ValueError(f"Submitted sidecar differs from checked root outcomes: {path}")
    comparison = read(matrix)
    if (comparison["input_sha256"] != expected or comparison["facts_sha256"] != result["sidecar_sha256"]
        or comparison["observer_sha256"] != result["tool_sha256"]["observer"] or set(comparison["pipelines"]) != PIPELINES):
        raise ValueError(f"Observer, input, sidecar, or pipelines differ: {path}")
    identities = {(arm["definitions"], arm["queries"], arm["inventory_sha256"])
                  for arm in comparison["pipelines"].values()}
    observed_names = {arm.get("sorted_definition_names_sha256") for arm in comparison["pipelines"].values()}
    name_hash = name_digest(sorted(names))
    if len(identities) != 1 or observed_names not in ({None}, {name_hash}):
        raise ValueError(f"Alias arms differ in the exact fixed query or producer-root population: {path}")
    definitions, queries, inventory_sha = identities.pop()
    roster_receipt = None
    if observed_names == {None}:
        for directory in roster_backfills:
            candidate = directory / f"{path.parent.name}.json"
            if not candidate.is_file():
                continue
            receipt = read(candidate)
            if receipt["original_result_sha256"] != record["result_sha256"]:
                continue
            expected_certificate = {"definitions": definitions, "queries": queries,
                                    "inventory_sha256": inventory_sha,
                                    "sorted_definition_names_sha256": name_hash}
            if (receipt["id"] != uid or receipt["input_sha256"] != expected or
                receipt["comparison_sha256"] != result["paired_result_sha256"] or
                receipt["observer_sha256"] != result["tool_sha256"]["observer"] or
                receipt["reconciled"] != expected_certificate):
                raise ValueError(f"Old matrix name receipt has different input or replay identity: {candidate}")
            observed_names = {name_hash}
            roster_receipt = {"path": candidate.relative_to(STUDY).as_posix(), "sha256": sha(candidate)}
            break
    if definitions != len(names):
        raise ValueError(f"Alias and producer definition counts differ: {path}")
    errors = sum(admissions[status] for status in ERRORS)
    if errors != result["incomplete_producer_roots"] or bool(errors) != (result["status"] == "paired_with_producer_gaps"):
        raise ValueError(f"Producer gaps disagreed with the pair status: {path}")
    changes = {}
    for label, arm in comparison["pipelines"].items():
        counts = arm["transition_counts_stock_llvm_guided_basic"]
        raw = sum(n for key, n in counts.items() if key[1] != key[2])
        changes[label] = {
            "all_observed_discordant_queries": sum(counts.values()),
            "raw_stock_vs_llvm_only": sum(n for key, n in counts.items() if key[0] != key[1]),
            "raw_guided_vs_withheld": raw,
            "raw_guided_may_to_definite": sum(n for key, n in counts.items() if key[1] == "m" and key[2] != "m"),
            "raw_guided_definite_to_may": sum(n for key, n in counts.items() if key[1] != "m" and key[2] == "m"),
            "raw_guided_may_to_definite_basic_may": sum(n for key, n in counts.items() if key[1] == key[3] == "m" and key[2] != "m"),
            "raw_empty_sidecar_discordance": raw if not facts else 0,
            "raw_nonempty_sidecar_discordance_awaiting_attribution": raw if facts else 0,
            "source_validated_seatypist_gains": 0,
        }
    if sum(n["all_observed_discordant_queries"] for n in changes.values()) != len(comparison["changed_queries"]):
        raise ValueError(f"Compact query transitions are incomplete: {path}")
    return {**record, "roots": definitions, "queries": queries, "admissions": admissions, "bridge_coverage": coverage,
            "checked_facts": len(facts), "producer_errors": errors, "diagnostics": reasons,
            "exact_evaluator_names": observed_names == {name_hash}, "roster_backfill": roster_receipt, "changes": changes,
            "supplier_relation_receipts": supplier_changes(comparison["supplier_evidence"]),
            "seatypist_attribution_evidence": "no_checked_facts" if not facts else "requires_consumed_site_stable_rerun_and_source_validation",
            "historical_disagreements": [x for x in result["historical_inventory_comparison"] if False in x.values()]}


def source_denominators():
    nearest = read(RESULTS / "first-batch-totals.json")["production"]
    return {"firedancer": nearest["firedancer"]["inventoried_production_definitions"],
            "stellar-core": nearest["stellar-core"]["inventoried_production_definitions"],
            "z3": nearest["z3"]["inventoried_production_definitions"],
            "nki-library": nearest["nki-library"]["inventoried_production_definitions"],
            "coreMQTT": read(RESULTS / "repository-census/coreMQTT/census-status.json")["lexical_definitions_by_origin"]["upstream"],
            "s2n-tls": read(RESULTS / "repository-census/s2n-tls/census-status.json")["lexical_definitions_by_origin"]["upstream"],
            "cvc5": read(STUDY / "mandatory/cvc5/evidence/unrestricted/case-audit.json")[
                "compiler_backed_production_definition_fraction"]["tracked_lexical_production_definition_candidates"],
            "sel4": sum(1 for _, row in rows(RESULTS / "repository-census/sel4/production-definitions.jsonl.gz")
                        if row["id"].startswith("sel4:tracked:"))}


def prepare_source_links(verified, manifest, source_backfills):
    measured = defaultdict(set)
    for uid, info in verified.items():
        measured[manifest[uid]["repo"]].add(hashlib.sha256(uid.encode()).hexdigest())
    for repo, uid, checksum, name, lexical_id, source in original_links(measured):
        scope = verified.get(uid)
        if scope and checksum == manifest[uid]["sha256"] and name in scope["root_names"]:
            yield {"repo": repo, "id": uid, "input_sha256": checksum, "root": name, "source_id": lexical_id,
                   "source_evidence": source.relative_to(STUDY).as_posix()}
    for card, root, lexical, path in sel4_observer_links(manifest[uid] for uid in verified if manifest[uid]["repo"] == "sel4"):
        if root in verified[card["id"]]["root_names"]:
            yield {"repo": "sel4", "id": card["id"], "input_sha256": card["sha256"], "root": root,
                   "source_id": lexical, "source_evidence": path.relative_to(STUDY).as_posix()}
    for uid, info in verified.items():
        card = manifest[uid]
        if card["repo"] in ("coreMQTT", "s2n-tls"):
            for root, lexical, path in native_protocol_links(card):
                if root in info["root_names"]:
                    yield {"repo": card["repo"], "id": uid, "input_sha256": card["sha256"], "root": root,
                           "source_id": lexical, "source_evidence": path.relative_to(STUDY).as_posix()}
        case = STUDY / info["result"]
        outcome = read(case)
        mapping = case.with_name("source-map.json")
        if not mapping.is_file():
            mapping = case.with_name("source-map.json.gz")
        if mapping.is_file():
            if outcome["source_map_sha256"] != sha(mapping):
                raise ValueError(f"Source mapping SHA differs: {mapping}")
            if mapping.suffix == ".gz":
                (_, payload), = rows(mapping)
            else:
                payload = read(mapping)
        else:
            for directory in source_backfills:
                alternate = directory / f"{case.parent.name}.json"
                if not alternate.is_file():
                    continue
                payload = read(alternate)
                if (payload["status"] == "mapped" and payload["original_result_sha256"] == info["result_sha256"]
                    and payload["original_comparison_sha256"] == outcome["paired_result_sha256"]):
                    mapping = alternate
                    break
            else:
                continue
        if (payload["id"], payload["input_sha256"]) != (uid, card["sha256"]):
            raise ValueError(f"Source mapping lacks exact replay identity: {mapping}")
        for relation in payload["relations"]:
            if relation["root"] not in info["root_names"]:
                raise ValueError(f"Source mapping names a root absent from paired coverage: {mapping}")
            yield {"repo": card["repo"], "id": uid, "input_sha256": card["sha256"], "root": relation["root"],
                   "source_id": relation["source_id"], "source_evidence": mapping.relative_to(STUDY).as_posix()}


def audit(revision, runs, output, roster_backfills, source_backfills):
    manifest = checked_manifest(revision)
    attempts = defaultdict(list)
    independently_rebuilt = []
    unresolved_registrations = []
    verified = {}
    for run in runs:
        for path in sorted(run.glob("*/result.json")):
            stored = read(path)
            uid = stored["case_id"]
            if uid not in manifest:
                source_id, delimiter, digest = uid.rpartition("@")
                entry = {"id": uid, "input_sha256": stored["input_sha256"],
                         "source": path.relative_to(STUDY).as_posix(), "result_sha256": sha(path)}
                original = manifest.get(source_id)
                if delimiter and original and HASH.fullmatch(digest) and digest == stored["input_sha256"] and digest != original["sha256"]:
                    rebuild = {**original, "id": uid, "sha256": digest}
                    entry.update({"repo": original["repo"], "source_input_id": source_id,
                                  "source_input_sha256": original["sha256"],
                                  "measurement": audit_case(path, rebuild, roster_backfills)})
                    independently_rebuilt.append(entry)
                else:
                    entry["status"] = "no_exact_input_registration_in_this_revision"
                    unresolved_registrations.append(entry)
                continue
            receipt = audit_case(path, manifest[uid], roster_backfills)
            attempts[uid].append(receipt)
            if receipt.get("exact_evaluator_names"):
                verified[uid] = {**receipt, "root_names": {row["root"] for _, row in rows(path.with_name("root-outcomes.jsonl.gz"))}}
    repo = {name: {"dispositions": Counter(), "observed": Counter(), "producer_reasons": Counter(),
                   "alias_observations": {pipeline: Counter() for pipeline in sorted(PIPELINES)}} for name in REPOS}
    ledger = []
    for uid, item in sorted(manifest.items()):
        records = attempts[uid]
        best = max(records, key=lambda r: (r["status"] == "paired", r.get("exact_evaluator_names", False),
                                          r["status"] == "paired_with_producer_gaps"), default=None)
        state = "registered_waiting" if best is None else best["status"]
        local = repo[item["repo"]]
        if best and state.startswith("paired"):
            if state == "paired" and not best["exact_evaluator_names"]:
                state = "paired_unverified_definition_names"
            for field in ("roots", "queries", "checked_facts", "producer_errors"):
                local["observed"][field] += best[field]
            for field in ("admissions", "bridge_coverage"):
                local["observed"].update({field + "/" + key: count for key, count in best[field].items()})
            local["producer_reasons"].update(best["diagnostics"])
            for mode, changes in best["changes"].items():
                local["alias_observations"][mode].update(changes)
        local["dispositions"][state] += 1
        ledger.append({"id": uid, "repo": item["repo"], "sha256": item["sha256"], "status": state, "attempts": records})
    output.mkdir()
    write(output / "input-coverage.jsonl.gz", ledger, compressed=True)
    write(output / "changed-input-measurements.jsonl.gz", independently_rebuilt, compressed=True)
    write(output / "unresolved-registrations.jsonl.gz", unresolved_registrations, compressed=True)
    source_links = list(prepare_source_links(verified, manifest, source_backfills))
    write(output / "source-coverage.jsonl.gz", source_links, compressed=True)
    matched = defaultdict(set)
    for relation in source_links:
        matched[relation["repo"]].add(relation["source_id"])
    for name, denominator in source_denominators().items():
        repo[name]["inventoried_production_denominator"] = denominator
        repo[name]["exact_joined_production_definitions_lower_bound"] = len(matched[name])
    summary = {"created_utc": datetime.now(timezone.utc).isoformat(), "repositories": repo,
               "registered_input_coverage_complete": all(r.get("status") == "paired" for r in ledger),
               "scope": "Exact alias matrix, checked root and separately reported supplier-relation coverage. The supplier reports are scoped to observed ordinary loads. Whole-module SeaDSA graph edges are not represented by this supplier ledger.",
               "attribution_rule": "Empty sidecars cannot supply a SeaTypist change. No raw delta is credited without an actually consumed checked site, a stable rerun, and source validation.",
               "target_obligations": str(revision / "target-obligations.jsonl.gz"),
               "input_coverage_sha256": sha(output / "input-coverage.jsonl.gz"),
               "source_coverage_sha256": sha(output / "source-coverage.jsonl.gz"),
               "independent_rebuilt_input_measurements": len(independently_rebuilt),
               "changed_input_measurement_sha256": sha(output / "changed-input-measurements.jsonl.gz"),
               "unresolved_result_registrations": len(unresolved_registrations),
               "unresolved_registration_sha256": sha(output / "unresolved-registrations.jsonl.gz")}
    write(output / "summary.json", summary)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("runs", type=Path, nargs="*")
    parser.add_argument("--runs-file", type=Path, help="One corpus result directory per line, relative to Option 1")
    parser.add_argument("--roster-backfill", type=Path, action="append", default=[])
    parser.add_argument("--source-backfill", type=Path, action="append", default=[])
    args = parser.parse_args()
    if args.output.exists() or not args.output.resolve().is_relative_to(OPTION):
        parser.error("select a fresh directory under Option 1")
    runs = [path.absolute() for path in args.runs]
    if args.runs_file:
        runs.extend(OPTION / line.strip() for line in args.runs_file.read_text().splitlines() if line.strip())
    if not runs or len({p.resolve() for p in runs}) != len(runs):
        parser.error("select unique corpus result directories")
    summary = audit(args.revision.absolute(), runs, args.output.absolute(),
                    [path.absolute() for path in args.roster_backfill],
                    [path.absolute() for path in args.source_backfill])
    print(json.dumps(summary, sort_keys=True, indent=2))
    return not summary["registered_input_coverage_complete"]


if __name__ == "__main__":
    raise SystemExit(main())
