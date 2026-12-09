"""Verify production lexical bindings only for measured input SHA and evaluator root identity."""

from collections import defaultdict
from functools import lru_cache
import gzip
import json
import runpy
import sys

from sweep_census import RESULTS, STUDY, read, rows, sha

REPOSITORY = RESULTS / "repository-census"


@lru_cache(maxsize=1)
def firedancer_index():
    path = RESULTS / "firedancer-source-index.json.gz"
    with gzip.open(path, "rt") as stream:
        inventory = json.load(stream)
    definitions = defaultdict(list)
    tracked = {}
    for identity, filename, symbol, start, body in inventory["definitions"]:
        tracked[filename] = {"origin": "upstream"}
        if body and symbol:
            definitions[filename, symbol].append((start, body, identity))
    if len(inventory["definitions"]) != 10801:
        raise ValueError("Frozen Firedancer production denominator changed")
    repo = STUDY / "firedancer"
    sys.path.append(str(repo))
    mapper = runpy.run_path(str(repo / "source-map.py"))["map_module"]
    return inventory["revision"], sha(path), definitions, tracked, mapper


def map_firedancer(item, input_path, expected_root_names):
    revision, inventory_sha, definitions, tracked, mapper = firedancer_index()
    if revision != item["revision"]:
        raise ValueError("Firedancer source matcher is bound to a different pin")
    observed = set()
    exact = []
    for row in mapper({"path": str(input_path)}, tracked):
        name = row["symbol"]
        if name in observed:
            raise ValueError("Duplicate root name in emitted Firedancer source map")
        observed.add(name)
        line = row.get("source_line", 0)
        candidates = [identity for start, body, identity in definitions.get(
            (row.get("source_path"), row.get("source_name")), ())
            if start <= line <= body]
        if len(candidates) == 1:
            exact.append({"root": name, "source_id": candidates[0],
                          "path": row["source_path"], "debug_line": line})
    if observed != set(expected_root_names):
        raise ValueError("Firedancer debug source inventory does not match measured LLVM roots")
    return {"id": item["id"], "input_sha256": item["sha256"], "production_inventory_sha256": inventory_sha,
            "relations": exact, "unmapped_roots": len(observed) - len(exact)}



@lru_cache(maxsize=1)
def protocol_mapper():
    root = STUDY / "mandatory/protocol"
    path = root / "source-bindings.py"
    sys.path.insert(0, str(root))
    try:
        return path, runpy.run_path(str(path))["map_roots"]
    finally:
        sys.path.pop(0)


def map_protocol(item, input_path, expected_root_names):
    repo = item["repo"]
    if repo not in ("coreMQTT", "s2n-tls"):
        raise ValueError("No pinned protocol source inventory")
    mapper_path, mapper = protocol_mapper()
    records, receipt = mapper(repo, input_path)
    identity_fields = {"lexical_inventory_sha256": "lexical-definitions.jsonl.gz",
                       "tracked_tree_sha256": "tracked-tree.jsonl.gz"}
    for field, file in identity_fields.items():
        if receipt[field] != sha(REPOSITORY / repo / file):
            raise ValueError(f"Protocol debug mapper and frozen {file} disagree")
    if receipt["input_sha256"] != item["sha256"]:
        raise ValueError("Protocol debug identity differs from the exact paired input")
    observed = [row["symbol"] for row in records]
    if len(observed) != len(expected_root_names) or set(observed) != set(expected_root_names):
        raise ValueError("Protocol debug source inventory disagrees with measured LLVM roots")
    lexical_rows = [{"root": row["symbol"], "source_id": row["lexical_id"],
                     "debug_line": row["source_line"]} for row in records
                    if row.get("source_origin") == "upstream"
                    and row["lexical_id"].startswith(f"{repo}:{item['revision']}:")]
    if len({row["source_id"] for row in lexical_rows}) != receipt["mapped_upstream_lexical_ids"]:
        raise ValueError("Protocol lexical source IDs disagree with the expected source pin")
    return {"id": item["id"], "input_sha256": item["sha256"], "source_mapper_sha256": sha(mapper_path),
            "relations": lexical_rows, "unmapped_roots": len(observed) - len(lexical_rows),
            "inventory_receipt": receipt}

def original_links(measured):
    sources = {
        "coreMQTT": REPOSITORY / "coreMQTT/proof-production-root-source-joins.jsonl.gz",
        "s2n-tls": REPOSITORY / "s2n-tls/native-production-root-source-evidence.jsonl.gz",
    }
    for repo, path in sources.items():
        if not path.is_file():
            continue
        for _, row in rows(path):
            if repo == "s2n-tls":
                for uid, checksum, root in row["paired_input_sha_and_root"]:
                    yield repo, uid, checksum, root, row["lexical_id"], path
            else:
                for root, lexical in row["exact_source_path_and_symbol_matches"]:
                    yield repo, row["input_id"], row["input_sha256"], root, lexical, path
    groups = [
        ("stellar-core", "paired-source-mappings", "*.json.gz", "source_to_llvm", "llvm_function", "source_definition_id"),
        ("cvc5", "paired-source-maps", "*.json", "mappings", "symbol", "definition_id"),
    ]
    for repo, subdir, pattern, key, root_field, lexical_field in groups:
        for path in sorted((REPOSITORY / repo / subdir).glob(pattern)):
            if path.suffix == ".gz" and path.name.split(".", 1)[0] not in measured[repo]:
                continue
            if path.suffix == ".gz":
                with gzip.open(path, "rt") as stream:
                    info = json.load(stream)
            else:
                info = read(path)
            for relation in info[key]:
                yield repo, info["case_id"], info["input_sha256"], relation[root_field], relation[lexical_field], path


def native_protocol_links(card):
    replay = next((r for r in card["replay"] if r["method"] == "protocol-native" and r.get("recipe")), None)
    if not replay:
        return
    directory = (STUDY / replay["recipe"]).parent
    receipt = directory / "source-mapping-receipt.json"
    payload = directory / "source-mappings.jsonl.gz"
    if not receipt.is_file() or not payload.is_file():
        return
    binding = read(receipt)
    if binding["input_sha256"] != card["sha256"] or binding["source_mappings_sha256"] != sha(payload):
        raise ValueError(f"Original protocol mapping digest differs: {receipt}")
    mapped = set()
    for _, row in rows(payload):
        if row.get("lexical_id") and row["source_origin"] == "upstream":
            mapped.add(row["lexical_id"])
            yield row["symbol"], row["lexical_id"], payload
    if len(mapped) != binding["mapped_upstream_lexical_ids"]:
        raise ValueError(f"Protocol source mapping production numerator differs: {receipt}")


def sel4_observer_links(cards):
    path = REPOSITORY / "sel4/production-definitions.jsonl.gz"
    profiles = {}
    for card in cards:
        config = card["configuration"]
        if config == "cases":
            label = card["target"]
        elif config == "consumer-library-cases":
            label = card["target"] + ":libsel4-consumer"
        else:
            continue
        replay = next((r for r in card["replay"] if r["method"] == "sel4-source-replay" and r.get("metadata")), None)
        if not replay:
            continue
        metadata = read(STUDY / replay["metadata"])
        observed = metadata.get("source_definition_observation")
        if observed and observed["observed_sha256"] == observed["ordinary_sha256"] == metadata["input_sha256"] == card["sha256"]:
            profiles[label] = card
    for _, record in rows(path):
        for label, symbols in record.get("llvm_functions_by_profile", {}).items():
            if label in profiles:
                for root in symbols:
                    yield profiles[label], root, record["id"], path
