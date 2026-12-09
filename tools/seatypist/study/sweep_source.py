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
