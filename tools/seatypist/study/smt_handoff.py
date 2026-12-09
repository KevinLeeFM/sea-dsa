"""Reuse a checksum-verified exact full-cvc5 producer handoff."""

from collections import Counter
import gzip
import json
from shutil import copyfile

from sweep_census import OPTION, read, sha, write


CASE = "cvc5:unrestricted:cvc5-owned"
INPUT = "3efc3d1170a7c6740e222dfd47f336e5ec99344581455f4db89db86a8fb607fd"
ROOT = OPTION / "preempted-smt-trials/cvc5-owned"
FILES = ("root-outcomes.jsonl.gz", "previous-producer-reuse.json", "facts.json")


def replay_full_cvc5(item, module, anchors, roots, layout, triple, work, stage, deadline):
    handoff = read(ROOT / "handoff.json")
    if (item["id"] != CASE or item["sha256"] != INPUT or sha(module) != INPUT
            or handoff["input_sha256"] != INPUT or handoff["old_adapter_sha256"] != anchors["adapter"]
            or any(sha(ROOT / name) != handoff["producer_artifacts"][name] for name in FILES)):
        raise ValueError("Cvc5 producer handoff evidence identity differs")
    validated = read(ROOT / FILES[1])
    facts = read(ROOT / FILES[2])
    if (validated["producer_sha256"] != anchors["producer"] or validated["core_sha256"] != anchors["core"]
            or facts["input_sha256"] != INPUT or facts["data_layout"] != layout or facts["exclusions"]):
        raise ValueError("Cvc5 producer, target or empty sidecar differs from the handoff")
    with gzip.open(ROOT / FILES[0], "rt") as ledger:
        rows = [json.loads(line) for line in ledger]
    if [row["root"] for row in rows] != roots or any(
            row["input_sha256"] != INPUT or row["ordered_root_index"] != index
            or row["admission"]["status"] not in ("unsupported", "certified-no-admission")
            or row["coverage"]["status"] != "uncovered" or row["exclusions"]
            for index, row in enumerate(rows)):
        raise ValueError("Cvc5 original producer ledger does not cover this exact ordered roster")
    for name in FILES[:2]:
        copyfile(ROOT / name, stage / name)
    write(stage / "producer-handoff.json", handoff)
    return Counter(row["admission"]["status"] for row in rows), Counter(
        row["coverage"]["status"] for row in rows), []
