"""Publish the current option 1 coverage and attribution from a verified audit."""
import argparse
from collections import Counter
import gzip
import json
from pathlib import Path
import os
import tempfile
from sweep_census import OPTION, read, sha


def publish(audit, destination):
    info=read(audit/"summary.json")
    ledger=audit/"input-coverage.jsonl.gz"
    if sha(ledger)!=info["input_coverage_sha256"]:
        raise ValueError("audit ledger checksum differs")
    with gzip.open(ledger,"rt") as stream:
        records=list(map(json.loads,stream))
    measured={}
    for row in records:
        live=[a for a in row["attempts"] if a["status"].startswith("paired")]
        if live:
            measured[row["id"]]=max(live,key=lambda a:(a["status"]=="paired",a["exact_evaluator_names"]))
    admissions=Counter()
    coverage=Counter()
    transitions=Counter()
    for row in measured.values():
        admissions.update(row["admissions"])
        coverage.update(row["bridge_coverage"])
        transitions.update(row["changes"]["seadsa"])
    gains=transitions["source_validated_seatypist_gains"]
    basic_missed = 0
    for row in measured.values():
        case = row["changes"]["seadsa"]
        if case["source_validated_seatypist_gains"]:
            basic_missed += case["source_validated_seatypist_gains_beyond_basic"]
    facts=sum(r["checked_facts"] for r in measured.values())
    count=sum(r["queries"] for r in measured.values())
    unique=len({r["sha256"] for r in records if r["id"] in measured})
    lines=["# Option 1 benchmark sweep", "",
           f"Audited {info['created_utc']}. This is an interim result.", "",
           f"Fresh alias comparisons cover **{len(measured):,} of {len(records):,} registered input contexts** "
           f"({unique:,} distinct LLVM inputs), encompassing {count:,} query occurrences. "
           f"SeaTypist contributed {facts:,} checked exclusions in these production pairs.", "",
           f"Across {sum(admissions.values()):,} root occurrences, SeaTypist admitted {admissions['admitted']:,}. "
           f"The bridge verified the correspondence between the checked program and the measured LLVM accesses "
           f"for {coverage['covered']:,} root occurrences. A function can appear in several build contexts.", "",
           "| Precision result | Queries |","|---|---:|",
           f"| Source-validated standalone SeaDSA improvements caused by SeaTypist | {gains:,} |",
           f"| Of those improvements, answers standalone BasicAA could not recover | {basic_missed:,} |",
           f"| Raw standalone changes with an empty sidecar, either direction | {transitions['raw_empty_sidecar_discordance']:,} |","",
           "A raw change between runs can occur with zero guidance. In the Z3 LP test, standalone SeaDSA changed "
           "91 MayAlias answers to NoAlias with an empty sidecar and 4,558 in the reverse direction. BasicAA answered "
           "MayAlias for 89 of the 91. All 91 receive zero SeaTypist credit. [LP control](lp-raw-transition-audit.json)","",
           "| Repository | Paired input contexts | Registered input contexts | Alias queries | Exact source definitions represented / inventoried |",
           "|---|---:|---:|---:|---:|"]
    for repo,v in info["repositories"].items():
        registered=sum(v["dispositions"].values())
        paired=sum(n for k,n in v["dispositions"].items() if k.startswith("paired"))
        definitions=v.get("exact_joined_production_definitions_lower_bound",0)
        denom=v["inventoried_production_denominator"]
        lines.append(f"| {repo} | {paired:,} | {registered:,} | {v['observed'].get('queries',0):,} | {definitions:,} / {denom:,} |")
    missing=len(records)-len(measured)
    errors=sum(r["producer_errors"] for r in measured.values())
    unverified=sum(not r["exact_evaluator_names"] for r in measured.values())
    lines+=["",f"{missing:,} registered inputs still lack a full alias comparison. Among paired inputs, "
            f"{errors:,} producer outcomes remain unresolved and {unverified:,} input contexts await independent "
            "function-name reconciliation. Source coverage counts exact joins from upstream definitions to measured "
            "LLVM functions. NKI retains all 7,135 production definitions in the approved zero-LLVM-coverage denominator.",
            "", "All seven planned calibrations are separate from the production table. They produced 70,513 "
            "queries and zero ordinary-value-flow changes. "
            "[Calibration results](sea-dsa/tools/seatypist/fixtures/plan-calibration-results.json)",
            "", "The current checked whole-cell rule can exclude an ordinary store as a supplier while LLVM can "
            "still interpret its bytes as a pointer. This preserves the unknown pointer target in both arms. "
            "[Implementation and scope](sea-dsa/docs/seatypist-study.md)","",
            f"[Per-input audit]({audit.name}/input-coverage.jsonl.gz) · [Per-repository summary]({audit.name}/summary.json) · "
            "[Frozen inventory and additions](census-20261208-r3/lineage.json)",""]
    with tempfile.NamedTemporaryFile("w",dir=destination.parent,delete=False) as f:
        f.write("\n".join(lines));name=f.name
    os.replace(name,destination)


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("audit",type=Path)
    args=cli.parse_args()
    publish(args.audit.resolve(),OPTION/"STATUS.md")
