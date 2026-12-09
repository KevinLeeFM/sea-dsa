#!/usr/bin/env python3
"""Replay missing exact application arms and validate saved arms against the full query roster."""
import argparse
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys

APP_SHA = "05f6530e7d166b8ead0639220d28c9c69ca27a266f2dde28d308bcadbb086ec3"
OBSERVER_SHA = "57401a1a4eae781c64869ddc630e7344c0479379db4836159751a1806271387f"
DRIVER_SHA = "f300b0983f9f93ffa843d92e0d39d8d362397675fd9e93f4b5ad3110d178b65e"
FACTS_SHA = "815f70ffdf5f2f3f6400cf49c88cb354fb47ea6595b81b747e3918de90f1adc8"
FOOTER = {"definitions": 35200, "queries": 273625592}
ARMS = ("basic-stock", *(f"{pipeline}-{mode}"
        for pipeline in ("seadsa", "combined", "default-seadsa")
        for mode in ("stock", "llvm-only", "guided")))


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def complete(path):
    previous = b""
    last = b""
    with gzip.open(path, "rb") as stream:
        while chunk := stream.read(131072):
            parts = (previous + chunk).split(b"\n")
            previous = parts.pop()
            if parts:
                last = parts[-1]
    if previous or json.loads(last) != FOOTER:
        raise ValueError("saved query arm has no exact complete application denominator")


def main():
    parser = argparse.ArgumentParser()
    for name in ("observer", "input", "facts", "output", "scratch"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    study = args.scratch.resolve(strict=True).parents[2]
    baseline = Path(os.environ["STELLAR_EXACT_PAIR_DRIVER"]).resolve(strict=True)
    escrow = study / "tmp/stellar-app-arm-checkpoints"
    record = escrow / "arms.json"
    anchors = {"input_sha256": APP_SHA, "observer_sha256": OBSERVER_SHA,
               "driver_sha256": DRIVER_SHA, "facts_sha256": FACTS_SHA}
    if (sha(args.input) != APP_SHA or sha(args.observer) != OBSERVER_SHA
        or sha(baseline) != DRIVER_SHA or sha(args.facts) != FACTS_SHA):
        raise ValueError("not the exact Stellar app, calibrated observer, driver and empty fact envelope")
    checkpoints = json.loads(record.read_text())
    if any(checkpoints[name] != value for name, value in anchors.items()):
        raise ValueError("saved matrices have different intervention identities")
    completed = checkpoints["completed"]
    reusable = {}
    for name, receipt in completed.items():
        if name not in ARMS[:-1] or receipt["successful_successor"] != ARMS[ARMS.index(name) + 1]:
            raise ValueError("saved query arm has no evidence of ordinary observer success")
        path = escrow / (name + ".gz")
        if path.stat().st_size != receipt["bytes"] or sha(path) != receipt["sha256"]:
            raise ValueError("saved matrix is different from its confirmed completed arm")
        complete(path)
        reusable[name] = path

    specification = importlib.util.spec_from_file_location("pinned_stellar_pair_driver", baseline)
    driver = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(driver)
    invoke_original, measure_original = driver.invoke, driver.measure
    used = []

    def invoke(observer, module, facts, scratch, pipeline, arm, report_suppliers):
        name = pipeline + "-" + arm
        if name not in reusable:
            return invoke_original(observer, module, facts, scratch, pipeline, arm, report_suppliers)
        path = scratch / (name + ".gz")
        os.link(reusable[name], path)
        used.append(name)
        return path, scratch / (name + ".evidence")

    def measure(observer, module, facts, scratch):
        result = measure_original(observer, module, facts, scratch)
        result["reused_completed_arms"] = {name: completed[name] for name in used}
        result["original_arm_receipt_sha256"] = sha(record)
        return result

    driver.invoke, driver.measure = invoke, measure
    driver.main()
    return 0


if __name__ == "__main__":
    sys.exit(main())
