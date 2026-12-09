#!/usr/bin/env python3
"""Protect completed arms from one running, exact Stellar app invocation."""
import argparse
from pathlib import Path
import sys
import time
import os

from recover_stellar import OPTION, STUDY, read, sha, write

APP_SHA = "05f6530e7d166b8ead0639220d28c9c69ca27a266f2dde28d308bcadbb086ec3"
OBSERVER_SHA = "57401a1a4eae781c64869ddc630e7344c0479379db4836159751a1806271387f"
DRIVER_SHA = "f300b0983f9f93ffa843d92e0d39d8d362397675fd9e93f4b5ad3110d178b65e"
FACTS_SHA = "815f70ffdf5f2f3f6400cf49c88cb354fb47ea6595b81b747e3918de90f1adc8"
ARMS = ("basic-stock", *(f"{pipeline}-{mode}"
        for pipeline in ("seadsa", "combined", "default-seadsa")
        for mode in ("stock", "llvm-only", "guided")))


def owner_holds_slot(slot, owner):
    try:
        lease = read(OPTION / "leases" / f"slot-{slot}.lock")
    except (ValueError, OSError):
        return False
    return lease.get("owner_pid") == owner and lease.get("id") == "stellar-core:linux-tests-native-ir:src/stellar-core"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--slot", type=int, default=4)
    parser.add_argument("--owner", type=int, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--escrow", type=Path, required=True)
    parser.add_argument("--publication", type=Path, required=True)
    args = parser.parse_args()
    scratch = args.scratch.resolve(strict=True)
    escrow = args.escrow.resolve()
    shared = OPTION / "shared-observer/seadsa-query-matrix"
    if (not scratch.is_relative_to((STUDY / "tmp").resolve()) or
        not escrow.is_relative_to((STUDY / "tmp").resolve()) or escrow.exists() or
        not args.publication.resolve().is_relative_to(OPTION.resolve()) or
        not owner_holds_slot(args.slot, args.owner)):
        parser.error("select one live exact Stellar app and a fresh same-volume study scratch directory")
    if sha(scratch / "input.bc") != APP_SHA or sha(scratch / "paired.py") != DRIVER_SHA or sha(shared) != OBSERVER_SHA:
        raise ValueError("unexpected live application module, paired driver or observer")
    pending_facts = list(args.publication.glob(".publish-*/compact/facts.json"))
    if len(pending_facts) != 1 or sha(pending_facts[0]) != FACTS_SHA:
        raise ValueError("unexpected live canonical empty app fact envelope")

    escrow.mkdir()
    if escrow.stat().st_dev != scratch.stat().st_dev:
        escrow.rmdir()
        raise ValueError("checkpoint storage must share the application scratch volume")
    cert = {"input_sha256": APP_SHA, "observer_sha256": OBSERVER_SHA, "driver_sha256": DRIVER_SHA,
            "facts_sha256": FACTS_SHA, "owner_pid": args.owner, "completed": {}}
    record = escrow / "arms.json"
    write(record, cert)
    seen = set()
    while owner_holds_slot(args.slot, args.owner):
        pairdirs = {p.parent for p in scratch.glob("*/basic-stock.gz")}
        if len(pairdirs) > 1:
            raise ValueError("more than one paired matrix controller in the selected scratch")
        if pairdirs:
            directory = pairdirs.pop()
            for name in ARMS:
                path = directory / (name + ".gz")
                saved = escrow / path.name
                if path.is_file() and name not in seen:
                    os.link(path, saved)
                    seen.add(name)
        for i, name in enumerate(ARMS[:-1]):
            if name not in seen or ARMS[i + 1] not in seen or name in cert["completed"]:
                continue
            data = escrow / (name + ".gz")
            # The pinned driver opens its successor only after proc.wait()==0.
            cert["completed"][name] = {"sha256": sha(data), "bytes": data.stat().st_size,
                                       "successful_successor": ARMS[i + 1]}
            write(record, cert)
            print(name, data.stat().st_size, flush=True)
        allocated = sum(p.stat().st_blocks * 512 for p in escrow.glob("*.gz"))
        if allocated >= 1024**3:
            raise RuntimeError("app arm checkpoint ceiling reached; stop adding saved links")
        time.sleep(5)
    # The active final or interrupted arm remains unmeasured in this receipt.
    originals = tuple(args.publication.glob("*/comparison.json"))
    if len(originals) == 1:
        result = read(originals[0])
        if (result["observer_sha256"] == OBSERVER_SHA and result["input_sha256"] == APP_SHA
            and result["facts_sha256"] == FACTS_SHA and all(
                pipeline["queries"] == 273625592 and pipeline["definitions"] == 35200
                for pipeline in result["pipelines"].values())):
            cert["completed_original_comparison_sha256"] = sha(originals[0])
    write(record, cert)
    return 0


if __name__ == "__main__":
    sys.exit(main())
