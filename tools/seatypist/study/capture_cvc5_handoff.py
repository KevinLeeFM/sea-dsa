#!/usr/bin/env python3
"""Stop the old capped observer at the full-cvc5 producer checkpoint."""

import argparse
from collections import Counter
import gzip
import json
import os
from pathlib import Path
import signal
from shutil import copyfile
from time import sleep

from smt_handoff import CASE, INPUT, ROOT, FILES
from sweep_census import OPTION, read, sha, write


def command(pid):
    try:
        data = Path(f"/proc/{pid}/cmdline").read_bytes()
    except FileNotFoundError:
        return []
    return [os.fsdecode(x) for x in data.split(b"\0") if x]


def checkpoint(pid, argv):
    module = Path(argv[argv.index("--input") + 1])
    stage = Path(argv[argv.index("--facts") + 1]).resolve().parent
    scratch = Path(argv[argv.index("--scratch") + 1])
    adapter = sha(scratch / "checked_value_flow.py")
    if (sha(module) != INPUT or not stage.is_relative_to(OPTION) or os.getpgid(pid) != pid
            or adapter != sha(OPTION / "legacy-bitcode-adapter/checked_value_flow.py")):
        raise ValueError("Expected the original full cvc5 pair process and exact producer")
    with gzip.open(stage / FILES[0], "rt") as ledger:
        rows = [json.loads(line) for line in ledger]
    scopes = Counter(row["observation"] for row in rows)
    sidecar = read(stage / FILES[2])
    if (len(rows) != 22087 or scopes["fresh-pinned-producer"] != 3 or sidecar["input_sha256"] != INPUT
            or sidecar["exclusions"] or any(
                row["input_sha256"] != INPUT or row["ordered_root_index"] != index
                or row["coverage"]["status"] != "uncovered" or row["exclusions"]
                for index, row in enumerate(rows))):
        raise ValueError("The complete full-cvc5 producer checkpoint is absent")
    ROOT.mkdir(parents=True, exist_ok=False)
    artifacts = {}
    for name in FILES:
        copyfile(stage / name, ROOT / name)
        artifacts[name] = sha(stage / name)
        if sha(ROOT / name) != artifacts[name]:
            raise ValueError("Producer receipt changed during checkpoint")
    write(ROOT / "handoff.json", {
        "case_id": CASE, "input_sha256": INPUT, "old_pair_status": "incomplete-preempted-at-handoff",
        "old_alias_arms_credited": 0, "producer_attempt_scopes": scopes,
        "producer_artifacts": artifacts, "old_adapter_sha256": adapter,
        "old_observer_sha256": sha(Path(argv[argv.index("--observer") + 1])),
        "old_driver_sha256": sha(Path(argv[2])), "old_pair_command": argv})
    if command(pid) != argv or os.getpgid(pid) != pid:
        raise ValueError("Original cvc5 process group changed during checkpoint")
    os.killpg(pid, signal.SIGTERM)
    print(ROOT / "handoff.json", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("controller", type=int)
    parser.add_argument("old_waiting_z3_queue", type=int)
    args = parser.parse_args()
    if CASE not in command(args.controller):
        raise ValueError("Expected the existing LP plus full cvc5 controller")
    pending = " ".join(command(args.old_waiting_z3_queue))
    if pending:
        if "while test -r" not in pending or f"/proc/{args.controller}/cmdline" not in pending:
            raise ValueError("Existing waiting Z3 dispatcher changed")
        os.kill(args.old_waiting_z3_queue, signal.SIGTERM)
    lease = OPTION / "leases/slot-5.lock"
    while "option1/smt_sweep.py" in command(args.controller):
        token = lease.read_bytes()
        if token and json.loads(token)["id"] == CASE:
            pids = Path(f"/proc/{args.controller}/task/{args.controller}/children")
            for child in map(int, pids.read_text().split() if pids.exists() else []):
                argv = command(child)
                if len(argv) >= 3 and argv[2].endswith("/paired.py"):
                    checkpoint(child, argv)
                    return
        sleep(3)


if __name__ == "__main__":
    main()
