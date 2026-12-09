"""Rebuild the ordinary noarch64 C compiler outputs under the native Make flags."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from sweep_census import OPTION, STUDY, read, sha, write
from sweep_inputs import checked_manifest
import sweep_run
from sweep_run import case_allocation, conduct
from translation_replay import checked_roots

sys.path.insert(0, str(STUDY/"tools"))
from primary_units import rebuild


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--manifest",type=Path,required=True)
    cli.add_argument("--slot",type=int,choices=range(1,9),required=True)
    cli.add_argument("--ready",type=Path,required=True)
    cli.add_argument("--previous-attempts",type=Path)
    cli.add_argument("--adapter",type=Path,required=True)
    args=cli.parse_args()
    items=checked_manifest(args.manifest)
    ready={r["id"] for r in read(args.ready)}
    previous=args.previous_attempts
    dest=OPTION/"fd-direct-continued-pairs"; dest.mkdir(exist_ok=True)
    attempts=OPTION/"fd-direct-continued-replays"; attempts.mkdir(exist_ok=True)
    src=STUDY/"firedancer/source"
    revision=subprocess.check_output(["git","rev-parse","HEAD"],cwd=src,text=True).strip()
    subprocess.run(["git","diff","--quiet","HEAD","--"],cwd=src,check=True)
    sweep_run.PAIRED=OPTION/"sea-dsa/tools/seatypist/paired-shared.py"
    sweep_run.ADAPTER=args.adapter.resolve(strict=True)
    rows=(r for r in items.values() if r["configuration"]=="linux_clang_noarch64-ordinary-compiler-output"
          and r["repo"]=="firedancer" and r["id"] not in ready)
    for row in sorted(rows,key=lambda x:(x["target"].endswith(".buildinfo.o"),x["target"])):
        uid=row["id"]
        if row["revision"]!=revision:raise ValueError("source revision differs")
        key=hashlib.sha256(uid.encode()).hexdigest()+".json"
        receipts=[attempts/key]+([previous/key] if previous else [])
        if any(path.is_file() and read(path).get("paired_status")=="paired" for path in receipts):continue
        record={"id":uid,"expected_sha256":row["sha256"]}
        with case_allocation(dest,uid,args.slot,512*1024**2) as lease:
            try:
                with tempfile.TemporaryDirectory(dir=STUDY/"tmp",prefix="fd-direct-") as d:
                    module=rebuild(row,Path(d))
                    got=sha(module)
                    case=row if got==row["sha256"] else dict(row,id=uid.split("@")[0]+"@"+got,
                                                            sha256=got,historical_results=[])
                    record.update(regenerated_sha256=got,matched_frozen=case is row,measured_id=case["id"])
                    outcome=conduct(case,module,OPTION/"shared-observer/seadsa-query-matrix",300,512,True,
                                    dest,lease,root_replay=checked_roots)
                    record.update(paired_status=outcome["status"],reason=outcome.get("reason"))
            except (OSError,ValueError,subprocess.SubprocessError) as e:
                record.update(paired_status="rebuild_failure",reason=str(e)[-1500:])
        write(attempts/key,record)
        print(uid,record["paired_status"],record.get("matched_frozen"),flush=True)


if __name__=="__main__":main()
