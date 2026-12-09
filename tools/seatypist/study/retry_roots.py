"""Replay selected incomplete roots and reuse verified outcomes from the same option 1 sweep."""
from collections import Counter
import gzip
import hashlib
from pathlib import Path

from sweep_census import encode, read, rows, sha, write
from sweep_run import process_roots


def retry_provider(directory):
    def replay(item, module, anchors, roots, layout, triple, work, stage, deadline):
        old = directory / hashlib.sha256(item["id"].encode()).hexdigest()
        summary = read(old / "result.json")
        ledger = old / "root-outcomes.jsonl.gz"
        if (summary["case_id"] != item["id"] or summary["input_sha256"] != item["sha256"]
                or summary["data_layout"] != layout or summary["target_triple"] != triple
                or summary["root_outcomes_sha256"] != sha(ledger)
                or any(summary["tool_sha256"][k] != anchors[k] for k in ("producer", "core", "llvm_dis", "adapter"))):
            raise ValueError("option 1 input, checked adapter, or prior result identity differs")
        original = [r for _,r in rows(ledger)]
        if ([r["root"] for r in original] != roots or any(
                r["input_sha256"] != item["sha256"] or r["ordered_root_index"] != i for i,r in enumerate(original))):
            raise ValueError("previous new-sweep root identities differ")
        pending = [r["root"] for r in original if r["admission"]["status"] in ("timeout","driver_error","adapter_error")]
        retry = work / "retry-rows"
        retry.mkdir()
        process_roots(item,module,anchors,pending,layout,triple,work,retry,deadline)
        fresh = {r["root"]:r for _,r in rows(retry/"root-outcomes.jsonl.gz")}
        if list(fresh) != pending:
            raise ValueError("retry did not account for every incomplete root")
        ac, cv = Counter(), Counter()
        facts, envelopes = [], []
        with (stage/"root-outcomes.jsonl.gz").open("wb") as raw, gzip.GzipFile(
                mode="wb", fileobj=raw, filename="", mtime=0) as out:
            for i,o in enumerate(original):
                r=fresh.get(o["root"],o)
                r["ordered_root_index"]=i
                ac[r["admission"]["status"]]+=1
                cv[r["coverage"]["status"]]+=1
                if r["exclusions"]:
                    envelopes.append(r.copy())
                    facts.extend(r["exclusions"])
                out.write((encode(r)+"\n").encode())
        write(stage/"root-retry.json",dict(previous_result_sha256=sha(old/"result.json"),
                    previous_ledger_sha256=sha(ledger),retained_new_sweep_roots=len(roots)-len(fresh),
                    observed_again=pending,deadline_seconds=deadline))
        return ac,cv,facts,envelopes
    return replay
