"""Check retained constructor and i32 module-flag rejections on each prepared root."""
from collections import Counter
import gzip
import hashlib
from pathlib import Path

import frontend_replay
from frontend_replay import BoundedFlagReader
from root_reader import identity
from fast_unsupported import CTOR_REASON
from sweep_census import STUDY, encode, rows, sha, write
from sweep_run import FLOW_SCHEMA, process_roots


def valid(record, name, reason):
    if reason == CTOR_REASON:
        return (record is not None and record.get("status") == "confirmed-constructor-rejection"
                and record.get("function") == name and record.get("reason") == reason
                and "@llvm.global_ctors" in record.get("retained_ctor", "")
                and type(record.get("retained_function_count")) is int
                and record["retained_function_count"] >= 1)
    if not record or record.get("status") != "confirmed-flag-rejection":
        return False
    flag = record["retained_flag"]
    return (record["function"] == name and record["reason"] == reason
            and reason == "unsupported module flag: " + flag["name"]
            and all(type(flag[k]) is int and 0 <= flag[k] < 2**32 for k in ("behavior", "value"))
            and type(record["retained_function_count"]) is int and record["retained_function_count"] >= 1)


def checked_roots(item, module, anchors, roots, layout, triple, work, stage, deadline):
    if not roots:
        return process_roots(item, module, anchors, roots, layout, triple, work, stage, deadline)
    first = roots[0]
    full = {}
    witnesses = {}

    def observe(names, label):
        if names:
            dest = work / label
            dest.mkdir()
            process_roots(item, module, anchors, names, layout, triple, work, dest, deadline)
            full.update((r["root"], r) for _, r in rows(dest / "root-outcomes.jsonl.gz"))

    observe([first], "full-control")
    admission = full[first]["admission"]
    reason = admission.get("reason", "")
    evidence = {"control_root": first, "full_control": admission}
    if admission["status"] == "unsupported" and (reason == CTOR_REASON or reason.startswith("unsupported module flag: ")):
        reader = None
        try:
            binary, binary_sha = identity()
            evidence.update(reader_sha256=binary_sha, module_sha256=item["sha256"],
                            python_reader_sha256=sha(Path(frontend_replay.__file__)),
                            calibration_sha256=sha(STUDY / "results/runner-calibration/controls/root-server-parity.json"))
            reader = BoundedFlagReader(binary, module, work)
            if valid(reader.check(first, min(30, deadline)), first, reason):
                for name in roots[1:]:
                    result = reader.check(name, min(30, deadline))
                    if valid(result, name, reason):
                        detail = ({"retained_constructor_sha256": hashlib.sha256(result["retained_ctor"].encode()).hexdigest()}
                                  if reason == CTOR_REASON else {"retained_flag": result["retained_flag"]})
                        witnesses[name] = {**detail, "retained_function_count": result["retained_function_count"]}
        except (OSError, KeyError, ValueError, TypeError, RuntimeError, EOFError) as error:
            evidence["fallback_diagnostic"] = str(error)[:500]
        finally:
            if reader:
                reader.close()
    observe([name for name in roots[1:] if name not in witnesses], "full-residual")
    admissions, coverage = Counter(), Counter()
    facts, envelopes = [], []
    with (stage / "root-outcomes.jsonl.gz").open("wb") as stream, gzip.GzipFile(
            filename="", fileobj=stream, mode="wb", mtime=0) as output:
        for i, name in enumerate(roots):
            if name in full:
                record = full[name]
            else:
                witness = witnesses[name]
                record = dict(schema=FLOW_SCHEMA, input_sha256=item["sha256"], root=name,
                              admission=dict(status="unsupported", reason=reason, exit_code=0, precision=None),
                              coverage=dict(status="uncovered", reason=reason), exclusions=[],
                              frontend_rejection=dict(control_root=first, **witness,
                                frontend_executable_sha256=evidence["reader_sha256"]))
            record["ordered_root_index"] = i
            admissions[record["admission"]["status"]] += 1
            coverage[record["coverage"]["status"]] += 1
            if record["exclusions"]:
                envelopes.append(record.copy())
                facts.extend(record["exclusions"])
            output.write((encode(record) + "\n").encode())
    evidence.update(full_producer_roots=len(full), certified_per_root_i32_rejections=len(witnesses) if reason != CTOR_REASON else 0,
                    certified_per_root_constructor_rejections=len(witnesses) if reason == CTOR_REASON else 0)
    write(stage / "frontend-controls.json", evidence)
    return admissions, coverage, facts, envelopes
