"""Run the pinned producer's LLVM frontend and replay every successful translation."""
from collections import Counter
import gzip
import json
from pathlib import Path
import re
import subprocess

from sweep_census import STUDY, encode, read, rows, sha, write
from sweep_run import FLOW_SCHEMA, FORMALIZATION, LEGACY_PRODUCER, process_roots, run


def verified_probe():
    build = read(STUDY / "tools/frontend-probe.json")
    producer = read(LEGACY_PRODUCER.with_suffix(".build.json"))
    binary = STUDY / "tools/frontend-probe"
    digest = sha(binary)
    translator = sha(FORMALIZATION / "tools/inference/LLVM/translate.cpp")
    if (digest != build["binary"] or sha(STUDY / "tools/frontend_probe.cc") != build["source"]
            or translator != build["translator_source"]):
        raise ValueError("original frontend build differs")
    def defines(argv):
        return {v for v in argv if v.startswith("-DSEATYPIST_")}
    if (defines(build["command"]) != defines(producer["command"]) or
        f'-DSEATYPIST_TRANSLATE_SHA256="{translator}"' not in defines(build["command"])):
        raise ValueError("frontend and complete producer were built with different features")
    return binary, digest


def checked_roots(item, module, anchors, roots, layout, triple, work, stage, deadline):
    try:
        binary, digest = verified_probe()
    except (OSError, ValueError, KeyError):
        return process_roots(item, module, anchors, roots, layout, triple, work, stage, deadline)
    known, observed, representatives = {}, {}, {}
    for name in roots:
        try:
            code, data, _ = run([binary, module, name], work, min(30, deadline))
            if code:
                continue
            response = json.loads(data)
            if (response["function"] == name and response["status"] == "unsupported"
                    and isinstance(response.get("reason"), str)
                    and re.fullmatch(r"[0-9a-f]{64}", response["full_translation_sha256"])):
                known[name] = response
                representatives.setdefault(response["reason"], name)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            continue

    def observe(names, label):
        if names:
            dest = work / label
            dest.mkdir()
            process_roots(item, module, anchors, names, layout, triple, work, dest, deadline)
            observed.update((r["root"], r) for _, r in rows(dest / "root-outcomes.jsonl.gz"))

    controls = set(representatives.values())
    observe([n for n in roots if n not in known or n in controls], "full-control")
    confirmed = {reason for reason, name in representatives.items()
                 if observed[name]["admission"]["status"] == "unsupported"
                 and observed[name]["admission"].get("reason") == reason}
    observe([n for n in roots if n not in observed and known[n]["reason"] not in confirmed], "full-residual")
    admissions, coverage = Counter(), Counter()
    facts, envelopes = [], []
    with (stage / "root-outcomes.jsonl.gz").open("wb") as stream, gzip.GzipFile(
            filename="", fileobj=stream, mode="wb", mtime=0) as output:
        for i, name in enumerate(roots):
            if name in observed:
                row = observed[name]
            else:
                r = known[name]
                reason = r["reason"]
                row = dict(schema=FLOW_SCHEMA, input_sha256=item["sha256"], root=name,
                           admission=dict(status="unsupported", reason=reason, exit_code=0, precision=None),
                           coverage=dict(status="uncovered", reason=reason), exclusions=[],
                           frontend_rejection=dict(frontend_executable_sha256=digest,
                             control_root=representatives[reason], translation_sha256=r["full_translation_sha256"]))
            row["ordered_root_index"] = i
            admissions[row["admission"]["status"]] += 1
            coverage[row["coverage"]["status"]] += 1
            if row["exclusions"]:
                envelopes.append(row.copy())
                facts.extend(row["exclusions"])
            output.write((encode(row) + "\n").encode())
    write(stage / "frontend-controls.json",
          dict(method="original-checked-translation", binary_sha256=digest, input_sha256=item["sha256"],
               full_producer_roots=len(observed), fresh_exact_translation_rejections=len(roots)-len(observed),
               full_control_per_reason=representatives, confirmed_reasons=sorted(confirmed)))
    return admissions, coverage, facts, envelopes
