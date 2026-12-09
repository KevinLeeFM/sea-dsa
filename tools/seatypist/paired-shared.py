#!/usr/bin/env python3
"""Run the full, fixed query population and retain only case-level evidence."""
import argparse
from collections import Counter
from contextlib import ExitStack
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def invoke(observer, module, facts, scratch, pipeline, arm, report_suppliers):
    tag = pipeline + "-" + arm
    data = scratch / (tag + ".gz")
    evidence = scratch / (tag + ".evidence")
    command = [observer, "-query-aa=" + pipeline, "-sea-dsa=butd-cs",
               "-query-shared-module-aa", module]
    if arm != "stock":
        command.append("-use-value-flow")
        if report_suppliers:
            command.append("-value-flow-report=" + str(evidence))
    if arm == "guided":
        command.append("-value-flow-facts=" + str(facts))
    # Use a file for diagnostics so piping a large result cannot deadlock.
    with tempfile.TemporaryFile(dir=scratch) as diagnostics, data.open("wb") as raw:
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=diagnostics) as proc:
            with gzip.GzipFile(fileobj=raw, mode="wb", compresslevel=1, mtime=0) as output:
                while block := proc.stdout.read(131072):
                    output.write(block)
            if proc.wait():
                diagnostics.seek(max(0, diagnostics.tell() - 2000))
                raise RuntimeError(f"{tag} failed ({proc.returncode}): " +
                                   diagnostics.read().decode(errors="replace"))
    return data, evidence


def next_header(stream):
    raw = stream.readline()
    if not raw:
        raise ValueError("observer exited before its module summary")
    return json.loads(raw)


def compare(paths, mode, changes, counts):
    """Check coordinates even for identical answers, and verify the final denominator."""
    with ExitStack() as stack:
        streams = [stack.enter_context(gzip.open(path, "rb")) for path in paths]
        definitions = queries = 0
        inventory = hashlib.sha256()
        names = []
        while True:
            header = next_header(streams[0])
            if any(next_header(stream) != header for stream in streams[1:]):
                raise ValueError("different query populations")
            if "queries" in header:
                if header != {"definitions": definitions, "queries": queries}:
                    raise ValueError("incomplete triangular query matrix")
                if any(stream.read(1) for stream in streams):
                    raise ValueError("trailing query data")
                if len(set(names)) != len(names):
                    raise ValueError("duplicate definition in query inventory")
                def name_digest(roster):
                    h = hashlib.sha256()
                    for name in roster:
                        h.update(json.dumps(name, ensure_ascii=True).encode() + b"\n")
                    return h.hexdigest()
                return dict(definitions=definitions, queries=queries,
                            definitions_name_roster_sha256=name_digest(names),
                            sorted_definition_names_sha256=name_digest(sorted(names)),
                            inventory_sha256=inventory.hexdigest())
            locations = header["locations"]
            definitions += 1
            names.append(header["function"])
            inventory.update(json.dumps(header, sort_keys=True).encode() + b"\n")
            for i in range(1, len(locations)):
                rows = [stream.readline().rstrip(b"\n") for stream in streams]
                if any(len(row) != i or row.translate(None, b"NmPM") for row in rows):
                    raise ValueError("invalid alias answer row")
                basic, stock, withheld, guided = rows
                queries += i
                if stock == withheld == guided:
                    continue
                for j, (b, s, w, g) in enumerate(zip(*rows)):
                    if s == w == g:
                        continue
                    transition = "".join(map(chr, (s, w, g, b)))
                    counts[transition] += 1
                    changes.append(dict(pipeline=mode, function=header["function"],
                                        left=locations[i], right=locations[j],
                                        stock=chr(s), llvm_only=chr(w),
                                        guided=chr(g), basic=chr(b)))


def measure(observer, module, facts, scratch):
    initial = {str(p): digest(p) for p in (observer, module, facts)}
    # Without any supplied fact the checked arm cannot exclude a supplier.
    # All alias arms still execute, including the LLVM-only comparator.
    report_suppliers = bool(json.loads(facts.read_bytes())["exclusions"])
    basic, _ = invoke(observer, module, facts, scratch, "basic", "stock", False)
    changes, results, use = [], {}, {}
    for pipeline in ("seadsa", "combined", "default-seadsa"):
        paths = [basic]
        for arm in ("stock", "llvm-only", "guided"):
            data, evidence = invoke(observer, module, facts, scratch, pipeline, arm, report_suppliers)
            paths.append(data)
            if evidence.exists():
                raw = json.loads(evidence.read_bytes())
                full = raw.pop("loads")
                kept = [entry for entry in full if entry["excluded"] or entry["outside_candidates"]]
                use[pipeline + "/" + arm] = dict(raw, loads=kept, observed_loads=len(full),
                    complete_loads=sum(entry["complete"] for entry in full),
                    unknown_loads=sum(entry["unknown"] for entry in full),
                    full_report_sha256=digest(evidence))
                del full, raw
                evidence.unlink()
        counts = Counter()
        result = compare(paths, pipeline, changes, counts)
        result["transition_counts_stock_llvm_guided_basic"] = counts
        results[pipeline] = result
        for path in paths[1:]:
            path.unlink()
    for pipeline, result in results.items():
        for key in ("inventory_sha256", "definitions", "queries"):
            if result[key] != results["seadsa"][key]:
                raise ValueError(f"{pipeline} disagrees on {key}")
    if any(digest(Path(p)) != checksum for p, checksum in initial.items()):
        raise ValueError("input changed during paired evaluation")
    return dict(input_sha256=initial[str(module)], observer_sha256=initial[str(observer)],
                facts_sha256=initial[str(facts)], pipelines=results,
                changed_queries=changes, supplier_evidence=use,
                supplier_evidence_scope=("fact-bearing load records and aggregate counts"
                                         if report_suppliers else "empty validated sidecar"),
                observer_options=["-sea-dsa=butd-cs", "-query-shared-module-aa"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("observer", "input", "facts", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--scratch", type=Path)
    args = parser.parse_args()
    out = args.output.resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.scratch or out.parent) as directory:
        result = measure(args.observer.resolve(), args.input.resolve(),
                         args.facts.resolve(), Path(directory))
    with tempfile.NamedTemporaryFile("w", dir=out.parent, delete=False) as tmp:
        try:
            json.dump(result, tmp, separators=(",", ":"))
            tmp.write("\n")
            tmp.flush()
            os.replace(tmp.name, out)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


if __name__ == "__main__":
    main()
