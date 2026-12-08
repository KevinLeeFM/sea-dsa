"""Check the opt-in overlay, its LLVM-only control and its conservative fallbacks."""
import hashlib
import json
import re
from pathlib import Path
import subprocess
import sys

seadsa, source, temporary = sys.argv[1:]
report = Path(temporary + ".json")
sidecar = Path(temporary + ".sidecar")
argv = [seadsa, "--sea-dsa-aa-eval", "--print-all-alias-modref-info", source]
flags = ["--sea-dsa-ordinary-value-flow", f"--sea-dsa-ordinary-value-flow-report={report}"]


def run(extra):
    return subprocess.run(argv + extra, text=True, capture_output=True)


baseline = run([])
assert baseline.returncode == 0, baseline.stderr
withheld = run(flags)
assert withheld.returncode == 0, withheld.stderr
withheld_report = report.read_bytes()
evidence = json.loads(withheld_report)
assert evidence["valid"]
loads = {
    row["function"]: row for row in evidence["loads"] if row["load_operand"] == "%value"
}
assert set(loads) == {
    "overwrite", "alternatives", "copied", "escaped", "incoming", "uninitialized",
    "backedge", "representation",
}, loads
assert loads["overwrite"]["complete"] and not loads["overwrite"]["unknown"]
assert loads["overwrite"]["targets"] == ["%next"]
assert [site["instruction_index"] for site in loads["overwrite"]["candidates"]] == [4]
for name, targets in {
    "alternatives": {"%left", "%right"},
    "backedge": {"%initial", "%later"},
}.items():
    assert loads[name]["complete"] and not loads[name]["unknown"], loads[name]
    assert set(loads[name]["targets"]) == targets, loads[name]
    assert len(loads[name]["candidates"]) == 2
for name in ("copied", "escaped", "incoming"):
    assert not loads[name]["complete"] and loads[name]["unknown"], loads[name]
for name in ("uninitialized", "representation"):
    assert loads[name]["complete"] and loads[name]["unknown"], loads[name]
assert not loads["representation"]["targets"], loads["representation"]

def answers(stderr):
    found = {}
    for line in stderr.splitlines():
        if line.startswith("Function: "):
            function = line.split(": ")[1].split(":")[0]
        elif match := re.match(r"  (MayAlias|NoAlias|MustAlias|PartialAlias):\s+(.*)", line):
            found[(function, match[2])] = match[1]
    return found


stock_answers, withheld_answers = answers(baseline.stderr), answers(withheld.stderr)
assert stock_answers.keys() == withheld_answers.keys()
changes = {
    pair: (old, withheld_answers[pair])
    for pair, old in stock_answers.items() if old != withheld_answers[pair]
}
assert changes == {("overwrite", "i32* %old, i32* %value"): ("MayAlias", "NoAlias")}, changes

envelope = {
    "schema": "seatypist-ordinary-value-flow-v1",
    "input_sha256": hashlib.sha256(Path(source).read_bytes()).hexdigest(),
    "coverage": {"status": "uncovered"},
    "exclusions": [],
}
sidecar.write_text(json.dumps(envelope))
guided_flags = flags + [f"--sea-dsa-ordinary-value-flow-sidecar={sidecar}"]
guided = run(guided_flags)
assert guided.returncode == 0, guided.stderr
assert guided.stderr == withheld.stderr
assert report.read_bytes() == withheld_report
envelope["input_sha256"] = "0" * 64
sidecar.write_text(json.dumps(envelope))
bad = run(guided_flags)
assert bad.returncode != 0
assert "sidecar input or layout mismatch" in bad.stderr
