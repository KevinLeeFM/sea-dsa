"""Validate prior cvc5 producer negatives on the current pinned Option 1 route."""

from base64 import b64decode
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import shlex
import sys

from sweep_census import OPTION, STUDY, encode, read, sha, write
from sweep_run import CORE, FLOW_SCHEMA, FORMALIZATION, LEGACY_PRODUCER, LLVM, run


REPO = STUDY / "results/repository-census/cvc5"
CVC5 = "cvc5:unrestricted:cvc5-owned"
CVC5_SHA = "3efc3d1170a7c6740e222dfd47f336e5ec99344581455f4db89db86a8fb607fd"
PROOF_SHA = "725656dd67944a4ae5b2135ee024bc67989d928569db1af52daf98939ab4889c"
ROOT_SERVER = STUDY / "tools/root-server/root-server"
REASON = "retained dynamic global constructors require an explicit initialization model"
PARSER = "cvc5:unrestricted:cvc5parser-owned"
LP = "z3:linux-release:lp_tst"


def original_context(item, roots, producer, core):
    candidates = []
    for path in (STUDY / "tmp").glob("case-*/input.json"):
        context = read(path)
        if context["sha256"] == item["sha256"]:
            candidates.append((path.parent, context))
    if len(candidates) > 1:
        raise ValueError("The same original input has multiple scratch identities")
    if candidates:
        directory, context = candidates[0]
        identity = read(directory / "functions-identity.json")
        roster_bytes = (directory / "functions.json").read_bytes()
    else:
        directory = OPTION / "reused-smt-input-identities" / item["sha256"]
        durable = read(directory / "identity.json")
        context, identity = durable["input"], durable["roster"]
        packed = directory / "original-functions.json.gz"
        if sha(packed) != durable["compressed_roster_sha256"]:
            raise ValueError("Retained original producer roster bytes differ")
        roster_bytes = gzip.decompress(packed.read_bytes())
    old_roster = json.loads(roster_bytes)
    if (context["producer"] != producer or context["core"] != core
            or identity["output_sha256"] != hashlib.sha256(roster_bytes).hexdigest()
            or identity["identity"]["reader_sha256"] != producer
            or identity["identity"]["input_sha256"] != item["sha256"]
            or not all(r["selectable"] for r in old_roster["functions"])
            or [r["name"] for r in old_roster["functions"]] != roots):
        raise ValueError("Original producer, core, input, or ordered root roster differs")
    return identity["output_sha256"]


def calibrate(module, roots, work, anchors, deadline, stage):
    result = []
    for root in roots:
        out = work / "ctor-control.json"
        out.unlink(missing_ok=True)
        code, _, diagnostic = run(
            [sys.executable, "-B", work / "checked_value_flow.py", module, root, out, "--producer", LEGACY_PRODUCER,
             "--core", CORE, "--formalization-root", FORMALIZATION, "--llvm-dis", LLVM / "llvm-dis",
             "--deadline", str(deadline)], work, deadline + 45)
        if code:
            write(stage / "direct-guard-controls.json",
                  [*result, {"root": root, "adapter_exit_code": code, "reason": diagnostic}])
            raise ValueError("Fresh pinned constructor control failed: " + diagnostic)
        receipt = read(out)
        write(stage / "direct-guard-controls.json", [*result, receipt])
        tools = {key: anchors[key] for key in ("producer", "core", "llvm_dis")}
        if (receipt["root"] != root or receipt["input_sha256"] != sha(module)
                or receipt["tool_sha256"] != tools or receipt["admission"]["exit_code"] != 0
                or receipt["admission"]["status"] != "unsupported"
                or receipt["admission"]["reason"] != REASON or receipt["exclusions"]):
            raise ValueError("Fresh direct producer did not confirm the prior constructor proof: "
                             + encode(receipt["admission"]))
        result.append(receipt)
    return result


def cvc5_roots(item, module, anchors, roots, layout, triple, work, stage, deadline, *, fresh_controls=True):
    if item["id"] != CVC5 or item["sha256"] != CVC5_SHA or sha(module) != CVC5_SHA:
        raise ValueError("Constructor reuse is restricted to exact cvc5 solver bytes")
    roster = original_context(item, roots, anchors["producer"], anchors["core"])
    prior = REPO / "default-producer-no-admission-certificate.json"
    proof = REPO / "cvc5-root-projection-certificate.json"
    application = REPO / "cvc5-root-projection-application.json"
    deltas = REPO / "cvc5-root-projection-deltas.json.gz"
    observed = REPO / "cvc5-original-root-prefix-before-proof.jsonl.gz"
    invariant, classes, applied = read(prior), read(proof), read(application)
    upstream = FORMALIZATION / "tools/inference/LLVM/translate.cpp"
    shared_lib = Path("/usr/lib/llvm-23/lib/libLLVM.so.23.0")
    producer_build = read(LEGACY_PRODUCER.with_suffix(".build.json"))
    anchor = invariant["upstream_producer_source_sha256"]
    root_server_digest = sha(ROOT_SERVER)
    if (sha(proof) != PROOF_SHA or classes["case_id"] != CVC5 or sha(observed) != applied["original_prefix_sha256"]
            or sha(deltas) != applied["replayable_deltas_sha256"]
            or sha(deltas) != classes["original_root_projection_replay"]["sha256"]
            or PROOF_SHA != applied["certificate_sha256"]
            or not classes["first_two_class_validation_passed"]
            or classes["original_selectable_definitions"] != len(roots)
            or classes["root_roster_sha256"] != roster or applied["root_roster_sha256"] != roster
            or any(row["input_sha256"] != CVC5_SHA for row in (classes, applied))
            or invariant["genuine_cvc5_solver_input_sha256"] != CVC5_SHA
            or sha(shared_lib) != invariant["llvm23_shared_library_sha256"]
            or sha(upstream) != anchor
            or f'-DSEATYPIST_TRANSLATE_SHA256="{anchor}"' not in producer_build["command"]
            or root_server_digest != invariant["active_root_server_binary_sha256"]
            or root_server_digest != classes["original_root_server_sha256"]):
        raise ValueError("Prior retained constructor evidence cannot be bound to this producer")

    outcomes = {}
    with gzip.open(observed, "rt") as stream:
        for line in stream:
            entry = json.loads(line)
            index, previous = entry["root_index"], entry["receipt"]
            if (index in outcomes or not 0 <= index < len(roots) or roots[index] != previous["function"]
                    or previous["input_sha256"] != CVC5_SHA or previous["status"] != "unsupported"
                    or previous["frontend_executable_sha256"] != root_server_digest
                    or previous["reason"] != REASON or previous["exit"] != 0):
                raise ValueError("Original observed negative receipt differs from its pinned scope")
            outcomes[index] = previous
    bitmap = b64decode(classes["certified_root_index_bitmask_base64"], validate=True)
    certified = {index for index in range(len(roots)) if bitmap[index // 8] & (1 << (index % 8))}
    if len(certified) != classes["exact_certificate_covered_roots"] or len(outcomes) != applied["individually_observed_before_commit"]:
        raise ValueError("Cvc5 observed or certified root denominator changed")
    controls = []
    fresh = {}
    if fresh_controls:
        controls = [0, min(certified - outcomes.keys()), min(set(range(len(roots))) - certified - outcomes.keys())]
        fresh = dict(zip(controls, calibrate(
            module, [roots[i] for i in controls], work, anchors, deadline, stage), strict=True))
    counts, coverage = Counter(), Counter()
    provenance = {"input_sha256": CVC5_SHA, "root_roster_sha256": roster,
                  "previous_certificates": {path.name: sha(path) for path in (prior, proof, application, deltas, observed)},
                  "input_target": {"data_layout": layout, "target_triple": triple},
                  "direct_controls_ordered_indices": controls, "direct_controls": list(fresh.values()),
                  "whole_input_certificate_scope": "No admission under the original default checked preparation. Exact terminal reason known only for observed or equivalence-certified rows.",
                  "same_producer_default_options": True,
                  "used_authenticated_prior_only": not fresh_controls,
                  "producer_sha256": anchors["producer"],
                  "core_sha256": anchors["core"], "translator_sha256": anchor}
    write(stage / "previous-producer-reuse.json", provenance)
    with (stage / "root-outcomes.jsonl.gz").open("wb") as raw, gzip.GzipFile(
            filename="", fileobj=raw, mode="wb", mtime=0) as output:
        for index, root in enumerate(roots):
            if index in fresh:
                record = {**fresh[index], "observation": "fresh-pinned-producer"}
            else:
                if index in outcomes:
                    observation, status, reason = "previous-original-observation", "unsupported", REASON
                elif index in certified:
                    observation = "root-specific-preparation-certificate"
                    status = "unsupported" if fresh_controls else "certified-no-admission"
                    reason = REASON if fresh_controls else None
                else:
                    observation, status, reason = "whole-input-invariant", "certified-no-admission", None
                record = {"schema": FLOW_SCHEMA, "input_sha256": CVC5_SHA, "root": root,
                          "admission": {"status": status, "reason": reason},
                          "coverage": {"status": "uncovered"}, "observation": observation,
                          "exclusions": []}
            record["ordered_root_index"] = index
            counts[record["admission"]["status"]] += 1
            coverage[record["coverage"]["status"]] += 1
            output.write((encode(record) + "\n").encode())
    return counts, coverage, []


def cvc5_prior_proof(item, module, anchors, roots, layout, triple, work, stage, deadline):
    return cvc5_roots(item, module, anchors, roots, layout, triple, work, stage, deadline,
                      fresh_controls=False)


def permanent_ctor_roots(item, module, anchors, roots, layout, triple, work, stage, deadline):
    """Prove no admission under the default route without guessing root terminals."""
    if item["id"] not in (PARSER, LP) or sha(module) != item["sha256"]:
        raise ValueError("Original exact module and registered permanent constructor attempt required")
    evidence = STUDY / "mandatory/cvc5/evidence/ctor-proof"
    control = evidence / "verified-native-controls.json"
    prior = REPO / "default-producer-no-admission-certificate.json"
    known = read(prior)
    probe_source = STUDY / "mandatory/cvc5/ctor-proof.cpp"
    build = read(LEGACY_PRODUCER.with_suffix(".build.json"))
    upstream = FORMALIZATION / "tools/inference/LLVM/translate.cpp"
    anchor = known["upstream_producer_source_sha256"]
    if (sha(control) != known["actual_native_controls_sha256"]
            or sha(probe_source) != read(control)["probe_source_sha256"]
            or sha(upstream) != anchor
            or f'-DSEATYPIST_TRANSLATE_SHA256="{anchor}"' not in build["command"]
            or sha(Path("/usr/lib/llvm-23/lib/libLLVM.so.23.0")) != known["llvm23_shared_library_sha256"]):
        raise ValueError("Constructor existence probe or original checked LLVM context changed")
    executable = work / "ctor-proof"
    llvm_query = ["llvm-config-23", "--cxxflags", "--ldflags", "--system-libs",
                  "--libs", "core", "ipo", "irreader", "passes"]
    code, flags, diagnostic = run(llvm_query, work, 30)
    if code:
        raise RuntimeError("Original LLVM23 build flags were unavailable: " + diagnostic)
    compiler = ["/usr/bin/g++", "-O2", probe_source, *shlex.split(flags.decode()), "-o", executable]
    code, _, diagnostic = run(compiler, work, 180)
    if code:
        raise RuntimeError("Exact constructor proof probe could not build: " + diagnostic)
    code, stdout, diagnostic = run([executable, module], work, 180)
    if code:
        raise RuntimeError("Exact constructor proof probe failed: " + diagnostic)
    observation = json.loads(stdout)
    support = {"source_proof": str(prior.relative_to(STUDY)), "source_proof_sha256": sha(prior),
               "probe_source_sha256": sha(probe_source), "probe_sha256": sha(executable),
               "input_sha256": item["sha256"], "root_count": len(roots),
               "target_triple": triple, "data_layout": layout, "constructor_evidence": observation,
               "producer_sha256": anchors["producer"], "core_sha256": anchors["core"],
               "translator_sha256": anchor, "same_producer_default_options": True}
    write(stage / "permanent-constructor-probe.json", support)
    if (not observation["verified_constructor_retention_premise"]
            or observation["original_definitions"] != observation["original_named_definitions"]
            or observation["original_definitions"] != len(roots)):
        raise ValueError("No unconditional retained nonempty constructor establishes module-wide rejection")
    indices = [0, len(roots) // 2, len(roots) - 1]
    fresh = dict(zip(indices, calibrate(module, [roots[index] for index in indices],
                                      work, anchors, deadline, stage), strict=True))
    support["fresh_default_producer_controls"] = list(fresh.values())
    support["selected_control_indices"] = indices
    write(stage / "permanent-constructor-probe.json", support)
    with (stage / "root-outcomes.jsonl.gz").open("wb") as raw, gzip.GzipFile(
            filename="", fileobj=raw, mode="wb", mtime=0) as output:
        for index, root in enumerate(roots):
            if index in fresh:
                record = {**fresh[index], "observation": "fresh-pinned-producer"}
            else:
                record = {"schema": FLOW_SCHEMA, "input_sha256": item["sha256"], "root": root,
                          "admission": {"status": "certified-no-admission", "reason": None},
                          "coverage": {"status": "uncovered"}, "observation": "whole-input-invariant",
                          "exclusions": []}
            record["ordered_root_index"] = index
            output.write((encode(record) + "\n").encode())
    return Counter({"unsupported": len(fresh), "certified-no-admission": len(roots) - len(fresh)}), Counter(
        {"uncovered": len(roots)}), []


def preempted_cvc5_cli(item, module, anchors, roots, layout, triple, work, stage, deadline):
    """Use complete fresh Option 1 producer observations from a stopped observer."""
    old = OPTION / "preempted-smt-trials/cvc5-bin-owned"
    record = read(old / "preemption.json")
    ledger, facts = old / "root-outcomes.jsonl.gz", old / "facts.json"
    tools = {key: anchors[key] for key in ("producer", "core", "llvm_dis")}
    if (record["case_id"] != item["id"] or record["input_sha256"] != item["sha256"]
            or sha(module) != item["sha256"]
            or record["frozen_root_outcomes_sha256"] != sha(ledger)
            or record["empty_facts_sha256"] != sha(facts)
            or record["producer_tool_sha256"] != tools or record["adapter_sha256"] != anchors["adapter"]
            or record["root_count"] != len(roots) or read(facts)["exclusions"]):
        raise ValueError("Prior Option 1 producer observations do not match exact input or tools")
    with gzip.open(ledger, "rt") as stream:
        rows = [json.loads(line) for line in stream]
    if ([row["root"] for row in rows] != roots or any(
            row["ordered_root_index"] != index or row["input_sha256"] != item["sha256"]
            or row["tool_sha256"] != tools or row["admission"]["status"] != "unsupported"
            or row["coverage"]["status"] != "uncovered" or row["exclusions"]
            for index, row in enumerate(rows))):
        raise ValueError("Prior Option 1 producer root ledger is not complete and identical")
    (stage / ledger.name).write_bytes(ledger.read_bytes())
    write(stage / "previous-producer-reuse.json", {"original_incomplete_trial": str(old.relative_to(OPTION)),
          "original_incomplete_trial_metadata_sha256": sha(old / "preemption.json"),
          "reused_unchanged_option1_root_attempts": len(rows), "input_sha256": item["sha256"]})
    return Counter({"unsupported": len(rows)}), Counter({"uncovered": len(rows)}), []
