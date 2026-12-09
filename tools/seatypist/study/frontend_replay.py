"""Replay the calibrated per-root i1 module flag rejection, with a full fallback."""

from collections import Counter
import gzip
import json
import os
import selectors
import signal
import subprocess
import time

from sweep_census import STUDY, encode, rows, sha, write
from sweep_run import FLOW_SCHEMA, process_roots

from fast_unsupported import I1_REASON
from root_reader import flag_identity

CALIBRATION = STUDY / "results/runner-calibration/i1-flag.json"


class BoundedFlagReader:
    def __init__(self, binary, module, work):
        self.output = (work / "frontend-diagnostic").open("wb")
        self.process = subprocess.Popen([binary, module], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=self.output, start_new_session=True)
        self.pending = bytearray()

    def check(self, name, seconds):
        process = self.process
        request = (json.dumps(name) + "\n").encode()
        if len(request) > 4096:
            return None
        process.stdin.write(request)
        process.stdin.flush()
        deadline = time.monotonic() + seconds
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while b"\n" not in self.pending:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise TimeoutError("Root-specific i1 flag reader exceeded its individual deadline")
                message = os.read(process.stdout.fileno(), 4096)
                if not message:
                    raise EOFError("Root-specific i1 flag reader exited without a result")
                self.pending.extend(message)
                if len(self.pending) > 64 * 1024:
                    raise ValueError("Root-specific flag receipt exceeds its expected size")
        line, _, tail = self.pending.partition(b"\n")
        self.pending = tail
        response = json.loads(line)
        if response.get("status") == "inconclusive":
            return None
        if response["function"] != name:
            raise ValueError("Prepared flag response names a different root")
        return response

    def close(self):
        try:
            self.process.stdin.close()
            self.process.wait(timeout=1)
        except (BrokenPipeError, subprocess.TimeoutExpired):
            if self.process.poll() is None:
                try:
                    os.killpg(self.process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            self.process.wait(timeout=1)
        finally:
            self.process.stdout.close()
            self.output.close()


def exact_i1(response):
    if not response or response.get("status") != "confirmed-i1-flag-rejection" or response.get("reason") != I1_REASON:
        return False
    retained = response["retained_flag"]
    return (retained["name"] == "debug-info-assignment-tracking" and retained["value_bits"] == 1
            and type(retained["value"]) is int and retained["value"] in (0, 1)
            and type(retained["behavior"]) is int
            and 0 <= retained["behavior"] < 2**32 and response["retained_function_count"] >= 1)


def checked_roots(item, module, anchors, roots, layout, triple, work, stage, deadline):
    # Establish a direct original-producer agreement on this module before
    # considering any prepared-root witnesses. Each subsequent root then gets
    # its own calibrated preparation and exact retained-type check.
    if not roots:
        return process_roots(item, module, anchors, roots, layout, triple, work, stage, deadline)
    observed = {}
    certified = {}
    control_root = roots[0]
    probe_result = {"status": "not_needed"}
    retained_calibration = None

    def full(names, tag):
        if not names:
            return
        folder = work / tag
        folder.mkdir()
        process_roots(item, module, anchors, names, layout, triple, work, folder, deadline)
        observed.update({row["root"]: row for _, row in rows(folder / "root-outcomes.jsonl.gz")})

    full([control_root], "full-control")
    first = observed[control_root]["admission"]
    if first["status"] == "unsupported" and first.get("reason") == I1_REASON:
        reader = None
        try:
            binary, binary_sha = flag_identity()
            retained_calibration = sha(CALIBRATION)
            reader = BoundedFlagReader(binary, module, work)
            max_probe_seconds = min(deadline, 30)
            if exact_i1(reader.check(control_root, max_probe_seconds)):
                probe_result = {"status": "calibrated", "probe": str(binary), "probe_sha256": binary_sha,
                                "calibration_sha256": retained_calibration, "probe_deadline_seconds": max_probe_seconds}
                for name in roots[1:]:
                    result = reader.check(name, max_probe_seconds)
                    if exact_i1(result):
                        certified[name] = result
            else:
                probe_result = {"status": "control_disagreed"}
        except (EOFError, OSError, RuntimeError, ValueError, KeyError, TypeError) as error:
            probe_result.update(status="full_fallback_for_remaining", diagnostic=str(error)[:1500])
        finally:
            if reader is not None:
                reader.close()
    full([name for name in roots if name not in observed and name not in certified], "full-residual")
    terminal, coverage = Counter(), Counter()
    facts, envelopes = [], []
    with (stage / "root-outcomes.jsonl.gz").open("wb") as stream, gzip.GzipFile(
            filename="", fileobj=stream, mode="wb", mtime=0) as records:
        for index, name in enumerate(roots):
            row = observed.get(name)
            if row is None:
                flag = certified[name]
                evidence = {"control_root": control_root, "calibration_sha256": retained_calibration,
                            "frontend_executable_sha256": binary_sha,
                            "retained_flag": flag["retained_flag"],
                            "retained_function_count": flag["retained_function_count"]}
                row = {"schema": FLOW_SCHEMA, "input_sha256": item["sha256"], "root": name,
                       "admission": {"status": "unsupported", "exit_code": 0, "precision": None, "reason": I1_REASON},
                       "coverage": {"status": "uncovered", "reason": I1_REASON},
                       "exclusions": [], "frontend_rejection": evidence}
            if row["exclusions"]:
                envelopes.append(row.copy())
                facts.extend(row["exclusions"])
            row["ordered_root_index"] = index
            terminal[row["admission"]["status"]] += 1
            coverage[row["coverage"]["status"]] += 1
            records.write((encode(row) + "\n").encode())
    write(stage / "frontend-controls.json", {
        "input_sha256": item["sha256"],
        "full_control_root": control_root,
        "full_control_admission": first,
        "full_producer_roots": len(observed),
        "certified_per_root_i1_rejections": len(certified),
        "probe": probe_result,
    })
    return terminal, coverage, facts, envelopes
