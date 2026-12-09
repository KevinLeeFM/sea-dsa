#!/usr/bin/env python3
"""Rebuild frozen Firedancer LTO and ordinary link contexts for paired evaluation."""
import argparse
from contextlib import ExitStack
import hashlib
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from sweep_census import OPTION, STUDY, sha, write
from sweep_inputs import checked_manifest
import sweep_run
from sweep_run import case_allocation, conduct, SweepHold

sys.path.insert(0, str(STUDY / "tools"))
from fd_storage_guard import StorageHold
from primary_links import fd, is_bitcode, make_target, produce, source, supported
from rebuild_fd_target import matrix_module, registration
from fd_gcc_unit import build_unit, suffix as gcc_suffix
from fd_cross_source import rebuild_registered, suffix as source_suffix
from fd_target_matrix import compiler_environment, profiles

def native_recipe(row, profile, temp, stack):
    original, generated = registration(row["id"])
    if (original["id"], original["sha256"], original["revision"]) != (
            row["id"], row["sha256"], row["revision"]):
        raise ValueError("registered native recipe differs from census")
    if generated:
        restored = {}
        for name, entry in generated.items():
            if (name not in {"info", row["target"] + ".buildinfo.c"} or
                    hashlib.sha256(entry["content"].encode()).hexdigest() != entry["sha256"]):
                raise ValueError("unexpected or corrupted generated input")
            restored[str(Path("build") / profile / name)] = entry["content"]
        control = temp / "generated.json"
        control.write_text(json.dumps(restored))
        if "FD_STUDY_REPLAY_INPUTS" in os.environ:
            raise ValueError("an unrelated compiler replay override is active")
        os.environ["FD_STUDY_REPLAY_INPUTS"] = str(control)
        stack.callback(os.environ.pop, "FD_STUDY_REPLAY_INPUTS")
    return original


def replay_input(row, original, profile, temp):
    if row["configuration"].endswith(source_suffix):
        return rebuild_registered(profile, original, temp)
    if row["configuration"].endswith(gcc_suffix):
        module, result = build_unit(profile, row["target"], temp)
        if result["exit"]:
            raise ValueError(result["reason"])
        return module
    if profile not in supported or original.get("registration_reason") == "previously unmeasured original build target":
        return matrix_module(original, profile, temp)
    target = make_target(profile, row["target"], temp)
    return produce(original, profile, target, temp)


def private_build_paths(stack, temp, profile):
    # Preserve relative command lines recorded by the upstream build. Exclusively
    # create the two aliases and only unlink aliases pointing at our own scratch.
    for parent, leaf in ((source / "build", "native"),
                         (fd / "ordinary/replay", "ordinary")):
        target = temp / leaf
        target.mkdir()
        parent.mkdir(parents=True, exist_ok=True)
        link = parent / profile
        link.symlink_to(target, target_is_directory=True)
        def release(link=link, target=target):
            if link.is_symlink() and link.readlink() == target:
                link.unlink()
        stack.callback(release)


def replay(rows, profile, args):
    registry = OPTION / "fd-native-replays"
    dest = OPTION / "fd-native-pairs"
    registry.mkdir(exist_ok=True)
    dest.mkdir(exist_ok=True)
    provider = None
    if args.frontend_replay:
        from translation_replay import checked_roots
        provider = checked_roots
    for row in rows:
        uid = row["id"]
        key = hashlib.sha256(uid.encode()).hexdigest()
        receipt = registry / (key + ".json")
        if receipt.is_file() and json.loads(receipt.read_text()).get("paired_status") == "paired":
            continue
        result = {"id": uid, "profile": profile, "expected_sha256": row["sha256"]}
        with case_allocation(dest, uid, args.slot, args.reservation_mib * 1024**2) as lease:
            try:
                with tempfile.TemporaryDirectory(dir=STUDY / "tmp", prefix="ordinary-fd-") as directory, ExitStack() as stack:
                    temp = Path(directory)
                    original = native_recipe(row, profile, temp, stack)
                    occupied = any(path.exists() for path in (source / "build" / profile,
                                                                fd / "ordinary/replay" / profile))
                    try:
                        if occupied:
                            from replay_occupied_profile import reconstruct
                            module = reconstruct(profile, original, temp)
                        else:
                            private_build_paths(stack, temp, profile)
                            stack.enter_context(compiler_environment(profile))
                            module = replay_input(row, original, profile, temp)
                    except (ValueError, subprocess.SubprocessError) as failure:
                        # Upstream can emit the complete preopt bitcode before a
                        # later native linker failure. Require the exact frozen hash.
                        emitted = source / "build" / profile / (row["target"] + ".bc")
                        if (occupied or row["configuration"] != profile or not is_bitcode(emitted)
                                or sha(emitted) != row["sha256"]):
                            raise
                        result["post_emission_native_failure"] = str(failure)[-1000:]
                        module = emitted
                    got = sha(module)
                    case = row
                    if got != row["sha256"]:
                        case = dict(row, id=uid.split("@")[0] + "@" + got,
                                    sha256=got, historical_results=[])
                    result.update(measured_id=case["id"], rebuilt_sha256=got,
                                  matched_frozen=got == row["sha256"])
                    trial = conduct(case, module, args.observer, args.deadline,
                                    args.reservation_mib, True, dest, lease, root_replay=provider)
                    result["paired_status"] = trial["status"]
                    if trial.get("reason"):
                        result["reason"] = trial["reason"]
            except (StorageHold, SweepHold):
                raise
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                result.update(paired_status="rebuild_failure", reason=str(error)[-1800:])
        write(receipt, result)
        print(uid, result["paired_status"], result.get("matched_frozen"), flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--slot", required=True, type=int, choices=range(1, 9))
    p.add_argument("--reservation-mib", type=int, default=1536)
    p.add_argument("--deadline", type=int, default=300)
    p.add_argument("--observer", type=Path, required=True)
    p.add_argument("--paired-driver", type=Path, default=sweep_run.PAIRED)
    p.add_argument("--frontend-replay", action="store_true")
    p.add_argument("--manifest", type=Path, required=True)
    p.add_argument("--ready", type=Path, help="Original input IDs already assigned to raw-byte replay")
    p.add_argument("--case", action="append", help="Run just the named registered IDs")
    p.add_argument("profile", choices=sorted(set(supported) | set(profiles())))
    args = p.parse_args()
    assignments = OPTION / "native-profile-assignments.json"
    if assignments.exists():
        assigned = json.loads(assignments.read_text()).get(args.profile, args.slot)
        if assigned != args.slot:
            print(f"{args.profile} is assigned to worker {assigned}", flush=True)
            return
    sweep_run.PAIRED = args.paired_driver.resolve(strict=True)
    args.observer = args.observer.resolve(strict=True)
    if min(args.reservation_mib, args.deadline) <= 0:
        p.error("reservation and deadline must be positive")
    inputs = checked_manifest(args.manifest)
    ready = {x["id"] for x in json.loads(args.ready.read_text())} if args.ready else set()
    rows = [r for r in inputs.values() if r["repo"] == "firedancer" and
            r["configuration"] in (args.profile, args.profile + "-ordinary",
                                   args.profile + gcc_suffix, args.profile + source_suffix) and
            r["id"] not in ready and (not args.case or r["id"] in args.case)]
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=source, text=True).strip()
    if any(r["revision"] != revision for r in rows):
        raise ValueError("pinned Firedancer revision differs")
    subprocess.run(["git", "diff", "--quiet", "HEAD", "--"], cwd=source, check=True)
    rows.sort(key=lambda r: (r["kind"] != "translation-unit", r["target"], r["id"]))
    lock = OPTION / "leases" / ("native-profile-" + args.profile + ".lock")
    with lock.open("a+") as profile_lock:
        fcntl.flock(profile_lock, fcntl.LOCK_EX)
        replay(rows, args.profile, args)


if __name__ == "__main__":
    main()

