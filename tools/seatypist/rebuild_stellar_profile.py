#!/usr/bin/env python3
"""Restore a retired exact Stellar configure profile and its upstream native prerequisite archive."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from recover_stellar import LLVM, OPTION, STELLAR, sha, write
from sweep_run import case_allocation

PROFILE_FLAGS = {
    "linux-prod-native-ir": (False, ["--disable-postgres", "--disable-tests"]),
    "linux-no-spdlog": (True, ["--disable-spdlog"]),
    "linux-thread-jitter": (True, ["--enable-thread-jitter"]),
}
SHARED_PROFILE = "linux-libsodium-shared-native-ir"
ARM_PROFILES = {"linux-aarch64-sodium": ("sodium", "sodium-build"),
                "linux-aarch64-emulated": ("emulated", "emulated-build")}


def run(argv, environment, log):
    log.write("$ " + repr([str(arg) for arg in argv]) + "\n")
    log.flush()
    subprocess.run(argv, cwd=STELLAR, env=environment, stdout=log,
                   stderr=subprocess.STDOUT, check=True, timeout=1200)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=tuple(PROFILE_FLAGS) + tuple(ARM_PROFILES) + (SHARED_PROFILE,))
    parser.add_argument("--reservation-mib", type=int, default=640)
    args = parser.parse_args()
    build = STELLAR / "builds" / args.profile
    out = OPTION / "stellar-restored-profiles"
    marker = build / ".option1-restored-profile"
    if build.exists() and not marker.is_file():
        parser.error("refusing to reuse a generated native tree owned by another workflow")
    arm = ARM_PROFILES.get(args.profile)
    shared = args.profile == SHARED_PROFILE
    pg, flags = PROFILE_FLAGS.get(args.profile, (False, ["--disable-shared"]))
    if shared:
        flags = ["--enable-shared", "--disable-static"]
    original = STELLAR.resolve()
    env = {**os.environ, "STELLAR_EMISSION": "ordinary", "STELLAR_JOBS": "1",
           "CARGO_BUILD_JOBS": "1", "STELLAR_USE_PG": str(int(pg))}
    proof = {"profile": args.profile, "configure_flags": flags,
             "source_revision": subprocess.check_output(
                 ["git", "-C", STELLAR / "sources", "rev-parse", "HEAD"], text=True).strip()}
    component = Path(".") if shared or args.profile == "linux-aarch64-sodium" else Path("lib/libsodium")
    library_dir = build / component / "src/libsodium/.libs"
    native = library_dir / ("libsodium.so" if shared else "libsodium.a")
    if native.is_file() and (out / (args.profile + ".json")).is_file():
        return 0
    out.mkdir(exist_ok=True)
    with case_allocation(out, f"stellar-native-profile:{args.profile}", 6,
                         args.reservation_mib * 1024**2) as allocation:
        with tempfile.NamedTemporaryFile("w+", dir=OPTION / "work", prefix="stellar-configure-") as log:
            build.mkdir(parents=True, exist_ok=True)
            marker.touch(exist_ok=True)
            try:
                if shared:
                    run([original / "commands/build-vendored-shared-native.sh", args.profile], env, log)
                elif arm:
                    if not (build / "Makefile").is_file():
                        run([original / "commands/arm-cross.sh", arm[0]], env, log)
                    if not native.is_file():
                        run([original / "commands/arm-cross.sh", arm[1], "-C",
                             component / "src/libsodium", "libsodium.la"], env, log)
                else:
                    if not (build / "Makefile").is_file():
                        run([original / "build.sh", "configure", args.profile, *flags], env, log)
                    run([original / "build.sh", "make", args.profile, "-C", component / "src/libsodium",
                         "libsodium.la", f"CC={original}/commands/clang-ir",
                         f"AR={original}/deps/usr/lib/llvm-18/bin/llvm-ar"], env, log)
            except (OSError, subprocess.SubprocessError) as error:
                log.flush()
                log.seek(0, 2)
                log.seek(max(0, log.tell() - 5000))
                write(out / (args.profile + ".json"),
                      {**proof, "status": "blocked", "reason": str(error), "diagnostics": log.read()})
                raise
            if shared:
                elf = subprocess.check_output([LLVM / "llvm-readelf", "-h", "-d", native], text=True)
                if "libsodium.so" not in elf:
                    raise ValueError("upstream shared libsodium dependency has no soname")
                proof["native_elf"] = elf
            else:
                members = subprocess.check_output([LLVM / "llvm-ar", "t", native], text=True).splitlines()
                if not members:
                    raise ValueError("upstream libsodium prerequisite archive has no members")
                proof["ordered_archive_members"] = members
            proof.update(status="shared-library-ready" if shared else "archive-ready",
                         config_status_sha256=sha(build / "config.status"),
                         native_prerequisite_sha256=sha(native), native_prerequisite_bytes=native.stat().st_size,
                         build_log_sha256=sha(Path(log.name)), live_usage_at_start=allocation[0],
                         reserved_peer_bytes=allocation[1])
            write(out / (args.profile + ".json"), proof)
    print(f"{args.profile} {proof['status']} {proof['native_prerequisite_sha256']}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
