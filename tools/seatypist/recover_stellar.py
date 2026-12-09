#!/usr/bin/env python3
"""Recover exact or separately registered Stellar LLVM modules from pinned native outputs."""
import argparse
import hashlib
import json
import os
import shlex
from pathlib import Path
import subprocess
import sys
import tempfile

OPTION = Path(__file__).resolve().parents[3]
STUDY = OPTION.parent
STELLAR = STUDY / "stellar-core"
sys.path.insert(0, str(OPTION))
import sweep_run as sweep_runner  # noqa: E402
from sweep_run import SweepHold, case_allocation, checked_manifest, conduct  # noqa: E402
from stellar_scope import scoped_roots  # noqa: E402

LLVM = STELLAR / "deps/usr/lib/llvm-18/bin"
KINDS = {"translation-unit", "static-library", "executable", "shared-library"}
PROFILE_BUILDS = {
    "linux-tests-native-ir": "linux-tests-native-ir",
    "linux-tests-native-ir-replay": "linux-tests-native-ir",
    "linux-gperftools-shared-native-ir": "linux-gperftools-shared-native-ir",
    "linux-prod-native-ir": "linux-prod-native-ir",
    "linux-no-spdlog": "linux-no-spdlog",
    "linux-thread-jitter": "linux-thread-jitter",
    "linux-aarch64-sodium": "linux-aarch64-sodium",
    "linux-aarch64-emulated": "linux-aarch64-emulated",
    "linux-libsodium-shared-native-ir": "linux-libsodium-shared-native-ir",
}


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read(path):
    return json.loads(path.read_text())


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            json.dump(value, stream, sort_keys=True, separators=(",", ":"))
            stream.write("\n")
            stream.flush()
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def run(argv, work, env=None):
    completed = subprocess.run(argv, cwd=work, env=env, capture_output=True, text=True, timeout=300)
    if completed.returncode:
        raise RuntimeError(f"native validation failed ({completed.returncode}): "
                           f"{argv}: {completed.stderr[-2500:]}")
    return completed.stdout


def intact_native(item):
    profile = PROFILE_BUILDS.get(item["configuration"])
    if item["kind"] not in KINDS or profile is None:
        return None
    native = STELLAR / "builds" / profile / item["target"]
    if not native.is_file():
        return None
    if item["kind"] in {"executable", "shared-library"}:
        for physical in (native, native.parent / ".libs" / native.name):
            modules = tuple(physical.parent.glob(physical.name + ".*.*.preopt.bc"))
            if len(modules) == 1 and physical.is_file():
                return physical, modules[0]
        return None
    return native, None


def ready_vendor_rule(item):
    # First support genuine single-TU check executables in the primary
    # generated sodium graph. Other packages can have multiple compile/link
    # commands and require their own exact prerequisite accounting.
    target = Path(item["target"])
    profile = item["configuration"]
    shared = profile == "linux-libsodium-shared-native-ir"
    if shared or profile == "linux-aarch64-sodium":
        test_dir = "test/default"
    elif profile in {"linux-tests-native-ir", "linux-prod-native-ir", "linux-aarch64-emulated",
                     "linux-no-spdlog", "linux-thread-jitter"}:
        test_dir = "lib/libsodium/test/default"
    else:
        return None
    if item["kind"] != "executable" or target.parent.as_posix() != test_dir:
        return None
    directory = STELLAR / "builds" / item["configuration"] / target.parent
    if not (directory / "Makefile").is_file():
        return None
    library = directory / "../../src/libsodium"
    if shared:
        descriptor = library / "libsodium.la"
        if not descriptor.is_file():
            return None
        line = next((line for line in descriptor.read_text().splitlines()
                     if line.startswith("dlname=")), None)
        if line is None:
            return None
        name = shlex.split(line.split("=", 1)[1])
        if len(name) != 1 or Path(name[0]).name != name[0]:
            return None
        prerequisite = library / ".libs" / name[0]
    else:
        prerequisite = library / ".libs/libsodium.a"
    return (directory, prerequisite.resolve()) if prerequisite.is_file() else None


def materialize_vendor(item, work):
    directory, prerequisite = ready_vendor_rule(item)
    target = Path(item["target"]).name
    flags = f"--ld-path={LLVM}/ld.lld -Wl,--threads=1 -Wl,--save-temps=preopt"
    if item["configuration"].startswith("linux-aarch64-"):
        flags += f" -L{STELLAR.resolve()}/deps/arm/usr/aarch64-linux-gnu/lib"
    build_args = ["make", "-n", "--no-print-directory", "-j1", "V=1", "LDFLAGS=" + flags, target]
    original = run(build_args, directory)
    compile_rows = [line.strip().removesuffix(" &&\\") for line in original.splitlines()
                    if line.split() and Path(line.split()[0]).name == "clang-ir"]
    link_rows = [line.strip() for line in original.splitlines() if " --mode=link " in line]
    if len(compile_rows) != 1 or len(link_rows) != 1:
        raise ValueError("upstream check does not have one compile and one native link")
    compile_argv = shlex.split(compile_rows[0])
    link_argv = shlex.split(link_rows[0])
    objname = target + ".o"
    if (Path(compile_argv[0]).name != "clang-ir" or "-c" not in compile_argv
        or compile_argv[compile_argv.index("-o") + 1] != objname
        or compile_argv[compile_argv.index("-MF") + 1] != "$depbase.Tpo"
        or link_argv[link_argv.index("-o") + 1] != target or link_argv.count(objname) != 1
        or "../../src/libsodium/libsodium.la" not in link_argv):
        raise ValueError("unexpected upstream libsodium compile/link operands")
    obj = work / objname
    executable = work / target
    compile_argv[compile_argv.index("-o") + 1] = str(obj)
    compile_argv[compile_argv.index("-MF") + 1] = str(work / (target + ".d"))
    link_argv[link_argv.index("-o") + 1] = str(executable)
    link_argv[link_argv.index(objname)] = str(obj)
    env = {**os.environ, "PATH": str(STELLAR / "commands") + os.pathsep + os.environ["PATH"],
           "TMPDIR": str(work), "STELLAR_ORDINARY_BUILD": "1"}
    run(compile_argv, directory, env)
    run(link_argv, directory, env)
    preopts = [module for parent in (work, work / ".libs")
               for module in parent.glob(target + ".*.*.preopt.bc")]
    if len(preopts) != 1:
        raise ValueError("actual native vendor link did not yield one LLVM preopt module")
    executable = preopts[0].parent / target
    with executable.open("rb") as source:
        if source.read(4) != b"\x7fELF":
            raise ValueError("actual native vendor link did not emit ELF")
    elf = run([LLVM / "llvm-readelf", "-h", "-d", executable], work)
    if item["configuration"] == "linux-libsodium-shared-native-ir" and "libsodium.so" not in elf:
        raise ValueError("genuine shared test has no dynamic dependency on libsodium")
    evidence = {"method": "upstream-generated-compile-link",
                "native_sha256": sha(executable), "native_bytes": executable.stat().st_size,
                "native_profile": item["configuration"], "kind": item["kind"],
                "native_recipe_cwd": str(directory), "make_dry_run_argv": build_args,
                "upstream_makefile_sha256": sha(directory / "Makefile"),
                "elf_note": elf, "prerequisite_sha256": sha(prerequisite), "object_sha256": sha(obj),
                "compile_argv": compile_argv, "link_argv": link_argv}
    return preopts[0], evidence


def ready_generated_rule(item):
    profile = item["configuration"]
    if profile not in {"linux-prod-native-ir", "linux-no-spdlog", "linux-thread-jitter",
                       "linux-aarch64-emulated"}:
        return None
    target = Path(item["target"])
    if target.parts[:2] not in {("lib", "gperftools"), ("lib", "xdrpp")}:
        return None
    if item["kind"] not in {"static-library", "executable"}:
        return None
    root = STELLAR / "builds" / profile
    if not (root / ".option1-restored-profile").is_file():
        return None
    directory = target.parent
    goal = target.name
    if item["kind"] == "static-library" and directory.name == ".libs":
        directory = directory.parent
        goal = target.with_suffix(".la").name
    if not (root / directory / "Makefile").is_file():
        return None
    return root / directory, goal


def materialize_generated_target(item, work):
    directory, goal = ready_generated_rule(item)
    original = STELLAR.resolve()
    env = {**os.environ, "STELLAR_EMISSION": "ordinary", "STELLAR_JOBS": "1",
           "CARGO_BUILD_JOBS": "1", "STELLAR_USE_PG": str(int(item["configuration"] != "linux-prod-native-ir"))}
    profile = item["configuration"]
    relative = directory.relative_to(STELLAR / "builds" / profile)
    if profile == "linux-aarch64-emulated":
        command = [original / "commands/arm-cross.sh", "emulated-build", "-C", relative, goal]
    else:
        command = [original / "build.sh", "make", profile, "-C", relative, goal]
    diagnostics = run(command, original, env)
    module, evidence = materialize(item, work)
    evidence.update(method="upstream-generated-native-make-target",
                    make_argv=list(map(str, command)),
                    makefile_sha256=sha(directory / "Makefile"),
                    make_command_log_sha256=hashlib.sha256(diagnostics.encode()).hexdigest())
    return module, evidence


def verify_module(module, item, work, evidence):
    run([LLVM / "opt", "-passes=verify", "-disable-output", module], work)
    symbols = run([LLVM / "llvm-nm", "--defined-only", "--format=just-symbols", module], work)
    if not symbols.strip():
        raise ValueError("captured input has no defined LLVM symbols")
    if item["kind"] == "executable" and "main" not in symbols.splitlines():
        raise ValueError("actual upstream executable has no defined LLVM main")
    actual = sha(module)
    evidence.update(input_sha256=actual, expected_sha256=item["sha256"],
                    input_bytes=module.stat().st_size, defined_symbols=len(symbols.splitlines()),
                    exact=actual == item["sha256"])
    return module, evidence


def materialize(item, work):
    native, module = intact_native(item)
    evidence = {"native_sha256": sha(native), "native_bytes": native.stat().st_size,
                "native_path": str(native.relative_to(STUDY)),
                "kind": item["kind"], "native_profile": PROFILE_BUILDS[item["configuration"]]}
    if item["kind"] == "static-library":
        members = run([LLVM / "llvm-ar", "t", native], work).splitlines()
        if not members:
            raise ValueError("native archive has no members")
        module = work / "archive.bc"
        extraction = [LLVM / "llvm-link", native, "-o", module]
        try:
            run(extraction, work)
        except RuntimeError:
            extraction[1:1] = ["--ignore-non-bitcode", "-v"]
            run(extraction, work)
        evidence.update(archive_members=members, extraction_argv=list(map(str, extraction)),
                        skipped_non_bitcode="--ignore-non-bitcode" in extraction)
    elif item["kind"] == "translation-unit":
        module = native
    else:
        with native.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                raise ValueError("native paired executable or shared object is not ELF")
        evidence["elf_note"] = run([LLVM / "llvm-readelf", "-h", "-d", native], work)
    return verify_module(module, item, work, evidence)


def registration(item, receipt, all_items):
    if receipt["exact"]:
        return item
    actual = receipt["input_sha256"]
    uid = f"{item['id']}:rebuild-{actual[:16]}"
    registered = all_items.get(uid)
    if registered:
        if registered["sha256"] != actual:
            raise ValueError("new SHA prefix collides with an existing registration")
        return registered
    if receipt["native_profile"] != item["configuration"]:
        # A compatibility candidate can validate a frozen byte identity, but
        # a different byte sequence needs its authentic original build profile.
        raise ValueError("changed bytes came from a different physical native configuration")
    return {**item, "id": uid, "sha256": actual, "rebuild_of": item["id"],
            "historical_results": [], "replay": [{"method": "pinned-native-archive-recovery"}]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", type=Path, default=OPTION / "census-20261208-r2")
    parser.add_argument("--ready", type=Path, default=OPTION / "stellar-existing-inputs.json")
    parser.add_argument("--destination", type=Path, default=OPTION / "stellar-recovered-pairs")
    parser.add_argument("--observer", type=Path, required=True)
    parser.add_argument("--paired-driver", type=Path)
    parser.add_argument("--adapter", type=Path)
    parser.add_argument("--reservation-mib", type=int, default=640)
    parser.add_argument("--deadline", type=int, default=120)
    parser.add_argument("--slot", type=int, choices=range(1, 9), default=6)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--id", action="append")
    parser.add_argument("--ids-file", type=Path)
    parser.add_argument("--list-native-ready", action="store_true")
    parser.add_argument("--profile", action="append")
    parser.add_argument("--prepare-only", action="store_true")
    route = parser.add_mutually_exclusive_group()
    route.add_argument("--vendor-checks", action="store_true")
    route.add_argument("--generated-checks", action="store_true")
    parser.add_argument("--scope-preflight", action="store_true",
                        help="Measure all alias queries and invoke Lean on bridge-eligible roots only")
    args = parser.parse_args()
    if args.adapter:
        sweep_runner.ADAPTER = args.adapter.resolve(strict=True)
    if args.paired_driver:
        sweep_runner.PAIRED = args.paired_driver.resolve(strict=True)
    args.observer = args.observer.resolve(strict=True)
    requested = set(args.id or [])
    if args.ids_file:
        requested.update(line.strip() for line in args.ids_file.read_text().splitlines() if line.strip())
    if not args.destination.resolve().is_relative_to(OPTION):
        parser.error("result destination must be in the Option 1 study")
    items = checked_manifest(args.revision)
    existing = {row["id"] for row in read(args.ready)}
    ready = (ready_vendor_rule if args.vendor_checks else
             ready_generated_rule if args.generated_checks else intact_native)
    cohort = [row for uid, row in items.items()
              if row["repo"] == "stellar-core" and uid not in existing
              and (not args.profile or row["configuration"] in args.profile)
              and (not requested or uid in requested) and ready(row)]
    if args.list_native_ready:
        for item in sorted(cohort, key=lambda row: row["id"]):
            print(item["id"])
        return 0
    if not cohort:
        parser.error("no selected unqueued materialized native inputs")
    revision = run(["git", "-C", STELLAR / "sources", "rev-parse", "HEAD"], OPTION).strip()
    args.destination.mkdir(exist_ok=True)
    failures = False
    cohort.sort(key=lambda row: (0 if args.vendor_checks or args.generated_checks else intact_native(row)[0].stat().st_size, row["id"]))
    for item in cohort[:args.limit]:
        uid = item["id"]
        receipt_name = hashlib.sha256(uid.encode()).hexdigest() + ".json"
        receipt_path = args.destination / "native-recovery" / receipt_name
        if item["revision"] != revision:
            raise ValueError(f"frozen source revision differs for {uid}")
        record = {"original_case_id": uid, "revision": revision, "frozen_sha256": item["sha256"]}
        try:
            with case_allocation(args.destination, uid, args.slot, args.reservation_mib * 1024**2) as allocation:
                with tempfile.TemporaryDirectory(dir=OPTION / "work", prefix="stellar-native-") as tmp:
                    if args.vendor_checks:
                        module, proof = materialize_vendor(item, Path(tmp))
                        module, proof = verify_module(module, item, Path(tmp), proof)
                    elif args.generated_checks:
                        module, proof = materialize_generated_target(item, Path(tmp))
                    else:
                        module, proof = materialize(item, Path(tmp))
                    record["source_replay"] = proof
                    entry = registration(item, proof, items)
                    record["case_id"] = entry["id"]
                    if entry["id"] != uid:
                        write(args.destination / "registrations" / receipt_name,
                              {"case": entry, "rebuild_of": uid, "frozen_sha256": item["sha256"],
                               "source_replay": proof})
                    record["status"] = "native-ready"
                    if not args.prepare_only:
                        paired = conduct(entry, module, args.observer, args.deadline,
                                         args.reservation_mib, True, args.destination, allocation,
                                         root_replay=scoped_roots if args.scope_preflight else None)
                        record["status"] = paired["status"]
                        record["pair_reason"] = paired.get("reason")
        except SweepHold as error:
            print(json.dumps({"case_id": uid, "status": "held", "reason": str(error)}), flush=True)
            return 73
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            record.update(status="native-recovery-open", reason=str(error))
        write(receipt_path, record)
        print(json.dumps({key: record[key] for key in ("case_id", "status", "reason") if key in record}), flush=True)
        failures |= record["status"] in {"native-recovery-open", "failed"}
    return int(failures)


if __name__ == "__main__":
    sys.exit(main())
