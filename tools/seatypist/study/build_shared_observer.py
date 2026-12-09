#!/usr/bin/env python3
"""Build the shared query observer without replacing a pinned observer."""

import argparse
from pathlib import Path
import shlex
from shutil import copyfile
import subprocess
import tempfile

from sweep_census import OPTION, sha, write
from sweep_run import case_allocation


HERE = OPTION / "sea-dsa"


def replace_output(argv, output):
    args = argv.copy()
    args[args.index("-o") + 1] = str(output)
    if "-MF" in args:
        args[args.index("-MF") + 1] = str(output.with_suffix(".d"))
    return args


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--slot", type=int, required=True)
    parser.add_argument("--base", type=Path, default=OPTION / "sea-dsa-build-multiroot")
    parser.add_argument("--output", type=Path, default=OPTION / "shared-observer")
    args = parser.parse_args()
    base, output = args.base.resolve(), args.output.resolve()
    if not output.is_relative_to(OPTION) or (output / "seadsa-query-matrix").exists():
        parser.error("use a fresh output directory inside Option 1")
    output.mkdir(parents=True, exist_ok=True)
    with (
        case_allocation(output, "calibration:shared-option1-observer", args.slot, 256 * 1024**2),
        tempfile.TemporaryDirectory(dir=OPTION / "work", prefix="shared-module-aa-build-") as name,
    ):
        work = Path(name)
        commands = subprocess.check_output(["ninja", "-t", "commands", "bin/seadsa-query-matrix"],
                                           cwd=base, text=True).splitlines()
        sources = [HERE / "tools/seatypist/query-matrix.cc", HERE / "lib/seadsa/OrdinaryValueFlow.cc"]
        objects = [work / (source.name + ".o") for source in sources]
        performed = []
        for source, target in zip(sources, objects, strict=True):
            command, = [shlex.split(line) for line in commands if line.endswith(" -c " + str(source))]
            argv = replace_output(command, target)
            subprocess.run(argv, cwd=base, check=True)
            performed.append(argv)
        old_archive = base / "lib/libSeaDsaAnalysis.a"
        archive = work / old_archive.name
        original_archive = sha(old_archive)
        copyfile(old_archive, archive)
        if sha(archive) != original_archive:
            raise ValueError("Base archive changed while copying")
        command = ["/usr/bin/ar", "rD", str(archive), str(objects[1])]
        subprocess.run(command, cwd=base, check=True)
        performed.append(command)
        link, = [shlex.split(line)[2:-2] for line in commands
                 if line.startswith(": && /usr/bin/c++") and " -o bin/seadsa-query-matrix " in line]
        source_object, = [token for token in link if token.endswith("/query-matrix.cc.o")]
        link = [str(objects[0]) if token == source_object else str(archive)
                if token == "lib/libSeaDsaAnalysis.a" else token for token in link]
        candidate = work / "seadsa-query-matrix"
        argv = replace_output(link, candidate)
        subprocess.run(argv, cwd=base, check=True)
        performed.append(argv)
        help_text = subprocess.check_output([candidate, "--help"], text=True)
        if "--query-shared-module-aa" not in help_text:
            raise ValueError("Candidate observer does not advertise the shared analysis control")
        binary = output / candidate.name
        copyfile(candidate, binary)
        binary.chmod(0o755)
        write(output / "build.json", {"binary_sha256": sha(binary), "base_build": str(base),
              "base_non_observer_archive_sha256": original_archive, "build_commands": performed,
              "source_sha256": {str(source.relative_to(HERE)): sha(source) for source in sources}})
        print(binary, flush=True)


if __name__ == "__main__":
    main()
