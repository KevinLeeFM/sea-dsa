"""Rebuild the native contributed C tools and the registered AArch64 LLVM unit."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile

from replay_firedancer import private_build_paths, fd, source, make_target
from primary_links import get_executable, ordinary, legacy
from sweep_census import OPTION, STUDY, read, sha, write
from sweep_inputs import checked_manifest, LLVM
import sweep_run
from sweep_run import conduct, case_allocation
from translation_replay import checked_roots


def sysroot(stack, work, arm):
    real = fd/"toolchains/sysroots"
    # LLVM may record a physical include directory in debug metadata.
    # Create the historical directory exclusively, never replace an existing root.
    real.mkdir()
    stat = real.stat()
    def release():
        if not real.is_symlink() and real.is_dir() and real.stat().st_ino == stat.st_ino:
            shutil.rmtree(real)
    stack.callback(release)
    packages=(["libc6-dev-arm64-cross=2.39-0ubuntu8cross1","linux-libc-dev-arm64-cross=6.8.0-25.25cross1"]
              if arm else ["librocksdb-dev=8.9.1-2","librocksdb8.9=8.9.1-2",
                           "libzstd-dev=1.5.5+dfsg2-2build1.1","libzstd1=1.5.5+dfsg2-2build1.1"])
    download = subprocess.run(["apt-get","download",*packages],cwd=work,stdout=subprocess.DEVNULL)
    if download.returncode:
        if arm:
            raise subprocess.CalledProcessError(download.returncode, download.args)
        # The Ubuntu update files may have left the mirror while the original
        # Noble release artifacts still exist. Final LLVM identity is checked.
        packages=[p.removesuffix(".1") if p.startswith(("libzstd-dev=", "libzstd1=")) else p for p in packages]
        subprocess.run(["apt-get","download",*packages],cwd=work,check=True,stdout=subprocess.DEVNULL)
    expected = {}
    if arm:
        archive = read(STUDY/"results/repository-census/firedancer/cross-gcc-packages.json")
        expected = {r["name"]:r["sha256"] for r in archive["packages"]}
    for deb in sorted(work.glob("*.deb")):
        if arm and sha(deb)!=expected[deb.name.split("_",1)[0]]:
            raise ValueError("AArch64 support package differs from the frozen package receipt")
        subprocess.run(["dpkg-deb","-x",deb,real],check=True)
    return real


def cross_module(row, stack, work):
    root=sysroot(stack,work,True)
    module=work/"arm.bc"
    trip="aarch64-linux-gnu"
    # These are the checked-in cross-inputs.py flags for the original LLVM producer.
    flags=["-O3","-g2","-std=c17","-fno-strict-overflow","-ffp-contract=off","-fno-math-errno",
           "-fdebug-compilation-dir=.","-DFD_USING_CLANG=1","-DFD_HAS_OPTIMIZATION=1","-DFD_HAS_INT128=1",
           "-DFD_HAS_DOUBLE=1","-DFD_HAS_ALLOCA=1","-D_XOPEN_SOURCE=700","-DFD_HAS_HOSTED=1",
           "-DFD_HAS_THREADS=1","-DFD_HAS_ATOMIC=1","-DFD_HAS_LINUX=1","-mcpu=neoverse-n2+lse+crypto+sha3",
           "-DFD_HAS_ARM=1","-DFD_HAS_NEON=1","-DFD_HAS_SVE2=1","-DFD_HAS_ARM_SHA256=1","-DFD_HAS_ARM_SHA512=1"]
    for spelling in dict.fromkeys([root,STUDY/"firedancer/toolchains/sysroots"]):
        subprocess.run([LLVM/"clang","--target="+trip,"--sysroot="+str(spelling),"-isystem",spelling/"usr"/trip/"include",
                        *flags,"-emit-llvm","-c",row["target"],"-o",module],cwd=source,check=True)
        if sha(module)==row["sha256"]:
            break
    return module


def contributed(row, stack, work):
    profile="contrib-llvm15"
    private_build_paths(stack,work,profile)
    target=Path("build")/profile/row["target"]
    (source/target).parent.mkdir(parents=True,exist_ok=True)
    name=target.name
    if name.startswith("blockstore"):
        roots=sysroot(stack,work,False)/"usr"
        lib=roots/"lib/x86_64-linux-gnu"
        flags=["-O2","-g","-I"+str(roots/"include")]
        src=Path("contrib/blockstore")/(name+".c")
        link=["-L"+str(lib),"-Wl,-rpath,"+str(lib),"-lrocksdb"]
        if name=="blockstore2shredcap":link.append("-lzstd")
    else:
        base="linux_clang_icelake"
        extra=work/"dependencies";extra.mkdir()
        private_build_paths(stack,extra,base)
        for libname in ("ballet","util","blst","zstd"):
            make_target(base,"lib/libfd_"+libname+".a",extra)
        native=Path("build")/base
        compile_stamp=(source/native/".flags").read_text().split("|")
        link_stamp=(source/native/".ldflags").read_text().split("|")
        flags=shlex.split(compile_stamp[3])+shlex.split(compile_stamp[4])
        src=Path("src/ballet/ed25519/fd_curve25519_tables.c")
        link=["-L"+str(native/"lib"),"-lfd_ballet","-lfd_util","-lfd_blst","-lfd_zstd",
              *shlex.split(link_stamp[1]),*shlex.split(link_stamp[2])]
    env=dict(os.environ,FD_STUDY_IR_ONLY="1",TMPDIR=str(work))
    status=subprocess.run([fd/"toolchain.py",*flags,"-o",target,src,*link],cwd=source,env=env,
                          stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    context=dict(row,configuration=profile)
    module=get_executable(str(target),context)
    if module is None:
        raise ValueError("native LLVM link capture unavailable: "+status.stdout[-1200:].decode(errors="replace"))
    if row["configuration"]==profile:return module
    members,_=ordinary["members"](context)
    selected=[ordinary["emit_object"](profile,member,options,env)[0] for member,options in members.items()]
    selected=[p for p in selected if p]
    if not selected:raise ValueError("no original native-selected ordinary members")
    module=work/"ordinary.bc"
    subprocess.run([LLVM/"llvm-link",*selected,"-o",module],cwd=source,check=True)
    return module


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--slot",type=int,choices=range(1,9),required=True)
    p.add_argument("--manifest",type=Path,required=True)
    p.add_argument("--retry-failed",action="store_true")
    p.add_argument("--target",action="append",help="Only the named native target, repeatable")
    args=p.parse_args()
    census=checked_manifest(args.manifest)
    rows=[r for r in census.values() if r["repo"]=="firedancer" and (r["configuration"]=="linux-aarch64-neoverse-clang18-tu"
          or r["configuration"] in {"contrib-llvm15","contrib-llvm15-ordinary"} and "rust-float" not in r["id"])]
    revision=subprocess.check_output(["git","rev-parse","HEAD"],cwd=source,text=True).strip()
    destination=OPTION/"fd-extra-native-pairs";destination.mkdir(exist_ok=True)
    attempts=OPTION/"fd-extra-native-replays";attempts.mkdir(exist_ok=True)
    sweep_run.PAIRED=OPTION/"sea-dsa/tools/seatypist/paired-shared.py"
    for row in sorted(rows,key=lambda r:(r["target"].startswith("bin/fd_curve"),r["id"])):
        if args.target and row["target"] not in args.target:
            continue
        if row["revision"]!=revision:raise ValueError("Firedancer source pin differs")
        uid=row["id"]
        path=attempts/(hashlib.sha256(uid.encode()).hexdigest()+".json")
        if args.retry_failed and (not path.is_file() or read(path).get("status")!="rebuild_failure"):
            continue
        receipt={"id":uid,"expected_sha256":row["sha256"]}
        with case_allocation(destination,uid,args.slot,2*1024**3) as lease:
            try:
                with tempfile.TemporaryDirectory(dir=STUDY/"tmp",prefix="extra-") as d, ExitStack() as stack:
                    work=Path(d)
                    module=(cross_module if row["kind"]=="translation-unit" else contributed)(row,stack,work)
                    got=sha(module)
                    selected=row if got==row["sha256"] else dict(row,id=uid+"@"+got,sha256=got,historical_results=[])
                    receipt.update(rebuilt_sha256=got,measured_id=selected["id"])
                    out=conduct(selected,module,OPTION/"shared-observer/seadsa-query-matrix",300,2048,True,destination,
                                lease,root_replay=checked_roots)
                    receipt["status"]=out["status"]
            except (OSError,ValueError,subprocess.SubprocessError) as e:
                receipt.update(status="rebuild_failure",reason=str(e)[-1600:])
        write(path,receipt)
        print(uid,receipt,flush=True)


if __name__=="__main__":main()
