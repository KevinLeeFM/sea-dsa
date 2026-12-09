"""Reconstruct Firedancer's linked Rust executable and both native LLVM boundaries."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from sweep_census import OPTION, STUDY, read, sha, write
from sweep_inputs import LLVM, checked_manifest
from sweep_run import case_allocation, conduct
import sweep_run
from translation_replay import checked_roots


def install(work, recipe):
    env=dict(os.environ,RUSTUP_HOME=str(work/"rustup"),CARGO_HOME=str(work/"cargo"),TMPDIR=str(work))
    rustup=shutil.which("rustup")
    subprocess.run([rustup,*recipe["install"][1:]],cwd=work,env=env,check=True)
    compiler=Path(subprocess.check_output([rustup,"which","--toolchain","1.79.0","rustc"],env=env,text=True).strip())
    if sha(compiler)!=recipe["rustc_sha256"]:
        raise ValueError("unexpected Rust compiler")
    return compiler,env


def capture(work, compiler, env, src, tag):
    shim=work/"linker"
    shim.write_text("""#!/usr/bin/env python3
import json,os,sys
from pathlib import Path
args=sys.argv[1:]
if '-o' in args:
    Path(os.environ['LINK_ARGS']).write_text(json.dumps({'cwd':os.getcwd(),'args':args}))
args += ['--ld-path=' + os.environ['LINK_LLD'], '-Wl,--why-extract=' + os.environ['LINK_TRACE']]
os.execv(os.environ['LINK_CLANG'],[os.environ['LINK_CLANG'],*args])
""")
    shim.chmod(0o755)
    lld=STUDY/"firedancer/toolchains/llvm18/usr/lib/llvm-18/bin/ld.lld"
    env.update(LINK_ARGS=str(work/"arguments.json"),LINK_TRACE=str(work/"extracted.tsv"),
               LINK_LLD=str(lld.resolve(strict=True)),LINK_CLANG=str((LLVM/"clang").resolve(strict=True)))
    out=work/"output";out.mkdir()
    opts=["-C","lto=fat"] if tag=="fat-lto" else []
    subprocess.run([compiler,"-O",*opts,"--emit=link,llvm-bc","-C","save-temps=yes","-C","linker="+str(shim),
                    "-C","link-arg=-Wl,-Map="+str(work/"link.map"),"--out-dir",out,"contrib/test/rust-float/main.rs"],
                   cwd=src,env=env,check=True)
    if (out/"main").read_bytes()[:4]!=b"\x7fELF":
        raise ValueError("Rust compiler did not produce its native binary")
    if tag=="fat-lto":
        return out/"main.bc"
    invocation=read(work/"arguments.json")
    link_directory=Path(invocation["cwd"])
    extractions={}
    with (work/"extracted.tsv").open() as f:
        for row in csv.DictReader(f,delimiter="\t"):
            m=re.fullmatch(r"(.+)\(([^()]+)\)",row["extracted"])
            if not m:raise ValueError("unrecognized native extract")
            path=(link_directory / m[1]).resolve()
            members=extractions.setdefault(path,[])
            if m[2] in members:raise ValueError("duplicate extracted archive member")
            members.append(m[2])
    modules=[]
    processed=set()
    for arg in invocation["args"]:
        if arg.startswith("-"):
            continue
        native=(link_directory / arg).resolve()
        if native.suffix==".o" and native.name!="symbols.o":
            member=native.with_suffix(".bc")
            if not member.is_file():raise ValueError("missing Rust codegen unit "+str(member))
            modules.append(member)
        elif native in extractions:
            path=native.resolve()
            for name in extractions[path]:
                label=hashlib.sha256((str(path)+"\0"+name).encode()).hexdigest()
                obj=work/(label+".o");bc=work/(label+".bc")
                with obj.open("wb") as f:
                    subprocess.run([LLVM/"llvm-ar","p",path,name],stdout=f,check=True)
                result=subprocess.run([LLVM/"llvm-objcopy","--dump-section",".llvmbc="+str(bc),obj,work/"copy.o"],
                                      capture_output=True)
                if not result.returncode and bc.is_file() and bc.stat().st_size:
                    modules.append(bc)
                processed.add((path,name))
    if not modules or len(processed)!=sum(map(len,extractions.values())):
        raise ValueError("Rust native linker inputs do not reconcile")
    linked=work/"linked-rust.bc"
    subprocess.run([LLVM/"llvm-link",*modules,"-o",linked],check=True)
    return linked


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--slot",type=int,choices=range(1,9),required=True)
    cli.add_argument("--manifest",type=Path,required=True)
    cli.add_argument("contexts",nargs="+",choices=["ordinary","fat-lto"])
    args=cli.parse_args()
    census=checked_manifest(args.manifest)
    source=STUDY/"firedancer/source"
    recipe=read(STUDY/"results/repository-census/firedancer/rust-mixed-copy-source-replay.json")["source_replay"]
    if sha(source/"contrib/test/rust-float/main.rs")!=recipe["pinned_rust_source_sha256"]:
        raise ValueError("Rust source identity differs")
    actual=subprocess.check_output(["git","rev-parse","HEAD"],cwd=source,text=True).strip()
    dest=OPTION/"fd-rust-native-pairs";dest.mkdir(exist_ok=True)
    attempts=OPTION/"fd-rust-native-attempts";attempts.mkdir(exist_ok=True)
    sweep_run.PAIRED=OPTION/"sea-dsa/tools/seatypist/paired-shared.py"
    for tag in args.contexts:
        uid=f"firedancer/contrib-rust179-{tag}/bin/rust-float"
        item=census[uid]
        if item["revision"]!=actual:raise ValueError("wrong source revision")
        record={"id":uid,"expected_sha256":item["sha256"]}
        with case_allocation(dest,uid,args.slot,2*1024**3) as allocation:
            try:
                with tempfile.TemporaryDirectory(dir=STUDY/"tmp",prefix="rust-native-") as d:
                    work=Path(d)
                    compiler,env=install(work,recipe)
                    module=capture(work,compiler,env,source,tag)
                    actual_sha=sha(module)
                    record["regenerated_sha256"]=actual_sha
                    selected=item if actual_sha==item["sha256"] else dict(item,id=uid+"@"+actual_sha,sha256=actual_sha,historical_results=[])
                    outcome=conduct(selected,module,OPTION/"shared-observer/seadsa-query-matrix",300,2048,True,dest,
                                    allocation,root_replay=checked_roots)
                    record.update(status=outcome["status"],measured_id=selected["id"])
            except (ValueError,OSError,subprocess.SubprocessError) as e:
                record.update(status="rebuild_failure",reason=str(e)[-1000:])
        write(attempts/(tag+".json"),record)
        print(uid,record,flush=True)


if __name__=="__main__":main()
