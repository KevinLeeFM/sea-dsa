"""Rebuild an occupied native configuration with a private build tree."""
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys

from sweep_census import STUDY, read, sha, write
from sweep_inputs import LLVM


def reconstruct(profile, row, work):
    if profile not in {"linux_clang_minimal", "linux_clang_noarch64"}:
        raise ValueError("private native view supports the two retained native configurations")
    real = STUDY / "firedancer"
    src = real / "source"
    view = work/"fd-view"
    view.mkdir()
    source = view/"source"
    source.mkdir()
    for item in src.iterdir():
        if item.name in ("src", "config", "contrib"):
            subprocess.run(["cp", "-a", "--reflink=auto", item, source/item.name], check=True)
        elif item.name != "build":
            (source/item.name).symlink_to(item.resolve(),target_is_directory=item.is_dir())
    (source/"build").mkdir()
    (view/"ordinary/replay").mkdir(parents=True)
    (view/"tmp").mkdir()
    recipe = work/"frozen-recipe.json"
    write(recipe, row)
    env = dict(os.environ, FD_STUDY_ROOT=str(view), GIT_WORK_TREE=str(src), GIT_DIR=str(src/".git"),
               GIT_OPTIONAL_LOCKS="0", TMPDIR=str(work), PYTHONDONTWRITEBYTECODE="1")
    outcome = subprocess.run([sys.executable,"-B",Path(__file__).resolve(),profile,recipe,work],
                             env=env, capture_output=True, text=True)
    if outcome.returncode:
        raise RuntimeError(outcome.stderr[-1600:])
    return work/"registered.bc"


def build(profile, row, work):
    real = STUDY / "firedancer"
    sys.path.insert(0,str(real))
    from register import SRC, get_executable, is_bitcode
    if SRC.resolve() != (work/"fd-view/source").resolve():
        raise ValueError("Firedancer helper opened the wrong native checkout")
    legacy = Path("/home/k323lee/llvm-project/build/bin")
    compiler = real/"toolchain.py"
    relative = Path("build") / profile / row["target"]
    target = SRC / relative
    make = ["make","-j1","VERBOSE=1","MACHINE="+profile,"EXTRAS=","BUILDDIR="+profile,
            "CC="+str(compiler),"LD="+str(compiler),"AR="+str(legacy/"llvm-ar"),str(relative)]
    env = dict(os.environ,FD_STUDY_LLVM=str(legacy),FD_STUDY_IR_ONLY="1",LC_ALL="C")
    with (work/"native.log").open("w+b") as out:
        build = subprocess.run(make,cwd=SRC,env=env,stdout=out,stderr=subprocess.STDOUT)
        if build.returncode:
            captured=Path(str(target)+".bc")
            if not (row["configuration"] == profile and is_bitcode(captured) and sha(captured)==row["sha256"]):
                out.seek(max(0,out.tell()-1500))
                raise RuntimeError(out.read().decode(errors="replace"))
    final = work/"registered.bc"
    if row["kind"] == "translation-unit":
        if not is_bitcode(target):raise ValueError("native TU produced no LLVM")
        os.link(target,final)
        return
    context = dict(row, configuration=profile)
    if row["kind"] == "static-library":
        command=real/"commands"/profile/(row["target"]+".json")
        context["commands_path"]=str(command)
        if row["configuration"] == profile:
            argv=read(command)["argv"]
            subprocess.run([*argv[:argv.index("-o")],"-o",final],cwd=SRC,env=env,check=True)
            return
    else:
        module=get_executable(str(relative),context)
        if not module:raise ValueError("native link supplied no LLVM capture")
        if row["configuration"] == profile:
            os.link(module,final)
            return
    tools=runpy.run_path(str(real/"ordinary-inputs.py"))
    members,_=tools["members"](context)
    inputs=[tools["emit_object"](profile,member,flags,env)[0] for member,flags in members.items()]
    inputs=[path for path in inputs if path]
    if not inputs:raise ValueError("native linker selected no LLVM members")
    subprocess.run([LLVM/"llvm-link",*inputs,"-o",final],cwd=SRC,env=env,check=True)


if __name__ == "__main__":
    profile, recipe, scratch = sys.argv[1:]
    build(profile,read(Path(recipe)),Path(scratch))
