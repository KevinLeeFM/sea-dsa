"""Regenerate the native seL4 artifacts and pass each exact LLVM input to the paired driver."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import sweep_run
from sweep_run import case_allocation, conduct, OBSERVER
from sweep_inputs import STUDY, checked_manifest
from sweep_census import OPTION, sha

SEL4 = (STUDY / 'mandatory/sel4').resolve()
KERNEL = SEL4 / 'sources/kernel'
DEPS = SEL4 / 'tmp'
LLVM = (STUDY / 'stellar-core/deps/usr/lib/llvm-18/bin').resolve()
MATRIX = {v['id']:v for v in json.loads((SEL4/'metadata/documented-standalone-matrix.json').read_text())}
TRIPLE = dict(X64='x86_64-none-elf', AARCH64='aarch64-none-elf', ARM='arm-none-eabi', RISCV64='riscv64-none-elf',
              ia32='i386-none-elf',x86_64='x86_64-none-elf',aarch32='arm-none-eabi',arm_hyp='arm-none-eabi',
              aarch64='aarch64-none-elf',riscv32='riscv32-none-elf',riscv64='riscv64-none-elf')

@contextmanager
def regenerate(item):
    _, cohort, profile = item['id'].split('/')
    consumer = cohort == 'consumer-library-cases'
    if cohort == 'feature-kernels':
        catalog=json.loads((STUDY/'results/repository-census/sel4/feature-kernels/manifest.json').read_text())
        settings=catalog['profiles'][profile]['settings']
        triple=TRIPLE[settings['KernelSel4Arch']]
        flags=['-D'+key+'='+value for key,value in settings.items()]
        stage=(STUDY/'tmp'/('sel4-kernel-'+profile)).resolve()
        build=stage/'build'
    else:
        stage=SEL4/'build'/(('libsel4-consumer-' if consumer else '')+profile)
        build=stage
        if profile in MATRIX:
            v=MATRIX[profile]
            flags=['-D'+key+'='+str(value) for key,value in v['options'].items()]
            triple=TRIPLE[v['arch']]
        else:
            flags=['-C',KERNEL/'configs'/(profile+'.cmake')]
            triple=TRIPLE[profile.split('_')[0]]
    stage.parent.mkdir(parents=True,exist_ok=True)
    stage.mkdir() # never remove a pre-existing or concurrently owned build
    try:
        build.mkdir(exist_ok=True)
        source=SEL4/'libsel4-consumer' if consumer else KERNEL
        if consumer:flags.append('-DSEL4_PIN_ROOT='+str(KERNEL))
        env=dict(os.environ,PATH=f"{LLVM}:{DEPS/'bin'}:{DEPS/'debs/deps/usr/bin'}:"+os.environ['PATH'],
                 LD_LIBRARY_PATH=f"{DEPS/'debs/deps/usr/lib/x86_64-linux-gnu'}:"+os.environ.get('LD_LIBRARY_PATH',''),
                 PYTHONPATH=str(DEPS/'python'),PYTHONDONTWRITEBYTECODE='1',TMPDIR=str(DEPS),CCACHE_DISABLE='1')
        def run(args):
            with tempfile.TemporaryFile(dir=build) as log:
                p=subprocess.run(args,cwd=build,env=env,stdout=log,stderr=subprocess.STDOUT,timeout=300)
                if p.returncode:
                    log.seek(max(0,log.tell()-3000))
                    raise RuntimeError(str(args[0])+': '+log.read().decode(errors='replace'))
        target='libsel4/libsel4.a' if consumer else 'kernel.elf'
        run(['cmake','-G','Ninja','-S',source,'-B',build,*flags,'-DCMAKE_TOOLCHAIN_FILE='+str(KERNEL/'llvm.cmake'),
             '-DTRIPLE='+triple,'-DCMAKE_EXE_LINKER_FLAGS_INIT=-fuse-ld=lld','-DCMAKE_EXPORT_COMPILE_COMMANDS=ON'])
        run(['ninja','-j1','-C',build,target]+([] if consumer else ['kernel_all_pp_wrapper']))
        db=json.loads((build/'compile_commands.json').read_text())
        if consumer:
            row,=[v for v in db if '/CMakeFiles/sel4.dir/' in v['command']]
        else:
            row,=[v for v in db if v['file']==str(build/'kernel_all.c') and 'CMakeFiles/kernel.elf.dir/' in v['command']]
        cmd=shlex.split(row['command'])
        module=build/('libsel4-c-member.bc' if consumer else 'kernel-c-member.bc')
        cmd[cmd.index('-o')+1]=str(module) if consumer else module.name
        run([*cmd,'-emit-llvm'])
        run([LLVM/'opt','-passes=verify','-disable-output',module])
        yield module
    finally:
        shutil.rmtree(stage)

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--observer',type=Path,default=OBSERVER)
    p.add_argument('--paired-driver',type=Path,default=sweep_run.PAIRED)
    p.add_argument('--frontend-replay',action='store_true')
    p.add_argument('--translation-replay',action='store_true')
    p.add_argument('--slot',type=int,choices=range(1,9),required=True)
    p.add_argument('--output', type=Path, default=OPTION/'sel4-ordinary-pairs')
    p.add_argument('--receipts', type=Path, default=OPTION/'sel4-replay-outcomes')
    p.add_argument('ids',nargs='*')
    args=p.parse_args()
    sweep_run.PAIRED = args.paired_driver.resolve(strict=True)
    provider = None
    if args.frontend_replay:
        from ordinary_flag_replay import checked_roots
        provider = checked_roots
    if args.translation_replay:
        from translation_replay import checked_roots as translated_roots
    manifest=checked_manifest(OPTION/'census-20261208-r2')
    out=args.output
    out.mkdir(exist_ok=True)
    attempts=args.receipts;attempts.mkdir(exist_ok=True)
    rows=[manifest[i] for i in args.ids] if args.ids else [x for x in manifest.values() if x['repo']=='sel4']
    rows.sort(key=lambda x:(x['configuration']!='consumer-library-cases','X64_verified' not in x['id'],x['id']))
    revision=subprocess.check_output(['git','rev-parse','HEAD'],cwd=KERNEL,text=True).strip()
    for row in rows:
        if revision!=row['revision']:raise ValueError('wrong seL4 source revision')
        id=row['id']; key=hashlib.sha256(id.encode()).hexdigest()
        path=attempts/(key+'.json')
        if path.exists() and json.loads(path.read_text()).get('status')=='paired':continue
        rec={'id':id,'expected_sha256':row['sha256']}
        with case_allocation(out,id,args.slot,1024**3) as allocation:
            try:
                with regenerate(row) as module:
                    h=sha(module)
                    rec['regenerated_sha256']=h
                    case=row
                    if h!=row['sha256']:
                        case=dict(row,id=id+'@'+h,sha256=h,historical_results=[])
                    current_provider=provider
                    if args.translation_replay and not row['id'].startswith('sel4/cases/X64'):
                        current_provider=translated_roots
                    result=conduct(case,module,args.observer.resolve(),300,1024,True,out,allocation,root_replay=current_provider)
                    rec['status']=result['status'] if case is row else 'rebuilt_with_different_hash'
                    rec['measured_id']=case['id']
                    if result.get('reason'):rec['reason']=result['reason']
            except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as e:
                rec.update(status='replay_failure',reason=str(e))
        path.write_text(json.dumps(rec)+'\n'); print(id,rec['status'],flush=True)
if __name__=='__main__':main()
