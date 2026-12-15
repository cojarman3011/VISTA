"""Optional isolated Ghidra static analysis. Refuses to run without bubblewrap."""
import os, shutil, subprocess, tempfile, signal
from pathlib import Path

def analyze(store,ident):
    from vista_core import get_sample
    m=get_sample(store,ident)
    if not m:raise ValueError('Unknown sample')
    if not any(m['format'].startswith(x) for x in ('ELF','Windows PE','Mach-O')):raise ValueError('No supported executable loader; use byte workspace')
    home=os.getenv('VISTA_GHIDRA_HOME','');gh=Path(home).resolve()
    if not home or not (gh/'support/analyzeHeadless').is_file() or not shutil.which('bwrap'):raise ValueError('Configure VISTA_GHIDRA_HOME and install bubblewrap; no unsafe fallback')
    if not gh.is_relative_to(Path('/opt')):raise ValueError('Install Ghidra under /opt for isolation')
    scripts=Path(__file__).resolve().parent/'ghidra_scripts';sample=store.root/'binaries'/ident/'sample.bin'
    with tempfile.TemporaryDirectory(dir=store.root) as tmp:
        cmd=['bwrap','--unshare-all','--die-with-parent','--new-session','--clearenv','--setenv','PATH','/usr/bin:/bin','--setenv','HOME','/work','--setenv','TMPDIR','/tmp','--ro-bind','/usr','/usr','--ro-bind-try','/bin','/bin','--ro-bind-try','/lib','/lib','--ro-bind-try','/lib64','/lib64','--proc','/proc','--dev','/dev','--tmpfs','/tmp','--dir','/etc','--ro-bind-try','/etc/java-21-openjdk','/etc/java-21-openjdk','--ro-bind-try','/etc/java-17-openjdk','/etc/java-17-openjdk','--ro-bind',str(gh),'/ghidra','--ro-bind',str(scripts),'/scripts','--ro-bind',str(sample),'/sample.bin','--bind',tmp,'/work','--chdir','/work','/ghidra/support/analyzeHeadless','/work','Vista','-import','/sample.bin','-scriptPath','/scripts','-postScript','VistaReport.java','/work/report.txt','-analysisTimeoutPerFile','60','-max-cpu','2','-deleteProject']
        with open(Path(tmp)/'log.txt','wb') as log:
            proc=subprocess.Popen(cmd,stdout=log,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL,start_new_session=True)
            try:code=proc.wait(timeout=120)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid,signal.SIGKILL);proc.wait();raise ValueError('Ghidra analysis timeout')
        p=Path(tmp)/'report.txt'
        if code or not p.is_file():raise ValueError('Ghidra failed in isolation; check local dependencies and executable format')
        with p.open('rb') as f:report=f.read(1024*1024).decode('utf-8','replace')
        (sample.parent/'ghidra-report.txt').write_text(report,encoding='utf-8');return {'report':report}
