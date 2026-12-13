"""Rebuild and load one immutable scope after accepted Core ledger changes."""
from __future__ import annotations
import argparse,json,shlex,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--scenario",choices=("veritas","prevent"),required=True)
    ap.add_argument("--sequence",type=int,required=True)
    ap.add_argument("--core-python",default="python3.12",help="Python executable with the pinned lead Core package installed")
    ap.add_argument("--core-command",help="optional quoted executable and prefix arguments, followed by Core Python (for example a WSL environment)")
    a=ap.parse_args()
    if a.sequence<0:ap.error("sequence must be a non-negative accepted Core ledger cutoff")
    source=ROOT/"integration/lead-package/common/source"
    out=ROOT/"integration/exports"/f"{a.scenario}-{a.sequence}"
    core_command=shlex.split(a.core_command) if a.core_command else [a.core_python]
    if not core_command:ap.error("--core-command must include an executable")
    core_out=str(out)
    if Path(core_command[0]).name.lower() in {"wsl.exe","wsl"}:
        drive=out.drive.rstrip(":").lower();core_out=f"/mnt/{drive}/"+out.as_posix().split(":",1)[1].lstrip("/")
    export=subprocess.run([*core_command,"-m","aion.domains.convergence","graph-export","--scenario",a.scenario,"--sequence",str(a.sequence),"--out",core_out],cwd=source,text=True,capture_output=True)
    if export.returncode:
        sys.stderr.write(export.stdout);sys.stderr.write(export.stderr);raise SystemExit(export.returncode)
    load=subprocess.run([sys.executable,str(ROOT/"scripts/load_person3_projection.py"),str(out)],cwd=ROOT,text=True,capture_output=True)
    if load.returncode:
        sys.stderr.write(load.stdout);sys.stderr.write(load.stderr);raise SystemExit(load.returncode)
    try:report=json.loads(load.stdout)
    except json.JSONDecodeError as exc:raise SystemExit(f"loader returned invalid JSON: {exc}")
    report["refresh_mode"]="accepted-ledger full-scope rebuild; immutable prior scopes retained"
    report["export_command"]=[*core_command,"-m","aion.domains.convergence","graph-export","--scenario",a.scenario,"--sequence",str(a.sequence)]
    print(json.dumps(report,indent=2))
if __name__=="__main__":main()
