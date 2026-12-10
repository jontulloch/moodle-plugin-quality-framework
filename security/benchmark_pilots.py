"""Paired comparison of current standalone and consolidated synthetic pilots."""
import json
import os
import platform
import resource
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from moodle_pilots import DOMAINS
from pilot_shared import ROOT

def command(args):
    p=subprocess.run(args,cwd=ROOT,capture_output=True,text=True,timeout=120)
    if p.returncode:
        raise ValueError("Benchmark scanner failed")
    return p.stdout

def records(folder):
    return {f:json.loads((folder/(f+".json")).read_text()) for f in DOMAINS.values()}

def compare(left,right):
    if set(left)!=set(DOMAINS.values()) or set(right)!=set(left):
        raise ValueError("Benchmark domain coverage mismatch")
    for f in left:
        if left[f].get("status")!="Pass" or right[f].get("status")!="Pass" or left[f]!=right[f]:
            raise ValueError("Benchmark evidence differs")

def measure(mode,folder):
    start=time.perf_counter()
    before=resource.getrusage(resource.RUSAGE_CHILDREN)
    if mode=="standalone":
        for m,f in DOMAINS.items():
            command([sys.executable,str(ROOT/"security"/(m+"_pilot.py")),str(folder/(f+".json"))])
    else:
        command([sys.executable,str(ROOT/"security/moodle_pilots.py"),str(folder)])
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    return {"wallMs":round((time.perf_counter()-start)*1000),
            "childCpuMs":round(((after.ru_utime+after.ru_stime)-(before.ru_utime+before.ru_stime))*1000)}

def evaluate(samples,budget):
    if len(samples)!=3:
        raise ValueError("Expected three paired measurements")
    summary={}
    for mode in ("standalone","consolidated"):
        summary[mode]={k:statistics.median(p[mode][k] for p in samples) for k in ("wallMs","childCpuMs")}
    a=summary["standalone"]["wallMs"]; b=summary["consolidated"]["wallMs"]
    if a<=0 or b<=0:
        raise ValueError("Invalid wall time")
    violations=[]
    if b>budget["maxMedianConsolidatedWallMs"]:
        violations.append("Consolidated median wall time exceeds provisional budget")
    if b/a>budget["maxConsolidatedToStandaloneRatio"]:
        violations.append("Consolidated median exceeds provisional relative budget")
    return summary,violations

def main():
    out=Path(sys.argv[1])
    out.parent.mkdir(parents=True,exist_ok=True)
    result={"schemaVersion":1,"status":"Fail","testedRevision":os.getenv("GITHUB_SHA",""),"runId":os.getenv("GITHUB_RUN_ID",""),"samples":[],"limitation":"Three paired runs on small synthetic fixtures; current standalone versus current consolidated, not historical implementation. Child CPU includes subprocesses; peak RSS is a cumulative maximum for individual waited-for children on Linux, not aggregate concurrent memory or per-mode memory. No production-scale guarantee."}
    try:
        budget=json.loads((ROOT/"security/scanner-budgets.json").read_text())
        result["budget"]=budget
        result["environment"]={"python":platform.python_version(),"php":command(["php","-r","echo PHP_VERSION;"]).strip(),"system":platform.system(),"machine":platform.machine()}
        with tempfile.TemporaryDirectory() as d:
            for i in range(3):
                pair={}
                folders={m:Path(d)/str(i)/m for m in ("standalone","consolidated")}
                order=("standalone","consolidated") if i%2==0 else ("consolidated","standalone")
                for mode in order:
                    folders[mode].mkdir(parents=True)
                    pair[mode]=measure(mode,folders[mode])
                compare(records(folders["standalone"]),records(folders["consolidated"]))
                merged=json.loads((folders["consolidated"]/"scanner-consolidation.json").read_text())
                if merged["status"]!="Pass" or merged["metrics"]["inventoryCacheHits"]!=7:
                    raise ValueError("Unexpected consolidation evidence")
                pair["consolidatedPhpProcesses"]=merged["metrics"]["phpProcesses"]
                pair["inventoryCacheHits"]=merged["metrics"]["inventoryCacheHits"]
                pair["order"]=list(order)
                result["samples"].append(pair)
        result["median"],result["budgetWarnings"]=evaluate(result["samples"],budget)
        result["peakChildRssKiB"]=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        result["status"]="Pass"
    except Exception as exc:
        result["error"]=type(exc).__name__
    out.write_text(json.dumps(result,indent=2),encoding="utf-8")
    print(json.dumps(result))
    return result["status"]!="Pass"
if __name__=="__main__":
    sys.exit(main())
