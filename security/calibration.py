"""Read-only, reusable performance calibration; no threshold writes."""
import hashlib
import json
import math
import os
import statistics
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
POLICY=json.loads((ROOT/"security/calibration-policy.json").read_text())
BUDGET=json.loads((ROOT/"security/scanner-budgets.json").read_text())
ARTIFACT="scanner-calibration-sample"

def digest_workload():
    paths=set()
    for pattern in ("security/*.php","security/*_pilot.py","security/*_signals.php","security/*-expectations.json","security/pilot_shared.py","security/moodle_pilots.py","security/benchmark_pilots.py","security/fixtures/**/*.php","fixtures/local_qualitytest/**/*"):
        paths.update(p for p in ROOT.glob(pattern) if p.is_file() and not p.is_symlink())
    h=hashlib.sha256()
    for path in sorted(paths):
        h.update(str(path.relative_to(ROOT)).encode()+b"\0")
        h.update(hashlib.sha256(path.read_bytes()).digest())
    return h.hexdigest()

def stamp(value):
    dt=datetime.fromisoformat(value.replace("Z","+00:00"))
    if dt.tzinfo is None:
        raise ValueError("Missing timezone")
    return dt

def number(value):
    if type(value) not in (int,float) or not math.isfinite(value) or value<=0:
        raise ValueError("Invalid measurement")
    return value

def sample_from_benchmark(data,gate):
    if data.get("status")!="Pass" or gate.get("status")!="Pass" or data.get("runId")!=gate.get("runId") or data.get("testedRevision")!=gate.get("testedRevision"):
        raise ValueError("Unverified benchmark")
    if data["runId"]!=os.environ["GITHUB_RUN_ID"] or data["testedRevision"]!=os.environ["GITHUB_SHA"]:
        raise ValueError("Wrong execution")
    if len(data["samples"])!=3:
        raise ValueError("Missing benchmark pairs")
    a=statistics.median(number(p["standalone"]["wallMs"]) for p in data["samples"])
    b=statistics.median(number(p["consolidated"]["wallMs"]) for p in data["samples"])
    if a!=data["median"]["standalone"]["wallMs"] or b!=data["median"]["consolidated"]["wallMs"]:
        raise ValueError("Inconsistent median")
    env={**data["environment"],"runnerOS":os.environ.get("RUNNER_OS",""),"runnerArch":os.environ.get("RUNNER_ARCH",""),"imageOS":os.environ.get("ImageOS",""),"imageVersion":os.environ.get("ImageVersion","")}
    if not all(isinstance(v,str) and v for v in env.values()):
        raise ValueError("Incomplete environment")
    return {"schemaVersion":1,"runId":data["runId"],"testedRevision":data["testedRevision"],"workloadDigest":digest_workload(),"environment":env,"metrics":{"wallMs":b,"relativeWall":b/a}}

def percentile95(values):
    return sorted(values)[math.ceil(.95*len(values))-1]

def analyse(samples,policy=POLICY,budget=BUDGET):
    groups={}
    seen=set()
    for sample in samples:
        rid=sample["runId"]
        if rid in seen:
            raise ValueError("Duplicate run")
        seen.add(rid)
        key=json.dumps([sample["workloadDigest"],sample["environment"]],sort_keys=True)
        groups.setdefault(key,[]).append(sample)
    reports=[]
    for key,items in sorted(groups.items()):
        items=sorted(items,key=lambda x:stamp(x["createdAt"]))
        span=(stamp(items[-1]["createdAt"])-stamp(items[0]["createdAt"])).total_seconds()/86400
        ready=len(items)>=policy["minRuns"] and span>=policy["minSpanDays"]
        metrics={}
        for name,rule in policy["metrics"].items():
            values=[number(x["metrics"][name]) for x in items]
            p95=percentile95(values)
            current=number(budget[rule["budgetKey"]])
            step=rule["roundTo"]
            candidate=round(math.ceil(p95*(1+policy["safetyMargin"])/step)*step,6)
            split=max(1,len(values)//3)
            early=statistics.median(values[:split]);recent=statistics.median(values[-split:])
            deteriorating=recent/early>policy["maxRecentMedianRatio"]
            decision="Collect more evidence" if not ready else "Investigate deterioration" if deteriorating else "Retain current threshold; investigate if needed" if candidate>=current else "Propose tightening for human review"
            metrics[name]={"median":statistics.median(values),"p95":p95,"min":min(values),"max":max(values),"earlyMedian":early,"recentMedian":recent,"current":current,"candidate":candidate,"decision":decision}
        reports.append({"workloadDigest":items[0]["workloadDigest"],"environment":items[0]["environment"],"runs":len(items),"spanDays":round(span,2),"eligibleForReview":ready,"metrics":metrics})
    return reports

def gh(*args):
    p=subprocess.run(["gh",*args],capture_output=True,text=True,timeout=60)
    if p.returncode:
        raise ValueError("GitHub evidence request failed")
    return p.stdout

def collect():
    repo=os.environ["GITHUB_REPOSITORY"]
    branch=gh("api",f"repos/{repo}","--jq",".default_branch").strip()
    since=(datetime.now(timezone.utc)-timedelta(days=POLICY["lookbackDays"])).strftime("%Y-%m-%d")
    runs=json.loads(gh("api","--method","GET",f"repos/{repo}/actions/workflows/quality-pilot.yml/runs","-f",f"branch={branch}","-f","status=success","-f",f"created=>={since}","-f","per_page=100","--paginate","--slurp"))
    flat=[r for page in runs for r in page["workflow_runs"]]
    truncated=len(flat)>POLICY["maxRuns"]
    samples=[];missing=0;rejected=0
    for run in flat[:POLICY["maxRuns"]]:
        if run["event"] not in ("push","workflow_dispatch","schedule") or run["head_branch"]!=branch or run["conclusion"]!="success":
            continue
        rid=str(run["id"])
        try:
            with tempfile.TemporaryDirectory() as d:
                gh("run","download",rid,"--repo",repo,"--name",ARTIFACT,"--dir",d)
                path=Path(d)/"sample.json"
                if not path.is_file() or path.is_symlink() or path.stat().st_size>20000:
                    raise ValueError("Invalid sample file")
                row=json.loads(path.read_text())
        except (OSError,ValueError,subprocess.TimeoutExpired):
            missing+=1
            continue
        try:
            if row["schemaVersion"]!=1 or row["runId"]!=rid or row["testedRevision"]!=run["head_sha"] or len(row["workloadDigest"])!=64:
                raise ValueError("Wrong sample identity")
            for name in POLICY["metrics"]:
                number(row["metrics"][name])
            row["createdAt"]=run["created_at"]
            samples.append(row)
        except (KeyError,TypeError,ValueError):
            rejected+=1
    return samples,{"defaultBranch":branch,"missingOrUnavailable":missing,"rejected":rejected,"truncated":truncated}

def main():
    mode=sys.argv[1];out=Path(sys.argv[2]);out.mkdir(parents=True,exist_ok=True)
    if mode=="sample":
        base=Path(sys.argv[3])
        row=sample_from_benchmark(json.loads((base/"security-pilot-evidence/scanner-benchmark.json").read_text()),json.loads((base/"moodle-security-gate.json").read_text()))
        (out/"sample.json").write_text(json.dumps(row,indent=2))
        print("Calibration sample prepared; eligibility depends on completed workflow success.")
    elif mode=="review":
        result={"schemaVersion":1,"status":"Fail","policy":POLICY,"limitation":"Rolling artifact history, exact cohorts, no automatic changes. 30 runs is an initial review opportunity, not a statistically stable tail estimate."}
        try:
            samples,coverage=collect()
            result.update(coverage=coverage,cohorts=analyse(samples),status="Pass")
            (out/"history.json").write_text(json.dumps(samples,indent=2))
        except Exception as exc:
            result["error"]=type(exc).__name__
        (out/"review.json").write_text(json.dumps(result,indent=2))
        lines=["# Scanner threshold calibration",f"Review execution: {result['status']}","No thresholds changed."]
        for cohort in result.get("cohorts",[]):
            lines.append(f"## Cohort: {cohort['runs']} runs over {cohort['spanDays']} days")
            for metric,record in cohort["metrics"].items():
                lines.append(f"- {metric}: median {record['median']:.3f}; p95 {record['p95']:.3f}; current {record['current']}; candidate {record['candidate']}; {record['decision']}.")
        if not result.get("cohorts"):
            lines.append("No comparable samples available yet.")
        lines.append("Coverage: "+json.dumps(result.get("coverage",{})))
        report="\n".join(lines)+"\n"
        (out/"review.md").write_text(report)
        if os.getenv("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"],"a") as f:f.write(report)
        print(report)
        return result["status"]!="Pass"
    else:
        raise ValueError("Unknown mode")
    return 0

if __name__=="__main__":
    sys.exit(main())
