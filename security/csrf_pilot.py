"""Selected CSRF and mutation indicators; not request-integrity assurance."""
import json
import os
import subprocess
import sys
from pathlib import Path
from entrypoint_pilot import ROOT,scan
KEYS=("classification","mutationNames","methodSignals","formSignals","reviewFlags")
def evaluate(root):
    base=ROOT/root
    inv=scan(root)
    rows=[]
    for e in inv["entries"]:
        path=e["path"]
        if "web-bootstrap-candidate" not in e["kinds"]:
            continue
        p=subprocess.run(["php",str(ROOT/"security/csrf_signals.php"),str(base/path)],capture_output=True,text=True,timeout=30)
        if p.returncode:
            raise ValueError("CSRF scan failed")
        row=json.loads(p.stdout)
        if row["assessment"]!="Review required":
            raise ValueError("Invalid CSRF assessment")
        for key in KEYS:
            if key=="classification":
                if row[key] not in {"no-selected-mutation","early-enforcement-signal","late-enforcement-signal","non-enforcing-or-uncertain-signal","missing-session-key-signal"}:
                    raise ValueError("Invalid classification")
            elif not isinstance(row[key],list) or any(not isinstance(x,str) for x in row[key]) or row[key]!=sorted(set(row[key])):
                raise ValueError("Invalid signal inventory")
        rows.append({"path":path,**row})
    return {"entries":rows,"otherEntryCandidates":[e["path"] for e in inv["entries"] if "web-bootstrap-candidate" not in e["kinds"]]}
def signature(data):
    return {r["path"]:{k:r[k] for k in KEYS} for r in data["entries"]}
def main():
    out=Path(sys.argv[1])
    out.parent.mkdir(parents=True,exist_ok=True)
    result={"schemaVersion":1,"status":"Fail","component":"local_qualitytest","testedRevision":os.getenv("GITHUB_SHA",""),"runId":os.getenv("GITHUB_RUN_ID",""),"limitation":"Selected lexical mutation names and request indicators only; no control-flow, HTTP-method enforcement, form protection or session-key validity proof. No-selected-mutation is not N/A. Non-web entry candidates remain contextual review."}
    try:
        expected=json.loads((ROOT/"security/csrf-expectations.json").read_text())
        controls=evaluate("security/fixtures/csrf")
        normal=evaluate("fixtures/local_qualitytest")
        result.update(controls=controls,normal=normal)
        result["status"]="Pass" if signature(controls)==expected["controls"] and signature(normal)==expected["normal"] and controls["otherEntryCandidates"]==expected["otherControls"] and normal["otherEntryCandidates"]==[] else "Fail"
    except Exception as exc:
        result["error"]=type(exc).__name__
    out.write_text(json.dumps(result,indent=2),encoding="utf-8")
    print(json.dumps({"status":result["status"],"controls":signature(result.get("controls",{"entries":[]})),"normal":signature(result.get("normal",{"entries":[]})),"error":result.get("error")}))
    return result["status"]!="Pass"
if __name__=="__main__":
    sys.exit(main())
