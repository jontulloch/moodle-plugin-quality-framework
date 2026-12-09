"""Context and group evidence: selected static indicators, not access assurance."""
import json
import os
import subprocess
import sys
from pathlib import Path
from entrypoint_pilot import ROOT,scan
KEYS=("contexts","requestIdentifiers","groupApis","currentUserReferences","contextValidationSignals","capabilityContextCandidates","reviewFlags")
def evaluate(root):
    base=ROOT/root
    inv=scan(root)
    rows=[]
    for e in inv["entries"]:
        path=e["path"]
        if "web-bootstrap-candidate" not in e["kinds"]:
            continue
        p=subprocess.run(["php",str(ROOT/"security/context_signals.php"),str(base/path)],capture_output=True,text=True,timeout=30)
        if p.returncode:
            raise ValueError("Context scan failed")
        row=json.loads(p.stdout)
        if row["assessment"]!="Review required":
            raise ValueError("Invalid context assessment")
        for key in KEYS:
            if key in ("currentUserReferences","contextValidationSignals"):
                if type(row[key]) is not int or row[key]<0:
                    raise ValueError("Invalid count")
            elif not isinstance(row[key],list) or any(not isinstance(x,str) for x in row[key]) or row[key]!=sorted(set(row[key])):
                raise ValueError("Invalid signal inventory")
        rows.append({"path":path,**row})
    return {"entries":rows,"otherEntryCandidates":[e["path"] for e in inv["entries"] if "web-bootstrap-candidate" not in e["kinds"]]}
def signature(data):
    return {r["path"]:{k:r[k] for k in KEYS} for r in data["entries"]}
def main():
    out=Path(sys.argv[1])
    out.parent.mkdir(parents=True,exist_ok=True)
    result={"schemaVersion":1,"status":"Fail","component":"local_qualitytest","testedRevision":os.getenv("GITHUB_SHA",""),"runId":os.getenv("GITHUB_RUN_ID",""),"limitation":"Lexical indicators only. Simple variable associations are file-wide, not dataflow or control-flow proof. Request name matching is incomplete; group APIs and current-user references do not prove enforcement. Other entry candidates require review. No cross-context access test."}
    try:
        expected=json.loads((ROOT/"security/context-expectations.json").read_text())
        controls=evaluate("security/fixtures/contexts")
        normal=evaluate("fixtures/local_qualitytest")
        result.update(controls=controls,normal=normal)
        result["status"]="Pass" if signature(controls)==expected["controls"] and signature(normal)==expected["normal"] else "Fail"
    except Exception as exc:
        result["error"]=type(exc).__name__
    out.write_text(json.dumps(result,indent=2),encoding="utf-8")
    print(json.dumps({"status":result["status"],"controls":signature(result.get("controls",{"entries":[]})),"normal":signature(result.get("normal",{"entries":[]})),"error":result.get("error")}))
    return result["status"]!="Pass"
if __name__=="__main__":
    sys.exit(main())
