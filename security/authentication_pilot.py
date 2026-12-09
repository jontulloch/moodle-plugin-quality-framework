"""Classify selected authentication signals; never certify access control."""
import json
import os
import subprocess
import sys
from pathlib import Path
from entrypoint_pilot import ROOT,scan
def assess(path):
    p=subprocess.run(["php",str(ROOT/"security/authentication_signals.php"),str(path)],capture_output=True,text=True,timeout=30)
    if p.returncode:
        raise ValueError("Authentication scan failed")
    row=json.loads(p.stdout)
    if row["classification"] not in {"early-direct-signal","late-direct-signal","conditional-or-indirect-signal","missing-direct-signal"} or row["assessment"]!="Review required":
        raise ValueError("Invalid authentication evidence")
    return row
def evaluate(root):
    base=ROOT/root
    inv=scan(root)
    rows=[]
    for e in inv["entries"]:
        path=e["path"]
        if "web-bootstrap-candidate" in e["kinds"]:
            rows.append({"path":path,**assess(base/path)})
        else:
            rows.append({"path":path,"classification":"contextual-review","assessment":"Review required","guards":[]})
    return rows
def signature(rows):
    return {r["path"]:r["classification"] for r in rows}
def main():
    out=Path(sys.argv[1])
    out.parent.mkdir(parents=True,exist_ok=True)
    result={"schemaVersion":1,"status":"Fail","testedRevision":os.getenv("GITHUB_SHA",""),"runId":os.getenv("GITHUB_RUN_ID",""),"component":"local_qualitytest","limitation":"Token sequencing only; no control-flow proof, guest policy, public-page approval, shared authentication, external authentication or capability verification. All entries require contextual review."}
    try:
        expected=json.loads((ROOT/"security/authentication-expectations.json").read_text())
        controls=evaluate("security/fixtures/authentication")
        normal=evaluate("fixtures/local_qualitytest")
        result.update(controls=controls,normal=normal)
        result["status"]="Pass" if signature(controls)==expected["controls"] and signature(normal)==expected["normal"] else "Fail"
    except Exception as exc:
        result["error"]=type(exc).__name__
    out.write_text(json.dumps(result,indent=2),encoding="utf-8")
    print(json.dumps({"status":result["status"],"controls":signature(result.get("controls",[])),"normal":signature(result.get("normal",[])),"error":result.get("error")}))
    return result["status"]!="Pass"
if __name__=="__main__":
    sys.exit(main())
