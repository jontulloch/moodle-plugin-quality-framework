"""Inventory external-function and integration signals without executing source."""
import json
import os
import subprocess
import sys
from pathlib import Path
from entrypoint_pilot import ROOT,scan

def evaluate(root):
    base=ROOT/root
    inv=scan(root)
    rows=[]
    for path in inv["scannedPhp"]:
        p=subprocess.run(["php",str(ROOT/"security/integration_signals.php"),str(base/path),path],capture_output=True,text=True,timeout=30)
        if p.returncode:
            raise ValueError("Integration scan failed")
        row=json.loads(p.stdout)
        if row["assessment"]!="Review required":
            raise ValueError("Invalid assessment")
        ids=row["signalIds"]
        if not isinstance(ids,list) or any(not isinstance(x,str) for x in ids) or ids!=sorted(set(ids)):
            raise ValueError("Invalid signal inventory")
        if not isinstance(row["signals"],list) or any(type(x.get("line")) is not int or x["line"]<1 for x in row["signals"]) or sorted(set(x["id"] for x in row["signals"]))!=ids:
            raise ValueError("Invalid signal locations")
        rows.append({"path":path,**row})
    return {"entries":rows,"excludedPhp":inv["excludedPhp"]}

def signature(data):
    return {r["path"]:r["signalIds"] for r in data["entries"]}

def main():
    out=Path(sys.argv[1])
    out.parent.mkdir(parents=True,exist_ok=True)
    result={"schemaVersion":1,"status":"Fail","component":"local_qualitytest","testedRevision":os.getenv("GITHUB_SHA",""),"runId":os.getenv("GITHUB_RUN_ID",""),"limitation":"Selected lexical signals only. No registration-to-method resolution, actual exposure, authorization, SSRF validation, credential safety, external dataflow, AI data transfer or runtime service verification. No endpoints or payloads exported."}
    try:
        expected=json.loads((ROOT/"security/integration-expectations.json").read_text())
        controls=evaluate("security/fixtures/integrations")
        normal=evaluate("fixtures/local_qualitytest")
        result.update(controls=controls,normal=normal)
        result["status"]="Pass" if signature(controls)==expected["controls"] and signature(normal)==expected["normal"] and controls["excludedPhp"]==expected["excludedControls"] else "Fail"
    except Exception as exc:
        result["error"]=type(exc).__name__
    out.write_text(json.dumps(result,indent=2),encoding="utf-8")
    print(json.dumps({"status":result["status"],"controls":signature(result.get("controls",{"entries":[]})),"normal":signature(result.get("normal",{"entries":[]})),"error":result.get("error")}))
    return result["status"]!="Pass"
if __name__=="__main__":
    sys.exit(main())
