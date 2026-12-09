"""Static capability evidence; never equate a signal with authorization."""
import json
import os
import subprocess
import sys
from pathlib import Path
from entrypoint_pilot import ROOT,scan

def call(script,path):
    p=subprocess.run(["php",str(ROOT/"security"/script),str(path)],capture_output=True,text=True,timeout=30)
    if p.returncode:
        raise ValueError("Capability analysis failed")
    return json.loads(p.stdout)

def evaluate(root,prefix):
    base=ROOT/root
    inv=scan(root)
    declared=call("capability_declarations.php",base/"db/access.php") if (base/"db/access.php").exists() else []
    if not isinstance(declared,list) or len(declared)!=len(set(declared)):
        raise ValueError("Invalid capability declarations")
    rows=[]
    for e in inv["entries"]:
        path=e["path"]
        if "web-bootstrap-candidate" not in e["kinds"]:
            continue
        row=call("capability_signals.php",base/path)
        if row["assessment"]!="Review required" or row["classification"] not in {"early-direct-signal","late-direct-signal","non-enforcing-or-uncertain-signal","missing-direct-signal"}:
            raise ValueError("Invalid capability assessment")
        refs=row["references"]
        rows.append({"path":path,**row,"unresolvedLocal":sorted(set(x for x in refs if x.startswith(prefix) and x not in declared)),
            "externalReferences":sorted(set(x for x in refs if not x.startswith(prefix)))})
    return {"declarations":declared,"entries":rows,"otherEntryCandidates":[e["path"] for e in inv["entries"] if "web-bootstrap-candidate" not in e["kinds"]]}

def signature(data):
    return {r["path"]:{"classification":r["classification"],"unresolvedLocal":r["unresolvedLocal"],"roleSignals":len(r["roleApiSignals"])} for r in data["entries"]}

def main():
    out=Path(sys.argv[1])
    out.parent.mkdir(parents=True,exist_ok=True)
    result={"schemaVersion":1,"status":"Fail","component":"local_qualitytest","testedRevision":os.getenv("GITHUB_SHA",""),"runId":os.getenv("GITHUB_RUN_ID",""),"limitation":"Literal declaration keys and selected web-script signals only. No proof of authorization, capability applicability, context, role defaults or risk flags; external references not resolved. All results require contextual review."}
    try:
        expected=json.loads((ROOT/"security/capability-expectations.json").read_text())
        controls=evaluate("security/fixtures/capabilities","local/example:")
        normal=evaluate("fixtures/local_qualitytest","local/qualitytest:")
        result.update(controls=controls,normal=normal)
        result["status"]="Pass" if signature(controls)==expected["controls"] and signature(normal)==expected["normal"] and controls["declarations"]==expected["declarations"] and normal["declarations"]==[] else "Fail"
    except Exception as exc:
        result["error"]=type(exc).__name__
    out.write_text(json.dumps(result,indent=2),encoding="utf-8")
    print(json.dumps({"status":result["status"],"controls":signature(result.get("controls",{"entries":[]})),"normal":signature(result.get("normal",{"entries":[]})),"error":result.get("error")}))
    return result["status"]!="Pass"
if __name__=="__main__":
    sys.exit(main())
