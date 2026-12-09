"""Verify static entry point inventory against isolated controls."""
import json
import os
import subprocess
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def scan(path):
    p=subprocess.run(["php",str(ROOT/"security/entrypoint_inventory.php"),str(ROOT/path)],capture_output=True,text=True,timeout=60)
    if p.returncode:
        raise ValueError("Inventory execution failed")
    data=json.loads(p.stdout)
    scanned=data["scannedPhp"]
    excluded=data["excludedPhp"]
    entries=data["entries"]
    if not scanned or len(set(scanned))!=len(scanned) or len(set(excluded))!=len(excluded) or set(scanned)&set(excluded):
        raise ValueError("Invalid file inventory")
    if len({e["path"] for e in entries})!=len(entries) or any(e["path"] not in scanned or not e["kinds"] for e in entries):
        raise ValueError("Invalid entry inventory")
    return data
def signature(data):
    return {e["path"]:sorted(e["kinds"]) for e in data["entries"]}
def main():
    out=Path(sys.argv[1])
    out.parent.mkdir(parents=True,exist_ok=True)
    result={"schemaVersion":1,"status":"Fail","testedRevision":os.getenv("GITHUB_SHA",""),"runId":os.getenv("GITHUB_RUN_ID",""),"component":"local_qualitytest","limitation":"Heuristic static inventory, not proof of reachability or authorization. Guard names are signals only; comments and strings ignored, but declarations/methods and unreachable code may match. Dynamic registrations, indirect includes, JS routes and non-PHP files not assessed."}
    try:
        controls=scan("security/fixtures/entrypoints")
        normal=scan("fixtures/local_qualitytest")
        expected=json.loads((ROOT/"security/entrypoint-expectations.json").read_text())
        result.update(controls=controls,normal=normal)
        result["status"]="Pass" if signature(controls)==expected["controls"] and signature(normal)==expected["normal"] and controls["excludedPhp"]==["tests/ignored.php"] else "Fail"
    except Exception as exc:
        result["error"]=type(exc).__name__
    out.write_text(json.dumps(result,indent=2),encoding="utf-8")
    print(json.dumps({"status":result["status"],"controlEntries":len(result.get("controls",{}).get("entries",[])),"normalEntries":len(result.get("normal",{}).get("entries",[])),"error":result.get("error")}))
    return result["status"]!="Pass"
if __name__=="__main__":
    sys.exit(main())
