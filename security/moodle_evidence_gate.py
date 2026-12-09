"""Validate current-run pilot evidence, not plugin security assurance."""
import json
import os
import sys
from pathlib import Path

DOMAINS={"entrypoints":"entrypoint","authentication":"authentication","capabilities":"capability","contexts":"context","csrf":"csrf","api":"api","integrations":"integration","assessment":"assessment"}
ROOT=Path(__file__).resolve().parents[1]

def rows(data):
    entries=data if isinstance(data,list) else data["entries"]
    paths=[r["path"] for r in entries]
    if len(paths)!=len(set(paths)) or any(r.get("assessment")!="Review required" for r in entries):
        raise ValueError("Invalid entries")
    return set(paths)

def validate(folder,revision,run_id,job,root=ROOT):
    errors=[]
    if job!="success":
        errors.append("Security job not successful")
    if not revision or not run_id:
        errors.append("Missing execution identity")
    for filename,domain in DOMAINS.items():
        try:
            evidence=json.loads((folder/(filename+".json")).read_text())
            expected=json.loads((root/"security"/(domain+"-expectations.json")).read_text())
            if type(evidence.get("schemaVersion")) is not int or evidence["schemaVersion"]!=1 or evidence.get("status")!="Pass" or evidence.get("component")!="local_qualitytest" or evidence.get("testedRevision")!=revision or evidence.get("runId")!=run_id or evidence.get("error") or not evidence.get("limitation"):
                raise ValueError("Invalid execution metadata")
            for scope in ("controls","normal"):
                data=evidence[scope]
                if rows(data)!=set(expected[scope]):
                    raise ValueError("Incomplete or unexpected scope")
                if filename=="entrypoints":
                    actual={r["path"]:sorted(r["kinds"]) for r in data["entries"]}
                elif filename=="authentication":
                    actual={r["path"]:r["classification"] for r in data}
                elif filename=="capabilities":
                    actual={r["path"]:{"classification":r["classification"],"unresolvedLocal":r["unresolvedLocal"],"roleSignals":len(r["roleApiSignals"])} for r in data["entries"]}
                    if data["declarations"]!=(expected["declarations"] if scope=="controls" else []):
                        raise ValueError("Declaration mismatch")
                elif filename in ("contexts","csrf"):
                    actual={r["path"]:{k:r[k] for k in expected[scope][r["path"]]} for r in data["entries"]}
                    if filename=="csrf" and data["otherEntryCandidates"]!=(expected["otherControls"] if scope=="controls" else []):
                        raise ValueError("Other entry mismatch")
                else:
                    actual={r["path"]:r["signalIds"] for r in data["entries"]}
                    if scope=="controls" and data["excludedPhp"]!=expected["excludedControls"]:
                        raise ValueError("Exclusion mismatch")
                if actual!=expected[scope]:
                    raise ValueError("Control or normal evidence mismatch")
        except (OSError,ValueError,KeyError,TypeError,AttributeError):
            errors.append(filename+": missing, malformed, stale or inconsistent evidence")
    return {"schemaVersion":1,"status":"Fail" if errors else "Pass","assurance":"Review required","testedRevision":revision,"runId":run_id,"requiredDomains":list(DOMAINS),"blockers":errors}

def main():
    base=Path(sys.argv[1])
    result=validate(base/"security-pilot-evidence",os.getenv("GITHUB_SHA",""),os.getenv("GITHUB_RUN_ID",""),sys.argv[2])
    (base/"moodle-security-gate.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
    print(json.dumps(result))
    return result["status"]!="Pass"

if __name__=="__main__":
    sys.exit(main())
