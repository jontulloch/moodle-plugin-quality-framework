"""Read-only, pinned upstream rule evaluation on synthetic files only."""
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
REGISTRY=ROOT/"security/upstream-sources.json"
def blob_id(data):
    return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()

def validate(source):
    # An explicit allowlist, not arbitrary repository URLs from registry entries.
    if source.get("id")!="semsec" or source.get("repository")!="RobustaStudio/semsec" or source.get("mode")!="candidate-only" or source.get("license")!="MIT":
        raise ValueError("Candidate source not approved for evaluation")
    c=source["candidate"]
    for k in ("revision","licenseBlob","ruleBlob"):
        if not re.fullmatch("[0-9a-f]{40}",c[k]):
            raise ValueError("Invalid immutable reference")
    if c["licensePath"]!="LICENSE" or c["rulePath"]!="php-web-taint.yaml" or c["ruleId"]!="robusta-php-extract-superglobal":
        raise ValueError("Candidate scope not approved")
    return c

def retrieve(source,c,path,expected):
    url="https://raw.githubusercontent.com/"+source["repository"]+"/"+c["revision"]+"/"+path
    with urllib.request.urlopen(url,timeout=20) as response:
        if response.geturl()!=url:
            raise ValueError("Unexpected redirect")
        data=response.read(512001)
    if len(data)>512000 or blob_id(data)!=expected:
        raise ValueError("Upstream content integrity mismatch")
    return data

def scan(config,path,rule_id):
    p=subprocess.run(["semgrep","scan","--config",str(config),"--json","--strict","--metrics=off",
        "--disable-version-check","--no-rewrite-rule-ids","--disable-nosem",path],cwd=ROOT,capture_output=True,text=True,timeout=90)
    if p.returncode:
        raise ValueError("Candidate scanner execution failed")
    data=json.loads(p.stdout)
    if data.get("errors")!=[] or set(Path(x).as_posix() for x in data.get("paths",{}).get("scanned",[]))!={path}:
        raise ValueError("Candidate scan scope invalid")
    results=data["results"]
    if any(x["check_id"]!=rule_id or Path(x["path"]).as_posix()!=path for x in results):
        raise ValueError("Unexpected candidate finding")
    return len(results)

def main():
    out=Path(sys.argv[1])
    out.parent.mkdir(parents=True,exist_ok=True)
    result={"schemaVersion":1,"status":"Untested","approval":"Not approved","source":"semsec","scope":"Two isolated static synthetic controls; no plugin source","limitation":"Candidate only; does not change approved rule results. No independent authorship or dataset provenance verification."}
    try:
        from ruamel.yaml import YAML
        source=next(s for s in json.loads(REGISTRY.read_text())["sources"] if s["id"]=="semsec")
        c=validate(source)
        result.update({"revision":c["revision"],"license":source["license"],"licenseBlob":c["licenseBlob"],"ruleBlob":c["ruleBlob"],"ruleId":c["ruleId"]})
        license_data=retrieve(source,c,c["licensePath"],c["licenseBlob"])
        if not license_data.startswith(b"MIT License"):
            raise ValueError("Unexpected licence text")
        rule_data=retrieve(source,c,c["rulePath"],c["ruleBlob"])
        doc=YAML(typ="safe").load(rule_data.decode())
        selected=[x for x in doc["rules"] if x["id"]==c["ruleId"]]
        if len(selected)!=1 or selected[0].get("languages")!=["php"] or not selected[0].get("metadata",{}).get("license","").startswith("MIT"):
            raise ValueError("Candidate rule metadata mismatch")
        with tempfile.TemporaryDirectory() as tmp:
            config=Path(tmp)/"candidate.json"
            config.write_text(json.dumps({"rules":selected}))
            (Path(tmp)/"LICENSE").write_bytes(license_data)
            result["cleanFindings"]=scan(config,"security/fixtures/candidate/clean.php",c["ruleId"])
            result["defectiveFindings"]=scan(config,"security/fixtures/candidate/defective.php",c["ruleId"])
        result["status"]="Pass" if result["cleanFindings"]==0 and result["defectiveFindings"]==1 else "Fail"
    except Exception as exc:
        result["error"]=type(exc).__name__
        result["status"]="Fail"
    out.write_text(json.dumps(result,indent=2),encoding="utf-8")
    print(json.dumps(result))
    return result["status"]!="Pass"
if __name__=="__main__":
    sys.exit(main())
