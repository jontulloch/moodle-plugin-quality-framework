"""Isolated local SAST pilot; no source snippets in exported evidence."""
import hashlib
import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "security/rules.json"
VERSION = "1.188.0"
EXPECTED = {r["id"]:r for r in json.loads(RULES.read_text())["rules"]}

def inspect(data, expected_paths):
    if not isinstance(data,dict) or data.get("errors") != []:
        raise ValueError("Scanner errors or invalid output")
    scanned = data.get("paths",{}).get("scanned")
    if isinstance(scanned,list):
        scanned=[Path(p).as_posix() for p in scanned]
    if not isinstance(scanned,list) or set(scanned) != set(expected_paths):
        raise ValueError("Scanner coverage differs from expected PHP/JS files")
    if len(scanned)!=len(set(scanned)):
        raise ValueError("Duplicate scanned path")
    findings=[]
    for item in data["results"]:
        rule=item["check_id"]
        item_path=Path(item["path"]).as_posix()
        if rule not in EXPECTED or item_path not in scanned:
            raise ValueError("Unexpected rule or path")
        findings.append({"rule":rule,"path":item_path,"line":item["start"]["line"],
            "severity":EXPECTED[rule]["severity"],"cwe":EXPECTED[rule]["metadata"]["cwe"]})
    return findings

def scan(target):
    scope=ROOT/target
    paths=sorted(str(p.relative_to(ROOT)) for p in scope.rglob("*") if p.is_file() and p.suffix in (".php",".js"))
    if not paths:
        raise ValueError("Empty scan scope")
    proc=subprocess.run(["semgrep","scan","--config",str(RULES),"--json","--strict",
        "--metrics=off","--disable-version-check","--no-git-ignore","--no-rewrite-rule-ids","--disable-nosem",
        *paths],cwd=ROOT,capture_output=True,text=True,timeout=180)
    if proc.returncode:
        raise ValueError("Scanner execution failed: exit "+str(proc.returncode))
    return {"scannedFiles":len(paths),"findings":inspect(json.loads(proc.stdout),paths)}

def evaluate(clean,defective,normal):
    probes=Counter(f["rule"] for f in defective["findings"])
    expected=Counter(EXPECTED.keys())
    # Each rule must detect its own isolated example exactly once.
    if clean["findings"] or probes!=expected:
        return "Fail"
    if any(f["severity"]=="ERROR" for f in normal["findings"]):
        return "Fail"
    return "Partial" if normal["findings"] else "Pass"

def main():
    out=Path(sys.argv[1])
    out.parent.mkdir(parents=True,exist_ok=True)
    result={"schemaVersion":1,"component":"local_qualitytest","testedRevision":os.getenv("GITHUB_SHA",""),
        "runId":os.getenv("GITHUB_RUN_ID",""),"tool":"Semgrep CE","version":VERSION,
        "ruleDigest":hashlib.sha256(RULES.read_bytes()).hexdigest(),"ruleCount":len(EXPECTED),
        "scope":"fixtures/local_qualitytest PHP and JavaScript files only",
        "status":"Fail","limitation":"Selected syntactic patterns and limited intraprocedural taint analysis only; no proof of exploitability or security compliance. Mustache/inline template JS and other file types excluded. All matches require contextual review."}
    stage="version"
    try:
        version=subprocess.check_output(["semgrep","--version"],text=True,timeout=60).strip()
        if version!=VERSION:
            raise ValueError("Unexpected scanner version")
        stage="clean"
        result["clean"]=scan("security/fixtures/clean")
        stage="defective"
        result["defective"]=scan("security/fixtures/defective")
        stage="normal"
        result["normal"]=scan("fixtures/local_qualitytest")
        stage="evaluate"
        result["status"]=evaluate(result["clean"],result["defective"],result["normal"])
    except (ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError) as exc:
        # Do not export raw exception contents, which may include source.
        result["error"]=type(exc).__name__
        result["stage"]=stage
        # Only allow known, source-free diagnostic messages.
        safe={"Scanner errors or invalid output","Scanner coverage differs from expected PHP/JS files","Duplicate scanned path","Unexpected rule or path","Empty scan scope","Unexpected scanner version"}
        if str(exc) in safe or (isinstance(exc,ValueError) and str(exc).startswith("Scanner execution failed: exit ")):
            result["diagnostic"]=str(exc)
    out.write_text(json.dumps(result,indent=2),encoding="utf-8")
    print(json.dumps({"status":result["status"],"ruleCount":result["ruleCount"],"error":result.get("error"),"stage":result.get("stage"),"diagnostic":result.get("diagnostic"),"completedScopes":[k for k in ("clean","defective","normal") if k in result],"scopeCounts":{k:{"files":result[k]["scannedFiles"],"findings":len(result[k]["findings"])} for k in ("clean","defective","normal") if k in result},"probeRules":sorted(f["rule"] for f in result.get("defective",{}).get("findings",[]))}))
    return result["status"]=="Fail"
if __name__=="__main__":
    sys.exit(main())
