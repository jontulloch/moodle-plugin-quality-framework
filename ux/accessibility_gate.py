"""Fail closed on required evidence; separate pilot execution from release readiness."""
import json
import sys
from pathlib import Path
from collections import Counter
from wcag_evidence import IDS
from behat_evidence import valid as valid_behat

POLICY=Path(__file__).with_name("accessibility-policy.json")
def evaluate(access,policy,baselines,behat,manual=None,*,installed="success",review_error=False,behat_records=None):
    blockers=[]
    reviews=[]
    def require(condition,message):
        if not condition:
            blockers.append(message)
    require(installed=="success","Installed browser workflow did not pass")
    require(not review_error,"Submitted manual evidence is invalid or stale")
    expected={(state,scope,kind) for state in policy["requiredStates"] for scope,kind in (("plugin","wcag"),("page","wcag"),("page","advisory"))}
    actual=Counter((s["state"],s["scope"],s["kind"]) for s in access.get("scans",[]))
    require(actual==Counter(expected),"Required axe scans missing, duplicated or unexpected")
    for s in access.get("scans",[]):
        valid=all(type(s.get(k)) is int and s[k]>=0 for k in ("passes","violations","incomplete","inapplicable"))
        require(valid and sum(s[k] for k in ("passes","violations","incomplete","inapplicable"))>0,"Empty or invalid axe rule evidence")
        if not valid:
            continue
        if s["kind"]=="wcag" and s["violations"]:
            message=f"Accessibility violations: {s['state']} / {s['scope']}"
            (blockers if s["scope"]=="plugin" or policy["blockFullPageFindings"] else reviews).append(message)
        if s["kind"]=="wcag" and s["incomplete"]:
            reviews.append(f"Unresolved automated rules: {s['state']} / {s['scope']}")
    for group,key in (("interactions","requiredInteractionIds"),("visualAccessibility","requiredVisualIds")):
        records=access.get(group,[])
        require(Counter(r.get("id") for r in records)==Counter(policy[key]),f"Unexpected or duplicate {group} evidence")
        for id in policy[key]:
            found=[r for r in records if r["id"]==id]
            require(len(found)==1 and found[0].get("status")=="Pass" and found[0].get("probe")==id.startswith("probe-"),f"Missing, invalid or failed {group}: {id}")
    require(Counter(p.get("name") for p in access.get("probes",[]))==Counter(policy["requiredAxeProbes"]),"Unexpected or duplicate axe probe evidence")
    for name in policy["requiredAxeProbes"]:
        found=[p for p in access.get("probes",[]) if p["name"]==name]
        require(len(found)==1 and found[0].get("detected") is True,f"Axe defect detection absent or failed: {name}")
    for name in ("initial","dialogue"):
        item=baselines.get(name,{})
        status=item.get("status","Untested")
        require(item.get("candidate") is True,f"Missing semantic candidate: {name}")
        require(status in ("Pass","Fail","Untested"),f"Invalid semantic result: {name}")
        if status=="Fail":
            blockers.append(f"Semantic regression: {name}")
        elif status!="Pass":
            (blockers if policy["requireApprovedBaselines"] else reviews).append(f"Approved semantic baseline outstanding: {name}")
    require(baselines.get("probeDetected") is True,"Semantic regression detector evidence missing or failed")
    if policy["requireBehat"]:
        require(behat=="success","Required Moodle-native Behat job did not pass")
        records=behat_records or []
        expected_matrix={(p,d) for p in ("8.3","8.4") for d in ("mariadb","pgsql")}
        require(Counter((r.get("php"),r.get("database")) for r in records)==Counter(expected_matrix) and all(valid_behat(r) for r in records),"Required native Behat scenario/step or enabled-axe evidence missing or invalid")
    complete=manual is not None and len(manual)==len(IDS) and {r["id"] for r in manual}==IDS and all(r["overall"] in ("Pass","N/A") for r in manual)
    if not complete:
        (blockers if policy["requireManualCompletion"] else reviews).append("Complete criterion-level human assessment outstanding")
    if manual and any(row.get("manual")=="Fail" or row.get("openIssue") for row in manual):
        blockers.append("Unresolved human accessibility failure or issue")
    return {"status":"Fail" if blockers else "Pass","releaseReadiness":"Blocked" if blockers else "Review required" if reviews else "Eligible for formal review","blockers":blockers,"reviews":reviews}

def read_behat(root):
    return [json.loads(p.read_text()) for p in sorted(root.glob("behat-evidence-*/*.json"))]

def main():
    root=Path(sys.argv[1])
    def read(name,default):
        matches=list(root.rglob(name))
        return json.loads(matches[0].read_text()) if len(matches)==1 else default
    access=read("accessibility-summary.json",{})
    baseline=read("semantic-baselines.json",{})
    manual=read("wcag-evidence.json",{})
    result=evaluate(access,json.loads(POLICY.read_text()),baseline,sys.argv[2],manual.get("criteria"),installed=sys.argv[3],review_error=manual.get("reviewError",True),behat_records=read_behat(root))
    (root/"accessibility-gate.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
    print(json.dumps(result,indent=2))
    return result["status"]!="Pass"
if __name__=="__main__":
    sys.exit(main())
