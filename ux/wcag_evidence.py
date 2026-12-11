"""Version-bound reviewer evidence and scoped automated evidence; no certification."""
import datetime
import json
import re
from pathlib import Path
from collections import Counter

INVENTORY=json.loads((Path(__file__).parent/"wcag22-aa.json").read_text())["criteria"]
IDS={c["id"] for c in INVENTORY}
STATUSES={"Pass","Partial","Fail","Untested","N/A"}
def nonempty(v):
    return isinstance(v,str) and bool(v.strip())
def review_record(path,commit):
    if not path.exists():
        return {}, "No manual record supplied.", []
    data=json.loads(path.read_text())
    if not isinstance(data,dict) or data.get("schemaVersion")!=1:
        raise ValueError("Unsupported manual review format")
    if data.get("subjectCommit")!=commit or not re.fullmatch(r"[0-9a-f]{40}",commit or ""):
        return {}, "Manual record belongs to a different or unidentified revision; not used.", []
    for key in ("reviewer","reviewerRole","date","pluginVersion","scope","environment"):
        if not nonempty(data.get(key)):
            raise ValueError("Missing review metadata: "+key)
    datetime.date.fromisoformat(data["date"])
    records=data.get("criteria",{})
    if not isinstance(records,dict) or not set(records)<=IDS:
        raise ValueError("Unknown WCAG criterion")
    for key,row in records.items():
        if not isinstance(row,dict) or row.get("status") not in STATUSES:
            raise ValueError("Invalid review status: "+key)
        if row["status"]!="Untested" and (not nonempty(row.get("evidence")) or not nonempty(row.get("notes"))):
            raise ValueError("Missing evidence or rationale: "+key)
    issues=data.get("issues",[])
    if not isinstance(issues,list):
        raise ValueError("Issues must be a list")
    for issue in issues:
        if not isinstance(issue,dict) or issue.get("criterion") not in IDS or issue.get("severity") not in ("Critical","High","Medium","Low") or issue.get("status") not in ("Open","Resolved"):
            raise ValueError("Invalid issue")
        for key in ("description","action","owner","evidence"):
            if not nonempty(issue.get(key)):
                raise ValueError("Incomplete issue: "+key)
    return records, f"Reviewer: {data['reviewer']} ({data['reviewerRole']}); date: {data['date']}; version: {data['pluginVersion']}; scope: {data['scope']}; environment: {data['environment']}. Submitted record; identity and evidence not independently verified.", issues

def matrix(access,records,issues):
    rows=[]
    for criterion in INVENTORY:
        key=criterion["id"]
        counts=access.get("criteria",{}).get(key,{})
        tests=[t for group in ("interactions","visualAccessibility") for t in access.get(group,[]) if not t.get("probe") and key in t.get("criteria",[])]
        auto_fail=bool(counts.get("violations") or any(t.get("status")=="Fail" for t in tests))
        page=access.get("pageCriteria",{}).get(key,{})
        auto_review=bool(counts.get("incomplete") or page.get("incomplete") or page.get("violations"))
        auto_pass=bool(counts.get("passes") or any(t.get("status")=="Pass" for t in tests))
        auto="Issues detected" if auto_fail else "Review needed" if auto_review else "Evidence available" if auto_pass else "Not exercised"
        manual=records.get(key,{"status":"Untested"})
        m=manual["status"]
        open_issue=any(i["criterion"]==key and i["status"]=="Open" for i in issues)
        overall="Fail" if auto_fail or m=="Fail" or open_issue else "Partial" if auto_review or m=="Partial" or (auto_pass and m=="Untested") or (m=="N/A" and auto_pass) else m if m in ("Pass","N/A") else "Untested"
        rows.append({**criterion,"automated":auto,"manual":m,"overall":overall,
                     "counts":counts,"pageCounts":page,"tests":[{"id":t["id"],"status":t["status"]} for t in tests],
                     "openIssue":open_issue,"notes":manual.get("notes",""),"evidence":manual.get("evidence","")})
    return rows

def counts(rows):
    return dict(Counter(r["overall"] for r in rows))
