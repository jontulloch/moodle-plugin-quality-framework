"""Summarise actual axe evidence without claiming WCAG conformance."""
import json
import re
from pathlib import Path

root=Path(__file__).resolve().parent/"results"
source=root/"accessibility"
scans=[]
probes=[]
criteria={}
page_criteria={}
for path in sorted(source.glob("*.json")):
    item=json.loads(path.read_text())
    if item["kind"]=="probe":
        probes.append(item)
        continue
    result=item["result"]
    summary={k:item[k] for k in ("kind","state","scope")}
    for outcome in ("passes","violations","incomplete","inapplicable"):
        rules=result[outcome]
        if not isinstance(rules,list):
            raise ValueError("Invalid axe rule collection: "+outcome)
        summary[outcome]=len(rules)
        if item["kind"]!="wcag":
            continue
        for rule in rules:
            for tag in rule.get("tags",[]):
                match=re.fullmatch(r"wcag([1-4])([0-9])([0-9]+)",tag)
                if not match:
                    continue
                criterion=".".join(match.groups())
                bucket=(criteria if item["scope"]=="plugin" else page_criteria).setdefault(criterion,{"passes":0,"violations":0,"incomplete":0,"inapplicable":0})
                bucket[outcome]+=1
    summary["findings"]=[{"rule":r["id"],"description":r["help"],"impact":r.get("impact"),"nodes":len(r["nodes"])} for r in result.get("violations",[])]
    scans.append(summary)
expected={(state,scope) for state in ("all","action","strength") for scope in ("plugin","page")}
observed={(s["state"],s["scope"]) for s in scans if s["kind"]=="wcag"}
plugin=[s for s in scans if s["kind"]=="wcag" and s["scope"]=="plugin"]
page=[s for s in scans if s["kind"]=="wcag" and s["scope"]=="page"]
def status(items,scope):
    if any(s["violations"] for s in items):
        return "Fail" if scope=="plugin" else "Partial"
    if len(items)!=3:
        return "Untested"
    return "Partial" if any(s["incomplete"] for s in items) else "Pass"
out={"pluginStatus":status(plugin,"plugin"),"pageStatus":status(page,"page"),
     "complete":expected==observed,"scans":scans,"probes":probes,"criteria":criteria,"pageCriteria":page_criteria,
     "probeStatus":"Fail" if any(not p["detected"] for p in probes) else "Pass" if len(probes)==3 else "Untested",
     "limitation":"Counts are rule outcomes across scans, not unique defects or WCAG conformance. Page-wide findings require attribution. Deliberate defects are excluded from normal findings."}
interaction_ids={"keyboard-disclosure","dialogue-focus","form-status","semantics","focus-exposed-320","focus-exposed-1280"}
probe_ids={"probe-keyboard-trap","probe-obscured-focus","probe-missing-status"}
interactions=[json.loads(p.read_text()) for p in sorted((root/"interactions").glob("*.json"))]
def interaction_status(ids):
    records=[r for r in interactions if r["id"] in ids]
    if any(r["status"]=="Fail" for r in records):
        return "Fail"
    return "Pass" if {r["id"] for r in records if r["status"]=="Pass"}==ids else "Untested"
out.update(interactions=interactions,interactionStatus=interaction_status(interaction_ids),
           interactionProbeStatus=interaction_status(probe_ids))
visual_ids={"text-enlargement","reflow-320","text-spacing","forced-colours","reduced-motion","focus-appearance","target-size"}
visual_probe_ids={"probe-reflow","probe-clipping","probe-target-size","probe-offscreen"}
visual=[json.loads(p.read_text()) for p in sorted((root/"visual-accessibility").glob("*.json"))]
def visual_status(ids):
    records=[r for r in visual if r["id"] in ids]
    if any(r["status"]=="Fail" for r in records):
        return "Fail"
    return "Pass" if {r["id"] for r in records if r["status"]=="Pass"}==ids else "Untested"
out.update(visualAccessibility=visual,visualAccessibilityStatus=visual_status(visual_ids),
           visualAccessibilityProbeStatus=visual_status(visual_probe_ids))
root.mkdir(exist_ok=True)
(root/"accessibility-summary.json").write_text(json.dumps(out,indent=2),encoding="utf-8")
