"""Summarise same-run CI evidence; never infer missing evidence is a pass."""
import html
import json
import os
import sys
from pathlib import Path

root = Path(sys.argv[1])
root.mkdir(exist_ok=True)
def esc(value):
    return html.escape(str(value), quote=True)

rows = []
def add(label, status, note):
    rows.append((label, status, note))

def outcome(key):
    return {"success":"Pass","failure":"Fail","cancelled":"Untested","skipped":"Untested"}.get(os.getenv(key),"Untested")

def find(folder, filename):
    matches = list((root / folder).rglob(filename))
    return matches[0] if len(matches) == 1 else None

def read(folder, filename):
    path = find(folder, filename)
    return json.loads(path.read_text()) if path else None

for label,key,note in [
    ("Technical CI","TECHNICAL","Aggregate compatibility, coding, PHPUnit, privacy and controlled probes; not a security certification."),
    ("Standalone UX","STANDALONE","Automated synthetic HTML tests."),
    ("Installed Moodle UX","INSTALLED","Authenticated Boost browser tests and diagnostics."),
]:
    add(label,outcome(key),note)

for folder,name,label in [
    ("ux-pilot-evidence","results.json","Standalone browser evidence"),
    ("moodle-ux-html-report","moodle.json","Installed browser evidence"),
]:
    data=read(folder,name)
    stats=(data or {}).get("stats",{})
    status="Untested"
    if stats:
        status="Fail" if stats.get("unexpected",0) else "Partial" if stats.get("flaky",0) or stats.get("skipped",0) else "Pass" if stats.get("expected",0)>0 else "Untested"
    add(label,status,", ".join(f"{k}: {stats.get(k,'unknown')}" for k in ("expected","unexpected","flaky","skipped")))

folder="moodle-ux-html-report"
for width in (320,390,768,1280):
    item=read(folder,f"feedback-{width}.json") or {}
    status=item.get("status","Untested")
    add(f"Visual baseline {width}px",status if status in ("Pass","Fail") else "Untested",status)

metrics=read(folder,"metrics.json")
add("Lighthouse lab budgets", (metrics or {}).get("status","Untested"), json.dumps(metrics or {},ensure_ascii=False))
resources=read(folder,"relative-resources.json")
add("Matched-control resource budgets",(resources or {}).get("status","Untested"),json.dumps({k:v for k,v in (resources or {}).items() if k!="samples"},ensure_ascii=False))
for label in ("Human WCAG assessment","Screen reader review","Human usability / cognitive load","Source security review","Institutional privacy approval","RemUI compatibility","Field Core Web Vitals"):
    add(label,"Untested","Separate evidence required.")
statuses=[s for _,s,_ in rows]
decision="Blocked: automated failure" if "Fail" in statuses else "Review required: outstanding evidence" if any(s!="Pass" for s in statuses) else "Automated evidence complete; release approval separate"
counts=" · ".join(f"{s}: {statuses.count(s)}" for s in ("Pass","Partial","Fail","Untested"))
table="".join(f"<tr><th scope='row'>{esc(l)}</th><td class='{esc(s.lower())}'>{esc(s)}</td><td>{esc(n)}</td></tr>" for l,s,n in rows)
links=[]
for folder in ("ux-pilot-evidence","moodle-ux-html-report"):
    p=find(folder,"quality-report.html")
    if p:
        links.append(f"<li><a href='{esc(p.relative_to(root).as_posix())}'>{esc(folder)} detailed report</a></li>")
sha=esc(os.getenv("GITHUB_SHA","local"))
run=esc(os.getenv("GITHUB_RUN_ID","local"))
(root/"index.html").write_text(f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Consolidated quality assessment</title><style>body{{font:1rem/1.6 system-ui,sans-serif;max-width:75rem;margin:auto;padding:1rem;color:#182638;background:#fff}}header{{background:#182638;color:white;padding:1.5rem;border-radius:.5rem}}table{{border-collapse:collapse;width:100%;table-layout:fixed}}th,td{{border:1px solid #aaa;padding:.6rem;text-align:left;overflow-wrap:anywhere;vertical-align:top}}th{{background:#f0f3f7}}.pass{{color:#12632f}}.fail{{color:#a31621}}.partial{{color:#795000}}code{{overflow-wrap:anywhere}}a{{color:#124b95}}@media(max-width:600px){{th,td{{padding:.3rem;font-size:.85rem}}}}</style></head><body><header><h1>Consolidated quality assessment</h1><p>Synthetic Moodle framework pilot</p></header><main><p>Commit <code>{sha}</code> · Run {run}</p><h2>{esc(decision)}</h2><p>{esc(counts)}</p><p>Statuses describe evidence, not certification or release approval. Aggregate workflow success does not imply every optional assessment ran.</p><table><thead><tr><th scope="col">Assessment</th><th scope="col">Status</th><th scope="col">Evidence and limitations</th></tr></thead><tbody>{table}</tbody></table><h2>Detailed reports</h2><ul>{''.join(links)}</ul></main></body></html>""",encoding="utf-8")
