"""Read-only metadata monitoring; never downloads or evaluates new rule content."""
import datetime
import html
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
ALLOW={"semgrep-community":"semgrep/semgrep-rules","opengrep-rules":"opengrep/opengrep-rules","owasp-asvs":"OWASP/ASVS","semsec":"RobustaStudio/semsec"}
HEX=re.compile(r"[0-9a-f]{40}")
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        raise ValueError("Unexpected API redirect")

def api(path):
    url="https://api.github.com/"+path
    headers={"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28","User-Agent":"moodle-quality-framework-monitor"}
    token=os.getenv("GH_TOKEN")
    if token:
        headers["Authorization"]="Bearer "+token
    with urllib.request.build_opener(NoRedirect()).open(urllib.request.Request(url,headers=headers),timeout=20) as response:
        raw=response.read(2000001)
    if len(raw)>2000000:
        raise ValueError("Oversized metadata")
    return json.loads(raw)

def observe(s,fetch=api):
    repo=ALLOW.get(s["id"])
    if not repo or repo!=s.get("repository"):
        raise ValueError("Unapproved repository")
    prefix="repos/"+repo
    info=fetch(prefix)
    branch=info["default_branch"]
    if not isinstance(branch,str) or not branch or len(branch)>256 or type(info["archived"]) is not bool:
        raise ValueError("Invalid metadata")
    rev=fetch(prefix+"/commits/"+urllib.parse.quote(branch,safe=""))["sha"]
    if not isinstance(rev,str) or not HEX.fullmatch(rev):
        raise ValueError("Invalid revision")
    # Tree metadata only. Root tree is enough for the reviewed root files.
    commit=fetch(prefix+"/git/commits/"+rev)
    tree_sha=commit["tree"]["sha"]
    if not HEX.fullmatch(tree_sha):
        raise ValueError("Invalid tree reference")
    tree=fetch(prefix+"/git/trees/"+tree_sha)
    if tree.get("truncated") is not False:
        raise ValueError("Incomplete tree metadata")
    entries=tree["tree"]
    def blob(path):
        matches=[e for e in entries if e.get("path")==path]
        if not matches:
            return None
        if len(matches)!=1 or matches[0].get("type")!="blob" or matches[0].get("mode") not in ("100644","100755") or not HEX.fullmatch(matches[0]["sha"]):
            raise ValueError("Invalid monitored file")
        return matches[0]["sha"]
    path=s["monitorBaseline"]["license"]["path"]
    now={"revision":rev,"defaultBranch":branch,"archived":info["archived"],"spdx":(info.get("license") or {}).get("spdx_id"),"license":{"path":path,"sha":blob(path)}}
    if "candidate" in s:
        now["candidateRuleBlob"]=blob(s["candidate"]["rulePath"])
    return now

def classify(s,now):
    baseline=s["monitorBaseline"]
    changes=[]
    if now["revision"]!=s["observedRevision"]:
        changes.append("Upstream revision changed")
    for key,label in (("defaultBranch","Default branch"),("archived","Archive status"),("spdx","Declared licence identifier"),("license","Monitored licence file")):
        if now[key]!=baseline[key]:
            changes.append(label+" changed")
    if "candidate" in s and now["candidateRuleBlob"]!=s["candidate"]["ruleBlob"]:
        changes.append("Candidate rules file changed")
    return changes

def monitor(registry,fetch=api):
    if registry.get("schemaVersion")!=1 or not isinstance(registry.get("sources"),list):
        raise ValueError("Invalid registry")
    sources=registry["sources"]
    ids=[s["id"] for s in sources]
    if len(ids)!=len(set(ids)) or set(ids)!=set(ALLOW)|{"mitre-cwe"}:
        raise ValueError("Invalid source inventory")
    rows=[]
    for s in sources:
        row={"id":s["id"],"mode":s["mode"],"baselineRevision":s.get("observedRevision"),"approval":"No automatic adoption"}
        if s["id"]=="mitre-cwe":
            row.update(status="Reference only",changes=[],action="Manual review of CWE terms and releases; no automatic check configured.")
        else:
            try:
                now=observe(s,fetch)
                changes=classify(s,now)
                row.update(status="Review required" if changes else "No change detected",observed=now,changes=changes,
                    action="Review upstream diff, licence and provenance; propose a pinned candidate and run regression checks." if changes else "Retain reviewed baseline.")
            except Exception as exc:
                row.update(status="Check failed",changes=[],error=type(exc).__name__,action="Investigate failed metadata retrieval; do not infer unchanged.")
        rows.append(row)
    return {"schemaVersion":1,"checkedAt":datetime.datetime.now(datetime.timezone.utc).isoformat(),"runId":os.getenv("GITHUB_RUN_ID",""),"sources":rows,"limitations":"Repository and selected root-file metadata only. No rule content fetched, no licence interpretation, no external website terms monitoring, no automatic proposals or adoption. Changes in other files may require manual inspection."}

def report(result):
    esc=lambda x:html.escape(str(x),quote=True)
    rows="".join("<tr><th scope='row'>"+esc(r["id"])+"</th><td>"+esc(r["status"])+"</td><td>"+esc("; ".join(r["changes"]) or r.get("error","None"))+"</td><td>"+esc(r["action"])+"</td></tr>" for r in result["sources"])
    return "<!doctype html><html lang='en'><meta charset='utf-8'><title>Security intelligence maintenance</title><style>body{font:1rem system-ui;max-width:75rem;margin:2rem auto;padding:1rem}table{border-collapse:collapse;width:100%}th,td{border:1px solid #777;padding:.65rem;text-align:left;vertical-align:top}</style><h1>Security intelligence maintenance</h1><p>Checked "+esc(result["checkedAt"])+"</p><p>"+esc(result["limitations"])+"</p><table><thead><tr><th>Source</th><th>Status</th><th>Changes</th><th>Next action</th></tr></thead><tbody>"+rows+"</tbody></table><p>No approved rules modified.</p></html>"

def main():
    out=Path(sys.argv[1])
    out.mkdir(parents=True,exist_ok=True)
    result=monitor(json.loads((ROOT/"security/upstream-sources.json").read_text()))
    (out/"upstream-monitor.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
    (out/"index.html").write_text(report(result),encoding="utf-8")
    for row in result["sources"]:
        print(row["id"]+": "+row["status"]+"; "+", ".join(row["changes"]))
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"],"a") as f:
            f.write("## Security intelligence maintenance\n\n")
            for row in result["sources"]:
                f.write("- "+row["id"]+": "+row["status"]+"; "+", ".join(row["changes"])+"\n")
            f.write("\nNo approved rules modified. See report artifact for review actions.\n")
    return any(r["status"]=="Check failed" for r in result["sources"])

if __name__=="__main__":
    sys.exit(main())
