"""Summarise same-run CI evidence; never infer missing evidence is a pass."""
import html
import json
import os
import sys
from pathlib import Path
from accessibility_gate import evaluate as evaluate_accessibility, POLICY, read_behat
from wcag_evidence import matrix, review_record, counts as wcag_counts
from dynamic_report import report as dynamic_report
from dependency_report import report as dependency_report
from compatibility_history import render as compatibility_history

root = Path(sys.argv[1])
root.mkdir(exist_ok=True)
def esc(value):
    return html.escape(str(value), quote=True)

rows = []
def add(label, status, note, action="No additional action for this check; retain evidence."):
    status = status if status in ("Pass","Partial","Fail","Untested") else "Untested"
    if status == "Fail":
        action = "Developer: investigate, correct and repeat the assessment before approval."
    elif status == "Partial":
        action = "Developer: resolve incomplete or inconsistent results and repeat."
    elif status == "Untested" and action.startswith("No additional"):
        action = "Developer: obtain missing evidence before relying on this check."
    rows.append((label, status, note, action))

def outcome(key):
    return {"success":"Pass","failure":"Fail","cancelled":"Untested","skipped":"Untested"}.get(os.getenv(key),"Untested")

def find(folder, filename):
    matches = list((root / folder).rglob(filename))
    return matches[0] if len(matches) == 1 else None

def read(folder, filename):
    path = find(folder, filename)
    return json.loads(path.read_text()) if path else None

for label,key,note in [
    ("Technical reliability","TECHNICAL","Automated checks cover coding rules, supported software versions, selected privacy requirements and deliberately introduced faults. They do not prove the software is secure or legally compliant."),
    ("Interface testing outside Moodle","STANDALONE","A sample interface is tested for selected accessibility, layout, keyboard and resource-use requirements."),
    ("Interface testing inside Moodle","INSTALLED","A sample user journey is tested in Moodle 5.2 using the standard Boost theme. This does not establish compatibility with every institutional theme."),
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
    add(label,status, f"{stats.get('expected',0)} tests met their expected outcomes; {stats.get('unexpected',0)} unexpected outcomes, {stats.get('flaky',0)} inconsistent results and {stats.get('skipped',0)} skipped." if stats else "No browser test results were available. Expected outcomes include deliberate fault-detection tests.")

sast=read("security-pilot-evidence","sast.json") or {}
sast_status=sast.get("status","Untested") if outcome("SECURITY")=="Pass" else outcome("SECURITY")
add("Static source security pilot",sast_status,
    f"{sast.get('ruleCount',0)} local rules; {sast.get('normal',{}).get('scannedFiles',0)} PHP/JS files scanned; {len(sast.get('normal',{}).get('findings',[]))} normal findings. Clean and defective controls are separate. This does not establish security compliance.")
inventory=read("security-pilot-evidence","entrypoints.json") or {}
add("Moodle entry-point inventory", "Partial" if inventory.get("status")=="Pass" else "Fail" if inventory else "Untested",
    f"{len(inventory.get('normal',{}).get('entries',[]))} candidate entry files identified; inventory execution: {inventory.get('status','Untested')}. Authentication and authorization not yet assessed.",
    "Review each candidate route and its required controls; inventory is not proof of protection.")
auth=read("security-pilot-evidence","authentication.json") or {}
add("Moodle authentication signals", "Partial" if auth.get("status")=="Pass" else "Fail" if auth else "Untested",
    f"{len(auth.get('normal',[]))} candidate files assessed; control verification: {auth.get('status','Untested')}. A direct login signal does not prove access protection.",
    "Review login arguments, guest/public access policy, indirect checks, execution paths and actual denied-access tests.")
capabilities=read("security-pilot-evidence","capabilities.json") or {}
add("Moodle capability signals", "Partial" if capabilities.get("status")=="Pass" else "Fail" if capabilities else "Untested",
    f"{len(capabilities.get('normal',{}).get('entries',[]))} web candidates assessed; control verification: {capabilities.get('status','Untested')}. Missing or early signals require review.",
    "Review capability definitions, enforcement, context, role assumptions and direct-operation authorization tests.")
contexts=read("security-pilot-evidence","contexts.json") or {}
add("Moodle context and group signals", "Partial" if contexts.get("status")=="Pass" else "Fail" if contexts else "Untested",
    f"{len(contexts.get('normal',{}).get('entries',[]))} web candidates assessed; control verification: {contexts.get('status','Untested')}. Context and membership indicators do not prove resource access protection.",
    "Review resource-to-context binding, course/group membership, ownership and denied-access tests.")
csrf=read("security-pilot-evidence","csrf.json") or {}
add("Moodle CSRF and mutation signals", "Partial" if csrf.get("status")=="Pass" else "Fail" if csrf else "Untested",
    f"{len(csrf.get('normal',{}).get('entries',[]))} web candidates assessed; control verification: {csrf.get('status','Untested')}. Selected mutation and session-key signals are not proof of request integrity.",
    "Review each mutation, server-side HTTP method enforcement, session-key checks, inherited form protection and rejected-request tests.")
api=read("security-pilot-evidence","api.json") or {}
add("Moodle API usage signals", "Partial" if api.get("status")=="Pass" else "Fail" if api else "Untested",
    f"{len(api.get('normal',{}).get('entries',[]))} PHP files assessed; control verification: {api.get('status','Untested')}. API recognition does not establish secure use.",
    "Review database binding, input types, file access, escaping contexts, URLs and sensitive configuration; consider existing SAST and coding-standard evidence.")
deprecated=read("security-pilot-evidence","deprecations.json") or {}
# Bind evidence to the precise reviewed catalogue in this checkout.
import hashlib
catalog_bytes=(Path(__file__).resolve().parents[1]/"security"/"deprecation_catalog.json").read_bytes()
catalog=json.loads(catalog_bytes)
catalog_globals=len(catalog["entries"])
catalog_classes=sum(row["kind"]=="class" for row in catalog["symbols"].values())
catalog_methods=sum(row["kind"] in ("static-method","output-method") for row in catalog["symbols"].values())
catalog_count=catalog_globals+catalog_classes+catalog_methods
deprecated_valid=(deprecated.get("status")=="Pass" and deprecated.get("schemaVersion")==3
    and deprecated.get("testedRevision")==os.getenv("GITHUB_SHA")
    and deprecated.get("runId")==os.getenv("GITHUB_RUN_ID")
    and deprecated.get("runAttempt")==os.getenv("GITHUB_RUN_ATTEMPT")
    and deprecated.get("sourceRevision")==catalog["sourceRevision"]
    and deprecated.get("sourcePath")==catalog["sourcePath"]
    and deprecated.get("catalogSha256")==hashlib.sha256(catalog_bytes).hexdigest()
    and deprecated.get("catalogSize")==catalog_count
    and deprecated.get("globalCount")==catalog_globals and deprecated.get("classCount")==catalog_classes
    and deprecated.get("methodCount")==catalog_methods and isinstance(deprecated.get("scannedPhp"),list)
    and bool(deprecated["scannedPhp"]) and isinstance(deprecated.get("findings"),list))
add("Moodle API deprecation review", "Partial" if deprecated_valid else "Untested",
    f"{len(deprecated['scannedPhp'])} PHP files reviewed for {catalog_globals} deprecated global functions, {catalog_classes} selected classes and {catalog_methods} selected methods; {len(deprecated['findings'])} candidate references. See deprecations.json in security-pilot-evidence. This is not a complete compatibility assessment." if deprecated_valid else "No valid same-run deprecation review evidence.",
    "Review candidate calls, their namespace and the source-linked replacement; test supported and upcoming Moodle versions separately.")
js_dep=read("security-pilot-evidence","js-deprecations.json") or {}
js_rules_bytes=(Path(__file__).resolve().parents[1]/"security"/"js_deprecation_rules.json").read_bytes()
js_rule_count=len(json.loads(js_rules_bytes)["rules"])
js_valid=(js_dep.get("schemaVersion")==1 and js_dep.get("controlsPassed") is True
    and js_dep.get("testedRevision")==os.getenv("GITHUB_SHA")
    and js_dep.get("runId")==os.getenv("GITHUB_RUN_ID")
    and js_dep.get("runAttempt")==os.getenv("GITHUB_RUN_ATTEMPT")
    and js_dep.get("sourceRevision")=="7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a"
    and js_dep.get("ruleDigest")==hashlib.sha256(js_rules_bytes).hexdigest()
    and js_dep.get("ruleCount")==js_rule_count and isinstance(js_dep.get("scannedJs"),list)
    and isinstance(js_dep.get("findings"),list))
js_reviewed=js_valid and js_dep.get("status")=="Pass" and bool(js_dep["scannedJs"])
js_empty=js_valid and js_dep.get("status")=="Untested" and not js_dep["scannedJs"]
add("Moodle JavaScript deprecation review", "Partial" if js_reviewed else "Untested",
    f"{len(js_dep['scannedJs'])} JavaScript files reviewed for {js_rule_count} selected changes; {len(js_dep['findings'])} candidate references. See js-deprecations.json; not a complete compatibility assessment." if js_reviewed else
    "Synthetic controls passed; no eligible JavaScript source in the normal fixture." if js_empty else "No valid same-run JavaScript deprecation review evidence.",
    "Review candidate references and their source-linked replacements; test actual JavaScript behaviour in supported Moodle versions.")
from runtime_deprecation import report_valid as valid_runtime_deprecation
runtime_dep=read("runtime-deprecation-pilot","evidence.json")
runtime_dep_valid=valid_runtime_deprecation(runtime_dep, os.environ)
add("Moodle PHP runtime deprecation review", "Partial" if runtime_dep_valid else "Untested",
    "One real deprecated API notice and its supported replacement verified; the synthetic privacy declaration and language string emitted no debugging messages in Moodle 5.2 / PHP 8.3 / MariaDB. Three named checks; not full plugin runtime coverage." if runtime_dep_valid else "No valid same-run runtime deprecation pilot evidence.",
    "Extend runtime warning capture to representative plugin workflows, browser JavaScript, scheduled tasks and other supported environments.")
from js_runtime_deprecation import report_valid as valid_js_runtime_deprecation
js_runtime=read("moodle-ux-html-report","runtime-js-deprecation.json")
js_runtime_valid=valid_js_runtime_deprecation(js_runtime, os.environ)
add("Moodle JavaScript runtime deprecation review", "Partial" if js_runtime_valid else "Untested",
    f"Known deprecated checkbox warning and supported replacement verified; {js_runtime['results']['normal-interaction']['deprecations']} Moodle-style console deprecation messages during a selected synthetic feedback interaction. Counts are page-level, not attribution to the plugin." if js_runtime_valid else "No valid same-run browser deprecation pilot evidence.",
    "Review any warnings in context and extend tested user journeys; this does not cover final thrown errors, other browser engines or all plugin behaviour.")
from forward_compatibility import valid_report as valid_forward_compatibility
forward=read("security-pilot-evidence","forward-compatibility.json")
forward_valid=valid_forward_compatibility(forward, os.environ)
forward_labels={"minimum-not-met":"minimum core build not met","declared-incompatible":"explicitly declared incompatible",
    "outside-declared-range":"outside the declared support range","declaration-incomplete":"declaration incomplete",
    "within-declared-range":"within the declared range (not proof of compatibility)"}
forward_detail="; ".join(
    ("Moodle 5.3" if t["branch"]==503 else "Moodle 6.0 development")+": "+forward_labels[t["declaration"]]
    for t in forward["normal"]["targets"]) if forward_valid else ""
add("Forward compatibility preflight", "Partial" if forward_valid else "Untested",
    forward_detail+f"; {len(forward['normal']['findings'])} candidate references to a selected removed API. Actual installation, upgrade and runtime tests are Untested in this run; see the separate historical advisory evidence below." if forward_valid else "No valid same-run forward compatibility preflight evidence.",
    "Review selected source references and declare support only after targeted install, upgrade and functional testing.")
integrations=read("security-pilot-evidence","integrations.json") or {}
add("Moodle external function and integration signals", "Partial" if integrations.get("status")=="Pass" else "Fail" if integrations else "Untested",
    f"{len(integrations.get('normal',{}).get('entries',[]))} PHP files assessed; control verification: {integrations.get('status','Untested')}. No actual service or external data-transfer verification.",
    "Review service exposure, per-method validation, capability/context checks, outbound destination restrictions, credentials, response validation and AI data boundaries.")
assessment=read("security-pilot-evidence","assessment.json") or {}
add("Academic assessment security signals", "Partial" if assessment.get("status")=="Pass" else "Fail" if assessment else "Untested",
    f"{len(assessment.get('normal',{}).get('entries',[]))} PHP files assessed; control verification: {assessment.get('status','Untested')}. Academic confidentiality and integrity are not established by API recognition.",
    "Use templates/ASSESSMENT_SECURITY_REVIEW.md for applicable submission, grade, release, anonymity, extension, rubric, ownership and audit tests.")
moodle_gate=read(".","moodle-security-gate.json") or {}
add("Moodle security pilot evidence gate", "Partial" if moodle_gate.get("status")=="Pass" else "Fail" if moodle_gate else "Untested",
    f"Evidence verification: {moodle_gate.get('status','Untested')}; {len(moodle_gate.get('blockers',[]))} blockers. A verified scanner is not a verified security control.",
    "Resolve evidence blockers and complete contextual and dynamic security review before release.")
consolidation=read("security-pilot-evidence","scanner-consolidation.json") or {}
add("Shared scanner execution", "Pass" if consolidation.get("status")=="Pass" else "Fail" if consolidation else "Untested",
    f"Eight pilot domains; elapsed {consolidation.get('elapsedMs','unavailable')} ms, PHP processes {consolidation.get('metrics',{}).get('phpProcesses','unavailable')}, normal inventory cache hits {consolidation.get('metrics',{}).get('inventoryCacheHits','unavailable')}. Synthetic fixture measurement, not a comparative benchmark or actual security assurance.")
benchmark=read("security-pilot-evidence","scanner-benchmark.json") or {}
add("Scanner benchmark and full evidence parity", "Partial" if benchmark.get("status")=="Pass" and benchmark.get("budgetWarnings") else "Pass" if benchmark.get("status")=="Pass" else "Fail" if benchmark else "Untested",
    f"Three paired synthetic runs; standalone median {benchmark.get('median',{}).get('standalone',{}).get('wallMs','unavailable')} ms; consolidated median {benchmark.get('median',{}).get('consolidated',{}).get('wallMs','unavailable')} ms; advisory budget warnings {len(benchmark.get('budgetWarnings',[]))}. Full record equality required.")
candidate=read("security-pilot-evidence","upstream-candidate.json") or {}
add("External security rule evaluation (advisory)", "Partial" if candidate.get("status")=="Pass" else "Untested" if not candidate else "Partial",
    f"Candidate result: {candidate.get('status','Untested')}. Approval: not approved. Isolated synthetic evaluation only; does not alter approved security checks.",
    "Security reviewer: inspect candidate provenance, licensing and coverage before adoption.")
folder="moodle-ux-html-report"
for width in (320,390,768,1280):
    item=read(folder,f"feedback-{width}.json") or {}
    status=item.get("status","Untested")
    note = ("The interface matched the approved reference screenshot within the permitted difference." if status=="Pass" else
            "The interface differs from the approved reference beyond the permitted amount." if status=="Fail" else
            "A reference screenshot has not been approved, or comparison evidence is missing. Layout testing alone cannot establish visual consistency.")
    add(f"Visual consistency at {width}px",status if status in ("Pass","Fail") else "Untested",note,
        "UX reviewer: inspect and approve the reference screenshot, then rerun comparison." if status not in ("Pass","Fail") else "No additional action for this check; retain evidence.")

access=read(folder,"accessibility-summary.json") or {}
add("Automated accessibility inside the plugin",access.get("pluginStatus","Untested"),
    "Checks selected accessibility rules in all feedback, action-only and strength-only views. Findings requiring human judgement remain outstanding.")
add("Accessibility of the surrounding Moodle page",access.get("pageStatus","Untested"),
    "Scans the complete page, including Moodle navigation and theme. Any findings need review to determine whether the plugin, theme or Moodle itself is responsible.")
add("Accessibility fault detection",access.get("probeStatus","Untested"),
    "Checks whether the testing tool detects deliberately introduced unnamed buttons, missing image descriptions and insufficient text contrast. These are test defects, not normal interface findings.")
add("Keyboard and accessible interactions",access.get("interactionStatus","Untested"),
    "Tests whether a synthetic user can navigate controls, open and close guidance, correct an invalid form, receive a status message and leave the tested controls without a mouse. It also checks selected accessible names and whether focused controls are exposed at two screen widths.")
add("Interaction fault detection",access.get("interactionProbeStatus","Untested"),
    "Verifies that the tests identify a deliberately trapped keyboard focus, covered control and missing status semantics. These are intentional test defects, not normal findings.")
add("Visual accessibility preferences",access.get("visualAccessibilityStatus","Untested"),
    "Exercises selected tasks with enlarged text, narrow screens, increased text spacing, forced colours and reduced motion. Samples focus appearance and selected button sizes. Passing checks support but do not establish visual accessibility.")
add("Visual accessibility fault detection",access.get("visualAccessibilityProbeStatus","Untested"),
    "Checks that deliberately introduced horizontal overflow, clipped text and undersized buttons are detected. These defects are not part of the normal interface.")
try:
    manual,review_message,issues=review_record(Path(os.getenv("ACCESSIBILITY_REVIEW","accessibility-review.json")),os.getenv("QUALITY_SUBJECT_SHA",os.getenv("GITHUB_SHA","")))
    review_error=review_message.startswith("Manual record belongs")
except (ValueError,TypeError,KeyError,OSError) as exc:
    manual,review_message,issues={}, "Manual evidence rejected: "+str(exc), []
    review_error=True
wcag_rows=matrix(access,manual,issues)
wcag_totals=wcag_counts(wcag_rows)
wcag_status="Fail" if wcag_totals.get("Fail") else "Partial" if review_error or wcag_totals.get("Partial") or wcag_totals.get("Untested") else "Pass"
add("WCAG criterion evidence review",wcag_status,
    "All 55 Level A and AA requirements are listed. Findings and unresolved issues cannot be overridden by a favourable manual result. Human evidence is a submitted assessment, not independent certification.")
gate=evaluate_accessibility(access,json.loads(POLICY.read_text()),read(folder,"semantic-baselines.json") or {},os.getenv("TECHNICAL",""),wcag_rows,installed=os.getenv("INSTALLED",""),review_error=review_error,behat_records=read_behat(root))
add("Accessibility regression and evidence gates",gate["status"],gate["releaseReadiness"]+". "+"; ".join(gate["blockers"]+gate["reviews"]))
metrics=read(folder,"metrics.json")
resources=read(folder,"relative-resources.json")
add("Page speed and stability",(metrics or {}).get("status","Untested"),
    "A controlled browser test measures loading speed, visual stability and processing delays. See the measured results below. This is not a measurement of actual student devices or network conditions." if metrics else "No performance measurements were available.")
add("Additional data and resource use",(resources or {}).get("status","Untested"),
    "Compares the same Moodle page with and without the sample interface. Three paired measurements estimate the additional browser resource footprint. This does not measure all server processing or environmental impact." if resources else "No comparative resource measurements were available.")
for label,note,action in [
    ("Accessibility review by a person","Automated tools cannot assess every accessibility requirement, including meaningful reading order and clarity.","Accessibility reviewer: assess applicable WCAG 2.2 AA requirements and record findings."),
    ("Screen reader review","No evidence yet that a person using assistive technology can complete the intended tasks.","Accessibility reviewer: test the key journeys with a screen reader and keyboard."),
    ("Usability and mental effort","No evidence yet from representative users about ease of use, task success or mental effort.","UX reviewer: observe representative users completing tasks and record feedback."),
    ("Security review","Automated checks do not establish that permissions, data handling and other security controls are safe in every situation.","Technical or security reviewer: examine the source, permissions and relevant threat scenarios."),
    ("Institutional privacy approval","Passing technical privacy checks does not establish UK GDPR compliance or institutional approval.","Information governance reviewer: assess data flows, lawful basis, retention and whether further assessment is required."),
    ("Institutional theme compatibility","The sample was tested using Moodle Boost, not Edwiser RemUI.","Moodle administrator: test the key journeys using the institution's configured theme."),
    ("Real-world page performance","Laboratory results do not represent the experience of actual users on their own devices and connections.","Service owner: gather appropriate field evidence where available; document any agreed deferral."),
]:
    add(label,"Untested",note,action)

dynamic_status, dynamic_summary, dynamic_detail = dynamic_report(root)
add("Dynamic security assurance", dynamic_status, dynamic_summary)
dependency_status, dependency_summary, dependency_detail = dependency_report(root)
add("Dependency assurance", dependency_status, dependency_summary)
statuses=[s for _,s,_,_ in rows]
decision="Blocked: automated assessment failed" if "Fail" in statuses else "Review required: outstanding evidence" if any(s!="Pass" for s in statuses) else "Automated evidence complete; formal approval separate"
counts=" · ".join(f"{s}: {statuses.count(s)}" for s in ("Pass","Partial","Fail","Untested"))
def table_for(items):
    body="".join(f"<tr><th scope='row'>{esc(l)}</th><td class='{esc(s.lower())}'>{esc(s)}</td><td>{esc(n)}</td><td>{esc(a)}</td></tr>" for l,s,n,a in items)
    return "<table><thead><tr><th scope='col'>Assessment</th><th scope='col'>Status</th><th scope='col'>What the evidence means</th><th scope='col'>Next action</th></tr></thead><tbody>"+body+"</tbody></table>"
table=table_for(rows)
def measurement_table(title, entries):
    body=""
    for label,value,limit,unit,minimum in entries:
        valid=isinstance(value,(int,float)) and isinstance(limit,(int,float))
        status=("Pass" if (value>=limit if minimum else value<=limit) else "Fail") if valid else "Untested"
        actual=f"{value:,.2f}".rstrip("0").rstrip(".") if valid else "Not available"
        target=f"{limit:,.2f}".rstrip("0").rstrip(".") if valid else "Not available"
        body+=f"<tr><th scope='row'>{esc(label)}</th><td>{esc(actual)} {esc(unit)}</td><td>{'At least' if minimum else 'At most'} {esc(target)} {esc(unit)}</td><td class='{status.lower()}'>{status}</td></tr>"
    return f"<h3>{esc(title)}</h3><table><thead><tr><th scope='col'>Measure</th><th scope='col'>Result</th><th scope='col'>Agreed pilot limit</th><th scope='col'>Status</th></tr></thead><tbody>{body}</tbody></table>"
detail=""
if metrics:
    b=metrics.get("budgets",{})
    def scaled(v,factor):
        return v*factor if isinstance(v,(int,float)) else None
    detail+=measurement_table("Page speed and stability",[
        ("Overall laboratory performance",scaled(metrics.get("score"),100),scaled(b.get("minScore"),100),"/100",True),
        ("Time until main visible content appears",scaled(metrics.get("lcpMs"),.001),scaled(b.get("maxLcpMs"),.001),"seconds",False),
        ("Unexpected movement of page content",metrics.get("cls"),b.get("maxCls"),"",False),
        ("Time the browser is blocked by long tasks",metrics.get("tbtMs"),b.get("maxTbtMs"),"ms",False),
        ("Time until first content appears",scaled(metrics.get("fcpMs"),.001),scaled(b.get("maxFcpMs"),.001),"seconds",False),
    ])
if resources:
    d,b=resources.get("deltas",{}),resources.get("budgets",{})
    detail+=measurement_table("Additional browser resources",[
        ("Additional resource timing entries",d.get("entries"),b.get("maxAdditionalEntries"),"entries",False),
        ("Additional data after decompression",d.get("decodedBytes"),b.get("maxAdditionalDecodedBytes"),"bytes",False),
        ("Additional data transferred",d.get("transferBytes"),b.get("maxAdditionalTransferBytes"),"bytes",False),
    ])
access_detail="<h2>Accessibility evidence</h2><p>Target: WCAG 2.2 Level AA. Automated checks cover only selected rules and tested states. No automated result establishes conformance.</p>"
if access:
    scanrows=[]
    for scan in access.get("scans",[]):
        label=f"{scan['state']} feedback / {scan['scope']}"
        if scan["kind"]=="advisory":
            label+=" (advisory best practice)"
        note=f"{scan['passes']} rules passed; {scan['violations']} rules found issues; {scan['incomplete']} rules need review."
        findings="; ".join(f"{f['description']} ({f['nodes']} affected elements)" for f in scan.get("findings",[]))
        scanrows.append(f"<tr><th scope='row'>{esc(label)}</th><td>{esc(note)}</td><td>{esc(findings or 'No automatically detected violations in this scan.')}</td></tr>")
    access_detail+="<table><thead><tr><th scope='col'>Scenario</th><th scope='col'>Rule outcomes</th><th scope='col'>Findings</th></tr></thead><tbody>"+"".join(scanrows)+"</tbody></table>"

else:
    access_detail+="<p>No accessibility evidence was available for this run.</p>"
access_detail+="<h3>Complete WCAG 2.2 A and AA evidence matrix</h3><p><a href='https://www.w3.org/TR/WCAG22/'>Official W3C standard</a>. The 55 rows cover every current A and AA criterion; removed criterion 4.1.1 is not included. A pass is a recorded scoped assessment, not a full-page conformance claim.</p><p>"+esc(review_message)+"</p><p>"+esc(" · ".join(f"{key}: {wcag_totals.get(key,0)}" for key in ("Pass","Partial","Fail","Untested","N/A")))+"</p>"
wr=[]
for item in wcag_rows:
    evidence="; ".join(f"{t['id']}: {t['status']}" for t in item["tests"])
    note=" ".join(v for v in (item["notes"],item["evidence"]) if v)
    wr.append(f"<tr><th scope='row'>{esc(item['id']+' '+item['title'])} ({esc(item['level'])})</th><td>{esc(item['automated'])}</td><td>{esc(item['manual'])}</td><td>{esc(item['overall'])}</td><td>{esc(item['review'])}<br>{esc(note or evidence)}</td></tr>")
access_detail+="<table><thead><tr><th scope='col'>Requirement</th><th scope='col'>Automated evidence</th><th scope='col'>Human review</th><th scope='col'>Overall evidence</th><th scope='col'>Review guidance and notes</th></tr></thead><tbody>"+"".join(wr)+"</tbody></table>"
access_detail+="<h3>Accessibility issue register</h3>"
if issues:
    issue_rows=["<tr>"+"".join(f"<td>{esc(i[k])}</td>" for k in ("criterion","severity","description","action","owner","status","evidence"))+"</tr>" for i in issues]
    access_detail+="<table><thead><tr>"+"".join(f"<th scope='col'>{k}</th>" for k in ("Criterion","Severity","Issue","Action","Owner","Status","Evidence"))+"</tr></thead><tbody>"+"".join(issue_rows)+"</tbody></table>"
else:
    access_detail+="<p>No manual issues submitted. This does not mean that no issues exist; see automated findings and outstanding assessments.</p>"
(root/"wcag-evidence.json").write_text(json.dumps({"criteria":wcag_rows,"review":review_message,"reviewError":review_error,"issues":issues},indent=2),encoding="utf-8")
interaction_labels={
    "keyboard-disclosure":"Keyboard navigation, opening and closing guidance, forward and reverse focus",
    "dialogue-focus":"Dialogue entry, Escape, confirmation and return of focus",
    "form-status":"Keyboard form entry, error identification and accessible confirmation",
    "semantics":"Accessible control names, roles and open dialogue inspection",
    "focus-exposed-320":"Focused control exposed on small mobile",
    "focus-exposed-1280":"Focused control exposed on desktop",
    "probe-keyboard-trap":"Deliberate keyboard trap detected",
    "probe-obscured-focus":"Deliberately covered focused control detected",
    "probe-missing-status":"Deliberately removed status semantics detected",
}
access_detail+="<h3>Accessible interaction evidence</h3><p>Scripted tests exercise specific tasks, not every possible keyboard journey. Accessible status semantics do not prove a screen reader announces the message. Focus exposure samples points within a control; visible focus indicator quality still needs review. Accessibility tree captures are evidence, not approved regression baselines.</p>"
ir=[]
for item in access.get("interactions",[]):
    label=interaction_labels.get(item["id"],item["id"])
    ir.append(f"<tr><th scope='row'>{esc(label)}</th><td>{esc(item['status'])}</td><td>{esc(', '.join(item['criteria']))}</td></tr>")
access_detail+="<table><thead><tr><th scope='col'>Tested interaction</th><th scope='col'>Outcome</th><th scope='col'>Relevant WCAG criteria</th></tr></thead><tbody>"+"".join(ir)+"</tbody></table>" if ir else "<p>No interaction evidence available.</p>"
visual_labels={
    "text-enlargement":"Text enlarged to twice its original size (CSS simulation)",
    "reflow-320":"Content reflow at a narrow 320 CSS pixel viewport",
    "text-spacing":"Increased line, letter, word and paragraph spacing",
    "forced-colours":"Forced-colour preference and task completion",
    "reduced-motion":"Reduced-motion preference and dialogue task completion",
    "focus-appearance":"Keyboard focus appearance change and exposure",
    "target-size":"Selected buttons at least 24 by 24 CSS pixels",
    "probe-reflow":"Deliberate horizontal overflow detected",
    "probe-clipping":"Deliberate vertical text clipping detected",
    "probe-target-size":"Deliberately undersized button detected",
}
access_detail+="<h3>Visual accessibility evidence</h3><p>These checks cover a sample interface and selected controls. CSS text enlargement is not actual browser zoom; the 320px test does not certify full-page reflow. Forced-colour and reduced-motion tests establish task completion, not contrast or motion conformance. Focus CSS changes do not prove a perceptible indicator. Target spacing exceptions and other controls require separate assessment. Screenshots are review evidence, not approved baselines.</p>"
vr=[]
for item in access.get("visualAccessibility",[]):
    label=visual_labels.get(item["id"],item["id"])
    image=find(folder,item["id"]+".png") if item.get("screenshot") else None
    link=f"<a href='{esc(image.relative_to(root).as_posix())}'>View screenshot</a>" if image else "Not available"
    if item.get("probe"):
        label+=" (controlled fault)"
    vr.append(f"<tr><th scope='row'>{esc(label)}</th><td>{esc(item['status'])}</td><td>{esc(', '.join(item['criteria']) or 'Supplementary check')}</td><td>{link}</td></tr>")
access_detail+="<table><thead><tr><th scope='col'>Scenario</th><th scope='col'>Outcome</th><th scope='col'>Relevant criteria</th><th scope='col'>Visual evidence</th></tr></thead><tbody>"+"".join(vr)+"</tbody></table>" if vr else "<p>No visual accessibility evidence available.</p>"
links=[]
for folder in ("ux-pilot-evidence","moodle-ux-html-report"):
    p=find(folder,"quality-report.html")
    if p:
        links.append(f"<li><a href='{esc(p.relative_to(root).as_posix())}'>{esc('Standalone interface test evidence' if folder=='ux-pilot-evidence' else 'Installed Moodle test evidence, screenshots and Lighthouse report')}</a></li>")
sha=esc(os.getenv("GITHUB_SHA","local"))
run=esc(os.getenv("GITHUB_RUN_ID","local"))
(root/"index.html").write_text(f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Consolidated quality assessment</title><style>body{{font:1rem/1.6 system-ui,sans-serif;max-width:75rem;margin:auto;padding:1rem;color:#182638;background:#fff}}header{{background:#182638;color:white;padding:1.5rem;border-radius:.5rem}}table{{border-collapse:collapse;width:100%;table-layout:fixed}}th,td{{border:1px solid #aaa;padding:.6rem;text-align:left;overflow-wrap:anywhere;vertical-align:top}}th{{background:#f0f3f7}}thead th:nth-child(2){{width:12%}}thead th:first-child{{width:24%}}.pass{{color:#12632f}}.fail{{color:#a31621}}.partial{{color:#795000}}code{{overflow-wrap:anywhere}}a{{color:#124b95}}@media(max-width:600px){{th,td{{padding:.3rem;font-size:.85rem}}}}</style></head><body><header><h1>Consolidated quality assessment</h1><p>Synthetic Moodle framework pilot</p></header><main><p>Commit <code>{sha}</code> · Run {run}</p><h2>{esc(decision)}</h2><p>{esc(counts)}</p><p>This report supports a decision about whether the software is ready for further approval. It describes a synthetic test plugin, not an approval of a production plugin.</p><p><strong>Pass:</strong> the stated test met its criteria. <strong>Partial:</strong> evidence is incomplete or inconsistent. <strong>Fail:</strong> a criterion was not met. <strong>Untested:</strong> evidence is unavailable or review is outstanding.</p><p>Counts represent report rows, not independent tests or a compliance percentage.</p><h2>Assessment findings and next actions</h2>{table}{compatibility_history()}{dynamic_detail}{dependency_detail}{access_detail}<h2>Measured results</h2>{detail or "<p>No measurements available.</p>"}<p>Limits are provisional pilot thresholds, not universal standards. Laboratory results vary between runs.</p><h2>Approval record</h2><p>For the reviewing authority to complete in its own approval record. This report does not save or submit an approval decision.</p><p>Decision (approve / approve with conditions / return for further work / reject): ____________________</p><p>Reviewer and role: ____________________ &nbsp; Date: ____________________</p><p>Conditions, outstanding actions and owners: __________________________________________</p><h2>Technical evidence for developers</h2><ul>{''.join(links)}</ul></main></body></html>""",encoding="utf-8")
