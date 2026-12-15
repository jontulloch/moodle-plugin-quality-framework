"""Plain-language presentation of validated synthetic dynamic security evidence."""
import html
import json
import os
from pathlib import Path

SECURITY = Path(__file__).resolve().parents[1] / "security"
import sys
sys.path.insert(0, str(SECURITY))
from dynamic_evidence_validate import expected_artifacts, validate_record, unique_object, MAX_BYTES

PROBE_LABELS = {
    "missing-key": "Reject requests without a valid session key",
    "wrong-method": "Reject changes using an inappropriate request method",
    "late-key": "Check authorization before changing records",
    "file-owner": "Protect confidential files from other users",
    "file-group": "Protect files across group boundaries",
    "feedback-release": "Protect feedback before release",
    "capability": "Prevent unauthorized record changes",
    "activity-binding": "Prevent access to resources in another activity",
    "rubric-permission": "Prevent unauthorized rubric changes",
}


def read_json(path):
    try:
        if path.stat().st_size <= MAX_BYTES:
            return json.loads(path.read_bytes(), object_pairs_hook=unique_object)
    except (OSError, ValueError, TypeError, RecursionError):
        pass
    return None


def esc(value):
    return html.escape(str(value), quote=True)


def table(headers, rows):
    return ("<table><thead><tr>" + "".join(f"<th scope='col'>{esc(h)}</th>" for h in headers)
            + "</tr></thead><tbody>" + "".join(
                "<tr><th scope='row'>" + esc(row[0]) + "</th>" +
                "".join(f"<td>{esc(cell)}</td>" for cell in row[1:]) + "</tr>" for row in rows)
            + "</tbody></table>")


def render(root, catalog, revision, run, attempt):
    specs = expected_artifacts(catalog)
    labels = {a["id"]: a["objective"] for a in catalog["assessments"]}
    validation = read_json(root / "dynamic-evidence-validation.json")
    trusted = {}
    if (isinstance(validation, dict) and validation.get("testedRevision") == revision
            and validation.get("runId") == run and validation.get("runAttempt") == attempt
            and validation.get("mode") == "advisory" and isinstance(validation.get("artifacts"), list)):
        for name in specs:
            matches = [a for a in validation["artifacts"] if isinstance(a, dict) and a.get("artifact") == name]
            trusted[name] = len(matches) == 1 and matches[0].get("status") == "Pass" and matches[0].get("issues") == []
    normal, probes, versions = [], [], []
    valid_count = 0
    total = sum(len(spec[4]) for spec in specs.values())
    for name, spec in specs.items():
        runner, php, db, kind, expected, filename = spec
        environment = ("Browser" if runner == "playwright" else "PHPUnit") + f" / PHP {php} / {db}"
        path = root / name / filename
        data = read_json(path) if trusted.get(name) else None
        valid = False
        if data is not None:
            try:
                valid = not validate_record(data, spec, revision, run, attempt)
            except (ValueError, TypeError, KeyError):
                pass
        if valid:
            valid_count += len(expected)
            runtime = data["runtime"]
            versions.append((name, runtime["phpVersion"], runtime["databaseVersion"],
                             runtime["moodleRelease"] + " / " + runtime["moodleBuild"],
                             runtime.get("playwrightVersion", "Not applicable"),
                             runtime.get("chromiumVersion", "Not applicable")))
        else:
            versions.append((name, "Not verified", "Not verified", "Not verified", "Not verified", "Not verified"))
        for key in expected:
            status = "Pass" if valid else "Not verified"
            if kind:
                probes.append((PROBE_LABELS[key], environment, status,
                               "Detected; restored control passed" if valid else "Detection and restoration not verified"))
            else:
                normal.append((labels[key], environment, status,
                               "Named test met its criteria" if valid else "Evidence not verified",
                               " ".join(expected[key])))
    status = "Pass" if valid_count == total else "Partial"
    summary = f"{valid_count} of {total} required execution records verified. Advisory validation only."
    detail = ("<h2>Dynamic security assurance</h2><p>" + esc(summary) +
              " Tests concern a disposable synthetic Moodle plugin, not a production plugin. "
              "They do not establish security or GDPR compliance. A controlled fault is intentionally "
              "introduced only in the test fixture; its detection is not a normal security finding.</p>"
              "<h3>Normal security assessments</h3>" +
              table(("What is checked", "Test environment", "Evidence status", "Observation", "Scope and limitations"), normal) +
              "<h3>Do the tests detect problems?</h3>" +
              table(("Controlled fault objective", "Test environment", "Evidence status", "Detection and restoration"), probes) +
              "<h3>Verified software versions</h3>" +
              table(("Evidence artifact", "PHP", "Database", "Moodle release / build", "Playwright", "Chromium"), versions) +
              "<p>Human reviewers must still assess actual plugin permissions, data flows, production configuration "
              "and institution-specific privacy obligations. See the technical evidence for individual records.</p>")
    return status, summary, detail


def report(root):
    catalog = json.loads((SECURITY / "dynamic-assessments.json").read_text())
    try:
        attempt = int(os.getenv("GITHUB_RUN_ATTEMPT", "0"))
    except ValueError:
        attempt = 0
    return render(root, catalog, os.getenv("GITHUB_SHA", ""), os.getenv("GITHUB_RUN_ID", ""), attempt)
