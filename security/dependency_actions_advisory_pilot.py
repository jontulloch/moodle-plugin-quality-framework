"""Opt-in GitHub Actions public identity/advisory pilot; never run control actions."""
import argparse
import json
import os
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from dependency_control_capture import capture, CaptureLimitError
from dependency_references import extract_references

REPOSITORY = "jontulloch/moodle-plugin-quality-framework"
REPOSITORY_ID = "1483418602"
WORKFLOW = ".github/workflows/github-actions-advisory-pilot.yml"
CONFIRM_ENV = "ACTIONS_ADVISORY_PILOT_CONFIRMED"
PACKAGE = "actions/download-artifact"
API_ROOT = "https://api.github.com/repos/" + PACKAGE + "/git/"
MAX_BODY = 4096
REVIEWED_ON = "2026-12-18"
ADVISORY = {"id": "GHSA-cxww-7g56-2vh6", "package": PACKAGE, "severity": "High",
            "introduced": "4.0.0", "fixed": "4.1.3",
            "source": "https://github.com/advisories/GHSA-cxww-7g56-2vh6"}
CONTROLS = (
    {"tag": "v4.1.2", "version": "4.1.2", "commit": "eaceaf801fd36c7dee90939fad912460b18a1ffe"},
    {"tag": "v4.1.3", "version": "4.1.3", "commit": "87c55149d96e628cc2ef7e6fc2aab372015aec85"},
)
SCOPE = "Fixed public GitHub Actions controls; synthetic reference observations only"
ASSURANCE = "Review required; one historical advisory, not comprehensive action security assessment"


class PilotError(ValueError):
    """Never include untrusted response contents in diagnostics."""


def approved_dispatch(env):
    expected = {
        "GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_REPOSITORY_ID": REPOSITORY_ID, "GITHUB_REF": "refs/heads/main",
        "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_WORKFLOW_REF": REPOSITORY + "/" + WORKFLOW + "@refs/heads/main",
        CONFIRM_ENV: "true",
    }
    if (any(env.get(k) != v for k, v in expected.items())
            or not re.fullmatch(r"[a-f0-9]{40}", env.get("GITHUB_SHA", ""))
            or not re.fullmatch(r"[1-9][0-9]{0,19}", env.get("GITHUB_RUN_ID", ""))):
        raise PilotError("Requires confirmed first-attempt central main dispatch")


def parts(version):
    if not isinstance(version, str) or len(version) > 32 or not re.fullmatch(
            r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", version):
        raise PilotError("Unsupported exact stable version")
    return tuple(int(x) for x in version.split("."))


def control(tag):
    rows = [row for row in CONTROLS if row["tag"] == tag]
    if len(rows) != 1:
        raise PilotError("Unapproved action release control")
    return rows[0]


def verify_ref(raw, tag):
    """Require direct tag-to-commit mapping exactly matching the reviewed pin."""
    row = control(tag)
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_BODY:
        raise PilotError("Reference response missing or oversized")
    try:
        obj = json.loads(raw)
        target = obj["object"]
        if (obj["ref"] != "refs/tags/" + tag or target["type"] != "commit"
                or target["sha"] != row["commit"]
                or target["url"] != API_ROOT + "commits/" + row["commit"]
                or obj["url"] not in (API_ROOT + "refs/tags/" + tag, API_ROOT + "ref/tags/" + tag)):
            raise PilotError("Public tag identity mismatch")
    except (UnicodeError, ValueError, KeyError, TypeError):
        raise PilotError("Public tag identity unavailable or mismatched") from None
    return dict(row, package=PACKAGE, identityVerified=True,
                source=API_ROOT + "ref/tags/" + tag)


def retrieve(tag, root):
    control(tag)
    url = API_ROOT + "ref/tags/" + tag
    raw, _, code, metrics = capture(
        ["curl", "--disable", "--fail", "--silent", "--proto", "=https",
         "--noproxy", "*", "--connect-timeout", "5", "--max-time", "15",
         "--max-filesize", str(MAX_BODY), "--header", "Accept: application/vnd.github+json",
         "--header", "X-GitHub-Api-Version: 2022-11-28", url],
        cwd=root, env={"PATH": os.defpath, "HOME": str(root)}, timeout=20,
        stdout_limit=MAX_BODY)
    if code != 0 or not raw:
        raise PilotError("Public tag metadata transfer unavailable")
    return raw, metrics


def synthetic_references():
    # These are strings for the existing inventory parser, not runnable workflows.
    fixture = "\n".join([
        "- uses: " + PACKAGE + "@" + CONTROLS[0]["commit"],
        "- uses: " + PACKAGE + "@" + CONTROLS[1]["commit"],
        "- uses: " + PACKAGE + "@v4",
        "- uses: " + PACKAGE + "@v4.1.3",
        "- uses: " + PACKAGE + "@" + "a" * 40,
        "- uses: example/other@" + CONTROLS[0]["commit"],
        "uses: ./.github/workflows/local.yml",
    ])
    return extract_references(".github/workflows/synthetic.yml", fixture)[0]


def assess_references(rows, verified):
    """Match only literal pins to verified releases in the exact approved package."""
    if len(rows) > 100 or len(verified) != len(CONTROLS):
        raise PilotError("Reference control scope invalid")
    expected = {r["commit"]: r for r in CONTROLS}
    verified_map = {}
    for row in verified:
        commit = row.get("commit")
        if (commit not in expected or commit in verified_map or row.get("identityVerified") is not True
                or row.get("package") != PACKAGE
                or any(row.get(k) != expected[commit][k] for k in ("tag", "version"))):
            raise PilotError("Verified release mapping incomplete or invalid")
        verified_map[commit] = row
    if set(verified_map) != set(expected):
        raise PilotError("Verified release mapping incomplete or invalid")
    start, fixed = parts(ADVISORY["introduced"]), parts(ADVISORY["fixed"])
    if not start < fixed:
        raise PilotError("Advisory sample range invalid")
    results = []
    for row in rows:
        name, ref = row.get("name"), row.get("declaredVersion")
        record = {"kind": row.get("kind"), "name": name, "declaredReference": ref,
                  "verifiedRelease": None, "matchedAdvisories": [], "assessment": "Not assessed"}
        if row.get("kind") != "github-action" or name != PACKAGE:
            record["reason"] = "Outside the selected direct action sample"
        elif not isinstance(ref, str) or not re.fullmatch(r"[a-f0-9]{40}", ref):
            record["reason"] = "Mutable or unsupported reference; version not independently verified"
        elif ref not in verified_map:
            record["reason"] = "Commit has no verified release mapping in this sample"
        else:
            release = verified_map[ref]["version"]
            record["verifiedRelease"] = release
            if start <= parts(release) < fixed:
                record["matchedAdvisories"] = [dict(ADVISORY)]
                record["assessment"] = "Advisory matched in sample"
            else:
                record["assessment"] = "No match in sample"
        results.append(record)
    return results


def controls_pass(results):
    return ([r["assessment"] for r in results] ==
            ["Advisory matched in sample", "No match in sample"] + ["Not assessed"] * 5
            and results[0]["verifiedRelease"] == "4.1.2"
            and results[1]["verifiedRelease"] == "4.1.3"
            and [r["id"] for r in results[0]["matchedAdvisories"]] == [ADVISORY["id"]])


def run_controls():
    verified = []
    with tempfile.TemporaryDirectory(prefix="actions-public-control-") as temp:
        for row in CONTROLS:
            raw, metrics = retrieve(row["tag"], Path(temp))
            verified.append(dict(verify_ref(raw, row["tag"]), transfer=metrics))
    return verified, assess_references(synthetic_references(), verified)


def render(evidence):
    lines = ["# GitHub Actions public advisory pilot", "",
             "**Control status:** " + evidence["status"],
             "**Overall assurance:** " + ASSURANCE, "",
             "Only two fixed public tag references are queried. Neither control action is run.",
             "No actual plugin, workflow execution, transitive action or private data is assessed.",
             "A pin is not proof of a safe action. No match is limited to the single reviewed advisory.", "",
             "Source: " + ADVISORY["source"], "Sample reviewed: " + REVIEWED_ON, ""]
    for row in evidence["observations"]:
        version = row["verifiedRelease"] or "unverified reference"
        lines.append("- " + row["name"] + " (" + version + "): " + row["assessment"] +
                     (" — " + row["reason"] if "reason" in row else ""))
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    evidence = {"schemaVersion": 1, "status": "Review required", "scope": SCOPE,
                "assessment": ASSURANCE, "completeAdvisoryCoverage": False,
                "deploymentVerified": False, "sampleReviewedOn": REVIEWED_ON,
                "advisorySample": [ADVISORY], "approvedDispatchVerified": False,
                "controls": [], "observations": [], "temporaryFilesCleaned": False,
                "testedRevision": "", "runId": "", "runAttempt": ""}
    try:
        approved_dispatch(os.environ)
        evidence["approvedDispatchVerified"] = True
        evidence.update(testedRevision=os.environ["GITHUB_SHA"], runId=os.environ["GITHUB_RUN_ID"],
                        runAttempt=os.environ["GITHUB_RUN_ATTEMPT"])
        evidence["controls"], evidence["observations"] = run_controls()
        evidence["temporaryFilesCleaned"] = True
        evidence["status"] = "Pass" if controls_pass(evidence["observations"]) else "Fail"
    except (PilotError, CaptureLimitError) as error:
        evidence["reason"] = str(error)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError):
        evidence["reason"] = "Public release verification or matching unavailable"
    evidence["completedAt"] = datetime.now(timezone.utc).isoformat()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    summary = render(evidence)
    args.output.with_name("actions-advisory-summary.md").write_text(summary, encoding="utf-8")
    print(summary)
    if "reason" in evidence:
        print("Action pilot diagnostic:", evidence["reason"])
    return 0 if evidence["status"] == "Pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
