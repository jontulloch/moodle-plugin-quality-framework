"""Bounded fixed-public GitHub Actions advisory refresh, never executes targets."""
import argparse
import json
import os
import re
import tempfile
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode

from dependency_actions_review import RELEASES, version_parts
from dependency_control_capture import capture
from dependency_packages import unique

REPO = "jontulloch/moodle-plugin-quality-framework"
WORKFLOW = ".github/workflows/actions-advisory-refresh.yml"
API = "https://api.github.com"
MAX_BODY = 262144
SCHEDULE = "37 7 * * 1"
CONTROL = ("actions/download-artifact", "4.1.2")
CONTROL_ID = "GHSA-cxww-7g56-2vh6"
SCOPE = "Fixed public release identity and reviewed non-withdrawn non-malware advisory queries"
TAG_OBJECT = "4424c9aab975b57bd706ee5a39c6b4334d6e4f60"


def query_url(package, version):
    allowed = {(name, row["version"]) for (name, _), row in RELEASES.items()} | {CONTROL}
    if (package, version) not in allowed:
        raise ValueError("Query not allowlisted")
    return API + "/advisories?" + urlencode({"ecosystem": "actions", "type": "reviewed",
        "is_withdrawn": "false", "affects": package + "@" + version, "per_page": "100"})


def allowed_urls():
    return ({row["identitySource"] for row in RELEASES.values()} |
            {row["tagObjectSource"] for row in RELEASES.values() if "tagObjectSource" in row} |
            {query_url(name, row["version"]) for (name, _), row in RELEASES.items()} |
            {query_url(*CONTROL)})


def approved(env):
    fields = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": REPO,
              "GITHUB_REPOSITORY_ID": "1483418602", "GITHUB_REF": "refs/heads/main",
              "GITHUB_RUN_ATTEMPT": "1",
              "GITHUB_WORKFLOW_REF": REPO + "/" + WORKFLOW + "@refs/heads/main"}
    event = env.get("GITHUB_EVENT_NAME")
    schedule = env.get("ACTIONS_REFRESH_SCHEDULE", "")
    confirmed = env.get("ACTIONS_REFRESH_CONFIRMED")
    allowed_event = ((event == "workflow_dispatch" and confirmed == "true" and schedule == "") or
                     (event == "schedule" and confirmed == "false" and schedule == SCHEDULE))
    if (not allowed_event or any(env.get(k) != v for k, v in fields.items()) or
            not re.fullmatch(r"[a-f0-9]{40}", env.get("GITHUB_SHA", "")) or
            not re.fullmatch(r"[1-9][0-9]{0,19}", env.get("GITHUB_RUN_ID", ""))):
        raise ValueError("Unapproved refresh trigger")


def decode_response(raw):
    """Require one complete JSON HTTP 200 response; no pagination or redirects."""
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_BODY:
        raise ValueError("Response outside budget")
    headers, sep, body = raw.partition(b"\r\n\r\n")
    if not sep or len(headers) > 16384:
        raise ValueError("Invalid response headers")
    lines = headers.decode("ascii").split("\r\n")
    if not re.fullmatch(r"HTTP/(?:1\.0|1\.1|2|3) 200(?: .*)?", lines[0]):
        raise ValueError("Non-success response")
    fields = {}
    for line in lines[1:]:
        name, colon, value = line.partition(":")
        if not colon or not re.fullmatch(r"[A-Za-z0-9-]+", name):
            raise ValueError("Malformed response header")
        key = name.lower()
        if key in ("link", "location"):
            raise ValueError("Paginated or redirected response")
        if key in ("content-type", "content-length") and key in fields:
            raise ValueError("Ambiguous response header")
        fields[key] = value.strip()
    if fields.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        raise ValueError("Unexpected content type")
    if "content-length" in fields and (not fields["content-length"].isdigit()
            or int(fields["content-length"]) != len(body)):
        raise ValueError("Incomplete response")
    return json.loads(body.decode("utf-8"), object_pairs_hook=unique)


def get(url, root):
    if url not in allowed_urls():
        raise ValueError("Transfer not allowlisted")
    raw, _, code, metrics = capture(
        ["curl", "--disable", "--silent", "--fail", "--include", "--proto", "=https",
         "--noproxy", "*", "--connect-timeout", "5", "--max-time", "15",
         "--max-filesize", str(MAX_BODY), "--header", "Accept: application/vnd.github+json",
         "--header", "X-GitHub-Api-Version: 2022-11-28", url],
        cwd=root, env={"PATH": os.defpath, "HOME": str(root)}, timeout=20, stdout_limit=MAX_BODY)
    if code:
        raise ValueError("Public metadata request failed")
    return decode_response(raw), metrics


def verify_release(package, commit, row, retrieve):
    api = API + "/repos/" + package + "/git/"
    tag = row["tag"]
    ref = retrieve(row["identitySource"])
    target = ref["object"]
    if ref["ref"] != "refs/tags/" + tag or ref["url"] != api + "refs/tags/" + tag:
        raise ValueError("Tag identity mismatch")
    if "tagObjectSource" in row:
        if (target["type"], target["sha"], target["url"]) != ("tag", TAG_OBJECT, row["tagObjectSource"]):
            raise ValueError("Annotated tag identity mismatch")
        obj = retrieve(row["tagObjectSource"])
        if obj["tag"] != tag or obj["sha"] != TAG_OBJECT or obj["url"] != row["tagObjectSource"]:
            raise ValueError("Tag object mismatch")
        target = obj["object"]
    if (target["type"], target["sha"], target["url"]) != ("commit", commit, api + "commits/" + commit):
        raise ValueError("Reviewed release pin changed")


def range_match(version, expression):
    """Only support explicit stable semver comparisons separated by commas."""
    if not isinstance(expression, str) or not 0 < len(expression) <= 160:
        raise ValueError("Unsupported advisory range")
    actual = version_parts(version)
    checks = []
    for clause in expression.split(","):
        match = re.fullmatch(r"\s*(<=|>=|<|>|=)?\s*v?([0-9]+\.[0-9]+\.[0-9]+)\s*", clause)
        if not match:
            raise ValueError("Unsupported advisory range")
        op, target = match[1] or "=", version_parts(match[2])
        checks.append({"<": actual < target, "<=": actual <= target, ">": actual > target,
                       ">=": actual >= target, "=": actual == target}[op])
    return all(checks)


def matching_advisories(data, package, version):
    if not isinstance(data, list) or len(data) >= 100:
        raise ValueError("Invalid or saturated advisory response")
    seen, matches = set(), []
    for row in data:
        ghsa = row["ghsa_id"]
        if (not re.fullmatch(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", ghsa)
                or ghsa in seen or row["type"] != "reviewed" or row["withdrawn_at"] is not None
                or row["severity"] not in ("unknown", "low", "medium", "high", "critical")
                or row["html_url"] != "https://github.com/advisories/" + ghsa):
            raise ValueError("Unsupported advisory identity or status")
        seen.add(ghsa)
        ranges = []
        for vuln in row["vulnerabilities"]:
            if vuln["package"] == {"ecosystem": "actions", "name": package}:
                expr = vuln["vulnerable_version_range"]
                if range_match(version, expr):
                    ranges.append(expr)
        if not ranges:
            raise ValueError("Version-filtered response not independently corroborated")
        matches.append({"id": ghsa, "severity": row["severity"], "ranges": ranges,
                        "source": row["html_url"]})
    return matches


def collect(retrieve):
    # Positive control ensures that an empty/misconfigured service is not credited.
    control = matching_advisories(retrieve(query_url(*CONTROL)), *CONTROL)
    if CONTROL_ID not in {x["id"] for x in control}:
        raise ValueError("Historical positive control missing")
    rows = []
    for (package, commit), row in RELEASES.items():
        result = {"package": package, "commit": commit, "release": row["version"],
                  "identityVerified": False, "assessment": "Not assessed", "advisories": [],
                  "query": query_url(package, row["version"])}
        try:
            verify_release(package, commit, row, retrieve)
            result["identityVerified"] = True
            result["advisories"] = matching_advisories(retrieve(result["query"]), package, row["version"])
            result["assessment"] = ("Advisory matched in reviewed query" if result["advisories"] else
                                    "No match in reviewed query")
        except (ValueError, TypeError, KeyError, OSError, RuntimeError, subprocess.SubprocessError):
            result["reason"] = "Identity, transfer or reviewed advisory response not validated"
        rows.append(result)
    return rows


def render(report):
    lines = ["# Fixed public Actions advisory refresh", "",
             "**Generation:** " + report["status"], "**Overall assurance:** Review required", "",
             "Fresh reviewed, non-withdrawn advisory queries for three fixed public release identities.",
             "Malware, unreviewed records, transitive dependencies, workflow configuration and installed versions are outside scope.",
             "No match is not a security pass. The historical control is metadata only; no control action is executed.", "",
             "| Dependency | Release | Assessment | Matches |", "|---|---|---|---:|"]
    for row in report["observations"]:
        lines.append(f"| {row['package']} | {row['release']} | {row['assessment']} | {len(row['advisories'])} |")
    if report.get("reason"):
        lines.extend(["", report["reason"]])
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    report = {"schemaVersion": 1, "scope": SCOPE, "status": "Unavailable",
              "completeAdvisoryCoverage": False, "deploymentVerified": False, "observations": [],
              "positiveControlVerified": False, "transfers": [], "testedRevision": os.getenv("GITHUB_SHA", ""),
              "runId": os.getenv("GITHUB_RUN_ID", ""), "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", ""),
              "trigger": os.getenv("GITHUB_EVENT_NAME", "")}
    try:
        approved(os.environ)
        with tempfile.TemporaryDirectory(prefix="actions-refresh-") as temp:
            def retrieve(url):
                if len(report["transfers"]) >= 8:
                    raise ValueError("Transfer budget exhausted")
                record = {"source": url, "completed": False}
                report["transfers"].append(record)
                data, metrics = get(url, Path(temp))
                record.update(completed=True, metrics=metrics)
                return data
            report["observations"] = collect(retrieve)
        report["positiveControlVerified"] = True
        report["status"] = ("Completed" if all(r["assessment"] != "Not assessed" for r in report["observations"])
                            else "Partial")
    except (ValueError, TypeError, KeyError, OSError, RuntimeError, subprocess.SubprocessError):
        report["reason"] = "Dispatch, historical control, or public metadata refresh unavailable"
    report["completedAt"] = datetime.now(timezone.utc).isoformat()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    summary = render(report)
    args.output.with_name("actions-refresh-summary.md").write_text(summary, encoding="utf-8")
    print(summary)
    return 0 if report["status"] == "Completed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
