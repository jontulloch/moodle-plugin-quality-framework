"""Offline, bounded sample assessment of literal direct Actions references.

No network, dependency execution, automatic updates or comprehensive assurance.
Uses the existing checkout-bound inventory validator before matching.
"""
import argparse
import json
import os
import re
import subprocess
from collections import Counter
from datetime import date, datetime, timezone
from pathlib import Path

from dependency_inventory_validate import validate, MAX_ARTIFACT_BYTES
from dependency_packages import parse_json

REVIEWED = date(2026, 12, 18)
MAX_AGE_DAYS = 30
PIN = re.compile(r"[a-f0-9]{40}")
PACKAGE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
SCOPE = "Literal direct GitHub Actions references in validated tracked workflow inventory"
ASSURANCE = "Review required; partial dated advisory sample; runtime and transitive coverage unverified"
RELEASES = {
    ("actions/checkout", "d23441a48e516b6c34aea4fa41551a30e30af803"): {
        "version": "6.1.0", "tag": "v6.1.0",
        "identitySource": "https://api.github.com/repos/actions/checkout/git/ref/tags/v6.1.0",
        "identityKind": "direct tag"},
    ("actions/upload-artifact", "cf430e030ddbb5b0abf93d22962f4752f3646cd9"): {
        "version": "7.0.2", "tag": "v7.0.2",
        "identitySource": "https://api.github.com/repos/actions/upload-artifact/git/ref/tags/v7.0.2",
        "identityKind": "direct tag"},
    ("shivammathur/setup-php", "eb7c497e18156a6bbabfef1d3a82760b9eda3962"): {
        "version": "2.40.0", "tag": "2.40.0",
        "identitySource": "https://api.github.com/repos/shivammathur/setup-php/git/ref/tags/2.40.0",
        "tagObjectSource": "https://api.github.com/repos/shivammathur/setup-php/git/tags/4424c9aab975b57bd706ee5a39c6b4334d6e4f60",
        "identityKind": "annotated tag resolved to commit"},
}
ADVISORIES = {
    "shivammathur/setup-php": (
        {"id": "GHSA-pqwm-q9pv-ph8r", "severity": "Moderate", "introduced": "2.25.0", "fixed": "2.37.1",
         "source": "https://github.com/advisories/GHSA-pqwm-q9pv-ph8r"},
        {"id": "GHSA-5wxr-w449-57cm", "severity": "Moderate", "introduced": None, "fixed": "2.37.1",
         "source": "https://github.com/advisories/GHSA-5wxr-w449-57cm"},
    ),
}


def version_parts(version):
    if not isinstance(version, str) or len(version) > 32 or not re.fullmatch(
            r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", version):
        raise ValueError("Unsupported exact stable version")
    return tuple(int(v) for v in version.split("."))


def matches(version, advisory):
    current = version_parts(version)
    fixed = version_parts(advisory["fixed"])
    start = version_parts(advisory["introduced"]) if advisory["introduced"] is not None else None
    if start is not None and start >= fixed:
        raise ValueError("Invalid advisory range")
    return current < fixed and (start is None or start <= current)


def assess(rows, today, releases=None, advisories=None):
    """Assess only exact known package+pin combinations, never infer from tags."""
    releases = RELEASES if releases is None else releases
    advisories = ADVISORIES if advisories is None else advisories
    if not isinstance(rows, list) or len(rows) > 10000:
        raise ValueError("Reference limit exceeded")
    fresh = 0 <= (today - REVIEWED).days <= MAX_AGE_DAYS
    observations = []
    for row in rows:
        kind = row.get("kind")
        if kind not in ("github-action", "local-workflow"):
            continue
        name, ref = row.get("name"), row.get("declaredVersion")
        record = {"source": row.get("source"), "kind": kind,
                  "name": name, "declaredReference": ref, "reviewedRelease": None,
                  "assessment": "Not assessed", "matchedAdvisories": [], "reviewedAdvisoryIds": []}
        if kind == "local-workflow":
            record["reason"] = "Local workflow call is not an external release"
        elif (not isinstance(name, str) or not PACKAGE.fullmatch(name)
              or not isinstance(ref, str) or not PIN.fullmatch(ref)):
            record["reason"] = "Not a supported literal full commit pin"
        elif (name, ref) not in releases:
            record["reason"] = "No reviewed exact package and commit mapping"
        elif not fresh:
            record["reason"] = "Dated release/advisory sample is stale or future-dated"
        else:
            release = releases[(name, ref)]
            record["reviewedRelease"] = dict(release)
            version_parts(release["version"])
            sample = advisories.get(name, ())
            if not sample:
                record["reason"] = "Release identity reviewed; no advisory sample evaluated"
            else:
                if len({advisory["id"] for advisory in sample}) != len(sample):
                    raise ValueError("Duplicate advisory ID")
                record["reviewedAdvisoryIds"] = [advisory["id"] for advisory in sample]
                record["matchedAdvisories"] = [dict(advisory) for advisory in sample
                                               if matches(release["version"], advisory)]
                record["assessment"] = ("Advisory matched in sample" if record["matchedAdvisories"]
                                        else "No match in sample")
        observations.append(record)
    return observations


def render(evidence):
    lines = ["# Direct Actions dependency review (offline sample)", "",
             "**Assessment:** " + evidence["status"],
             "**Assurance:** " + ASSURANCE, "",
             "Reviewed catalogue: " + REVIEWED.isoformat() + "; valid for at most 30 days.",
             "No match means only no match in the selected reviewed ranges. No network requests are made by the checker.",
             "Counts are literal references, not executions; local calls and unknown/stale mappings are not assessed.", ""]
    for state in ("Advisory matched in sample", "No match in sample", "Not assessed"):
        lines.append("- " + state + ": " + str(evidence["counts"].get(state, 0)))
    lines.extend(["", "Workflow candidate sources: " + str(evidence["workflowSources"]),
                  "Workflow extraction is line-oriented, not full YAML or transitive coverage.", "",
                  "| Dependency | Reviewed release | Result | Evidence / limitation | Occurrences |",
                  "|---|---|---|---|---:|"])
    grouped = Counter()
    for row in evidence["observations"]:
        # Never render arbitrary source paths, raw refs or names in Markdown.
        name = row["name"] if row["name"] in {key[0] for key in RELEASES} else (
            "Local workflow" if row["kind"] == "local-workflow" else "Other direct action")
        release = row["reviewedRelease"]["version"] if row["reviewedRelease"] else "Unverified"
        detail = row.get("reason") or ", ".join(row["reviewedAdvisoryIds"])
        grouped[(name, release, row["assessment"], detail)] += 1
    for (name, version, status, detail), count in sorted(grouped.items()):
        lines.append(f"| {name} | {version} | {status} | {detail} | {count} |")
    if evidence["reason"]:
        lines.extend(["", "Reason: " + evidence["reason"]])
    return "\n".join(lines) + "\n"


def build(root, inventory, identity, today):
    evidence = {"schemaVersion": 1, **identity, "status": "Unavailable", "scope": SCOPE,
                "assurance": ASSURANCE, "completeAdvisoryCoverage": False, "deploymentVerified": False,
                "catalogueReviewedOn": REVIEWED.isoformat(), "assessmentDate": today.isoformat(),
                "catalogueFresh": 0 <= (today - REVIEWED).days <= MAX_AGE_DAYS,
                "inventoryValidated": False, "workflowSources": 0,
                "counts": {}, "observations": [], "reason": ""}
    try:
        if inventory.is_symlink():
            raise ValueError("Unsafe inventory")
        with inventory.open("rb") as handle:
            raw = handle.read(MAX_ARTIFACT_BYTES + 1)
        if len(raw) > MAX_ARTIFACT_BYTES:
            raise ValueError("Inventory exceeds limit")
        data = parse_json(raw.decode("utf-8"))
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root,
                                           timeout=30, text=True).strip()
        if revision != identity.get("testedRevision"):
            raise ValueError("Checkout identity mismatch")
        if subprocess.run(["git", "diff", "--no-ext-diff", "--quiet", "HEAD", "--"],
                          cwd=root, timeout=30, check=False).returncode:
            raise ValueError("Tracked files differ from checkout revision")
        blockers, _ = validate(data, root, identity)
        if blockers:
            raise ValueError("Inventory validation failed")
        evidence["inventoryValidated"] = True
        evidence["workflowSources"] = sum(row["kind"] == "workflow candidate" for row in data["records"])
        evidence["observations"] = assess(data["references"], today)
        evidence["counts"] = dict(Counter(row["assessment"] for row in evidence["observations"]))
        evidence["status"] = "Review required"
    except (OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.SubprocessError):
        evidence["reason"] = "Checkout/inventory validation or bounded matching could not complete"
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    identity = {"testedRevision": os.getenv("GITHUB_SHA", ""),
                "runId": os.getenv("GITHUB_RUN_ID", ""), "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", "")}
    evidence = build(args.root, args.inventory, identity, datetime.now(timezone.utc).date())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    summary = render(evidence)
    args.output.with_name("actions-review-summary.md").write_text(summary, encoding="utf-8")
    print(summary)
    # This exit code reports generation, not absence of vulnerabilities.
    return 0 if evidence["status"] == "Review required" else 1


if __name__ == "__main__":
    raise SystemExit(main())
