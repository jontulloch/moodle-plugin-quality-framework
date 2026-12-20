"""Initial dependency assurance report; never equate consistency with security."""
import json
import os
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from dynamic_report import table

SECURITY = Path(__file__).resolve().parents[1] / "security"
sys.path.insert(0, str(SECURITY))
from dependency_inventory_validate import validate, MAX_ARTIFACT_BYTES
from dependency_packages import parse_json
from dependency_actions_review import assess as assess_actions, REVIEWED, MAX_AGE_DAYS

ASSURANCE = "Review required; consistency only, dependency coverage and security unverified"
REFERENCE_GROUPS = {
    "Moodle platform and compatibility declarations": {"moodle-core", "moodle-compatibility", "moodle-plugin"},
    "Moodle and other JavaScript module references": {"moodle-js-module", "javascript-module"},
    "CI package declarations": {"ci-npm-package", "ci-composer-package"},
    "GitHub Action and local workflow references": {"github-action", "local-workflow"},
    "CI container image references": {"container-image"},
    "Bundled library metadata": {"bundled-library"},
}
METRICS = {
    "fileIndicators": "Discovered dependency-related files",
    "packageObservations": "Package observations",
    "referenceObservations": "Additional reference observations",
    "packageSourcesRequiringReview": "Package extraction sources requiring review",
    "referenceSourcesRequiringReview": "Reference sources requiring review",
    "manifestSourcesWithoutUniqueLock": "Manifest sources without a unique tracked lock candidate",
    "unresolvedPackageObservations": "Package observations without resolved versions",
}


def load(folder, name):
    matches = list(folder.rglob(name))
    if not matches:
        return None
    if len(matches) != 1 or matches[0] != folder / name:
        raise ValueError("Unexpected evidence layout")
    path = matches[0]
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_ARTIFACT_BYTES:
        raise ValueError("Unsafe or oversized evidence")
    with path.open("rb") as handle:
        raw = handle.read(MAX_ARTIFACT_BYTES + 1)
    if len(raw) > MAX_ARTIFACT_BYTES:
        raise ValueError("Oversized evidence")
    return parse_json(raw.decode("utf-8"))


def actions_sample_detail(references, today=None):
    """Render only local, dated sample evidence; never award a vulnerability pass."""
    today = today or datetime.now(timezone.utc).date()
    observations = assess_actions(references, today)
    if not observations:
        return ("<h3>Direct GitHub Actions advisory sample</h3>"
                "<p>No supported Action or local-workflow candidates were observed. "
                "This does not establish that none are used.</p>")
    counts = Counter(row["assessment"] for row in observations)
    grouped = Counter()
    for row in observations:
        release = row["reviewedRelease"]["version"] if row["reviewedRelease"] else "Unverified"
        explanation = row.get("reason") or "Reviewed advisory IDs: " + ", ".join(row["reviewedAdvisoryIds"])
        if row["matchedAdvisories"]:
            explanation = "Investigate: " + ", ".join(x["id"] for x in row["matchedAdvisories"])
        grouped[(row["name"], release, row["assessment"], explanation)] += 1
    fresh = 0 <= (today - REVIEWED).days <= MAX_AGE_DAYS
    return ("<h3>Direct GitHub Actions advisory sample</h3>"
            "<p><strong>Review required.</strong> A verified release is not proof of security. "
            "Only the selected locally reviewed advisory ranges are compared; live public refresh, "
            "transitive dependencies, workflow configuration and runtime security are separate.</p>"
            f"<p>Catalogue reviewed: {REVIEWED.isoformat()}; "
            f"{'within review window' if fresh else 'stale or future-dated'}. "
            "Counts are workflow declarations, not unique packages or executed jobs.</p>"
            + table(("Result", "Occurrences", "What to do"),
                    [("Advisory matched in sample", str(counts["Advisory matched in sample"]),
                      "Investigate the advisory and affected reference."),
                     ("No match in sample", str(counts["No match in sample"]),
                      "No match in the reviewed ranges only; expand coverage."),
                     ("Not assessed", str(counts["Not assessed"]),
                      "Verify identity, refresh evidence or assess additional advisories.")])
            + table(("Dependency", "Reviewed release", "Result", "Evidence / limitation", "Occurrences"),
                    [(*key, str(n)) for key, n in sorted(grouped.items())]))


def render(root, checkout, identity):
    folder = root / "dependency-inventory"
    consistency = "Not verified"
    coverage = {}
    reference_counts = {}
    reason = "Inventory or validation evidence unavailable. Repeat the complete CI run."
    try:
        if folder.is_symlink():
            raise ValueError("Unsafe evidence directory")
        inventory = load(folder, "inventory.json")
        validation = load(folder, "validation.json")
        if inventory is not None and validation is not None:
            consistency = "Fail"
            reason = "Evidence is inconsistent, failed or stale. Inspect the dependency job and repeat the complete CI run."
            valid_identity = all(isinstance(identity.get(k), str) and re.fullmatch(pattern, identity[k])
                                 for k, pattern in (("testedRevision", r"[a-f0-9]{40}"),
                                                    ("runId", r"[1-9][0-9]*"),
                                                    ("runAttempt", r"[1-9][0-9]*")))
            if (valid_identity and type(validation.get("schemaVersion")) is int
                    and validation["schemaVersion"] == 1
                    and all(validation.get(k) == v for k, v in identity.items())
                    and validation.get("status") == "Pass"
                    and validation.get("blockers") == []
                    and validation.get("assurance") == ASSURANCE):
                blockers, recomputed = validate(inventory, checkout, identity)
                revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=checkout,
                                                   timeout=30, text=True).strip()
                if (not blockers and revision == identity["testedRevision"]
                        and json.dumps(validation.get("coverage"), sort_keys=True)
                        == json.dumps(recomputed, sort_keys=True)):
                    consistency = "Pass"
                    coverage = recomputed
                    reference_counts = Counter(row['kind'] for row in inventory['references'])
                    reason = "Inventory agrees with the supported parsers and current checkout; shared parser blind spots remain."
    except (OSError, ValueError, TypeError, RecursionError, subprocess.SubprocessError):
        consistency = "Fail"
        reason = "Evidence could not be validated. Inspect the dependency job and repeat the complete CI run."
    verified = consistency == "Pass"
    rows = [
        ("Inventory consistency", consistency, reason),
        ("Dependency coverage", "Review required", "Supported tracked sources only; unsupported or unverified dependencies remain possible."),
        ("Version resolution", "Review required", "Declared versions are not proof of installed or resolved versions."),
        ("Vulnerability assessment", "Not comprehensively assessed", "Existing root-only Composer/npm audit is separate; expanded advisory coverage is pending."),
        ("Licence compatibility", "Not assessed", "Package-level licence compatibility review is pending."),
        ("Overall dependency assurance", "Review required", "Consistency does not establish security, complete coverage or deployment assurance."),
    ]
    detail = ("<h2>Dependency assurance</h2><p>Dependency assurance: <strong>Review required</strong>. "
              "This is initial evidence from the synthetic framework pilot, not a security approval.</p>"
              + table(("Assessment", "Status", "Meaning and next action"), rows)
              + "<h3>Inventory coverage</h3><p>Counts represent observations, not unique components or a security score. "
              "A zero extraction-error count does not mean all dependencies were found.</p>"
              + table(("Coverage measure", "Count"), [(label, str(coverage[key]) if verified else "Not verified")
                                                      for key, label in METRICS.items()]))
    if verified:
        grouped = [(label, str(sum(reference_counts[kind] for kind in kinds)),
                    "Partial sample below" if "github-action" in kinds else "Not assessed")
                   for label, kinds in REFERENCE_GROUPS.items()]
        known = set().union(*REFERENCE_GROUPS.values())
        other = sum(count for kind, count in reference_counts.items() if kind not in known)
        if other:
            grouped.append(("Other reference observations", str(other), "Not assessed"))
        detail += ("<h3>Dependency references outside package assessment</h3>"
                   "<p>Literal candidates only. A declared range, commit or tag is not proof of the resolved version. "
                   "Moodle module versions and conditionally selected CI dependencies require separate assessment.</p>"
                   + table(("Reference type", "Observations", "Vulnerability assessment"), grouped))
        try:
            detail += actions_sample_detail(inventory["references"])
        except (ValueError, TypeError, KeyError):
            detail += ("<h3>Direct GitHub Actions advisory sample</h3>"
                       "<p>Not assessed: local sample could not be evaluated. Review required.</p>")
        detail += ("<p><a href='dependency-inventory/inventory.json'>Dependency inventory JSON</a> · "
                   "<a href='dependency-inventory/validation.json'>Inventory validation JSON</a></p>")
    summary = ("Inventory consistency: " + consistency + ". Dependency assurance: Review required. "
               "Expanded vulnerability and licence assessment pending.")
    return ("Fail" if consistency == "Fail" else "Partial"), summary, detail


def report(root):
    identity = {"testedRevision": os.getenv("GITHUB_SHA", ""),
                "runId": os.getenv("GITHUB_RUN_ID", ""),
                "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", "")}
    return render(root, SECURITY.parent, identity)
