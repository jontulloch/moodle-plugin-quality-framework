"""Validate pilot inventory against the current tracked checkout and CI identity.

Consistency is not vulnerability assurance, cryptographic attestation or proof of
complete ecosystem coverage. Reuse the bounded parsers without executing source.
"""
import argparse
import json
import os
import re
import subprocess
from pathlib import Path
from dependency_inventory import classify, tracked, MAX_BYTES
from dependency_packages import collect_packages, parse_json
from dependency_references import collect_references
from dependency_classification import classify_observations

MAX_ARTIFACT_BYTES = 32_000_000


def validate(data, root, identity):
    blockers = []
    if not isinstance(data, dict):
        return ["Inventory must be an object"], {}
    if type(data.get("schemaVersion")) is not int or data["schemaVersion"] != 4:
        blockers.append("Unsupported inventory schema")
    if data.get("status") != "Discovery complete":
        blockers.append("Discovery not complete")
    for key, pattern in (("testedRevision", r"[a-f0-9]{40}"), ("runId", r"[1-9][0-9]*"),
                         ("runAttempt", r"[1-9][0-9]*")):
        expected = identity.get(key)
        if not isinstance(expected, str) or not re.fullmatch(pattern, expected) or data.get(key) != expected:
            blockers.append("Missing or inconsistent " + key)
    # The checkout SHA is compared by the CLI, not assumed from artifact fields.
    root = root.resolve()
    records = classify(root, tracked(root))
    packages, extraction = collect_packages(root, records, MAX_BYTES)
    references, reference_extraction = collect_references(root, records, MAX_BYTES)
    summary = classify_observations(records, packages, extraction, references)
    expected = {"records": records, "packages": packages, "extraction": extraction,
                "references": references, "referenceExtraction": reference_extraction,
                "classificationSummary": summary}
    for field, value in expected.items():
        # Canonical JSON comparison preserves type distinctions (e.g. true vs 1).
        if json.dumps(data.get(field), sort_keys=True) != json.dumps(value, sort_keys=True):
            blockers.append("Missing, duplicate or inconsistent " + field)
    coverage = {
        "fileIndicators": len(records),
        "packageObservations": len(packages),
        "referenceObservations": len(references),
        "packageSourcesRequiringReview": sum(x["status"] == "Review required" for x in extraction),
        "referenceSourcesRequiringReview": sum(x["status"] == "Review required" for x in reference_extraction),
        "manifestSourcesWithoutUniqueLock": sum(x["kind"] == "manifest" and len(x["lockCandidates"]) != 1 for x in records),
        "unresolvedPackageObservations": sum(x["resolvedVersion"] is None for x in packages),
    }
    return blockers, coverage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    identity = {"testedRevision": os.getenv("GITHUB_SHA", ""),
                "runId": os.getenv("GITHUB_RUN_ID", ""),
                "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", "")}
    blockers = []
    coverage = {}
    try:
        if args.inventory.is_symlink():
            raise ValueError("Unsafe inventory path")
        with args.inventory.open("rb") as handle:
            raw = handle.read(MAX_ARTIFACT_BYTES + 1)
        if len(raw) > MAX_ARTIFACT_BYTES:
            raise ValueError("Inventory exceeds limit")
        data = parse_json(raw.decode("utf-8"))
        blockers, coverage = validate(data, args.root, identity)
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=args.root,
                                           timeout=30, text=True).strip()
        if revision != identity["testedRevision"]:
            blockers.append("Checkout revision does not match CI identity")
    except (OSError, ValueError, TypeError, RecursionError, subprocess.SubprocessError):
        blockers.append("Inventory unavailable, malformed or validation could not complete")
    result = {"schemaVersion": 1, **identity, "status": "Fail" if blockers else "Pass",
              "assurance": "Review required; consistency only, dependency coverage and security unverified",
              "blockers": blockers, "coverage": coverage}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("Dependency inventory validation:", result["status"])
    print("Inventory coverage:", json.dumps(coverage, sort_keys=True))
    for blocker in blockers:
        print(blocker)
    return 1 if blockers else 0


if __name__ == "__main__":
    raise SystemExit(main())
