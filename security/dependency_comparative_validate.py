"""Mandatory comparison of same-run fixed public advisory evidence."""
import argparse
import json
import os
import re
import subprocess
from datetime import datetime
from pathlib import Path
from dependency_control_validate import read_record, validate_record
from dependency_control_capture import MAX_STDOUT, MAX_STDERR
from dependency_osv_controls import SPECS, RELEASE, DIGEST, SIZE, FILE_SOURCES

METRICS = {"elapsedMs", "stdoutBytes", "stderrBytes"}
INPUTS = ("npm", "composer", "python", "osv", "osv-files")


def validate_osv(data, identity, files):
    scope = ("Fixed public OSV-Scanner dependency file fixtures only; no project assessment"
             if files else "Fixed public OSV-Scanner custom package records only; no project assessment")
    fixed = {"schemaVersion": 2 if files else 1, "status": "Pass", "scope": scope,
             "mode": "online", "scannerVersion": RELEASE, "scannerSha256": DIGEST,
             "scannerBytes": SIZE, "digestVerified": True, **identity}
    if not isinstance(data, dict) or set(data) != set(fixed) | {"sets", "completedAt"}:
        return "Missing or unexpected OSV evidence fields"
    for key, value in fixed.items():
        if type(data[key]) is not type(value) or data[key] != value:
            return "OSV identity, integrity, scope or status mismatch"
    for key, pattern in (("testedRevision", r"[a-f0-9]{40}"), ("runId", r"[1-9][0-9]*"),
                         ("runAttempt", r"[1-9][0-9]*")):
        if not isinstance(identity.get(key), str) or not re.fullmatch(pattern, identity[key]):
            return "Invalid CI identity"
    try:
        stamp = datetime.fromisoformat(data["completedAt"])
        if stamp.utcoffset() is None or stamp.utcoffset().total_seconds() != 0:
            return "Invalid OSV completion time"
    except (ValueError, TypeError, OverflowError):
        return "Invalid OSV completion time"
    sets = data["sets"]
    if not isinstance(sets, list) or len(sets) != 2:
        return "Missing or duplicate OSV control sets"
    for index, group in enumerate(sets):
        if not isinstance(group, dict) or set(group) != METRICS | {"controls"}:
            return "Missing or unexpected OSV metrics"
        for key, low, high in (("elapsedMs", 0, 65000), ("stdoutBytes", 1, MAX_STDOUT),
                               ("stderrBytes", 0, MAX_STDERR)):
            if type(group[key]) is not int or not low <= group[key] <= high:
                return "Invalid OSV resource measurement"
        expected = [{"ecosystem": e, "package": n, "version": v[index],
                     "targetDetected": index == 0, "otherFindingsPossible": True, "status": "Pass",
                     **({"sourceFile": FILE_SOURCES[e]} if files else {})}
                    for e, n, v, _ in SPECS]
        if json.dumps(group["controls"], sort_keys=True) != json.dumps(expected, sort_keys=True):
            return "Unexpected OSV control outcome or source"
    return None


def compare(root, identity):
    results = []
    matrix = {}
    for name in INPUTS:
        size = None
        try:
            data, size = read_record(root, name)
            issue = (validate_osv(data, identity, name == "osv-files") if name.startswith("osv")
                     else validate_record(data, name, identity))
        except (OSError, ValueError, TypeError, RecursionError, OverflowError):
            issue = "Missing, malformed or oversized evidence"
        metrics = None
        if issue is None:
            rows = data["sets"] if name.startswith("osv") else data["controls"]
            metrics = {key: sum(row[key] for row in rows) for key in sorted(METRICS)}
            if name.startswith("osv"):
                matrix[name] = {(r["ecosystem"], r["package"], r["version"]): r["targetDetected"]
                                for group in rows for r in group["controls"]}
            else:
                e, n, _, _ = SPECS[INPUTS.index(name)]
                matrix[name] = {(e, n, r["version"]): r["targetDetected"] for r in rows}
        results.append({"input": name, "status": "Pass" if issue is None else "Fail",
                        "issue": issue, "evidenceBytes": size, "metrics": metrics,
                        "verifiedControls": (6 if name.startswith("osv") else 2) if issue is None else 0})
    baseline = {key: value for name in INPUTS[:3] for key, value in matrix.get(name, {}).items()}
    agreement = len(baseline) == 6 and baseline == matrix.get("osv") == matrix.get("osv-files")
    return results, agreement


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    identity = {"testedRevision": os.getenv("GITHUB_SHA", ""), "runId": os.getenv("GITHUB_RUN_ID", ""),
                "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", "")}
    results, agreement = compare(args.root, identity)
    try:
        revision_matches = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True,
                                                    timeout=10).strip() == identity["testedRevision"]
    except (OSError, subprocess.SubprocessError):
        revision_matches = False
    passed = revision_matches and agreement and all(r["status"] == "Pass" for r in results)
    evidence = {"schemaVersion": 1, **identity, "status": "Pass" if passed else "Fail",
                "checkoutRevisionMatches": revision_matches, "targetOutcomeAgreement": agreement,
                "verifiedControls": sum(r["verifiedControls"] for r in results), "results": results,
                "assurance": "Review required; fixed public controls only, project dependencies unassessed"}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print("Comparative advisory evidence validation:", evidence["status"])
    for row in results:
        print(row["input"], row["status"], row["issue"] or "Required control records verified")
        if row["metrics"] is not None:
            print("Comparative resources:", row["input"], json.dumps(row["metrics"], sort_keys=True),
                  "evidenceBytes", row["evidenceBytes"])
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
