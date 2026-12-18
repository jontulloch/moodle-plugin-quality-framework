"""Validate fixed public advisory control records, not project vulnerability coverage."""
import argparse
import json
import os
import re
import subprocess
from datetime import datetime
from pathlib import Path
from dependency_packages import parse_json
from dependency_control_capture import MAX_STDOUT, MAX_STDERR
from dependency_npm_controls import VERSIONS as NPM_VERSIONS, ADVISORY
from dependency_composer_controls import VERSIONS as COMPOSER_VERSIONS, TARGET

MAX_BYTES = 65536
SPECS = {
    "npm": (NPM_VERSIONS, ADVISORY, "npmVersion"),
    "composer": (COMPOSER_VERSIONS, TARGET, "composerVersion"),
}


def validate_record(data, ecosystem, identity):
    if ecosystem == "python":
        from dependency_python_controls import VERSIONS, TARGET as PYTHON_TARGET
        versions, target, tool = VERSIONS, PYTHON_TARGET, "pythonVersion"
    else:
        versions, target, tool = SPECS[ecosystem]
    if not isinstance(data, dict):
        return "Missing or malformed evidence"
    for key, pattern in (("testedRevision", r"[a-f0-9]{40}"), ("runId", r"[1-9][0-9]*"),
                         ("runAttempt", r"[1-9][0-9]*")):
        value = identity.get(key)
        if not isinstance(value, str) or not re.fullmatch(pattern, value) or data.get(key) != value:
            return "Revision, run or attempt mismatch"
    scope = "Fixed public " + ("Composer" if ecosystem == "composer" else "npm") + " controls only; no project assessment"
    if ecosystem == "python":
        scope = "Fixed public Python OSV API controls only; no project assessment"
    expected_keys = {"schemaVersion", "status", "target", "scope", "testedRevision",
                     "runId", "runAttempt", "controls", tool, "completedAt"}
    if (type(data.get("schemaVersion")) is not int or data["schemaVersion"] != 2
            or data.get("target") != target or data.get("scope") != scope):
        return "Unsupported schema, target or scope"
    if data.get("status") != "Pass":
        return "Control assessment unsuccessful or unavailable"
    if set(data) != expected_keys:
        return "Unexpected evidence fields"
    if not isinstance(data[tool], str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", data[tool]):
        return "Missing tool version"
    try:
        completed = datetime.fromisoformat(data["completedAt"])
        if completed.utcoffset() is None or completed.utcoffset().total_seconds() != 0:
            return "Invalid completion time"
    except (ValueError, TypeError, OverflowError):
        return "Invalid completion time"
    controls = data["controls"]
    if not isinstance(controls, list) or len(controls) != len(versions):
        return "Missing or duplicate required controls"
    for row, version in zip(controls, versions):
        expected = {"version": version, "targetDetected": version == versions[0],
                    "otherFindingsPossible": True, "status": "Pass"}
        if not isinstance(row, dict) or set(row) != set(expected) | {"elapsedMs", "stdoutBytes", "stderrBytes"}:
            return "Missing or unexpected control metrics"
        for key, low, high in (("elapsedMs", 0, {"composer": 65000, "python": 35000, "npm": 50000}[ecosystem]),
                               ("stdoutBytes", 1, MAX_STDOUT), ("stderrBytes", 0, MAX_STDERR)):
            if type(row[key]) is not int or not low <= row[key] <= high:
                return "Invalid control resource measurement"
        if json.dumps({k: row[k] for k in expected}, sort_keys=True) != json.dumps(expected, sort_keys=True):
            return "Unexpected control outcome or version"
    return None


def read_record(root, ecosystem):
    path = root / (ecosystem + ".json")
    if root.is_symlink() or path.is_symlink() or not path.is_file():
        raise ValueError("Unsafe or missing record")
    with path.open("rb") as handle:
        raw = handle.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("Oversized record")
    return parse_json(raw.decode("utf-8")), len(raw)


def validate(root, identity):
    results = []
    for ecosystem in SPECS:
        size = None
        try:
            data, size = read_record(root, ecosystem)
            issue = validate_record(data, ecosystem, identity)
        except (OSError, ValueError, TypeError, RecursionError, OverflowError):
            issue = "Missing, malformed or oversized evidence"
        results.append({"ecosystem": ecosystem, "status": "Pass" if issue is None else "Fail",
                        "issue": issue, "evidenceBytes": size,
                        "verifiedControls": 2 if issue is None else 0,
                        "metrics": {key: sum(r[key] for r in data["controls"])
                                    for key in ("elapsedMs", "stdoutBytes", "stderrBytes")}
                        if issue is None else None})
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    identity = {"testedRevision": os.getenv("GITHUB_SHA", ""), "runId": os.getenv("GITHUB_RUN_ID", ""),
                "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", "")}
    results = validate(args.root, identity)
    try:
        checkout = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True, timeout=10).strip()
        revision_matches = checkout == identity["testedRevision"]
    except (OSError, subprocess.SubprocessError):
        revision_matches = False
    passed = revision_matches and all(row["status"] == "Pass" for row in results)
    result = {"schemaVersion": 2, **identity, "status": "Pass" if passed else "Fail",
              "checkoutRevisionMatches": revision_matches, "results": results,
              "assurance": "Review required; fixed public controls only, project dependencies unassessed"}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("Native advisory evidence validation:", result["status"])
    for row in results:
        print(row["ecosystem"], row["status"], row["issue"] or "Required control records verified")
        if row["metrics"] is not None:
            print("Native control resources:", row["ecosystem"], json.dumps(row["metrics"], sort_keys=True), "evidenceBytes", row["evidenceBytes"])
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
