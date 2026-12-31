"""Sanitise the isolated Moodle runtime deprecation PHPUnit evidence."""
import hashlib
import json
import os
import re
import sys
from pathlib import Path

from dynamic_phpunit import extract, MAX_XML_BYTES
from dynamic_runtime import load_runtime, valid_runtime

FIXTURE = Path(__file__).resolve().parent / "fixtures/runtime-deprecation/runtime_deprecation_test.php"
TESTS = {
    "deprecated-api-control": "test_deprecated_api_control",
    "supported-api-control": "test_supported_api_control",
    "normal-privacy-declaration": "test_normal_privacy_declaration",
}
CATALOG = {"assessments": [
    {"id": key, "runner": "phpunit", "limitations": ["Selected synthetic path only."],
     "selector": "local_qualitytest\\runtime_deprecation_test::" + name}
    for key, name in TESTS.items()
]}


def statuses(raw, code):
    return {row["assessmentId"]: row["status"] for row in extract(CATALOG, raw, code)}


def report_valid(record, env):
    if not isinstance(record, dict):
        return False
    return (
        record.get("schemaVersion") == 1
        and record.get("scope") == "synthetic-pilot"
        and record.get("component") == "local_qualitytest"
        and record.get("testedRevision") == env.get("GITHUB_SHA")
        and record.get("runId") == env.get("GITHUB_RUN_ID")
        and record.get("runAttempt") == env.get("GITHUB_RUN_ATTEMPT")
        and all(isinstance(record.get(key), str) and re.fullmatch(pattern, record[key])
                for key, pattern in (("testedRevision", r"[a-f0-9]{40}"),
                                     ("runId", r"[1-9][0-9]*"), ("runAttempt", r"[1-9][0-9]*"),
                                     ("moodleRevision", r"[a-f0-9]{40}")))
        and record.get("fixtureSha256") == hashlib.sha256(FIXTURE.read_bytes()).hexdigest()
        and record.get("environment") == {"php": "8.3", "database": "mariadb", "runner": "phpunit"}
        and valid_runtime(record.get("runtime"), "8.3", "mariadb", False)
        and record.get("results") == dict.fromkeys(TESTS, "Pass")
        and record.get("status") == "Pass"
    )


def main():
    xml, out, moodle, code = sys.argv[1:]
    path = Path(xml)
    raw = path.read_bytes() if path.is_file() and path.stat().st_size <= MAX_XML_BYTES else None
    result = {
        "schemaVersion": 1, "scope": "synthetic-pilot", "component": "local_qualitytest",
        "testedRevision": os.getenv("GITHUB_SHA", ""), "runId": os.getenv("GITHUB_RUN_ID", ""),
        "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", ""), "moodleRevision": moodle,
        "fixtureSha256": hashlib.sha256(FIXTURE.read_bytes()).hexdigest(),
        "environment": {"php": "8.3", "database": "mariadb", "runner": "phpunit"},
        "runtime": load_runtime(), "results": statuses(raw, int(code)), "status": "Pass",
    }
    if not report_valid(result, os.environ):
        result["status"] = "Fail"
    Path(out).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("Runtime deprecation pilot:", json.dumps({"status": result["status"], "results": result["results"]}))
    return int(result["status"] != "Pass")


if __name__ == "__main__":
    sys.exit(main())
