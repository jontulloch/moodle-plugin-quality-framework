"""Bounded evidence for the installed-browser Moodle deprecation pilot."""
import base64
import hashlib
import json
import os
import re
import sys
from pathlib import Path

from dynamic_runtime import load_runtime, valid_runtime

ROOT = Path(__file__).resolve().parents[1]
SPEC = "ux/moodle-tests/runtime-deprecation.spec.cjs"
HELPER = "ux/helpers/runtime-deprecation.cjs"
MAX_BYTES = 8_000_000
TESTS = {
    "deprecated-control": "deprecated checkbox API emits a Moodle warning",
    "supported-control": "supported checkbox API does not emit a Moodle warning",
    "normal-interaction": "normal feedback interaction warning inventory",
}


def digest():
    return hashlib.sha256((ROOT / SPEC).read_bytes() + b"\0" + (ROOT / HELPER).read_bytes()).hexdigest()


def valid_counts(counts):
    return (isinstance(counts, dict) and set(counts) == {"deprecations", "knownCheckbox"}
            and all(type(v) is int and 0 <= v <= 10000 for v in counts.values())
            and counts["knownCheckbox"] <= counts["deprecations"])


def extract(raw, code):
    if raw is None or len(raw) > MAX_BYTES or code != 0:
        return {}
    try:
        parsed = json.loads(raw)
        cases = {key: [] for key in TESTS}
        def visit(suite):
            for spec in suite.get("specs", []):
                source = spec.get("file", suite.get("file"))
                if source not in ("runtime-deprecation.spec.cjs", "moodle-tests/runtime-deprecation.spec.cjs", SPEC):
                    continue
                for key, title in TESTS.items():
                    if spec.get("title") == title:
                        cases[key].extend(t for t in spec["tests"] if t.get("projectName") == "moodle")
            for child in suite.get("suites", []):
                visit(child)
        for suite in parsed["suites"]:
            visit(suite)
        results = {}
        for key, tests in cases.items():
            if len(tests) != 1:
                continue
            test = tests[0]
            attempts = test["results"]
            if (test.get("status") != "expected" or test.get("expectedStatus") != "passed"
                    or len(attempts) != 1 or attempts[0].get("status") != "passed"):
                continue
            matches = [a for a in attempts[0].get("attachments", []) if a.get("name") == "runtime-deprecation-counts"]
            if len(matches) != 1:
                continue
            item = matches[0]
            body = item.get("body")
            if item.get("contentType") != "application/json" or not isinstance(body, str) or len(body) > 256:
                continue
            counts = json.loads(base64.b64decode(body, validate=True))
            if valid_counts(counts):
                results[key] = counts
        return results
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
        return {}


def controls_valid(results):
    return (isinstance(results, dict) and set(results) == set(TESTS)
            and all(valid_counts(v) for v in results.values())
            and results["deprecated-control"] == {"deprecations": 1, "knownCheckbox": 1}
            and results["supported-control"] == {"deprecations": 0, "knownCheckbox": 0})


def report_valid(record, env):
    return (isinstance(record, dict) and record.get("schemaVersion") == 1
            and record.get("scope") == "synthetic-pilot" and record.get("component") == "local_qualitytest"
            and record.get("testedRevision") == env.get("GITHUB_SHA")
            and record.get("runId") == env.get("GITHUB_RUN_ID")
            and record.get("runAttempt") == env.get("GITHUB_RUN_ATTEMPT")
            and all(isinstance(record.get(key), str) and re.fullmatch(pattern, record[key])
                    for key, pattern in (("testedRevision", r"[a-f0-9]{40}"), ("runId", r"[1-9][0-9]*"),
                                         ("runAttempt", r"[1-9][0-9]*"), ("moodleRevision", r"[a-f0-9]{40}")))
            and record.get("fixtureSha256") == digest()
            and record.get("environment") == {"php": "8.3", "database": "mariadb", "runner": "playwright"}
            and valid_runtime(record.get("runtime"), "8.3", "mariadb", True)
            and record.get("status") == "Pass" and controls_valid(record.get("results")))


def main():
    report, out, moodle, code = sys.argv[1:]
    path = Path(report)
    raw = path.read_bytes() if path.is_file() and path.stat().st_size <= MAX_BYTES else None
    result = {"schemaVersion": 1, "scope": "synthetic-pilot", "component": "local_qualitytest",
              "testedRevision": os.getenv("GITHUB_SHA", ""), "runId": os.getenv("GITHUB_RUN_ID", ""),
              "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", ""), "moodleRevision": moodle,
              "fixtureSha256": digest(), "environment": {"php": "8.3", "database": "mariadb", "runner": "playwright"},
              "runtime": load_runtime(), "results": extract(raw, int(code)), "status": "Pass"}
    if not report_valid(result, os.environ):
        result["status"] = "Fail"
    target = Path(out)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("Browser deprecation pilot:", json.dumps({"status": result["status"], "results": result["results"]}))
    return int(result["status"] != "Pass")


if __name__ == "__main__":
    sys.exit(main())
