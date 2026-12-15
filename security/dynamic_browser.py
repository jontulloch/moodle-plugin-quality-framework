"""Extract bounded normal-suite browser evidence without exporting raw diagnostics."""
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path

from dynamic_runtime import load_runtime

MAX_JSON_BYTES = 8_000_000


def extract(catalog, raw, code):
    assessments = [a for a in catalog["assessments"] if a["runner"] == "playwright"]
    selectors = [(a["source"], a["selector"]) for a in assessments]
    if len(set(selectors)) != len(selectors):
        raise ValueError("Duplicate browser catalogue selector")
    cases = defaultdict(list)
    valid = False

    def visit(suite):
        for spec in suite.get("specs", []):
            source = spec.get("file", suite.get("file", ""))
            if not isinstance(source, str):
                raise ValueError("Invalid source")
            # Playwright reports paths relative to its configuration/test directory.
            if source in ("session-security.spec.cjs", "moodle-tests/session-security.spec.cjs"):
                source = "ux/moodle-tests/session-security.spec.cjs"
            for test in spec.get("tests", []):
                if test.get("projectName") == "session-security":
                    cases[(source, spec.get("title"))].append(test)
        for child in suite.get("suites", []):
            visit(child)

    if raw is not None and len(raw) <= MAX_JSON_BYTES:
        try:
            report = json.loads(raw)
            if not isinstance(report["suites"], list):
                raise ValueError("Invalid suites")
            for suite in report["suites"]:
                visit(suite)
            valid = True
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            pass

    results = []
    for a in assessments:
        matches = cases[(a["source"], a["selector"])]
        if not valid:
            status, observed = "Untested", "Normal browser report absent or invalid"
        elif not matches:
            status, observed = "Untested", "Named browser test absent"
        elif len(matches) != 1:
            status, observed = "Partial", "Multiple matching browser test records"
        else:
            test = matches[0]
            attempts = test.get("results")
            if not isinstance(attempts, list) or len(attempts) != 1:
                status, observed = "Partial", "Missing or repeated execution attempts"
            elif not isinstance(attempts[0], dict):
                status, observed = "Partial", "Invalid execution record"
            elif attempts[0].get("status") in ("failed", "timedOut"):
                status, observed = "Fail", "Named browser test failed or timed out"
            elif (attempts[0].get("status") != "passed" or test.get("status") != "expected"
                  or test.get("expectedStatus") != "passed"):
                status, observed = "Partial", "Named browser test not an ordinary pass"
            elif code != 0:
                status, observed = "Partial", "Normal browser suite returned nonzero exit code"
            else:
                status, observed = "Pass", "Named browser test passed and suite exit zero"
        results.append({"assessmentId": a["id"], "status": status, "observed": observed,
                        "limitations": a["limitations"]})
    return results


def main():
    catalog, report, output, moodle, code = sys.argv[1:]
    revision = os.environ["GITHUB_SHA"]
    run = os.environ["GITHUB_RUN_ID"]
    attempt = int(os.environ["GITHUB_RUN_ATTEMPT"])
    if not all(re.fullmatch(r"[a-f0-9]{40}", v) for v in (revision, moodle)):
        raise ValueError("Invalid revision")
    if not re.fullmatch(r"[1-9][0-9]*", run) or attempt < 1:
        raise ValueError("Invalid run provenance")
    path = Path(report)
    raw = path.read_bytes() if path.is_file() and path.stat().st_size <= MAX_JSON_BYTES else None
    result = {
        "schemaVersion": 1, "component": "local_qualitytest", "scope": "synthetic-pilot",
        "testedRevision": revision, "runId": run, "runAttempt": attempt,
        "environment": {"runner": "playwright", "php": "8.3", "database": "mariadb",
                        "moodleRevision": moodle},
        "runtime": load_runtime(),
        "results": extract(json.loads(Path(catalog).read_text()), raw, int(code)),
    }
    Path(output).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("Dynamic browser evidence counts:", json.dumps({
        status: sum(r["status"] == status for r in result["results"])
        for status in ("Pass", "Fail", "Partial", "Untested")
    }))


if __name__ == "__main__":
    main()
