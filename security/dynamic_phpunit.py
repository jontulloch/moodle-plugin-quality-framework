"""Extract named normal-suite PHPUnit results; never export raw JUnit details."""
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

from dynamic_runtime import load_runtime

MAX_XML_BYTES = 2_000_000


def extract(catalog, xml, code):
    assessments = [a for a in catalog["assessments"] if a["runner"] == "phpunit"]
    selectors = [a["selector"] for a in assessments]
    if len(set(selectors)) != len(selectors):
        raise ValueError("Duplicate catalogue selector")
    cases = defaultdict(list)
    valid = False
    if xml is not None and len(xml) <= MAX_XML_BYTES and not re.search(br"<!\s*(DOCTYPE|ENTITY)", xml, re.I):
        try:
            root = ET.fromstring(xml)
            if root.tag in ("testsuites", "testsuite"):
                valid = True
                for case in root.iter("testcase"):
                    name = case.get("name", "")
                    cls = case.get("class") or case.get("classname", "")
                    cases[cls + "::" + name].append(case)
        except ET.ParseError:
            pass
    results = []
    for a in assessments:
        matches = cases[a["selector"]]
        if not valid:
            status, observed = "Untested", "Normal-suite XML absent or invalid"
        elif not matches:
            status, observed = "Untested", "Named test absent from normal suite"
        elif len(matches) != 1:
            status, observed = "Partial", "Multiple matching test records"
        else:
            case = matches[0]
            tags = {child.tag for child in case}
            assertions = case.get("assertions", "")
            if tags & {"error", "failure"}:
                status, observed = "Fail", "Named test reported failure or error"
            elif tags & {"skipped", "incomplete", "warning", "risky"}:
                status, observed = "Partial", "Named test skipped or incomplete"
            elif code != 0:
                status, observed = "Partial", "Normal suite returned nonzero exit code"
            elif not assertions.isdecimal() or int(assertions) < 1:
                status, observed = "Partial", "No positive assertion count recorded"
            else:
                status, observed = "Pass", "Named test completed with assertions and suite exit zero"
        results.append({"assessmentId": a["id"], "status": status, "observed": observed,
                        "limitations": a["limitations"]})
    return results


def main():
    catalog, xml, output, php, db, moodle, code = sys.argv[1:]
    revision = os.environ["GITHUB_SHA"]
    run = os.environ["GITHUB_RUN_ID"]
    attempt = int(os.environ["GITHUB_RUN_ATTEMPT"])
    if not all(re.fullmatch(r"[a-f0-9]{40}", v) for v in (revision, moodle)):
        raise ValueError("Invalid revision")
    if not re.fullmatch(r"[1-9][0-9]*", run) or attempt < 1:
        raise ValueError("Invalid run provenance")
    if php not in ("8.3", "8.4") or db not in ("mariadb", "pgsql"):
        raise ValueError("Invalid matrix")
    path = Path(xml)
    raw = path.read_bytes() if path.is_file() and path.stat().st_size <= MAX_XML_BYTES else None
    result = {
        "schemaVersion": 1, "component": "local_qualitytest", "scope": "synthetic-pilot",
        "testedRevision": revision, "runId": run, "runAttempt": attempt,
        "environment": {"runner": "phpunit", "php": php, "database": db, "moodleRevision": moodle},
        "runtime": load_runtime(),
        "results": extract(json.loads(Path(catalog).read_text()), raw, int(code)),
    }
    Path(output).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    counts = {status: sum(r["status"] == status for r in result["results"])
              for status in ("Pass", "Fail", "Partial", "Untested")}
    print("Dynamic PHPUnit evidence counts:", json.dumps(counts))


if __name__ == "__main__":
    main()
