"""Regression tests for normal browser evidence classification."""
import json
import unittest

from dynamic_browser import extract

SOURCE = "ux/moodle-tests/session-security.spec.cjs"
CATALOG = {"assessments": [{"runner": "playwright", "source": SOURCE,
                            "selector": "named test", "id": "one",
                            "limitations": ["Synthetic"]}]}


def raw(status="passed", outcome="expected", expected="passed", project="session-security",
        repeated=False, duplicate=False, source="session-security.spec.cjs"):
    attempt = {"status": status, "error": {"message": "private detail"}}
    test = {"projectName": project, "status": outcome, "expectedStatus": expected,
            "results": [attempt] * (2 if repeated else 1)}
    spec = {"title": "named test", "file": source, "tests": [test] * (2 if duplicate else 1)}
    return json.dumps({"suites": [{"suites": [{"specs": [spec]}]}]}).encode()


def result(body, code=0):
    return extract(CATALOG, body, code)[0]


class DynamicBrowserTest(unittest.TestCase):
    def test_pass(self):
        self.assertEqual("Pass", result(raw())["status"])
        self.assertEqual("Pass", result(raw(source="moodle-tests/session-security.spec.cjs"))["status"])

    def test_failure(self):
        for status in ("failed", "timedOut"):
            record = result(raw(status=status), 1)
            self.assertEqual("Fail", record["status"])
            self.assertNotIn("private detail", str(record))

    def test_partial(self):
        for body in (raw(status="skipped"), raw(outcome="flaky"), raw(expected="failed"),
                     raw(repeated=True), raw(duplicate=True), raw(status="interrupted")):
            self.assertEqual("Partial", result(body)["status"])
        self.assertEqual("Partial", result(raw(), 1)["status"])

    def test_missing(self):
        for body in (None, b"{broken", b'{"suites":[]}', raw(project="moodle"),
                     raw(source="unrelated/session-security.spec.cjs")):
            self.assertEqual("Untested", result(body)["status"])

    def test_duplicate_catalogue(self):
        with self.assertRaises(ValueError):
            extract({"assessments": CATALOG["assessments"] * 2}, raw(), 0)


if __name__ == "__main__":
    unittest.main()
