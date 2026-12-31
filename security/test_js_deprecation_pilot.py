import unittest
from js_deprecation_pilot import CONTROL, EXPECTED, controls_ok, validate

class JavaScriptEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.path = CONTROL + "/positive.js"
        self.rules = {"rule": {"symbol": "example"}}
        self.data = {"errors": [], "paths": {"scanned": [self.path]}, "results": [
            {"check_id": "rule", "path": self.path, "start": {"line": 1},
             "extra": {"lines": "do not export this"}}]}

    def test_sanitized_location(self):
        self.assertEqual(validate(self.data, [self.path], self.rules),
                         [{"rule": "rule", "path": self.path, "line": 1, "symbol": "example"}])

    def test_missing_coverage(self):
        with self.assertRaises(ValueError):
            validate(self.data, [self.path, "other.js"], self.rules)

    def test_scanner_errors(self):
        self.data["errors"] = ["parse error"]
        with self.assertRaises(ValueError):
            validate(self.data, [self.path], self.rules)

    def test_unknown_rule(self):
        self.data["results"][0]["check_id"] = "unknown"
        with self.assertRaises(ValueError):
            validate(self.data, [self.path], self.rules)

    def test_exact_controls(self):
        findings = [{"path": self.path, "rule": rule, "line": line}
                    for rule, line in EXPECTED.elements()]
        self.assertTrue(controls_ok(findings))
        self.assertFalse(controls_ok(findings[:-1]))
        self.assertFalse(controls_ok(findings + [dict(findings[0], path=CONTROL + "/negative.js")]))
