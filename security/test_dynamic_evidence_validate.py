"""Regression tests for advisory dynamic evidence validation."""
import copy
import json
import tempfile
import unittest
from pathlib import Path

from dynamic_evidence_validate import expected_artifacts, validate, validate_record

REV = "a" * 40
CATALOG = {"assessments": [
    {"runner": "phpunit", "id": "unit", "limitations": ["Synthetic"]},
    {"runner": "playwright", "id": "browser", "limitations": ["Synthetic"]},
]}


def record(spec):
    runner, php, db, kind, expected, _ = spec
    value = {"schemaVersion": 1, "component": "local_qualitytest", "scope": "synthetic-pilot",
             "testedRevision": REV, "runId": "123", "runAttempt": 1,
             "environment": {"runner": runner, "php": php, "database": db, "moodleRevision": REV}}
    if kind:
        value["kind"] = kind
        value["results"] = [{"probeId": key, "status": "Pass", "detected": True,
                             "restoredControlPassed": True} for key in expected]
    else:
        value["results"] = [{"assessmentId": key, "status": "Pass", "observed": "Passed",
                             "limitations": limits} for key, limits in expected.items()]
    return value


class DynamicEvidenceValidationTest(unittest.TestCase):
    def test_all_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, spec in expected_artifacts(CATALOG).items():
                path = root / name / spec[-1]
                path.parent.mkdir()
                path.write_text(json.dumps(record(spec)))
            self.assertEqual("Pass", validate(root, CATALOG, REV, "123", 1)["status"])
            extra = root / "dynamic-browser-normal" / "extra.json"
            extra.write_text("{}")
            self.assertEqual("Review required", validate(root, CATALOG, REV, "123", 1)["status"])
            extra.unlink()
            (root / "dynamic-browser-normal" / "browser.json").unlink()
            self.assertEqual("Review required", validate(root, CATALOG, REV, "123", 1)["status"])

    def test_invalid_records(self):
        spec = expected_artifacts(CATALOG)["dynamic-browser-normal"]
        good = record(spec)
        self.assertEqual([], validate_record(good, spec, REV, "123", 1))
        for field, value in (("testedRevision", "b" * 40), ("runId", "124"),
                             ("runAttempt", 2), ("results", []), ("schemaVersion", True)):
            bad = copy.deepcopy(good)
            bad[field] = value
            self.assertTrue(validate_record(bad, spec, REV, "123", 1))
        for status in ("Fail", "Partial", "Untested"):
            bad = copy.deepcopy(good)
            bad["results"][0]["status"] = status
            self.assertTrue(validate_record(bad, spec, REV, "123", 1))
        bad = copy.deepcopy(good)
        bad["results"] *= 2
        self.assertTrue(validate_record(bad, spec, REV, "123", 1))
        bad = copy.deepcopy(good)
        bad["environment"]["php"] = "8.4"
        self.assertTrue(validate_record(bad, spec, REV, "123", 1))

    def test_probe_requires_restoration(self):
        spec = expected_artifacts(CATALOG)["dynamic-phpunit-probes"]
        bad = record(spec)
        bad["results"][0]["restoredControlPassed"] = False
        self.assertTrue(validate_record(bad, spec, REV, "123", 1))


if __name__ == "__main__":
    unittest.main()
