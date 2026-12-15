"""Regression tests for advisory dynamic evidence validation."""
import copy
import json
import tempfile
import subprocess
import sys
import os
import unittest
from pathlib import Path

from dynamic_evidence_validate import expected_artifacts, validate, validate_record, gate_exit_code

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
    value["runtime"] = {"phpVersion": php + ".1",
                        "databaseVersion": "10.11.8-MariaDB" if db == "mariadb" else "16.6",
                        "moodleRelease": "5.2+ (Build: 20261215)", "moodleBuild": "2026042000.01"}
    if runner == "playwright":
        value["runtime"].update(playwrightVersion="1.56.1", chromiumVersion="141.0.7390.37")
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


    def test_cross_artifact_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            specs = expected_artifacts(CATALOG)
            metadata = []
            for name, spec in specs.items():
                path = root / name / spec[-1]
                path.parent.mkdir()
                path.write_text(json.dumps(record(spec)))
                metadata.append({"name": name, "expired": False, "workflow_run": {"id": 123}})
            self.assertEqual("Pass", validate(root, CATALOG, REV, "123", 1, metadata)["status"])
            self.assertEqual("Review required", validate(root, CATALOG, REV, "123", 1, [])["status"])
            self.assertEqual("Review required",
                             validate(root, CATALOG, REV, "123", 1, metadata + metadata[:1])["status"])
            wrong = copy.deepcopy(metadata)
            wrong[0]["workflow_run"]["id"] = 999
            self.assertEqual("Review required", validate(root, CATALOG, REV, "123", 1, wrong)["status"])
            path = root / "dynamic-browser-normal" / "browser.json"
            bad = record(specs["dynamic-browser-normal"])
            bad["environment"]["moodleRevision"] = "b" * 40
            path.write_text(json.dumps(bad))
            self.assertEqual("Review required", validate(root, CATALOG, REV, "123", 1, metadata)["status"])

    def test_runtime_mismatch(self):
        spec = expected_artifacts(CATALOG)["dynamic-browser-normal"]
        for key, value in (("phpVersion", "8.4.1"), ("databaseVersion", "16.6"),
                           ("moodleBuild", "unknown"), ("chromiumVersion", "")):
            bad = record(spec)
            bad["runtime"][key] = value
            self.assertTrue(validate_record(bad, spec, REV, "123", 1))
        bad = record(spec)
        bad["runtime"] = None
        self.assertTrue(validate_record(bad, spec, REV, "123", 1))


    def test_mandatory_gate_rejects_each_invalid_condition(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            specs = expected_artifacts(CATALOG)
            metadata = []
            for name, spec in specs.items():
                path = root / name / spec[-1]
                path.parent.mkdir()
                path.write_text(json.dumps(record(spec)))
                metadata.append({"name": name, "expired": False, "workflow_run": {"id": 123}})
            def check(expected, entries=metadata, attempt=1):
                result = validate(root, CATALOG, REV, "123", attempt, entries, enforce=True)
                self.assertEqual("mandatory", result["mode"])
                self.assertEqual(expected, gate_exit_code(result))
            check(0)
            check(1, [])
            check(1, None)
            check(1, metadata + metadata[:1])
            check(1, metadata, 2)
            expired = copy.deepcopy(metadata)
            expired[0]["expired"] = True
            check(1, expired)
            for name, mutations in (
                ("dynamic-browser-normal", [
                    lambda r: r["results"][0].update(status="Fail"),
                    lambda r: r["results"][0].update(status="Partial"),
                    lambda r: r["results"][0].update(status="Untested"),
                    lambda r: r.update(results=[]),
                    lambda r: r["results"].append(copy.deepcopy(r["results"][0])),
                    lambda r: r.update(testedRevision="b" * 40),
                    lambda r: r.update(runId="999"),
                    lambda r: r["runtime"].update(phpVersion="8.4.1"),
                    lambda r: r["environment"].update(moodleRevision="b" * 40),
                ]),
                ("dynamic-phpunit-probes", [
                    lambda r: r["results"][0].update(status="Untested", detected=False, restoredControlPassed=False),
                    lambda r: r["results"][0].update(status="Partial", restoredControlPassed=False),
                ]),
            ):
                spec = specs[name]
                path = root / name / spec[-1]
                for mutate in mutations:
                    with self.subTest(artifact=name, mutation=mutate):
                        bad = record(spec)
                        mutate(bad)
                        path.write_text(json.dumps(bad))
                        check(1)
                path.write_text(json.dumps(record(spec)))
            path = root / "dynamic-browser-normal" / "browser.json"
            path.write_text('{"schemaVersion":1,"schemaVersion":1}')
            check(1)
            path.unlink()
            check(1)
            path.write_text(json.dumps(record(specs["dynamic-browser-normal"])))
            check(0)

    def test_cli_writes_evidence_before_nonzero_exit(self):
        script = Path(__file__).with_name("dynamic_evidence_validate.py").resolve()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            metadata = root / "metadata.json"
            metadata.write_text("[]")
            env = dict(os.environ, GITHUB_SHA=REV, GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="1")
            completed = subprocess.run([sys.executable, str(script), str(root), str(metadata), "--enforce"],
                                       cwd=script.parents[1], env=env, capture_output=True, text=True)
            self.assertEqual(1, completed.returncode, completed.stderr)
            evidence = json.loads((root / "dynamic-evidence-validation.json").read_text())
            self.assertEqual("Review required", evidence["status"])
            self.assertEqual("mandatory", evidence["mode"])


if __name__ == "__main__":
    unittest.main()
