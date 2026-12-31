import base64
import json
import unittest

from js_runtime_deprecation import TESTS, controls_valid, digest, extract, report_valid


def sample():
    specs = []
    for key, title in TESTS.items():
        count = int(key == "deprecated-control")
        body = base64.b64encode(json.dumps({"deprecations": count, "knownCheckbox": count}).encode()).decode()
        specs.append({"file": "runtime-deprecation.spec.cjs", "title": title, "tests": [
            {"projectName": "moodle", "status": "expected", "expectedStatus": "passed",
             "results": [{"status": "passed", "attachments": [
                 {"name": "runtime-deprecation-counts", "contentType": "application/json", "body": body}]}]}]})
    return {"suites": [{"specs": specs}]}


def encoded(value):
    return json.dumps(value).encode()


class JsRuntimeTests(unittest.TestCase):
    def test_named_controls(self):
        self.assertTrue(controls_valid(extract(encoded(sample()), 0)))

    def test_unrelated_project_and_nonzero_exit(self):
        value = sample()
        value["suites"][0]["specs"][0]["tests"][0]["projectName"] = "other"
        self.assertFalse(controls_valid(extract(encoded(value), 0)))
        self.assertEqual(extract(encoded(sample()), 1), {})

    def test_duplicate_and_skipped(self):
        value = sample()
        value["suites"][0]["specs"].append(value["suites"][0]["specs"][0])
        self.assertFalse(controls_valid(extract(encoded(value), 0)))
        value = sample()
        value["suites"][0]["specs"][0]["tests"][0]["results"][0]["status"] = "skipped"
        self.assertFalse(controls_valid(extract(encoded(value), 0)))

    def test_invalid_attachment_and_missing_control(self):
        value = sample()
        value["suites"][0]["specs"][0]["tests"][0]["results"][0]["attachments"][0]["body"] = "!!!"
        self.assertFalse(controls_valid(extract(encoded(value), 0)))
        self.assertEqual(extract(b"invalid json", 0), {})

    def test_normal_warning_is_advisory(self):
        value = extract(encoded(sample()), 0)
        value["normal-interaction"] = {"deprecations": 3, "knownCheckbox": 1}
        self.assertTrue(controls_valid(value))
        value["supported-control"]["deprecations"] = 1
        self.assertFalse(controls_valid(value))

    def test_provenance(self):
        env = {"GITHUB_SHA": "a" * 40, "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "2"}
        record = {"schemaVersion": 1, "scope": "synthetic-pilot", "component": "local_qualitytest",
                  "testedRevision": env["GITHUB_SHA"], "runId": "123", "runAttempt": "2",
                  "moodleRevision": "b" * 40, "fixtureSha256": digest(),
                  "environment": {"php": "8.3", "database": "mariadb", "runner": "playwright"},
                  "runtime": {"phpVersion": "8.3.1", "databaseVersion": "10.11.2-MariaDB",
                              "moodleRelease": "5.2.1", "moodleBuild": "2026042000",
                              "playwrightVersion": "1.56.1", "chromiumVersion": "140.0.0.0"},
                  "results": extract(encoded(sample()), 0), "status": "Pass"}
        self.assertTrue(report_valid(record, env))
        self.assertFalse(report_valid(dict(record, runAttempt="1"), env))
        self.assertFalse(report_valid(dict(record, fixtureSha256="0"*64), env))
        self.assertFalse(report_valid(dict(record, runtime=None), env))
