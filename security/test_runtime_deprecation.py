import hashlib
import unittest

from runtime_deprecation import FIXTURE, TESTS, report_valid, statuses


def sample():
    return ("<testsuite>" + "".join(
        '<testcase class="local_qualitytest\\runtime_deprecation_test" name="' + name +
        '" assertions="3"/>' for name in TESTS.values()) + "</testsuite>").encode()


class RuntimeDeprecationTests(unittest.TestCase):
    def test_all_three_named_tests_pass(self):
        self.assertEqual(statuses(sample(), 0), dict.fromkeys(TESTS, "Pass"))

    def test_missing_test_is_not_a_pass(self):
        self.assertEqual(statuses(sample().replace(b'test_deprecated_api_control', b'another_test'), 0)
                         ["deprecated-api-control"], "Untested")

    def test_nonzero_suite_is_not_a_pass(self):
        self.assertEqual(set(statuses(sample(), 1).values()), {"Partial"})

    def test_failure_and_skip_are_not_passes(self):
        failure = sample().replace(b'assertions="3"/>', b'assertions="3"><failure>private</failure></testcase>', 1)
        skipped = sample().replace(b'assertions="3"/>', b'assertions="3"><skipped/></testcase>', 1)
        self.assertEqual(statuses(failure, 1)["deprecated-api-control"], "Fail")
        self.assertEqual(statuses(skipped, 0)["deprecated-api-control"], "Partial")

    def test_invalid_xml(self):
        self.assertEqual(set(statuses(b'<broken', 0).values()), {"Untested"})

    def test_provenance_and_control_results(self):
        env = {"GITHUB_SHA": "a" * 40, "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "2"}
        record = {
            "schemaVersion": 1, "scope": "synthetic-pilot", "component": "local_qualitytest",
            "testedRevision": env["GITHUB_SHA"], "runId": "123", "runAttempt": "2",
            "moodleRevision": "b" * 40, "fixtureSha256": hashlib.sha256(FIXTURE.read_bytes()).hexdigest(),
            "environment": {"php": "8.3", "database": "mariadb", "runner": "phpunit"},
            "runtime": {"phpVersion": "8.3.1", "databaseVersion": "10.11.2-MariaDB",
                        "moodleRelease": "5.2.1", "moodleBuild": "2026042000"},
            "results": dict.fromkeys(TESTS, "Pass"), "status": "Pass",
        }
        self.assertTrue(report_valid(record, env))
        self.assertFalse(report_valid(dict(record, runAttempt="1"), env))
        self.assertFalse(report_valid(dict(record, fixtureSha256="0" * 64), env))
        self.assertFalse(report_valid(dict(record, runtime=None), env))
        self.assertFalse(report_valid(dict(record, results={"deprecated-api-control": "Pass"}), env))
