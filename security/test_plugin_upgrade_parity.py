import unittest

from plugin_upgrade_parity import SOURCE, STAGES, CHECKS, evidence


class PluginUpgradeParityTests(unittest.TestCase):
    def setUp(self):
        self.env = {k: "success" for k in STAGES}
        self.env.update(SOURCE_REVISION=SOURCE, ACTUAL_SOURCE=SOURCE, GITHUB_SHA="a"*40,
                        GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="1")
        self.prior = {"schemaVersion": 1, "scope": "advisory-synthetic-plugin-upgrade",
                      "component": "local_qualityupgrade", "status": "Pass",
                      "testedRevision": "a"*40, "runId": "123", "runAttempt": "1",
                      "sourceRevision": SOURCE, "actualSourceRevision": SOURCE}
        self.upgraded = {"phase": "upgraded", "branch": 502, "moodleBuild": "2026042006.02",
                         "moodleRelease": "5.2.6+ (Build: 20261215)", "phpVersion": "8.3.1",
                         "databaseVersion": "11.4.9-MariaDB", "pluginVersion": "2026120401",
                         "supportedRange": [502, 502], "schemaDigest": "c"*64,
                         **{k: True for k in CHECKS}}
        self.fresh = dict(self.upgraded, phase="fresh")

    def result(self, **changes):
        args = dict(env=self.env, prior=self.prior, upgraded=self.upgraded, fresh=self.fresh)
        return evidence(**dict(args, **changes))

    def test_positive_bounded(self):
        result = self.result()
        self.assertEqual(result["status"], "Pass")
        self.assertTrue(result["schemaEquivalent"])
        self.assertTrue(result["selectedBehaviorEquivalent"])
        self.assertEqual(result["realPluginParity"], "Untested")
        self.assertNotIn("schemaDigest", str(result))

    def test_schema_mismatch_fails(self):
        result = self.result(fresh=dict(self.fresh, schemaDigest="d"*64))
        self.assertEqual(result["status"], "Fail")
        self.assertFalse(result["schemaEquivalent"])

    def test_failed_prerequisite_or_missing_evidence(self):
        for change in ({"FRESH_CORE": "failure"}, {"PRIOR_UPGRADE": "failure"},
                       {"FRESH_PARITY": "skipped"}, {"ACTUAL_SOURCE": "b"*40}):
            self.assertEqual(self.result(env=dict(self.env, **change))["status"], "Untested")
        for change in (None, dict(self.prior, status="Fail"), dict(self.prior, runId="234")):
            self.assertEqual(self.result(prior=change)["status"], "Untested")

    def test_failure_after_verified_setup(self):
        for stage in ("UPGRADED_PARITY", "FRESH_PLUGIN", "FRESH_PARITY"):
            self.assertEqual(self.result(env=dict(self.env, **{stage: "failure"}))["status"], "Fail")

    def test_invalid_runtime_is_untested(self):
        for change in (None, self.upgraded, dict(self.fresh, schemaDigest="invalid"),
                       dict(self.fresh, defaultVerified=False), dict(self.fresh, supportedRange=[502, 503]),
                       dict(self.fresh, databaseVersion="11.4.10"), dict(self.fresh, extra="do not retain")):
            result = self.result(fresh=change)
            self.assertEqual(result["status"], "Untested")
            self.assertIsNone(result["runtime"])
