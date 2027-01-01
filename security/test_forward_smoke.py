import unittest

from forward_smoke import TARGETS, STAGES, evidence


class ForwardSmokeTests(unittest.TestCase):
    def setUp(self):
        self.env = {key: "success" for key in STAGES.values()}
        self.env.update(GITHUB_SHA="a"*40, GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="1",
                        SMOKE_TARGET="5.3", CORE_REVISION=TARGETS["5.3"]["revision"],
                        MOODLE_REVISION=TARGETS["5.3"]["revision"])
        self.runtime = {
            "phpVersion": "8.3.1", "databaseVersion": "11.4.9-MariaDB",
            "moodleRelease": "5.3.2+ (Build: 20261215)", "moodleBuild": "2026100502.02",
            "branch": 503, "pluginVersion": "2026120400", "supportedRange": [502, 502],
            "installedVersionVerified": True, "privacyDeclarationVerified": True,
            "languageStringVerified": True,
        }

    def test_selected_pass_not_full_compatibility(self):
        result = evidence(self.env, self.runtime)
        self.assertEqual(result["status"], "Pass")
        self.assertEqual(result["overallCompatibility"], "Untested")
        self.assertEqual(result["upgradeCoverage"], "Untested")

    def test_acquisition_or_core_failure_is_untested(self):
        for stage in ("ACQUIRE", "DEPENDENCIES", "CORE_INSTALL"):
            self.assertEqual(evidence(dict(self.env, **{stage: "failure"}), self.runtime)["status"], "Untested")

    def test_plugin_or_runtime_failure(self):
        for stage in ("PLUGIN_INSTALL", "SMOKE"):
            self.assertEqual(evidence(dict(self.env, **{stage: "failure"}), self.runtime)["status"], "Fail")

    def test_invalid_runtime_is_not_pass(self):
        for change in ({"databaseVersion": "10.11.8-MariaDB"}, {"moodleBuild": "2026042000"},
                       {"supportedRange": [502, 503]}, {"languageStringVerified": False},
                       {"unexpected": "do not retain"}):
            record = evidence(self.env, dict(self.runtime, **change))
            self.assertEqual(record["status"], "Untested")
            self.assertIsNone(record["runtime"])

    def test_wrong_revision_and_skipped_step(self):
        self.assertEqual(evidence(dict(self.env, CORE_REVISION="b"*40), self.runtime)["status"], "Untested")
        self.assertEqual(evidence(dict(self.env, SMOKE="skipped"), self.runtime)["status"], "Untested")

    def test_dev_snapshot_and_mismatched_target(self):
        target = TARGETS["6.0dev"]
        env = dict(self.env, SMOKE_TARGET="6.0dev", CORE_REVISION=target["revision"],
                   MOODLE_REVISION=target["revision"])
        runtime = dict(self.runtime, moodleRelease=target["release"],
                       moodleBuild=target["build"], branch=600)
        record = evidence(env, runtime)
        self.assertEqual(record["status"], "Pass")
        self.assertEqual(record["overallCompatibility"], "Untested")
        self.assertEqual(record["upgradeCoverage"], "Untested")
        self.assertEqual(record["target"], "6.0dev")
        for wrong in (self.runtime, dict(runtime, supportedRange=[502, 600]),
                      dict(runtime, moodleBuild="2026121501")):
            self.assertEqual(evidence(env, wrong)["status"], "Untested")
        self.assertEqual(evidence(self.env, runtime)["status"], "Untested")
        self.assertEqual(evidence(dict(env, CORE_REVISION=self.env["CORE_REVISION"]), runtime)["status"], "Untested")

    def test_unknown_or_missing_target(self):
        for label in ("unknown", "", None):
            record = evidence(dict(self.env, SMOKE_TARGET=label), self.runtime)
            self.assertEqual(record["status"], "Untested")
            self.assertIsNone(record["target"])
            self.assertIsNone(record["actualMoodleRevision"])
            self.assertIsNone(record["runtime"])
