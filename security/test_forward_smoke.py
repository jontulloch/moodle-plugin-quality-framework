import unittest

from forward_smoke import REVISION, STAGES, evidence


class ForwardSmokeTests(unittest.TestCase):
    def setUp(self):
        self.env = {key: "success" for key in STAGES.values()}
        self.env.update(GITHUB_SHA="a"*40, GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="1",
                        CORE_REVISION=REVISION, MOODLE_REVISION=REVISION)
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
