import unittest

from forward_upgrade import SOURCE, TARGET, STAGES, VERSIONS, evidence


class ForwardUpgradeTests(unittest.TestCase):
    def setUp(self):
        self.env = {k: "success" for k in STAGES}
        self.env.update(SOURCE_REVISION=SOURCE, ACTUAL_SOURCE=SOURCE, TARGET_REVISION=TARGET,
                        ACTUAL_TARGET=TARGET, GITHUB_SHA="a"*40, GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="1")
        self.before = {"branch": 502, "moodleBuild": VERSIONS[502][0], "moodleRelease": VERSIONS[502][1],
                       "phpVersion": "8.3.1", "databaseVersion": "11.4.9-MariaDB",
                       "pluginVersion": "2026120400", "supportedRange": [502, 502],
                       "courseId": 2, "contextId": 10, "fileId": 11,
                       "settingVerified": True, "courseVerified": True, "fileVerified": True,
                       "pluginRuntimeVerified": True}
        self.after = dict(self.before, branch=503, moodleBuild=VERSIONS[503][0], moodleRelease=VERSIONS[503][1])

    def test_pass_is_bounded(self):
        result = evidence(self.env, self.before, self.after)
        self.assertEqual(result["status"], "Pass")
        self.assertTrue(result["sameRecordIdentities"])
        self.assertEqual(result["overallCompatibility"], "Untested")
        self.assertEqual(result["pluginVersionUpgrade"], "Untested")
        for phase in ("before", "after"):
            for key in ("courseId", "contextId", "fileId"):
                self.assertNotIn(key, result["runtime"][phase])

    def test_prerequisite_failures_untested(self):
        for stage in STAGES[:5]:
            self.assertEqual(evidence(dict(self.env, **{stage: "failure"}), self.before, self.after)["status"], "Untested")

    def test_upgrade_and_verify_failures(self):
        for stage in ("UPGRADE", "VERIFY"):
            self.assertEqual(evidence(dict(self.env, **{stage: "failure"}), self.before, None)["status"], "Fail")

    def test_identity_change_fails(self):
        for key in ("courseId", "contextId", "fileId"):
            result = evidence(self.env, self.before, dict(self.after, **{key: 999}))
            self.assertEqual(result["status"], "Fail")
            self.assertFalse(result["sameRecordIdentities"])
            self.assertIsNone(result["runtime"])

    def test_missing_or_mismatching_evidence_not_pass(self):
        for change in (None, self.before, dict(self.after, settingVerified=False),
                       dict(self.after, supportedRange=[502, 503]), dict(self.after, courseId=True),
                       dict(self.after, extra="not retained")):
            result = evidence(self.env, self.before, change)
            self.assertEqual(result["status"], "Untested")
            self.assertIsNone(result["runtime"])
        self.assertEqual(evidence(self.env, None, self.after)["status"], "Untested")

    def test_wrong_revision_or_skipped_stage(self):
        for change in ({"ACTUAL_SOURCE": "b"*40}, {"ACTUAL_TARGET": "b"*40}, {"VERIFY": "skipped"}):
            self.assertEqual(evidence(dict(self.env, **change), self.before, self.after)["status"], "Untested")
