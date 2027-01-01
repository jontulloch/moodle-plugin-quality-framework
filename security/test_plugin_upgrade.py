import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from plugin_upgrade import SOURCE, STAGES, evidence


class PluginUpgradeTests(unittest.TestCase):
    def setUp(self):
        self.env = {k: "success" for k in STAGES}
        self.env.update(SOURCE_REVISION=SOURCE, ACTUAL_SOURCE=SOURCE, GITHUB_SHA="a"*40,
                        GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="1")
        self.before = {"phase": "seed", "branch": 502, "moodleBuild": "2026042006.02",
                       "moodleRelease": "5.2.6+ (Build: 20261215)", "phpVersion": "8.3.1",
                       "databaseVersion": "11.4.9-MariaDB", "pluginVersion": "2026120400",
                       "supportedRange": [502, 502], "recordIds": {"alpha": 1, "beta": 2},
                       "settingsVerified": True, "valuesVerified": True, "schemaVerified": True,
                       "runtimeVerified": True, "migrationVerified": False, "newRecordVerified": False}
        self.after = dict(self.before, phase="verify", pluginVersion="2026120401",
                          recordIds={"alpha": 1, "beta": 2, "gamma": 3},
                          migrationVerified=True, newRecordVerified=True)
        self.repeat = dict(self.after, phase="repeat")

    def test_pass_is_bounded(self):
        result = evidence(self.env, self.before, self.after, self.repeat)
        self.assertEqual(result["status"], "Pass")
        self.assertTrue(result["originalIdentitiesPreserved"])
        self.assertTrue(result["repeatIdentitiesPreserved"])
        self.assertEqual(result["realPluginUpgrade"], "Untested")
        for phase in ("before", "after", "repeat"):
            self.assertNotIn("recordIds", result["runtime"][phase])

    def test_prerequisites_untested(self):
        for stage in STAGES[:5]:
            self.assertEqual(evidence(dict(self.env, **{stage: "failure"}), self.before,
                                      self.after, self.repeat)["status"], "Untested")

    def test_upgrade_or_verification_failure(self):
        for stage in STAGES[5:]:
            self.assertEqual(evidence(dict(self.env, **{stage: "failure"}), self.before,
                                      self.after, None)["status"], "Fail")

    def test_changed_original_id_fails(self):
        changed = dict(self.after, recordIds={"alpha": 4, "beta": 2, "gamma": 3})
        result = evidence(self.env, self.before, changed, dict(changed, phase="repeat"))
        self.assertEqual(result["status"], "Fail")
        self.assertFalse(result["originalIdentitiesPreserved"])
        self.assertIsNone(result["runtime"])

    def test_changed_repeat_id_fails(self):
        result = evidence(self.env, self.before, self.after,
                          dict(self.repeat, recordIds={"alpha": 1, "beta": 2, "gamma": 4}))
        self.assertEqual(result["status"], "Fail")
        self.assertFalse(result["repeatIdentitiesPreserved"])

    def test_malformed_or_missing_never_passes(self):
        for change in (None, self.before, dict(self.after, migrationVerified=False),
                       dict(self.after, supportedRange=[502, 503]),
                       dict(self.after, recordIds={"alpha": 1, "beta": 1, "gamma": 3}),
                       dict(self.after, recordIds={"alpha": True, "beta": 2, "gamma": 3}),
                       dict(self.after, untrusted="do not retain")):
            result = evidence(self.env, self.before, change, self.repeat)
            self.assertEqual(result["status"], "Untested")
            self.assertIsNone(result["runtime"])
        self.assertEqual(evidence(self.env, self.before, self.after, None)["status"], "Untested")

    def test_provenance_and_skipped_repeat(self):
        for change in ({"ACTUAL_SOURCE": "b"*40}, {"REPEAT": "skipped"}):
            self.assertEqual(evidence(dict(self.env, **change), self.before, self.after,
                                      self.repeat)["status"], "Untested")

    def test_fixture_xmldb_path_matches_installed_component(self):
        """XMLDB XSD validation alone does not check the relative installed path."""
        root = Path(__file__).resolve().parent / "fixtures" / "plugin-upgrade"
        for version in ("v1", "v2"):
            fixture = root / version / "local_qualityupgrade"
            schema = ET.parse(fixture / "db" / "install.xml").getroot()
            plugintype, name = fixture.name.split("_", 1)
            self.assertEqual(schema.attrib["PATH"], f"{plugintype}/{name}/db")
