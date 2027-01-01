import unittest
from pathlib import Path

from plugin_upgrade_recovery import SOURCE, STAGES, PHASES, BOUNDARIES, evidence, inject


class PluginUpgradeRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.env = {k: "success" for k in STAGES}
        self.env.update(SOURCE_REVISION=SOURCE, ACTUAL_SOURCE=SOURCE, GITHUB_SHA="a"*40,
                        GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="1")
        self.prior = {"schemaVersion": 1, "scope": "advisory-synthetic-plugin-install-parity",
                      "component": "local_qualityupgrade", "status": "Pass", "schemaEquivalent": True,
                      "selectedBehaviorEquivalent": True, "testedRevision": "a"*40,
                      "runId": "123", "runAttempt": "1", "sourceRevision": SOURCE, "actualSourceRevision": SOURCE}
        self.records = {}
        for p in PHASES:
            self.records[p] = {"phase": p, "branch": 502, "moodleBuild": "2026042006.02",
                               "moodleRelease": "5.2.6+ (Build: 20261215)", "phpVersion": "8.3.1",
                               "databaseVersion": "11.4.9-MariaDB", "supportedRange": [502, 502],
                               "diskVersion": "2026120400" if p == "seed" else "2026120401",
                               "dbVersion": "2026120401" if p == "recovered" else "2026120400",
                               "recordIds": {"alpha": 1, "beta": 2},
                               "state": {"seed": None, "ddl": "pending", "data": "migrated", "recovered": "migrated"}[p],
                               "settingsVerified": True, "valuesVerified": True, "schemaVerified": True,
                               "runtimeVerified": True, "newRecordVerified": p == "recovered"}

    def result(self, **changes):
        args = dict(env=self.env, prior=self.prior, records=self.records)
        return evidence(**dict(args, **changes))

    def test_success_bounded(self):
        result = self.result()
        self.assertEqual(result["status"], "Pass")
        self.assertTrue(result["originalIdentitiesPreserved"])
        self.assertEqual(result["abruptTerminationRecovery"], "Untested")
        self.assertNotIn("recordIds", str(result))

    def test_failed_prerequisite_and_prior(self):
        for stage in STAGES[:3]:
            self.assertEqual(self.result(env=dict(self.env, **{stage: "failure"}))["status"], "Untested")
        for prior in (None, dict(self.prior, runAttempt="2"), dict(self.prior, status="Fail")):
            self.assertEqual(self.result(prior=prior)["status"], "Untested")

    def test_failed_interrupt_or_resume(self):
        for stage in STAGES[3:]:
            self.assertEqual(self.result(env=dict(self.env, **{stage: "failure"}))["status"], "Fail")
            self.assertEqual(self.result(env=dict(self.env, **{stage: "skipped"}))["status"], "Untested")

    def test_identity_mismatch(self):
        for phase in PHASES[1:]:
            changed = dict(self.records, **{phase: dict(self.records[phase], recordIds={"alpha": 3, "beta": 2})})
            self.assertEqual(self.result(records=changed)["status"], "Fail")

    def test_invalid_intermediate_state_or_savepoint(self):
        for phase, change in (("ddl", {"state": "migrated"}), ("data", {"dbVersion": "2026120401"}),
                              ("recovered", {"dbVersion": "2026120400"}),
                              ("recovered", {"newRecordVerified": False})):
            records = dict(self.records, **{phase: dict(self.records[phase], **change)})
            self.assertEqual(self.result(records=records)["status"], "Untested")

    def test_mutation_is_exact_and_rejects_unexpected_source(self):
        path = Path(__file__).resolve().parent / "fixtures/plugin-upgrade/v2/local_qualityupgrade/db/upgrade.php"
        source = path.read_text(encoding="utf-8")
        for boundary, (needle, marker) in BOUNDARIES.items():
            changed = inject(source, boundary)
            added = f"        throw new RuntimeException('{marker}');\n"
            self.assertEqual(changed.replace(added, "", 1), source)
            self.assertLess(changed.index(added), changed.index(needle))
            with self.assertRaises(ValueError):
                inject(changed, boundary)
            with self.assertRaises(ValueError):
                inject(source.replace(needle, ""), boundary)
