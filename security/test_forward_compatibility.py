import unittest

from forward_compatibility import SCOPE, assess_metadata, targets, valid_metadata, valid_report


class ForwardCompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.data, self.digest = targets()
        self.stable, self.dev = self.data["targets"]

    def test_range_not_a_runtime_claim(self):
        meta = {"requires": "2026042000", "supported": [502, 503]}
        self.assertEqual(assess_metadata(meta, self.stable), "within-declared-range")
        self.assertEqual(assess_metadata(meta, self.dev), "outside-declared-range")

    def test_explicit_incompatibility(self):
        meta = {"requires": "2026042000", "supported": [502, 600], "incompatible": 600}
        self.assertEqual(assess_metadata(meta, self.dev), "declared-incompatible")

    def test_decimal_build_comparison(self):
        meta = {"requires": "2026100502.03", "supported": [502, 600]}
        self.assertEqual(assess_metadata(meta, self.stable), "minimum-not-met")

    def test_missing_and_invalid(self):
        self.assertEqual(assess_metadata({}, self.dev), "declaration-incomplete")
        self.assertFalse(valid_metadata({"supported": [600, 502]}))
        self.assertFalse(valid_metadata({"requires": "expression"}))
        self.assertFalse(valid_metadata({"incompatible": True}))

    def test_same_run_and_untested_runtime(self):
        env = {"GITHUB_SHA": "a"*40, "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "2"}
        meta = {"requires": "2026042000", "supported": [502, 502]}
        normal = {"metadata": meta, "scannedPhp": ["version.php"], "findings": [],
                  "targets": [{"branch": t["branch"], "declaration": assess_metadata(meta, t),
                               "runtime": "Untested"} for t in self.data["targets"]]}
        result = {"schemaVersion": 1, "scope": SCOPE, "status": "Pass", "controlsPassed": True,
                  "testedRevision": env["GITHUB_SHA"], "runId": "123", "runAttempt": "2",
                  "catalogSha256": self.digest, "normal": normal}
        self.assertTrue(valid_report(result, env))
        self.assertFalse(valid_report(dict(result, runAttempt="1"), env))
        normal["targets"][0]["runtime"] = "Pass"
        self.assertFalse(valid_report(result, env))
