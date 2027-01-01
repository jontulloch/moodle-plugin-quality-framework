"""Fabricated comparison observations, never real plugin data."""
import copy
import json
import unittest
from upgrade_route_preflight import CORE
from test_upgrade_route_preflight import pair
from preservation_compare import compare, GROUPS, PHASES


def input_record():
    route = pair()
    run = "f" * 32
    observations = {}
    for phase in PHASES:
        version = route["source" if phase == "baseline" else "target"]
        observations[phase] = {
            "phase": phase, "run": run, "revision": version["revision"],
            "installedVersion": version["version"],
            "environment": {"coreRevision": CORE["revision"], "coreBuild": CORE["build"],
                            "phpVersion": "8.3.28", "databaseVersion": "11.4.9-MariaDB"},
            "groups": {k: {"count": i + 1, "fingerprint": str(i + 1) * 64}
                       for i, k in enumerate(GROUPS)},
            "operationsVerified": True}
    return {"route": route, "run": run, "observations": observations}


class PreservationTests(unittest.TestCase):
    def test_equal_and_sanitized(self):
        data = input_record()
        original = copy.deepcopy(data)
        result = compare(data)
        self.assertEqual(result["comparisonStatus"], "Pass")
        self.assertEqual(result["preservation"], {k: {"upgrade": True, "repeat": True} for k in GROUPS})
        self.assertEqual(data, original)
        encoded = json.dumps(result)
        for secret in ("local_example", "a" * 40, "f" * 32, "1" * 64):
            self.assertNotIn(secret, encoded)
        for key in ("sourceAuthenticity", "isolationVerified", "runtimeUpgrade",
                    "overallCompatibility", "schemaMigration"):
            self.assertEqual(result[key], "Untested")

    def test_every_group_mismatch_in_both_phases(self):
        for phase, key, field, value in (
            (p, g, f, v) for p in ("upgraded", "repeated") for g in GROUPS
            for f, v in (("count", 10), ("fingerprint", "e" * 64))
        ):
            with self.subTest(phase=phase, group=key, field=field):
                data = input_record()
                data["observations"][phase]["groups"][key][field] = value
                result = compare(data)
                self.assertEqual(result["comparisonStatus"], "Fail")
                self.assertFalse(result["preservation"][key]["upgrade" if phase == "upgraded" else "repeat"])

    def test_selected_operations(self):
        for phase in PHASES:
            data = input_record()
            data["observations"][phase]["operationsVerified"] = False
            self.assertEqual(compare(data)["comparisonStatus"], "Untested" if phase == "baseline" else "Fail")

    def test_identity_and_environment(self):
        for key, value in (("run", "a" * 32), ("revision", "a" * 40),
                           ("installedVersion", "2026100100"), ("phase", "baseline")):
            with self.subTest(key=key):
                data = input_record()
                data["observations"]["repeated"][key] = value
                self.assertEqual(compare(data)["comparisonStatus"], "Untested")
        for key, value in (("coreRevision", "d" * 40), ("coreBuild", "2026042007.00"),
                           ("phpVersion", "8.4.1"), ("databaseVersion", "10.11.1"),
                           ("phpVersion", "8.3.29")):
            data = input_record()
            data["observations"]["upgraded"]["environment"][key] = value
            self.assertEqual(compare(data)["comparisonStatus"], "Untested")

    def test_invalid_or_missing(self):
        for key in (*GROUPS, "operationsVerified"):
            data = input_record()
            obs = data["observations"]["baseline"]
            if key in GROUPS:
                del obs["groups"][key]
            else:
                del obs[key]
            self.assertEqual(compare(data)["comparisonStatus"], "Untested")
        for count in (0, -1, True, 5001, "1"):
            data = input_record()
            data["observations"]["baseline"]["groups"]["pluginRecords"]["count"] = count
            self.assertEqual(compare(data)["comparisonStatus"], "Untested")
        data = input_record()
        del data["observations"]["repeated"]
        self.assertEqual(compare(data)["comparisonStatus"], "Untested")
        data = input_record()
        data["observations"]["upgraded"]["groups"]["settings"]["fingerprint"] = "arbitrary private string"
        self.assertEqual(compare(data)["comparisonStatus"], "Untested")
        self.assertNotIn("arbitrary private string", json.dumps(compare(data)))

    def test_changed_or_absent_schema_not_eligible(self):
        for value in ("e" * 40, None):
            data = input_record()
            data["route"]["target"]["installXml"] = value
            self.assertEqual(compare(data)["comparisonStatus"], "Untested")
        data = input_record()
        data["route"]["source"]["upgradePhp"] = None
        data["route"]["target"]["upgradePhp"] = None
        self.assertEqual(compare(data)["comparisonStatus"], "Untested")

    def test_component_mismatch(self):
        data = input_record()
        data["route"]["target"]["component"] = "local_other"
        self.assertEqual(compare(data)["comparisonStatus"], "Untested")


if __name__ == "__main__":
    unittest.main()
