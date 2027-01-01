"""Synthetic route controls only; never acquire external plugins."""
import copy
import io
import json
import unittest
from upgrade_route_preflight import assess, read_input, MAX_BYTES, CORE


def pair():
    old = {"revision": "a" * 40, "component": "local_example",
           "version": "2026100100", "requires": "2026042000",
           "supported": [502, 502], "incompatible": None,
           "installXml": "c" * 40, "upgradePhp": "d" * 40}
    new = dict(old, revision="b" * 40, version="2026100200")
    return {"source": old, "target": new}


class UpgradeRouteTests(unittest.TestCase):
    def assert_no_runtime_claim(self, result):
        for key in ("sourceAuthenticity", "runtimeUpgrade", "schemaMigration",
                    "overallCompatibility"):
            self.assertEqual(result[key], "Untested")

    def test_unchanged_version_bump(self):
        result = assess(pair())
        self.assertEqual(result["preflight"], "Partial")
        self.assertEqual(result["fileSignals"], {"installXml": "unchanged", "upgradePhp": "unchanged"})
        self.assertIn("no-change-to-selected-schema-or-upgrade-files", result["reasons"])
        self.assertEqual(result["core"], CORE)
        self.assert_no_runtime_claim(result)

    def test_changed_files_do_not_establish_migration(self):
        data = pair()
        data["target"]["upgradePhp"] = "e" * 40
        result = assess(data)
        self.assertEqual(result["preflight"], "Partial")
        self.assertEqual(result["fileSignals"]["upgradePhp"], "changed")
        self.assertIn("review-migration-path-and-savepoints", result["reasons"])
        self.assert_no_runtime_claim(result)

    def test_missing_and_added_or_removed(self):
        data = pair()
        data["source"]["installXml"] = None
        data["target"]["upgradePhp"] = None
        self.assertEqual(assess(data)["fileSignals"], {"installXml": "added", "upgradePhp": "removed"})
        data["target"]["installXml"] = None
        self.assertEqual(assess(data)["fileSignals"]["installXml"], "absent-both")

    def test_reversed_same_or_wrong_component(self):
        for key, value, reason in [
            ("version", "2026090100", "target-version-not-higher"),
            ("version", "2026100100", "target-version-not-higher"),
            ("revision", "a" * 40, "same-revision"),
            ("component", "mod_example", "component-mismatch"),
        ]:
            with self.subTest(key=key, value=value):
                data = pair()
                data["target"][key] = value
                result = assess(data)
                self.assertEqual(result["preflight"], "Fail")
                self.assertIn(reason, result["reasons"])
                self.assert_no_runtime_claim(result)

    def test_both_core_declarations_checked(self):
        for role in ("source", "target"):
            for key, value, reason in [
                ("requires", "2026042006.03", "minimum-core-not-met"),
                ("supported", [503, 503], "outside-declared-range"),
                ("incompatible", 502, "declared-incompatible"),
            ]:
                with self.subTest(role=role, key=key):
                    data = pair()
                    data[role][key] = value
                    self.assertEqual(assess(data)["preflight"], "Fail")
                    self.assertIn(role + "-" + reason, assess(data)["reasons"])

    def test_incomplete_invalid_and_unknown_inputs(self):
        data = pair()
        del data["source"]["upgradePhp"]
        for invalid in (None, [], {}, data):
            result = assess(invalid)
            self.assertEqual(result["preflight"], "Untested")
            self.assertIsNone(result["route"])
            self.assert_no_runtime_claim(result)
        for key, value in [("version", 2026100100), ("revision", "main"),
                           ("component", "../example"), ("installXml", "unknown"),
                           ("supported", [True, 502]), ("incompatible", False)]:
            bad = pair()
            bad["source"][key] = value
            self.assertEqual(assess(bad)["preflight"], "Untested")
        bad = pair()
        bad["source"]["extra"] = "do not reproduce"
        self.assertNotIn("do not reproduce", json.dumps(assess(bad)))

    def test_bounded_duplicate_and_invalid_json(self):
        for raw in (b" " * (MAX_BYTES + 1), b'{"source":1,"source":2}', b"not json", b"\xff"):
            self.assertIsNone(read_input(io.BytesIO(raw)))
        self.assertEqual(read_input(io.BytesIO(json.dumps(pair()).encode())), pair())

    def test_no_input_mutation(self):
        data = pair()
        original = copy.deepcopy(data)
        assess(data)
        self.assertEqual(data, original)


if __name__ == "__main__":
    unittest.main()
