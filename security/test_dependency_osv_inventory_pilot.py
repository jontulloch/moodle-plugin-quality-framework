"""Offline inventory selection, scanner normalization and opt-in isolation regressions."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import dependency_osv_inventory_pilot as pilot
import dependency_osv_live_scan as live
from dependency_inventory import discover
from test_dependency_live_scan import dispatch


def fixture_response(*, affected=True, fixed_target=False):
    eco, name, versions, ids = pilot.PUBLIC_SPEC
    target = next(iter(ids))
    rows = [{"package": {"ecosystem": eco, "name": name, "version": version},
             "vulnerabilities": ([{"id": "GHSA-test-control", "aliases": [target],
                                    "summary": "untrusted details"}] if has_target else [])}
            for version, has_target in zip(versions, (affected, fixed_target))]
    return {"results": [{"packages": rows}]}


def encoded(data):
    return json.dumps(data).encode()


class InventoryPilotTest(unittest.TestCase):
    def fixture(self, root):
        sha = pilot.fixture_checkout(root)
        identity = {"testedRevision": sha, "runId": "123", "runAttempt": "1"}
        return discover(root, identity), identity

    def test_actual_tracked_fixture_coverage(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "fixture"
            data, identity = self.fixture(root)
            plan = pilot.prepare(root, data, identity)
        self.assertEqual(plan["coverage"]["packageObservations"], 8)
        self.assertEqual(plan["coverage"]["eligibleLockedObservations"], 2)
        self.assertEqual(plan["coverage"]["notDirectlyAssessedPackageObservations"], 6)
        self.assertEqual(plan["coverage"]["notAssessedReferenceObservations"], 1)
        self.assertEqual(plan["coverage"]["notDirectlyAssessedReasons"],
                         {"Declaration only": 4, "Unsupported ecosystem": 2})
        self.assertEqual(len(pilot.scanner_payload(plan["versions"])["results"][0]["packages"]), 2)

    def test_tampered_inventory_or_revision_never_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "fixture"
            data, identity = self.fixture(root)
            data["packages"][0]["resolvedVersion"] = "1.2.3"
            with self.assertRaises(pilot.InventoryPilotError):
                pilot.prepare(root, data, identity)
            data = discover(root, identity)
            identity["testedRevision"] = "a" * 40
            data["testedRevision"] = "a" * 40
            with self.assertRaises(pilot.InventoryPilotError):
                pilot.prepare(root, data, identity)

    def test_unsafe_or_ambiguous_lock_records_not_selected_and_duplicates_collapsed(self):
        files = pilot.fixture_files()
        _, name, versions, _ = pilot.PUBLIC_SPEC
        def pair(path, packages):
            files[path + "/composer.json"] = json.dumps({"require": {name: "^7"}})
            files[path + "/composer.lock"] = json.dumps({"packages": packages, "packages-dev": []})
        pair("duplicate", [{"name": name, "version": versions[0]}, {"name": name, "version": versions[1]}])
        pair("nonstable", [{"name": name, "version": "7.5.0-beta"}])
        pair("sameversion", [{"name": name, "version": "v" + versions[0]}])
        files["orphan/composer.lock"] = json.dumps({"packages": [{"name": name, "version": versions[0]}],
                                                   "packages-dev": []})
        with tempfile.TemporaryDirectory() as directory, patch.object(pilot, "fixture_files", return_value=files):
            root = Path(directory) / "fixture"
            data, identity = self.fixture(root)
            plan = pilot.prepare(root, data, identity)
        self.assertEqual(plan["coverage"]["notDirectlyAssessedReasons"]["Duplicate package name in lock"], 2)
        self.assertEqual(plan["coverage"]["notDirectlyAssessedReasons"]["Unsupported exact package/version"], 1)
        self.assertEqual(plan["coverage"]["notDirectlyAssessedReasons"]["Incomplete or ambiguous lock pair"], 1)
        self.assertEqual(plan["versions"][0]["occurrences"], 2)
        self.assertEqual(plan["coverage"]["distinctSelectedVersions"], 2)

    def test_budget_withholds_entire_plan(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(pilot, "MAX_SELECTED", 1):
            root = Path(directory) / "fixture"
            data, identity = self.fixture(root)
            with self.assertRaisesRegex(pilot.InventoryPilotError, "budget exceeded"):
                pilot.prepare(root, data, identity)

    def test_normalize_requires_exact_complete_results_and_no_raw_text(self):
        _, name, versions, _ = pilot.PUBLIC_SPEC
        selected = [{"name": name, "version": ver, "occurrences": 1} for ver in versions]
        results = pilot.normalize(encoded(fixture_response()), 1, selected)
        self.assertEqual([row["assessment"] for row in results], [pilot.FINDINGS, pilot.NO_FINDINGS])
        self.assertEqual([row["severity"] for row in results], ["Not evaluated"] * 2)
        self.assertNotIn("untrusted details", repr(results))
        for case in ("missing", "duplicate", "unexpected", "malformed alias", "bad withdrawal"):
            data = fixture_response()
            packages = data["results"][0]["packages"]
            if case == "missing":
                packages.pop()
            elif case == "duplicate":
                packages.append(packages[0])
            elif case == "unexpected":
                packages[0]["package"]["version"] = "0.0.0"
            elif case == "malformed alias":
                packages[0]["vulnerabilities"][0]["aliases"] = ["<unsafe>"]
            else:
                packages[0]["vulnerabilities"][0]["withdrawn"] = "not-a-date"
            with self.subTest(case=case), self.assertRaises(pilot.InventoryPilotError):
                pilot.normalize(encoded(data), 1, selected)
        with self.assertRaises(pilot.InventoryPilotError):
            pilot.normalize(encoded(fixture_response()), 0, selected)

    def test_scanner_uses_only_exact_records_without_paths_or_credentials(self):
        _, name, versions, _ = pilot.PUBLIC_SPEC
        plan = {"versions": [{"name": name, "version": v, "occurrences": 1} for v in versions]}
        def fake(command, **kwargs):
            self.assertIn("--offline", command)
            self.assertIn("--no-resolve", command)
            self.assertIn("--no-call-analysis=all", command)
            self.assertEqual(set(kwargs["env"]), {"PATH", "HOME", "XDG_CACHE_HOME", "TMPDIR"})
            self.assertNotIn(live.TOKEN_ENV, kwargs["env"])
            data = json.loads((kwargs["cwd"] / "osv-scanner.json").read_text())
            self.assertEqual(data, pilot.scanner_payload(plan["versions"]))
            return encoded(fixture_response()), b"raw stderr", 1, {
                "stdoutBytes": 200, "stderrBytes": 10, "elapsedMs": 50}
        with patch.object(pilot, "capture", side_effect=fake):
            result = pilot.run_inventory(Path("/scanner"), Path("/db"), plan)
        self.assertEqual(len(result["rows"]), 2)
        self.assertNotIn("raw stderr", repr(result))

    def test_no_eligible_versions_does_not_launch(self):
        with patch.object(pilot, "capture") as runner, self.assertRaises(pilot.InventoryPilotError):
            pilot.run_inventory(Path("/scanner"), Path("/db"), {"versions": []})
        runner.assert_not_called()

    def test_full_fixture_pilot_and_human_report(self):
        # Git setup really runs; only the scanner itself is simulated.
        real_capture = pilot.capture
        def simulated(command, **kwargs):
            if command[0] == "/usr/bin/git":
                return real_capture(command, **kwargs)
            return encoded(fixture_response()), b"", 1, {"stdoutBytes": 300, "stderrBytes": 0, "elapsedMs": 5}
        with patch.object(pilot, "capture", side_effect=simulated):
            result = pilot.run_fixture_pilot(Path("/scanner"), Path("/db"), "123")
        self.assertTrue(pilot.validate_fixture_result(result))
        self.assertEqual(result["assessment"], "Review required")
        report = pilot.render_summary({"status": "Pass", "inventoryPilot": result})
        self.assertIn("Overall dependency assurance:** Review required", report)
        self.assertIn("Package observations not directly assessed: 6", report)
        self.assertIn("Additional reference observations not assessed: 1", report)
        self.assertNotIn("untrusted details", report)
        result["coverage"]["packageObservations"] = 2
        with self.assertRaises(pilot.InventoryPilotError):
            pilot.validate_fixture_result(result)

    def test_fixed_target_control_failure_is_not_clean(self):
        real_capture = pilot.capture
        def simulated(command, **kwargs):
            if command[0] == "/usr/bin/git":
                return real_capture(command, **kwargs)
            return encoded(fixture_response(fixed_target=True)), b"", 1, {
                "stdoutBytes": 300, "stderrBytes": 0, "elapsedMs": 5}
        with patch.object(pilot, "capture", side_effect=simulated):
            result = pilot.run_fixture_pilot(Path("/scanner"), Path("/db"), "123")
        self.assertFalse(pilot.validate_fixture_result(result))

    def test_manual_approval_is_separate_for_inventory_pilot(self):
        env = dispatch()
        self.assertEqual(live.approved_run(env), "456")
        with self.assertRaises(live.ScanError):
            live.approved_run(env, inventory_pilot=True)
        env["GITHUB_WORKFLOW_REF"] = live.REPOSITORY + "/" + live.INVENTORY_WORKFLOW_PATH + "@refs/heads/main"
        env[live.INVENTORY_CONFIRM_ENV] = "true"
        self.assertEqual(live.approved_run(env, inventory_pilot=True), "456")
        with self.assertRaises(live.ScanError):
            live.approved_run(env)

    def test_inventory_scan_withheld_when_control_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "plan.json").write_text("{}")
            with patch.object(live, "verify_network_isolation"), patch.object(live, "approved_plan"), \
                    patch.object(live, "verify_staged", return_value={"stage": 1}), \
                    patch.object(live, "verify_binary"), \
                    patch.object(live, "run_control", return_value={"status": "Fail"}), \
                    patch.object(live, "run_fixture_pilot") as runner, self.assertRaises(live.ScanError):
                live.isolated_controls(Path("/scanner"), root, "456", "net:[123]", inventory_pilot=True)
            runner.assert_not_called()


if __name__ == "__main__":
    unittest.main()
