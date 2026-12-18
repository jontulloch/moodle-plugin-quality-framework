"""Synthetic tests for Moodle core release identity and bounded advisory matching."""
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import dependency_moodle_core_pilot as pilot


def fixture(release):
    record = pilot.control_record(release)
    return ("<?php\n" + "$version = " + record["versionBuild"] + ";\n"
            + "$release = '" + release + " (Build: " + record["buildDate"] + ")';\n"
            + "$branch = '" + record["branch"] + "';\n$maturity = MATURITY_STABLE;\n").encode()


def synthetic_catalog():
    return tuple(dict(row, metadataSha256=hashlib.sha256(fixture(row["release"])).hexdigest())
                 for row in pilot.CONTROL_RELEASES)


def approved():
    return {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": pilot.REPOSITORY,
            "GITHUB_REPOSITORY_ID": str(pilot.REPOSITORY_ID), "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_WORKFLOW_REF": pilot.REPOSITORY + "/" + pilot.WORKFLOW_PATH + "@refs/heads/main",
            pilot.CONFIRM_ENV: "true", "GITHUB_SHA": "a"*40, "GITHUB_RUN_ID": "123"}


class CorePilotTest(unittest.TestCase):
    def test_exact_release_matching_and_negative_control(self):
        with patch.object(pilot, "CONTROL_RELEASES", synthetic_catalog()):
            results = [pilot.assess(fixture(row["release"]), row["release"]) for row in pilot.CONTROL_RELEASES]
        self.assertTrue(pilot.controls_pass(results))
        self.assertEqual([len(row["matchedAdvisories"]) for row in results], [7, 4, 10, 6, 10, 6, 4, 0, 6, 0, 6, 0, 6, 0])
        self.assertEqual(results[0]["matchedAdvisories"][0]["severity"], "Serious")
        self.assertEqual(results[-1]["result"], "No match in sample")
        self.assertTrue(all(row["metadataVerified"] and not row["deploymentVerified"] for row in results))

    def test_missing_branch_ranges_are_not_assessed(self):
        with patch.object(pilot, "CONTROL_RELEASES", synthetic_catalog()):
            result = pilot.assess(fixture("4.5.17"), "4.5.17")
            self.assertEqual(result["notAssessedAdvisoryIds"], ["MSA-26-0037", "MSA-26-0064", "MSA-26-0065"])
            self.assertEqual(result["assessedAdvisories"], 7)
            self.assertEqual(result["matchedAdvisories"], [])

    def test_historical_fix_does_not_imply_no_current_sample_matches(self):
        with patch.object(pilot, "CONTROL_RELEASES", synthetic_catalog()):
            result = pilot.assess(fixture("5.2.2"), "5.2.2")
            self.assertEqual(len(result["matchedAdvisories"]), 6)
            self.assertTrue(all(row["id"] >= "MSA-26-0063" for row in result["matchedAdvisories"]))

    def test_catalogue_validation_fails_closed(self):
        source = pilot.load_advisories()
        for candidate in ([], source + [source[0]], [dict(source[0], source="https://unknown.invalid")],
                          [dict(source[0], ranges={"5.3": source[0]["ranges"]["5.2"]})]):
            with self.assertRaises(pilot.CorePilotError):
                pilot.validate_advisories(candidate)

    def test_invalid_catalogue_prevents_transfer(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "result.json"
            catalogue = Path(directory) / "sample.json"
            catalogue.write_text("[]")
            with patch.dict(os.environ, approved(), clear=True), patch("sys.argv", ["pilot", str(output)]), \
                    patch.object(pilot, "CATALOG_PATH", catalogue), patch.object(pilot, "retrieve") as download:
                self.assertEqual(pilot.main(), 1)
                download.assert_not_called()

    def test_older_layout_has_fixed_root_metadata_path(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
                pilot, "capture", return_value=(fixture("4.5.12"), b"", 0, {})) as run:
            pilot.retrieve("4.5.12", Path(directory))
            self.assertEqual(run.call_args.args[0][-1], pilot.RAW_ROOT
                             + pilot.control_record("4.5.12")["revision"] + "/version.php")

    def test_minimum_plugin_build_or_weekly_version_not_assessed(self):
        values = (b"<?php\n$plugin->requires = 2026042001;",
                  fixture("5.2.1").replace(b"2026042001.00", b"2026042001.01"),
                  fixture("5.2.1").replace(b"5.2.1 (Build:", b"5.2.1+ (Build:"),
                  fixture("5.2.1").replace(b"MATURITY_STABLE", b"MATURITY_RC"),
                  fixture("5.2.1") + b"\n$version = 2026042001.00;",
                  b"x"*(pilot.MAX_METADATA+1))
        for data in values:
            with self.subTest(data=data[:40]), self.assertRaises(pilot.CorePilotError):
                pilot.parse_metadata(data)

    def test_wrong_release_or_changed_digest_refused(self):
        with patch.object(pilot, "CONTROL_RELEASES", synthetic_catalog()):
            for data, release in ((fixture("5.2.1"), "5.2.2"),
                                  (fixture("5.2.1")+b"// changed", "5.2.1"),
                                  (fixture("5.2.1"), "5.1.1"),
                                  (fixture("5.2.1"), "5.2.3")):
                with self.subTest(release=release), self.assertRaises(pilot.CorePilotError):
                    pilot.assess(data, release)

    def test_numeric_comparison_and_strict_format(self):
        self.assertGreater(pilot.release_parts("5.2.10"), pilot.release_parts("5.2.2"))
        for version in ("5.2", "5.2.01", "5.2.1+", "5.2.1-dev", "5.2.1.0", None):
            with self.assertRaises(pilot.CorePilotError):
                pilot.release_parts(version)

    def test_retrieval_is_fixed_public_and_uncredentialed(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
                pilot, "capture", return_value=(fixture("5.2.1"), b"hidden output", 0, {"stdoutBytes": 200})) as run:
            pilot.retrieve("5.2.1", Path(directory))
            args = run.call_args.args[0]
            self.assertEqual(args[-1], pilot.RAW_ROOT + pilot.control_record("5.2.1")["revision"] + "/public/version.php")
            self.assertEqual(set(run.call_args.kwargs["env"]), {"PATH", "HOME"})
            self.assertNotIn("--location", args)
            self.assertNotIn("Authorization", repr(run.call_args))
            self.assertEqual(run.call_args.kwargs["stdout_limit"], pilot.MAX_METADATA)
            run.reset_mock()
            with self.assertRaises(pilot.CorePilotError):
                pilot.retrieve("https://unknown.invalid", Path(directory))
            run.assert_not_called()

    def test_dispatch_all_guards_required(self):
        pilot.approved_dispatch(approved())
        for key in approved():
            env = approved()
            env[key] = ""
            with self.subTest(key=key), self.assertRaises(pilot.CorePilotError):
                pilot.approved_dispatch(env)

    def test_failed_approval_never_downloads(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "result.json"
            with patch.dict(os.environ, {}, clear=True), patch("sys.argv", ["pilot", str(output)]), \
                    patch.object(pilot, "retrieve") as download:
                self.assertEqual(pilot.main(), 1)
                download.assert_not_called()
            evidence = json.loads(output.read_text())
            self.assertFalse(evidence["approvedDispatchVerified"])
            self.assertFalse(evidence["completeAdvisoryCoverage"])
            self.assertEqual(evidence["controls"], [])

    def test_mock_full_pilot_report_and_cleanup(self):
        paths = []
        def fake(release, root):
            paths.append(root)
            return fixture(release), {"stdoutBytes": len(fixture(release)), "stderrBytes": 0, "elapsedMs": 2}
        with tempfile.TemporaryDirectory() as directory, patch.object(
                pilot, "CONTROL_RELEASES", synthetic_catalog()):
            output = Path(directory) / "result.json"
            with patch.dict(os.environ, approved(), clear=True), patch("sys.argv", ["pilot", str(output)]), \
                    patch.object(pilot, "retrieve", side_effect=fake):
                self.assertEqual(pilot.main(), 0)
            evidence = json.loads(output.read_text())
            self.assertTrue(evidence["temporaryFilesCleaned"])
            self.assertFalse(evidence["completeAdvisoryCoverage"])
            self.assertFalse(evidence["deploymentVerified"])
            self.assertTrue(all(not path.exists() for path in paths))
            summary = output.with_name("moodle-core-summary.md").read_text()
            self.assertIn("No match in this sample is not evidence of security", summary)
            self.assertIn("Review required", summary)


if __name__ == "__main__":
    unittest.main()
