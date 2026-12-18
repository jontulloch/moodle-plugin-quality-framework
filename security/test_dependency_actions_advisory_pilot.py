"""Regression tests for the isolated public Actions reference pilot."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import dependency_actions_advisory_pilot as pilot


def ref_body(tag):
    row = pilot.control(tag)
    return json.dumps({"ref": "refs/tags/" + tag, "url": pilot.API_ROOT + "refs/tags/" + tag,
                       "object": {"type": "commit", "sha": row["commit"],
                                  "url": pilot.API_ROOT + "commits/" + row["commit"]}}).encode()


def identities():
    return [pilot.verify_ref(ref_body(row["tag"]), row["tag"]) for row in pilot.CONTROLS]


def approved():
    return {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": pilot.REPOSITORY,
            "GITHUB_REPOSITORY_ID": pilot.REPOSITORY_ID, "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_WORKFLOW_REF": pilot.REPOSITORY + "/" + pilot.WORKFLOW + "@refs/heads/main",
            pilot.CONFIRM_ENV: "true", "GITHUB_SHA": "a"*40, "GITHUB_RUN_ID": "123"}


class ActionsAdvisoryPilotTest(unittest.TestCase):
    def test_reference_controls(self):
        rows = pilot.synthetic_references()
        self.assertEqual(len(rows), 7)
        result = pilot.assess_references(rows, identities())
        self.assertTrue(pilot.controls_pass(result))
        self.assertEqual(result[0]["matchedAdvisories"][0]["severity"], "High")
        self.assertEqual(result[1]["matchedAdvisories"], [])
        self.assertTrue(all(row["verifiedRelease"] is None for row in result[2:]))
        self.assertTrue(all(row["assessment"] == "Not assessed" for row in result[2:]))

    def test_alias_tag_or_comment_cannot_substitute_for_pin(self):
        rows, _ = pilot.extract_references(".github/workflows/synthetic.yml",
                    "- uses: actions/download-artifact@v4.1.3 # fixed")
        result = pilot.assess_references(rows, identities())
        self.assertEqual(result[0]["assessment"], "Not assessed")

    def test_same_hash_different_package_not_assessed(self):
        rows, _ = pilot.extract_references(".github/workflows/synthetic.yml",
                  "- uses: different/action@" + pilot.CONTROLS[0]["commit"])
        self.assertEqual(pilot.assess_references(rows, identities())[0]["assessment"], "Not assessed")

    def test_identity_mismatch_oversize_annotated_tag(self):
        good = ref_body("v4.1.2")
        for data in (good.replace(b'"type": "commit"', b'"type": "tag"'),
                     good.replace(pilot.CONTROLS[0]["commit"].encode(), b"a"*40),
                     good.replace(b"refs/tags/v4.1.2", b"refs/tags/v4.1.3"),
                     b"{}",
                     b"x"*(pilot.MAX_BODY+1)):
            with self.subTest(data=data[:40]), self.assertRaises(pilot.PilotError):
                pilot.verify_ref(data, "v4.1.2")

    def test_no_partial_or_duplicate_verified_mappings(self):
        rows = pilot.synthetic_references()
        verified = identities()
        for mappings in (verified[:1], [verified[0], verified[0]],
                         [dict(verified[0], identityVerified=False), verified[1]],
                         [dict(verified[0], version="4.1.3"), verified[1]]):
            with self.assertRaises(pilot.PilotError):
                pilot.assess_references(rows, mappings)

    def test_numeric_versions(self):
        self.assertGreater(pilot.parts("4.1.10"), pilot.parts("4.1.3"))
        for value in ("v4.1.3", "4.1", "4.1.03", "4.1.3-rc", None):
            with self.assertRaises(pilot.PilotError):
                pilot.parts(value)

    def test_retrieval_only_fixed_public_reference(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
                pilot, "capture", return_value=(ref_body("v4.1.2"), b"", 0, {})) as run:
            pilot.retrieve("v4.1.2", Path(directory))
            self.assertEqual(run.call_args.args[0][-1], pilot.API_ROOT + "ref/tags/v4.1.2")
            self.assertNotIn("--location", run.call_args.args[0])
            self.assertNotIn("Authorization", repr(run.call_args))
            self.assertEqual(set(run.call_args.kwargs["env"]), {"PATH", "HOME"})
            self.assertEqual(run.call_args.kwargs["stdout_limit"], pilot.MAX_BODY)
            run.reset_mock()
            with self.assertRaises(pilot.PilotError):
                pilot.retrieve("unapproved", Path(directory))
            run.assert_not_called()

    def test_all_dispatch_guards(self):
        pilot.approved_dispatch(approved())
        for key in approved():
            env = approved()
            env[key] = ""
            with self.assertRaises(pilot.PilotError):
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
            self.assertEqual(evidence["observations"], [])

    def test_mock_full_report(self):
        paths = []
        def fake(tag, root):
            paths.append(root)
            return ref_body(tag), {"stdoutBytes": len(ref_body(tag))}
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "result.json"
            with patch.dict(os.environ, approved(), clear=True), patch("sys.argv", ["pilot", str(output)]), \
                    patch.object(pilot, "retrieve", side_effect=fake):
                self.assertEqual(pilot.main(), 0)
            evidence = json.loads(output.read_text())
            self.assertEqual(evidence["status"], "Pass")
            self.assertFalse(evidence["completeAdvisoryCoverage"])
            self.assertFalse(evidence["deploymentVerified"])
            self.assertTrue(all(not p.exists() for p in paths))
            self.assertTrue(evidence["temporaryFilesCleaned"])
            self.assertIn("Neither control action is run", output.with_name("actions-advisory-summary.md").read_text())


if __name__ == "__main__":
    unittest.main()
