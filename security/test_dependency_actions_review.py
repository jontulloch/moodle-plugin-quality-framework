"""Offline regression checks for direct Actions sample matching."""
import json
import subprocess
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

import dependency_actions_review as review
from dependency_inventory import discover
from dependency_references import extract_references


def references(text):
    return extract_references(".github/workflows/example.yml", text)[0]


PHP = "shivammathur/setup-php"
PIN = "eb7c497e18156a6bbabfef1d3a82760b9eda3962"
CHECKOUT = "actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803"


class ActionsReviewTest(unittest.TestCase):
    def test_real_verified_php_release(self):
        result = review.assess(references("- uses: " + PHP + "@" + PIN), review.REVIEWED)[0]
        self.assertEqual(result["assessment"], "No match in sample")
        self.assertEqual(result["reviewedRelease"]["version"], "2.40.0")
        self.assertEqual(len(result["reviewedAdvisoryIds"]), 2)
        self.assertEqual(result["matchedAdvisories"], [])
        self.assertEqual(result["reviewedRelease"]["identityKind"], "annotated tag resolved to commit")

    def test_verified_identity_without_sample_is_not_assessed(self):
        result = review.assess(references("- uses: " + CHECKOUT), review.REVIEWED)[0]
        self.assertEqual(result["assessment"], "Not assessed")
        self.assertEqual(result["reviewedRelease"]["version"], "6.1.0")
        self.assertEqual(result["reviewedAdvisoryIds"], [])

    def test_unknown_pin_tag_and_other_package(self):
        rows = references("\n".join(["- uses: " + PHP + "@2.40.0 # " + PIN,
                                    "- uses: " + PHP + "@" + "a"*40,
                                    "- uses: example/other@" + PIN,
                                    "uses: ./.github/workflows/other.yml"]))
        result = review.assess(rows, review.REVIEWED)
        self.assertEqual(len(result), 4)
        self.assertTrue(all(r["assessment"] == "Not assessed" and
                            r["reviewedRelease"] is None for r in result))

    def test_stale_and_future_catalogue_are_not_assessed(self):
        rows = references("- uses: " + PHP + "@" + PIN)
        for today in (review.REVIEWED + timedelta(days=31), review.REVIEWED - timedelta(days=1)):
            self.assertEqual(review.assess(rows, today)[0]["assessment"], "Not assessed")
        self.assertEqual(review.assess(rows, review.REVIEWED + timedelta(days=30))[0]["assessment"],
                         "No match in sample")

    def test_range_edges_and_affected_control(self):
        advisory = review.ADVISORIES[PHP][0]
        for version, matched in (("2.24.9", False), ("2.25.0", True), ("2.37.0", True),
                                 ("2.37.1", False), ("2.40.0", False)):
            self.assertEqual(review.matches(version, advisory), matched)
        rows = references("- uses: " + PHP + "@" + "a"*40)
        result = review.assess(rows, review.REVIEWED, {(PHP, "a"*40): {"version": "2.36.0"}})[0]
        self.assertEqual(result["assessment"], "Advisory matched in sample")
        self.assertEqual(len(result["matchedAdvisories"]), 2)
        for value in ("2.37", "2.37.01", "2.37.1-rc", "v2.37.1"):
            with self.assertRaises(ValueError):
                review.version_parts(value)

    def test_invalid_sample_not_reported_as_no_match(self):
        rows = references("- uses: " + PHP + "@" + PIN)
        bad = dict(review.ADVISORIES[PHP][0], introduced="3.0.0")
        with self.assertRaises(ValueError):
            review.assess(rows, review.REVIEWED, advisories={PHP: (bad,)})
        with self.assertRaises(ValueError):
            review.assess(rows, review.REVIEWED, advisories={PHP: (bad, bad)})

    def test_occurrences_and_filtered_kinds(self):
        rows = references("- uses: " + PHP + "@" + PIN + "\n- uses: " + PHP + "@" + PIN
                          + "\nimage: mysql:8")
        result = review.assess(rows, review.REVIEWED)
        self.assertEqual(len(result), 2)

    def test_checkout_validated_and_tampering_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def git(*args):
                return subprocess.check_output(["git", *args], cwd=root, text=True).strip()
            git("init", "-q")
            git("config", "user.email", "test@example.invalid")
            git("config", "user.name", "offline fixture")
            workflows = root / ".github" / "workflows"
            workflows.mkdir(parents=True)
            workflow = workflows / "test.yml"
            workflow.write_text("- uses: " + PHP + "@" + PIN + "\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-qm", "fixture")
            identity = {"testedRevision": git("rev-parse", "HEAD"), "runId": "123", "runAttempt": "1"}
            inventory = root / "inventory.json"
            data = discover(root, identity)
            inventory.write_text(json.dumps(data), encoding="utf-8")
            result = review.build(root, inventory, identity, review.REVIEWED)
            self.assertEqual(result["status"], "Review required")
            self.assertTrue(result["inventoryValidated"])
            self.assertEqual(result["counts"], {"No match in sample": 1})
            self.assertFalse(result["completeAdvisoryCoverage"])
            self.assertFalse(result["deploymentVerified"])
            self.assertIn("No match in sample", review.render(result))
            data["references"] = []
            inventory.write_text(json.dumps(data), encoding="utf-8")
            self.assertEqual(review.build(root, inventory, identity, review.REVIEWED)["status"], "Unavailable")
            inventory.write_text(json.dumps(discover(root, identity)), encoding="utf-8")
            workflow.write_text("- uses: " + CHECKOUT, encoding="utf-8")
            self.assertEqual(review.build(root, inventory, identity, review.REVIEWED)["status"], "Unavailable")
            self.assertEqual(review.build(root, inventory, dict(identity, testedRevision="a"*40),
                                          review.REVIEWED)["status"], "Unavailable")


if __name__ == "__main__":
    unittest.main()
