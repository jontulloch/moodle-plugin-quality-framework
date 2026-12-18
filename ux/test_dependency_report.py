"""Test conservative dependency report presentation and source consistency."""
import copy
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from datetime import timedelta

from dependency_report import render, ASSURANCE, actions_sample_detail
from dependency_actions_review import REVIEWED
from dependency_inventory import classify, tracked, MAX_BYTES
from dependency_packages import collect_packages
from dependency_references import collect_references, extract_references
from dependency_classification import classify_observations
from dependency_inventory_validate import validate


class DependencyReportTest(unittest.TestCase):
    def test_missing_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            status, summary, detail = render(root, root, {})
            self.assertEqual("Partial", status)
            self.assertIn("Inventory consistency: Not verified", summary)
            self.assertIn("Dependency assurance: <strong>Review required</strong>", detail)
            self.assertNotIn("href='dependency-inventory", detail)

    def test_same_checkout_evidence_and_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            checkout = Path(tmp) / "checkout"
            checkout.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=checkout, check=True)
            (checkout / "package.json").write_text('{"dependencies":{"example":"1.0"}}')
            (checkout / "amd/src").mkdir(parents=True)
            (checkout / "amd/src/view.js").write_text("import Dialog from 'core/dialog';")
            (checkout / ".github/workflows").mkdir(parents=True)
            (checkout / ".github/workflows/test.yml").write_text(
                "steps:\n  - run: npm install fixture-tool@1.2.3\n")
            subprocess.run(["git", "add", "package.json", "amd/src/view.js", ".github/workflows/test.yml"],
                           cwd=checkout, check=True)
            subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                            "-c", "commit.gpgsign=false", "commit", "-qm", "Synthetic inventory"],
                           cwd=checkout, check=True)
            revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=checkout, text=True).strip()
            identity = {"testedRevision": revision, "runId": "123", "runAttempt": "1"}
            records = classify(checkout, tracked(checkout))
            packages, extraction = collect_packages(checkout, records, MAX_BYTES)
            refs, ref_extraction = collect_references(checkout, records, MAX_BYTES)
            summary = classify_observations(records, packages, extraction, refs)
            inventory = {"schemaVersion": 4, "status": "Discovery complete", **identity,
                         "records": records, "packages": packages, "extraction": extraction,
                         "references": refs, "referenceExtraction": ref_extraction,
                         "classificationSummary": summary}
            blockers, coverage = validate(inventory, checkout, identity)
            self.assertEqual([], blockers)
            validation = {"schemaVersion": 1, **identity, "status": "Pass", "blockers": [],
                          "assurance": ASSURANCE, "coverage": coverage}
            root = Path(tmp) / "report"
            folder = root / "dependency-inventory"
            folder.mkdir(parents=True)
            (folder / "inventory.json").write_text(json.dumps(inventory))
            (folder / "validation.json").write_text(json.dumps(validation))
            status, summary, detail = render(root, checkout, identity)
            self.assertEqual("Partial", status)
            self.assertIn("Inventory consistency: Pass", summary)
            self.assertIn("Review required", detail)
            self.assertIn("Not comprehensively assessed", detail)
            self.assertIn("Dependency references outside package assessment", detail)
            self.assertIn("Moodle and other JavaScript module references", detail)
            self.assertIn("CI package declarations", detail)
            self.assertEqual(2, coverage["referenceObservations"])
            self.assertIn("Not assessed", detail)
            self.assertIn("href='dependency-inventory/inventory.json'", detail)
            for key, value in (("runAttempt", "2"), ("status", "Fail"), ("blockers", ["<script>secret</script>"]),
                               ("coverage", {}), ("schemaVersion", True)):
                bad = copy.deepcopy(validation)
                bad[key] = value
                (folder / "validation.json").write_text(json.dumps(bad))
                status, summary, detail = render(root, checkout, identity)
                self.assertEqual("Fail", status)
                self.assertIn("Inventory consistency: Fail", summary)
                self.assertNotIn("secret", detail)
                self.assertNotIn("href='dependency-inventory", detail)
            (folder / "validation.json").write_text(json.dumps(validation))
            (folder / "inventory.json").write_text("{")
            self.assertEqual("Fail", render(root, checkout, identity)[0])

    def test_direct_actions_sample_presentation(self):
        refs, _ = extract_references(
            ".github/workflows/test.yml",
            "- uses: shivammathur/setup-php@eb7c497e18156a6bbabfef1d3a82760b9eda3962\n"
            "- uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803\n")
        detail = actions_sample_detail(refs, REVIEWED)
        self.assertIn("Review required", detail)
        self.assertIn("GHSA-pqwm-q9pv-ph8r", detail)
        self.assertIn("Release identity reviewed; no advisory sample evaluated", detail)
        self.assertIn("No match in sample", detail)
        stale = actions_sample_detail(refs, REVIEWED + timedelta(days=31))
        self.assertIn("stale or future-dated", stale)
        self.assertNotIn("GHSA-pqwm-q9pv-ph8r", stale)
        self.assertIn("Not assessed", stale)
        self.assertIn("does not establish", actions_sample_detail([], REVIEWED))

    def test_duplicate_evidence_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / "dependency-inventory"
            (folder / "duplicate").mkdir(parents=True)
            (folder / "inventory.json").write_text("{}")
            (folder / "duplicate" / "inventory.json").write_text("{}")
            self.assertEqual("Fail", render(root, root, {})[0])


if __name__ == "__main__":
    unittest.main()
