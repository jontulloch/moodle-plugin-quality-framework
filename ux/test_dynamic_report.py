"""Conservative reporting of synthetic dynamic evidence."""
import json
import tempfile
import unittest
from pathlib import Path

from dynamic_report import render, table


class DynamicReportTest(unittest.TestCase):
    def test_missing_evidence_is_not_a_pass(self):
        catalog = {"assessments": [
            {"id": "a", "runner": "phpunit", "objective": "Check permissions", "limitations": ["Synthetic only"]},
            {"id": "b", "runner": "playwright", "objective": "Check browser", "limitations": ["Synthetic only"]},
        ]}
        with tempfile.TemporaryDirectory() as tmp:
            status, summary, detail = render(Path(tmp), catalog, "a" * 40, "123", 1)
        self.assertEqual("Partial", status)
        self.assertIn("0 of 14", summary)
        self.assertIn("Not verified", detail)
        self.assertIn("Controlled fault", detail)
        self.assertIn("Synthetic only", detail)

    def test_review_guidance_and_coverage(self):
        catalog = {"assessments": [
            {"id": "a", "runner": "phpunit", "objective": "Check permissions", "domain": "roles", "limitations": ["Synthetic only"]},
            {"id": "b", "runner": "playwright", "objective": "Check browser", "domain": "authentication", "limitations": ["Synthetic only"]},
        ]}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "dynamic-evidence-validation.json").write_text(json.dumps({
                "testedRevision": "a" * 40, "runId": "123", "runAttempt": 1, "mode": "advisory",
                "artifacts": [{"artifact": "dynamic-browser-normal", "status": "Review required",
                               "issues": ["Revision, run or attempt mismatch", "<script>secret</script>"]}]
            }))
            status, summary, detail = render(root, catalog, "a" * 40, "123", 1)
        self.assertEqual("Partial", status)
        self.assertIn("Coverage by security area", detail)
        self.assertIn("Roles and permissions", detail)
        self.assertIn("Actionable evidence findings", detail)
        self.assertIn("run the entire workflow again", detail)
        self.assertNotIn("secret", detail)

    def test_mandatory_review_is_reported_as_failure(self):
        catalog = {"assessments": [
            {"id": "a", "runner": "phpunit", "objective": "Check permissions", "limitations": ["Synthetic only"]},
            {"id": "b", "runner": "playwright", "objective": "Check browser", "limitations": ["Synthetic only"]},
        ]}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "dynamic-evidence-validation.json").write_text(json.dumps({
                "testedRevision": "a" * 40, "runId": "123", "runAttempt": 1,
                "mode": "mandatory", "status": "Review required", "artifacts": []
            }))
            status, summary, detail = render(root, catalog, "a" * 40, "123", 1)
        self.assertEqual("Fail", status)
        self.assertIn("Mandatory dynamic evidence gate", summary)
        self.assertIn("Not verified", detail)

    def test_html_is_escaped(self):
        output = table(("Header",), [("<script>alert(1)</script>",)])
        self.assertNotIn("<script>", output)
        self.assertIn("&lt;script&gt;", output)


if __name__ == "__main__":
    unittest.main()
