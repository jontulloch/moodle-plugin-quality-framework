"""Conservative reporting of synthetic dynamic evidence."""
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

    def test_html_is_escaped(self):
        output = table(("Header",), [("<script>alert(1)</script>",)])
        self.assertNotIn("<script>", output)
        self.assertIn("&lt;script&gt;", output)


if __name__ == "__main__":
    unittest.main()
