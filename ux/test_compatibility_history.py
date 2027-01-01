"""Guard the boundary between historical pilot references and current results."""
import unittest
from html.parser import HTMLParser
from compatibility_history import CHECKS, RUNS, render


class TableReader(HTMLParser):
    def __init__(self):
        super().__init__()
        self.rows = []
        self.links = []
        self.cell = None
        self.row = None

    def handle_starttag(self, tag, attrs):
        if tag == "tr":
            self.row = []
        elif tag in ("th", "td"):
            self.cell = ""
        elif tag == "a":
            self.links.append(dict(attrs)["href"])

    def handle_data(self, data):
        if self.cell is not None:
            self.cell += data

    def handle_endtag(self, tag):
        if tag in ("th", "td"):
            self.row.append(self.cell)
            self.cell = None
        elif tag == "tr":
            self.rows.append(self.row)
            self.row = None


class CompatibilityHistoryTests(unittest.TestCase):
    def test_scenarios_and_scope(self):
        html = render()
        reader = TableReader()
        reader.feed(html)
        self.assertEqual(len(reader.rows), 7)
        self.assertEqual(len(set(row[0] for row in reader.rows[1:])), 6)
        self.assertEqual(reader.rows[0], [
            "Scenario", "Current run", "Reviewed historical evidence", "Limits"])
        for row, check in zip(reader.rows[1:], CHECKS):
            label, component, pins, key, result, limitation = check
            run, date, revision = RUNS[key]
            self.assertEqual(row[0], label)
            self.assertEqual(row[1], "Untested")
            self.assertIn("Selected test passed (historical)", row[2])
            for identity in (component, *pins, run, date, revision, "attempt 1"):
                self.assertIn(identity, row[2])
            self.assertEqual(row[3], limitation)
        self.assertIn("excluded from assessment counts and release decisions", html)
        self.assertIn("not results for the current consolidated run or for an individual plugin", html)
        self.assertIn("Logs and artifacts may expire", html)

    def test_fixed_bounded_links(self):
        reader = TableReader()
        reader.feed(render())
        self.assertEqual(reader.links, [
            "https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/" + RUNS[check[3]][0]
            for check in CHECKS
        ])
        self.assertEqual(len(set(reader.links)), 3)
        self.assertNotIn("class='pass'", render())


if __name__ == "__main__":
    unittest.main()
