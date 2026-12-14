"""Regression tests for conservative normal-suite extraction."""
import unittest
from dynamic_phpunit import extract

CATALOG = {"assessments": [{"runner": "phpunit", "selector": "fixture::test_one",
                            "id": "one", "limitations": ["Synthetic"]}]}


def result(body, code=0):
    return extract(CATALOG, body, code)[0]


class DynamicPHPUnitTest(unittest.TestCase):
    def test_pass(self):
        self.assertEqual("Pass", result(b'<testsuites><testcase class="fixture" name="test_one" assertions="2"/></testsuites>')["status"])

    def test_fail(self):
        raw = b'<testsuite><testcase class="fixture" name="test_one" assertions="1"><failure>private detail</failure></testcase></testsuite>'
        record = result(raw, 1)
        self.assertEqual("Fail", record["status"])
        self.assertNotIn("private detail", str(record))

    def test_nonzero(self):
        self.assertEqual("Partial", result(b'<testsuite><testcase class="fixture" name="test_one" assertions="1"/></testsuite>', 1)["status"])

    def test_missing(self):
        for raw in (None, b'<broken>', b'<testsuite/>', b'<!DOCTYPE x><testsuite/>'):
            self.assertEqual("Untested", result(raw)["status"])

    def test_partial(self):
        for child in (b'<skipped/>', b'<warning/>', b'<risky/>'):
            raw = b'<testsuite><testcase class="fixture" name="test_one" assertions="1">' + child + b'</testcase></testsuite>'
            self.assertEqual("Partial", result(raw)["status"])
        case = b'<testcase classname="fixture" name="test_one" assertions="1"/>'
        self.assertEqual("Partial", result(b'<testsuite>' + case * 2 + b'</testsuite>')["status"])
        self.assertEqual("Partial", result(b'<testsuite><testcase class="fixture" name="test_one" assertions="0"/></testsuite>')["status"])


if __name__ == "__main__":
    unittest.main()
