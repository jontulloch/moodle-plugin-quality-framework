import unittest
from sast_pilot import EXPECTED,inspect,evaluate
class SastTests(unittest.TestCase):
    def test_missing_scan(self):
        with self.assertRaises(ValueError):
            inspect({"errors":[],"paths":{"scanned":[]},"results":[]},["x.php"])
    def test_scanner_error(self):
        with self.assertRaises(ValueError):
            inspect({"errors":[{}]},[])
    def test_probe_coverage(self):
        clean={"findings":[]}
        probes={"findings":[{"rule":r} for r in EXPECTED]}
        self.assertEqual(evaluate(clean,probes,clean),"Pass")
        self.assertEqual(evaluate(clean,{"findings":[]},clean),"Fail")
        self.assertEqual(evaluate(probes,probes,clean),"Fail")
        self.assertEqual(evaluate(clean,probes,{"findings":[{"severity":"ERROR"}]}),"Fail")
        self.assertEqual(evaluate(clean,probes,{"findings":[{"severity":"WARNING"}]}),"Partial")
