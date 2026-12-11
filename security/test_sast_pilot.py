import unittest
from sast_pilot import EXPECTED,PROBE_EXPECTED,inspect,evaluate
class SastTests(unittest.TestCase):
    def test_missing_scan(self):
        with self.assertRaises(ValueError):
            inspect({"errors":[],"paths":{"scanned":[]},"results":[]},["x.php"])
    def test_scanner_error(self):
        with self.assertRaises(ValueError):
            inspect({"errors":[{}]},[])
    def test_probe_coverage(self):
        clean={"findings":[]}
        probes={"findings":[{"rule":r,"path":p} for (p,r),n in PROBE_EXPECTED.items() for _ in range(n)]}
        self.assertEqual(evaluate(clean,probes,clean),"Pass")
        self.assertEqual(evaluate(clean,{"findings":[]},clean),"Fail")
        self.assertEqual(evaluate(probes,probes,clean),"Fail")
        self.assertEqual(evaluate(clean,probes,{"findings":[{"severity":"ERROR"}]}),"Fail")
        self.assertEqual(evaluate(clean,probes,{"findings":[{"severity":"WARNING"}]}),"Partial")
    def test_wrong_probe_location(self):
        clean={"findings":[]}
        probes={"findings":[{"rule":r,"path":p} for (p,r),n in PROBE_EXPECTED.items() for _ in range(n)]}
        probes["findings"][0]["path"]="security/fixtures/defective/wrong.php"
        self.assertEqual(evaluate(clean,probes,clean),"Fail")
    def test_missing_results(self):
        with self.assertRaises(ValueError):
            inspect({"errors":[],"paths":{"scanned":["x.php"]}},["x.php"])
    def test_bad_line(self):
        with self.assertRaises(ValueError):
            inspect({"errors":[],"paths":{"scanned":["x.php"]},"results":[{"check_id":"php-dynamic-eval","path":"x.php","start":{"line":0}}]},["x.php"])
    def test_duplicate_paths(self):
        with self.assertRaises(ValueError):
            inspect({"errors":[],"paths":{"scanned":["x.php","x.php"]},"results":[]},["x.php"])
