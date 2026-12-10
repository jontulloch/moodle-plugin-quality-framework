import unittest
from benchmark_pilots import compare,evaluate,DOMAINS

class BenchmarkTests(unittest.TestCase):
    def setUp(self):
        self.records={f:{"status":"Pass","normal":[]} for f in DOMAINS.values()}
        self.budget={"maxMedianConsolidatedWallMs":15000,"maxConsolidatedToStandaloneRatio":1.25}
    def test_equal(self):
        compare(self.records,self.records)
    def test_missing(self):
        with self.assertRaises(ValueError):compare(self.records,{})
    def test_different(self):
        other={**self.records,"api":{"status":"Pass","normal":[1]}}
        with self.assertRaises(ValueError):compare(self.records,other)
    def test_failure(self):
        other={**self.records,"api":{"status":"Fail"}}
        with self.assertRaises(ValueError):compare(other,other)
    def test_budget(self):
        p={"standalone":{"wallMs":100,"childCpuMs":80},"consolidated":{"wallMs":150,"childCpuMs":90}}
        summary,warnings=evaluate([p,p,p],self.budget)
        self.assertEqual(summary["consolidated"]["wallMs"],150)
        self.assertEqual(len(warnings),1)
    def test_missing_pairs(self):
        with self.assertRaises(ValueError):evaluate([],self.budget)
