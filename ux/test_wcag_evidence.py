import json
import tempfile
import unittest
from pathlib import Path
from collections import Counter
from wcag_evidence import INVENTORY,matrix,review_record

class EvidenceTests(unittest.TestCase):
    def test_inventory(self):
        self.assertEqual(len({c["id"] for c in INVENTORY}),55)
        self.assertEqual(Counter(c["level"] for c in INVENTORY),{"A":31,"AA":24})
        self.assertNotIn("4.1.1",{c["id"] for c in INVENTORY})
    def test_automation_is_not_conformance(self):
        rows=matrix({"criteria":{"1.1.1":{"passes":1}}},{},[])
        self.assertEqual(rows[0]["overall"],"Partial")
        self.assertEqual(rows[1]["overall"],"Untested")
    def test_failure_overrides_review(self):
        rows=matrix({"criteria":{"1.1.1":{"violations":1}}},{"1.1.1":{"status":"Pass"}},[])
        self.assertEqual(rows[0]["overall"],"Fail")
    def test_probe_not_positive_evidence(self):
        rows=matrix({"interactions":[{"probe":True,"criteria":["1.1.1"],"status":"Pass","id":"probe"}]},{},[])
        self.assertEqual(rows[0]["overall"],"Untested")
    def test_review_validation(self):
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp)/"review.json"
            data={"schemaVersion":1,"subjectCommit":"a"*40,"reviewer":"Synthetic reviewer","reviewerRole":"Tester","date":"2026-12-07","pluginVersion":"pilot","scope":"Fixture","environment":"Boost","criteria":{"1.1.1":{"status":"N/A","notes":"No applicable media","evidence":"Synthetic inventory"}}}
            p.write_text(json.dumps(data))
            self.assertEqual(review_record(p,"b"*40)[0],{})
            self.assertEqual(review_record(p,"a"*40)[0]["1.1.1"]["status"],"N/A")
            data["criteria"]["1.1.1"]["notes"]=""
            p.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                review_record(p,"a"*40)
    def test_open_issue_blocks(self):
        rows=matrix({},{"1.1.1":{"status":"Pass"}},[{"criterion":"1.1.1","status":"Open"}])
        self.assertEqual(rows[0]["overall"],"Fail")
    def test_page_findings_require_attribution(self):
        rows=matrix({"pageCriteria":{"1.1.1":{"violations":1}}},{"1.1.1":{"status":"Pass"}},[])
        self.assertEqual(rows[0]["overall"],"Partial")
    def test_page_pass_not_plugin_evidence(self):
        rows=matrix({"pageCriteria":{"1.1.1":{"passes":1}}},{},[])
        self.assertEqual(rows[0]["overall"],"Untested")
if __name__=="__main__":
    unittest.main()
