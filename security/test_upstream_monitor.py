import copy
import json
import unittest
from upstream_monitor import ROOT,observe,classify,monitor,report
class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.registry=json.loads((ROOT/"security/upstream-sources.json").read_text())
        self.source=next(s for s in self.registry["sources"] if s["id"]=="semsec")
        self.now={"revision":self.source["observedRevision"],**self.source["monitorBaseline"],"candidateRuleBlob":self.source["candidate"]["ruleBlob"]}
    def test_unchanged(self):
        self.assertEqual(classify(self.source,self.now),[])
    def test_changed(self):
        self.now["revision"]="a"*40
        self.now["license"]={"path":"LICENSE","sha":"b"*40}
        self.now["candidateRuleBlob"]=None
        self.assertEqual(len(classify(self.source,self.now)),3)
    def test_reject_repository(self):
        self.source["repository"]="unknown/repo"
        with self.assertRaises(ValueError):
            observe(self.source,lambda p:self.fail("Unexpected fetch"))
    def test_api_failure(self):
        def failed(p):
            raise OSError("not available")
        result=monitor(self.registry,failed)
        self.assertEqual(sum(r["status"]=="Check failed" for r in result["sources"]),4)
        self.assertEqual(sum(r["status"]=="Reference only" for r in result["sources"]),1)
    def test_duplicate_source(self):
        self.registry["sources"].append(copy.deepcopy(self.source))
        with self.assertRaises(ValueError):
            monitor(self.registry)
    def test_html_escape(self):
        result={"checkedAt":"now","limitations":"<script>","sources":[]}
        self.assertNotIn("<script>",report(result))
    def test_observe_metadata(self):
        s=self.source
        base=s["monitorBaseline"]
        rev=s["observedRevision"]
        data=[{"default_branch":"main","archived":False,"license":{"spdx_id":"MIT"}},{"sha":rev},{"tree":{"sha":"a"*40}},{"truncated":False,"tree":[{"path":"LICENSE","type":"blob","mode":"100644","sha":base["license"]["sha"]},{"path":"php-web-taint.yaml","type":"blob","mode":"100644","sha":s["candidate"]["ruleBlob"]}]}]
        self.assertEqual(classify(s,observe(s,lambda p:data.pop(0))),[])
        self.assertEqual(data,[])
