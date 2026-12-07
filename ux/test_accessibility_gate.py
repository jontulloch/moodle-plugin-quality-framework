import copy
import json
import unittest
from accessibility_gate import evaluate,POLICY

class GateTests(unittest.TestCase):
    def setUp(self):
        self.policy=json.loads(POLICY.read_text())
        self.access={"scans":[{"state":s,"scope":scope,"kind":kind,"violations":0,"incomplete":0,"passes":1,"inapplicable":0} for s in self.policy["requiredStates"] for scope,kind in (("plugin","wcag"),("page","wcag"),("page","advisory"))],
          "interactions":[{"id":i,"status":"Pass","probe":i.startswith("probe-")} for i in self.policy["requiredInteractionIds"]],
          "visualAccessibility":[{"id":i,"status":"Pass","probe":i.startswith("probe-")} for i in self.policy["requiredVisualIds"]],
          "probes":[{"name":n,"detected":True} for n in self.policy["requiredAxeProbes"]]}
        self.baselines={n:{"candidate":True,"status":"Untested"} for n in ("initial","dialogue")}
        self.baselines["probeDetected"]=True
        self.behat=[{"php":p,"database":d,"axeEnabled":True,"scenarios":1,"steps":5,"exitCode":0} for p in ("8.3","8.4") for d in ("mariadb","pgsql")]
    def result(self,behat="success",manual=None):
        return evaluate(self.access,self.policy,self.baselines,behat,manual,behat_records=self.behat)
    def test_pilot_requires_review(self):
        self.assertEqual(self.result()["status"],"Pass")
        self.assertEqual(self.result()["releaseReadiness"],"Review required")
    def test_missing_and_duplicate_scan(self):
        scan=self.access["scans"].pop()
        self.assertEqual(self.result()["status"],"Fail")
        self.access["scans"] += [scan,copy.deepcopy(scan)]
        self.assertEqual(self.result()["status"],"Fail")
    def test_failed_plugin_scan(self):
        self.access["scans"][0]["violations"]=1
        self.assertEqual(self.result()["status"],"Fail")
    def test_page_triage_and_strict_mode(self):
        self.access["scans"][1]["violations"]=1
        self.assertEqual(self.result()["status"],"Pass")
        self.policy["blockFullPageFindings"]=True
        self.assertEqual(self.result()["status"],"Fail")
    def test_missing_interaction(self):
        self.access["interactions"].pop()
        self.assertEqual(self.result()["status"],"Fail")
    def test_failed_probe(self):
        self.access["probes"][0]["detected"]=False
        self.assertEqual(self.result()["status"],"Fail")
    def test_missing_and_changed_baseline(self):
        self.policy["requireApprovedBaselines"]=True
        self.assertEqual(self.result()["status"],"Fail")
        self.policy["requireApprovedBaselines"]=False
        self.baselines["initial"]["status"]="Fail"
        self.assertEqual(self.result()["status"],"Fail")
    def test_behat_missing(self):
        self.assertEqual(self.result("skipped")["status"],"Fail")
    def test_manual_strict_and_open_issue(self):
        self.policy["requireManualCompletion"]=True
        self.assertEqual(self.result(manual=[])["status"],"Fail")
        self.policy["requireManualCompletion"]=False
        self.assertEqual(self.result(manual=[{"id":"1.1.1","overall":"Fail","openIssue":True}])["status"],"Fail")
    def test_empty_scan(self):
        self.access["scans"][0]["passes"]=0
        self.assertEqual(self.result()["status"],"Fail")
    def test_invalid_scan_count(self):
        self.access["scans"][0]["passes"]=-1
        self.assertEqual(self.result()["status"],"Fail")
    def test_unexpected_result(self):
        self.access["interactions"].append({"id":"unexpected","status":"Fail","probe":False})
        self.assertEqual(self.result()["status"],"Fail")
    def test_semantic_probe_missing(self):
        self.baselines.pop("probeDetected")
        self.assertEqual(self.result()["status"],"Fail")
    def test_installed_failure(self):
        self.assertEqual(evaluate(self.access,self.policy,self.baselines,"success",installed="failure",behat_records=self.behat)["status"],"Fail")
    def test_invalid_manual_record(self):
        self.assertEqual(evaluate(self.access,self.policy,self.baselines,"success",review_error=True,behat_records=self.behat)["status"],"Fail")
    def test_invalid_baseline_status(self):
        self.baselines["initial"]["status"]="Unknown"
        self.assertEqual(self.result()["status"],"Fail")
    def test_disabled_native_axe(self):
        self.behat[0]["axeEnabled"]=False
        self.assertEqual(self.result()["status"],"Fail")
    def test_missing_native_matrix(self):
        self.behat.pop()
        self.assertEqual(self.result()["status"],"Fail")
if __name__=="__main__":
    unittest.main()
