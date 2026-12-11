import json
import tempfile
import unittest
from pathlib import Path
from moodle_evidence_gate import validate,DOMAINS

class EvidenceGateTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        (self.root/"security").mkdir()
        self.folder=self.root/"evidence"
        self.folder.mkdir()
        # Small independent expected records for all eight formats.
        for f,d in DOMAINS.items():
            row={"path":"x.php","assessment":"Review required"}
            extra={}
            if f=="entrypoints":
                row["kinds"]=["web-bootstrap-candidate"]; sig=row["kinds"]
            elif f=="authentication":
                row["classification"]="early-direct-signal";sig=row["classification"]
            elif f=="capabilities":
                row.update(classification="missing-direct-signal",unresolvedLocal=[],roleApiSignals=[])
                sig={"classification":row["classification"],"unresolvedLocal":[],"roleSignals":0};extra["declarations"]=[]
            elif f in ("contexts","csrf"):
                row["reviewFlags"]=[];sig={"reviewFlags":[]}
                if f=="csrf":extra["otherControls"]=[]
            else:
                row["signalIds"]=[];sig=[];extra["excludedControls"]=[]
            expected={"controls":{"x.php":sig},"normal":{"x.php":sig},**extra}
            (self.root/"security"/(d+"-expectations.json")).write_text(json.dumps(expected))
            data=[row] if f=="authentication" else {"entries":[row],"declarations":[],"otherEntryCandidates":[],"excludedPhp":[]}
            self.write(f,{"schemaVersion":1,"status":"Pass","component":"local_qualitytest","testedRevision":"rev","runId":"run","limitation":"Static only","controls":data,"normal":data})
    def write(self,f,obj):
        (self.folder/(f+".json")).write_text(json.dumps(obj))
    def mutate(self,f,fn):
        obj=json.loads((self.folder/(f+".json")).read_text());fn(obj);self.write(f,obj)
    def check(self,job="success"):
        return validate(self.folder,"rev","run",job,self.root)
    def test_complete(self):
        self.assertEqual(self.check()["status"],"Pass")
        self.assertEqual(self.check()["assurance"],"Review required")
    def test_missing(self):
        (self.folder/"api.json").unlink();self.assertEqual(self.check()["status"],"Fail")
    def test_stale_revision(self):
        self.mutate("api",lambda x:x.update(testedRevision="old"));self.assertEqual(self.check()["status"],"Fail")
    def test_stale_run(self):
        self.mutate("csrf",lambda x:x.update(runId="old"));self.assertEqual(self.check()["status"],"Fail")
    def test_wrong_result(self):
        self.mutate("authentication",lambda x:x["controls"][0].update(classification="missing-direct-signal"));self.assertEqual(self.check()["status"],"Fail")
    def test_duplicate(self):
        self.mutate("assessment",lambda x:x["normal"]["entries"].append(x["normal"]["entries"][0]));self.assertEqual(self.check()["status"],"Fail")
    def test_job_failure(self):
        self.assertEqual(self.check("failure")["status"],"Fail")
    def test_empty(self):
        self.mutate("contexts",lambda x:x["normal"].update(entries=[]));self.assertEqual(self.check()["status"],"Fail")
    def test_invalid_assurance(self):
        self.mutate("assessment",lambda x:x["normal"]["entries"][0].update(assessment="Pass"));self.assertEqual(self.check()["status"],"Fail")
