import unittest
from datetime import datetime,timedelta,timezone
from calibration import analyse,number

class CalibrationTests(unittest.TestCase):
    def samples(self,n=30,days=30,values=None):
        start=datetime(2026,1,1,tzinfo=timezone.utc)
        return [{"runId":str(i),"workloadDigest":"a","environment":{"php":"8.3"},"createdAt":(start+timedelta(days=days*i/max(1,n-1))).isoformat(),"metrics":{"wallMs":values[i] if values else 4000,"relativeWall":.9}} for i in range(n)]
    def test_ready(self):
        row=analyse(self.samples())[0]
        self.assertTrue(row["eligibleForReview"])
        self.assertEqual(row["metrics"]["wallMs"]["candidate"],5000)
        self.assertEqual(row["metrics"]["wallMs"]["decision"],"Propose tightening for human review")
    def test_insufficient_count(self):
        self.assertFalse(analyse(self.samples(29))[0]["eligibleForReview"])
    def test_insufficient_span(self):
        self.assertFalse(analyse(self.samples(days=13))[0]["eligibleForReview"])
    def test_separate_environment(self):
        rows=self.samples();rows[-1]["environment"]={"php":"8.4"}
        self.assertEqual(len(analyse(rows)),2)
        self.assertFalse(any(x["eligibleForReview"] for x in analyse(rows)))
    def test_deterioration(self):
        row=analyse(self.samples(values=[4000]*20+[6000]*10))[0]
        self.assertEqual(row["metrics"]["wallMs"]["decision"],"Investigate deterioration")
    def test_no_relaxation(self):
        row=analyse(self.samples(values=[16000]*30))[0]
        self.assertIn("Retain current",row["metrics"]["wallMs"]["decision"])
    def test_duplicate(self):
        rows=self.samples()
        with self.assertRaises(ValueError):analyse(rows+[rows[0]])
    def test_invalid(self):
        for v in (True,0,-1,float("nan")):
            with self.assertRaises(ValueError):number(v)
