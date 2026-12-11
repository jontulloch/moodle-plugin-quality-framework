import copy
import json
import unittest
from upstream_candidate import REGISTRY,blob_id,validate
class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.source=next(s for s in json.loads(REGISTRY.read_text())["sources"] if s["id"]=="semsec")
    def test_valid(self):
        self.assertEqual(validate(self.source)["ruleId"],"robusta-php-extract-superglobal")
    def test_restricted_source(self):
        self.source["mode"]="metadata-only"
        with self.assertRaises(ValueError):
            validate(self.source)
    def test_moving_reference(self):
        self.source["candidate"]["revision"]="main"
        with self.assertRaises(ValueError):
            validate(self.source)
    def test_unapproved_path(self):
        self.source["candidate"]["rulePath"]="other.yaml"
        with self.assertRaises(ValueError):
            validate(self.source)
    def test_git_blob(self):
        self.assertEqual(blob_id(b""),"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391")
