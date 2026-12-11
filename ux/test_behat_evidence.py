import unittest
from behat_evidence import parse,valid
class BehatEvidenceTests(unittest.TestCase):
    def test_positive(self):
        self.assertTrue(valid({**parse("- Accessibility: Yes\n1 scenario (1 passed)\n5 steps (5 passed)\n"),"exitCode":0}))
    def test_disabled(self):
        self.assertFalse(valid({**parse("- Accessibility: No\n1 scenario (1 passed)\n5 steps (5 passed)\n"),"exitCode":0}))
    def test_skipped(self):
        self.assertFalse(valid({**parse("- Accessibility: Yes\n1 scenario (1 passed)\n5 steps (4 passed, 1 skipped)\n"),"exitCode":0}))
    def test_exit_failure(self):
        self.assertFalse(valid({**parse("- Accessibility: Yes\n1 scenario (1 passed)\n5 steps (5 passed)\n"),"exitCode":1}))
