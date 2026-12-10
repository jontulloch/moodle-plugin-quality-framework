import unittest
from unittest.mock import patch
import pilot_shared as p

class SharedPilotTests(unittest.TestCase):
    def setUp(self):
        p.start_session()
        self.addCleanup(p.end_session)
    def test_inventory_isolation(self):
        with patch.object(p,"php",return_value={"scannedPhp":["a.php"]}) as call:
            first=p.inventory_call("fixtures/local_qualitytest")
            first["scannedPhp"].append("unexpected.php")
            self.assertEqual(p.inventory_call("fixtures/local_qualitytest")["scannedPhp"],["a.php"])
            self.assertEqual(call.call_count,1)
    def test_new_session_clears_cache(self):
        with patch.object(p,"php",return_value={}) as call:
            p.inventory_call("fixtures/local_qualitytest")
            p.start_session()
            p.inventory_call("fixtures/local_qualitytest")
            self.assertEqual(call.call_count,2)
    def test_other_paths_not_cached(self):
        with patch.object(p,"php",return_value={}) as call:
            p.inventory_call("security/fixtures/api")
            p.inventory_call("security/fixtures/api")
            self.assertEqual(call.call_count,2)
    def test_standalone_not_cached(self):
        p.end_session()
        with patch.object(p,"php",return_value={}) as call:
            p.inventory_call("fixtures/local_qualitytest")
            p.inventory_call("fixtures/local_qualitytest")
            self.assertEqual(call.call_count,2)
