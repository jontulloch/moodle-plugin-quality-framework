"""Check conservative interpretation of controlled probe checkpoints."""
import unittest

from dynamic_phpunit_probes import PROBES, extract


class DynamicPHPUnitProbesTest(unittest.TestCase):
    def test_complete(self):
        raw = "".join(f"detected:{p}\nrestored:{p}\n" for p in PROBES).encode()
        self.assertEqual(["Pass"] * len(PROBES), [r["status"] for r in extract(raw)])

    def test_interrupted(self):
        results = extract(b"detected:capability\n")
        self.assertEqual("Partial", results[0]["status"])
        self.assertTrue(results[0]["detected"])
        self.assertFalse(results[0]["restoredControlPassed"])
        self.assertEqual("Untested", results[1]["status"])

    def test_missing(self):
        for raw in (None, b"", b"x" * 4097):
            self.assertTrue(all(r["status"] == "Untested" for r in extract(raw)))

    def test_invalid(self):
        for raw in (b"restored:capability\n", b"restored:capability\ndetected:capability\n",
                    b"detected:capability\ndetected:capability\n", b"private detail\n", b"\xff"):
            records = extract(raw)
            self.assertTrue(all(r["status"] == "Untested" for r in records))
            self.assertNotIn("private detail", str(records))


if __name__ == "__main__":
    unittest.main()
