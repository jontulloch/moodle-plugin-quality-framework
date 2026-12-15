"""Exercise Moodle version source extraction without a PHP bootstrap."""
import tempfile
import unittest
from pathlib import Path

from dynamic_runtime import moodle_version


class MoodleVersionTest(unittest.TestCase):
    def test_public_version_with_maturity_constant(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "public").mkdir()
            (root / "public/version.php").write_text(
                "<?php\ndefined('MOODLE_INTERNAL') || die();\n"
                "$version = 2026042000.01; // build\n"
                "$release = '5.2+ (Build: 20261215)';\n"
                "$maturity = MATURITY_STABLE;\n", encoding="utf-8")
            self.assertEqual({"release": "5.2+ (Build: 20261215)", "build": "2026042000.01"},
                             moodle_version(root))

    def test_legacy_path_and_integer_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "version.php").write_text(
                '$version = 2026042000;\n$release = "5.2";\n', encoding="utf-8")
            self.assertEqual({"release": "5.2", "build": "2026042000"}, moodle_version(root))

    def test_reject_missing_or_ambiguous_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for source in ("$release = '5.2';", "$version = 2026042000;",
                           "$version = 2026042000;\n$release = '5.2';\n$release = '5.3';",
                           "$version = 2026042000 + 1;\n$release = '5.2';"):
                (root / "version.php").write_text(source, encoding="utf-8")
                with self.assertRaises(ValueError):
                    moodle_version(root)


if __name__ == "__main__":
    unittest.main()
