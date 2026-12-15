"""Synthetic, offline dependency discovery regression tests."""
import tempfile
import unittest
from pathlib import Path
from dependency_inventory import classify


class InventoryTest(unittest.TestCase):
    def test_nested_manifest_and_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            names = ["ux/package.json", "ux/package-lock.json", "plugin/composer.json",
                     "security/requirements.txt", "plugin/thirdpartylibs.xml",
                     "plugin/version.php", ".github/workflows/test.yml", "unrelated.txt"]
            for name in names:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("{}")
            rows = {r["path"]: r for r in classify(root, names)}
            self.assertEqual("Lock present", rows["ux/package.json"]["status"])
            self.assertEqual(["ux/package-lock.json"], rows["ux/package.json"]["lockCandidates"])
            self.assertEqual("Review required", rows["plugin/composer.json"]["status"])
            self.assertEqual("Review required", rows["security/requirements.txt"]["status"])
            self.assertEqual("bundled dependency indicator", rows["plugin/thirdpartylibs.xml"]["kind"])
            self.assertNotIn("unrelated.txt", rows)

    def test_unsafe_and_ambiguous_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text("{}")
            (root / "package-lock.json").write_text("{}")
            (root / "npm-shrinkwrap.json").write_text("{}")
            (root / "composer.json").symlink_to(root / "package.json")
            rows = {r["path"]: r for r in classify(root, ["package.json", "package-lock.json",
                    "npm-shrinkwrap.json", "composer.json", "requirements-dev.txt"])}
            self.assertEqual("Review required", rows["package.json"]["status"])
            self.assertEqual("Not a safe regular checkout file", rows["composer.json"]["note"])
            self.assertEqual("Review required", rows["requirements-dev.txt"]["status"])


if __name__ == "__main__":
    unittest.main()
