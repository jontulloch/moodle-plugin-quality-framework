"""Synthetic, offline dependency discovery regression tests."""
import tempfile
import unittest
from pathlib import Path
from dependency_inventory import classify
from dependency_packages import extract, collect_packages
import json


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


    def test_manifest_and_lock_distinction(self):
        declared, issues = extract("ux/package.json", "npm", json.dumps({
            "dependencies": {"example": "^1.0.0"}, "devDependencies": {"@scope/tool": "2.0.0"}}))
        self.assertEqual([], issues)
        self.assertEqual("^1.0.0", declared[0]["declaredVersion"])
        self.assertIsNone(declared[0]["resolvedVersion"])
        self.assertEqual("development", declared[1]["purpose"])
        locked, issues = extract("ux/package-lock.json", "npm", json.dumps({
            "lockfileVersion": 3, "packages": {"": {}, "node_modules/example": {"version": "1.2.0"},
            "node_modules/example/node_modules/child": {"version": "2.1.0", "dev": True}}}))
        self.assertEqual([], issues)
        self.assertEqual(["1.2.0", "2.1.0"], [r["resolvedVersion"] for r in locked])
        self.assertTrue(all(r["declaredVersion"] is None for r in locked))

    def test_composer_and_python(self):
        rows, issues = extract("composer.json", "composer", '{"require":{"php":">=8.3","vendor/lib":"^1.2"}}')
        self.assertEqual([], issues)
        self.assertEqual("platform or virtual", rows[0]["purpose"])
        rows, issues = extract("composer.lock", "composer",
                               '{"packages":[{"name":"vendor/lib","version":"1.2.3"}],"packages-dev":[]}')
        self.assertEqual([], issues)
        self.assertEqual("1.2.3", rows[0]["resolvedVersion"])
        rows, issues = extract("requirements.txt", "python", "semgrep==1.188.0\n-r other.txt\n")
        self.assertEqual("==1.188.0", rows[0]["declaredVersion"])
        self.assertIsNone(rows[0]["resolvedVersion"])
        self.assertTrue(issues)

    def test_reject_unsupported_and_sensitive_expressions(self):
        rows, issues = extract("package.json", "npm", '{"dependencies":{"example":"https://user:secret@example.invalid/x"}}')
        self.assertEqual([], rows)
        self.assertTrue(issues)
        self.assertNotIn("secret", str(issues))
        with self.assertRaises(ValueError):
            extract("package.json", "npm", '{"dependencies":{},"dependencies":{}}')
        rows, issues = extract("package-lock.json", "npm", '{"lockfileVersion":1,"dependencies":{}}')
        self.assertEqual([], rows)
        self.assertTrue(issues)

    def test_unsafe_source_not_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "outside").write_text('{"dependencies":{"secret":"1.0"}}')
            (root / "package.json").symlink_to(root / "outside")
            packages, coverage = collect_packages(root, classify(root, ["package.json"]), 1000)
            self.assertEqual([], packages)
            self.assertEqual("Review required", coverage[0]["status"])


if __name__ == "__main__":
    unittest.main()
