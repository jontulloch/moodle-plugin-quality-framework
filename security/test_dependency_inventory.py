"""Synthetic, offline dependency discovery regression tests."""
import tempfile
import unittest
from pathlib import Path
from dependency_inventory import classify
from dependency_packages import extract, collect_packages
from dependency_references import extract_references, collect_references
from dependency_classification import classify_observations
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


    def test_moodle_reference_candidates(self):
        text = "$plugin->requires = 2026042000;\n$plugin->dependencies = ['mod_assign' => 2026042000, 'local_example' => ANY_VERSION];"
        rows, issues = extract_references("plugin/version.php", text)
        self.assertEqual(["moodle", "mod_assign", "local_example"], [r["name"] for r in rows])
        self.assertIsNone(rows[2]["declaredVersion"])
        self.assertTrue(all(r["resolvedVersion"] is None for r in rows))
        self.assertTrue(issues)
        rows, issues = extract_references("version.php", "$plugin->dependencies = get_dependencies();")
        self.assertEqual([], rows)
        self.assertIn("Unsupported or ambiguous Moodle dependency declaration", issues)

    def test_bundled_metadata_and_xml_rejection(self):
        rows, issues = extract_references("thirdpartylibs.xml",
            "<libraries><library><name>Example library</name><version>1.2.3</version></library></libraries>")
        self.assertEqual("Example library", rows[0]["name"])
        self.assertEqual("1.2.3", rows[0]["declaredVersion"])
        self.assertTrue(issues)
        rows, issues = extract_references("thirdpartylibs.xml", "<!DOCTYPE libraries [<!ENTITY x SYSTEM 'file:///private'>]><libraries/>")
        self.assertEqual([], rows)
        self.assertTrue(issues)

    def test_workflow_reference_candidates(self):
        text = ("steps:\n  - uses: actions/checkout@" + "a" * 40 +
                "\n  - uses: ./ .github/workflows/test.yml\n  - uses: ./.github/workflows/test.yml"
                "\n  image: mariadb:10.11\n  image: " + "$" + "{{ matrix.image }}\n")
        rows, issues = extract_references(".github/workflows/test.yml", text)
        self.assertEqual(["github-action", "local-workflow", "container-image"], [r["kind"] for r in rows])
        self.assertEqual("commit-shaped reference", rows[0]["pin"])
        self.assertEqual("mutable or unknown", rows[2]["pin"])
        self.assertEqual(".github/workflows/test.yml", rows[1]["name"])
        self.assertEqual("local checkout", rows[1]["pin"])
        self.assertIsNone(rows[1]["resolvedVersion"])
        self.assertIn("Unsupported or dynamic container reference", issues)

    def test_local_workflow_reference_scope(self):
        text = ("uses: ./.github/workflows/valid.yaml\n"
                "uses: ./.github/workflows/../outside.yml\n"
                "uses: ./.github/workflows/subdir/other.yml\n"
                "uses: ./outside.yml\n"
                "uses: ./.github/workflows/.hidden.yml\n")
        rows, issues = extract_references(".github/workflows/test.yml", text)
        self.assertEqual([".github/workflows/valid.yaml"], [r["name"] for r in rows])
        self.assertIn("Unsupported action reference", issues)

    def test_reference_coverage_keeps_unsupported_indicators(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "yarn.lock").write_text("ignored")
            rows, coverage = collect_references(root, classify(root, ["yarn.lock"]), 1000)
            self.assertEqual([], rows)
            self.assertEqual("Review required", coverage[0]["status"])


    def test_relationship_candidates_and_scope(self):
        manifest = "ux/package.json"
        lock = "ux/package-lock.json"
        declarations, _ = extract(manifest, "npm", '{"devDependencies":{"example":"^1.0"}}')
        locked, _ = extract(lock, "npm", json.dumps({"lockfileVersion": 3, "packages": {
            "": {}, "node_modules/example": {"version": "1.2", "dev": True},
            "node_modules/child": {"version": "2.0"},
            "node_modules/child/node_modules/example": {"version": "1.1"}}}))
        rows = declarations + locked
        records = [{"kind": "manifest", "path": manifest, "lockCandidates": [lock]}]
        coverage = [{"source": s, "status": "Extracted"} for s in (manifest, lock)]
        summary = classify_observations(records, rows, coverage, [])
        self.assertEqual(["direct-declared", "direct-candidate", "indirect-candidate", "unknown"],
                         [r["classification"]["relationship"] for r in rows])
        self.assertEqual("development", rows[0]["classification"]["scope"])
        self.assertEqual("runtime-or-shared", rows[2]["classification"]["scope"])
        self.assertTrue(all(r["classification"]["deployment"] == "unverified" for r in rows))
        self.assertEqual(4, summary["observationCount"])

    def test_uncertain_pair_is_not_indirect(self):
        manifest = "composer.json"
        lock = "composer.lock"
        rows, _ = extract(lock, "composer", '{"packages":[{"name":"vendor/lib","version":"1.2.3"}],"packages-dev":[]}')
        records = [{"kind": "manifest", "path": manifest, "lockCandidates": [lock]}]
        coverage = [{"source": manifest, "status": "Review required"}, {"source": lock, "status": "Extracted"}]
        classify_observations(records, rows, coverage, [])
        self.assertEqual("unknown", rows[0]["classification"]["relationship"])

    def test_python_and_reference_classification(self):
        rows, _ = extract("requirements.txt", "python", "semgrep==1.188.0\n")
        refs, _ = extract_references("version.php", "$plugin->requires = 2026042000;")
        summary = classify_observations([], rows, [], refs)
        self.assertEqual("unknown", rows[0]["classification"]["relationship"])
        self.assertEqual("platform-requirement", refs[0]["classification"]["scope"])
        self.assertEqual("reference-candidate", refs[0]["classification"]["relationship"])
        self.assertEqual(2, sum(summary["scopeCounts"].values()))

    def test_composer_platform_and_pair(self):
        manifest = "composer.json"
        lock = "composer.lock"
        declared, _ = extract(manifest, "composer", '{"require":{"php":">=8.3","vendor/lib":"^1.0"}}')
        locked, _ = extract(lock, "composer", '{"packages":[{"name":"vendor/lib","version":"1.2"},{"name":"vendor/child","version":"2.0"}],"packages-dev":[]}')
        records = [{"kind":"manifest", "path":manifest, "lockCandidates":[lock]}]
        coverage = [{"source":s,"status":"Extracted"} for s in (manifest,lock)]
        rows = declared + locked
        classify_observations(records, rows, coverage, [])
        self.assertEqual(["not-applicable", "direct-declared", "direct-candidate", "indirect-candidate"],
                         [r["classification"]["relationship"] for r in rows])


if __name__ == "__main__":
    unittest.main()
