"""Regression coverage for literal Moodle and CI reference discovery."""
import tempfile
import unittest
from pathlib import Path
from dependency_classification import classify_observations
from dependency_inventory import classify
from dependency_reference_candidates import command_reference, workflow_commands
from dependency_references import collect_references, extract_references


class ReferenceCandidatesTest(unittest.TestCase):
    def test_moodle_compatibility_is_not_resolved_runtime(self):
        rows, issues = extract_references("version.php", """$plugin->requires = 2026042000;
$plugin->supported = [502, 503];
$plugin->dependencies = ['mod_example' => ANY_VERSION];""")
        self.assertEqual([row["kind"] for row in rows],
                         ["moodle-core", "moodle-compatibility", "moodle-plugin"])
        self.assertEqual(rows[1]["declaredVersion"], "502-503")
        self.assertTrue(all(row["resolvedVersion"] is None for row in rows))
        self.assertTrue(issues)
        rows, issues = extract_references("version.php", "$plugin->supported = [503, 502];")
        self.assertFalse(rows)
        self.assertIn("Invalid supported Moodle release range", issues)

    def test_static_module_candidates_only_for_source_not_built_duplicate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = ["amd/src/view.js", "amd/build/view.min.js", "other.js"]
            content = """import {Dialog} from 'core/local/dialog';
import Dropdown from 'theme_example/bootstrap/dropdown';
import '@example/library';
import './local';
import(variable);
"""
            for name in paths:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            records = classify(root, paths)
            self.assertEqual([row["path"] for row in records], ["amd/src/view.js"])
            rows, coverage = collect_references(root, records, 2000000)
        self.assertEqual([row["kind"] for row in rows],
                         ["moodle-js-module", "moodle-js-module", "javascript-module"])
        self.assertTrue(all(row["resolvedVersion"] is None for row in rows))
        self.assertEqual(coverage[0]["status"], "Review required")
        self.assertIn("Dynamic or AMD array module references require review", coverage[0]["issues"])

    def test_static_comments_and_unsupported_imports(self):
        rows, issues = extract_references("amd/src/example.js", """/*
import Fake from 'core/fake';
*/
 // import Fake from 'core/fake';
import {Something} from
    'core/actual';
import 'https://example.invalid/module.js';
export {Widget} from 'mod_example/widget';
""")
        self.assertEqual([row["name"] for row in rows], ["mod_example/widget"])
        self.assertTrue(issues)

    def test_direct_ci_declarations_with_conditions_and_modes(self):
        rows, issues = extract_references(".github/workflows/test.yml", """jobs:
  test:
    services:
      postgres:
        image: ${{ matrix.database == 'pgsql' && 'postgres:16' || '' }}
      other:
        image: ${{ matrix.image }}
    steps:
      - run: |
          composer create-project -n --no-dev --prefer-dist example/ci-tool ci "^4.5"
          npm install --prefix "$RUNNER_TEMP/test" --no-save --package-lock=false --ignore-scripts --no-audit --no-fund fixture-tool@2.3.4
          # npm install ignored@1.0.0
      - run: npm install @example/tool@~1.2.3
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
""")
        self.assertEqual([row["kind"] for row in rows], ["ci-composer-package", "ci-npm-package",
                            "ci-npm-package", "container-image", "github-action"])
        self.assertEqual([r["declaredVersion"] for r in rows[:4]], ["^4.5", "2.3.4", "~1.2.3", "16"])
        self.assertEqual(rows[0]["pin"], "version constraint")
        self.assertEqual(rows[1]["pin"], "exact declared version")
        self.assertEqual(rows[3]["purpose"], "Conditional CI infrastructure")
        self.assertTrue(all(row["resolvedVersion"] is None for row in rows))
        self.assertIn("Unsupported or dynamic container reference", issues)
        self.assertIn("Conditional container reference not evaluated", issues)
        summary = classify_observations([], [], [], rows)
        self.assertEqual(summary["scopeCounts"]["ci-tooling"], 3)

    def test_unversioned_and_unsafe_commands_fail_closed(self):
        rows, issue = command_reference("npm install @example/tool")
        self.assertFalse(issue)
        self.assertEqual(rows[0][2], None)
        for line in ("npm install $PACKAGE", "npm install example@latest",
                     "npm install example@1.2.3 && echo done", "npm install --unknown example@1.2.3",
                     "npm ci --ignore-scripts", "composer install --no-dev",
                     "npm install --prefix ../../outside example@1.2.3",
                     "npm install https://example.invalid/archive.tgz"):
            with self.subTest(line=line):
                self.assertEqual(command_reference(line), ([], True))

    def test_workflow_commands_are_limited_to_literal_run_lines(self):
        text = """name: something
npm install unrelated@1.0.0
steps:
  - run: >
      npm install folded@1.0.0
      npm install folded2@1.0.0
  - run: |
      npm install first@1.0.0
  - run: npm install second@1.0.0
"""
        self.assertEqual(list(workflow_commands(text)), ["npm install first@1.0.0", "npm install second@1.0.0"])


if __name__ == "__main__":
    unittest.main()
