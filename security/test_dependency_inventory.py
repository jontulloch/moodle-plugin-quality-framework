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


    def test_inventory_validation_against_tracked_checkout(self):
        import copy
        import subprocess
        from dependency_inventory import tracked, MAX_BYTES
        from dependency_inventory_validate import validate
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            (root / "package.json").write_text('{"dependencies":{"example":"^1.0"}}')
            (root / "version.php").write_text("$plugin->requires = 2026042000;")
            subprocess.run(["git", "add", "package.json", "version.php"], cwd=root, check=True)
            records = classify(root, tracked(root))
            packages, extraction = collect_packages(root, records, MAX_BYTES)
            refs, ref_extraction = collect_references(root, records, MAX_BYTES)
            summary = classify_observations(records, packages, extraction, refs)
            identity = {"testedRevision": "a" * 40, "runId": "123", "runAttempt": "1"}
            data = {"schemaVersion": 4, "status": "Discovery complete", **identity,
                    "records": records, "packages": packages, "extraction": extraction,
                    "references": refs, "referenceExtraction": ref_extraction,
                    "classificationSummary": summary}
            blockers, coverage = validate(data, root, identity)
            self.assertEqual([], blockers)
            self.assertEqual(1, coverage["manifestSourcesWithoutUniqueLock"])
            self.assertEqual(1, coverage["referenceSourcesRequiringReview"])
            self.assertEqual(1, coverage["unresolvedPackageObservations"])
            for field in ("records", "packages", "extraction", "references", "referenceExtraction"):
                with self.subTest(field=field):
                    broken = copy.deepcopy(data)
                    broken[field] = []
                    self.assertTrue(validate(broken, root, identity)[0])
                    broken = copy.deepcopy(data)
                    broken[field].append(copy.deepcopy(broken[field][0]))
                    self.assertTrue(validate(broken, root, identity)[0])
            broken = copy.deepcopy(data)
            broken["classificationSummary"]["observationCount"] += 1
            self.assertTrue(validate(broken, root, identity)[0])
            broken = copy.deepcopy(data)
            broken["packages"][0]["classification"]["deployment"] = "verified"
            self.assertTrue(validate(broken, root, identity)[0])
            for field, value in (("testedRevision", "b" * 40), ("runId", "456"),
                                 ("runAttempt", "2"), ("schemaVersion", 3),
                                 ("status", "Review required")):
                broken = copy.deepcopy(data)
                broken[field] = value
                self.assertTrue(validate(broken, root, identity)[0])
            self.assertTrue(validate(data, root, {})[0])
            (root / "package.json").write_text('{"dependencies":{"different":"2.0"}}')
            self.assertTrue(validate(data, root, identity)[0])

    def test_inventory_validator_rejects_missing_and_malformed_artifact(self):
        import os
        import subprocess
        import sys
        script = Path(__file__).resolve().with_name("dependency_inventory_validate.py")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inventory = root / "inventory.json"
            output = root / "validation.json"
            env = dict(os.environ, GITHUB_SHA="a" * 40, GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="1")
            for content in (None, "{", '{"schemaVersion":4,"schemaVersion":4}'):
                if content is not None:
                    inventory.write_text(content)
                run = subprocess.run([sys.executable, str(script), str(root), str(inventory), str(output)],
                                     env=env, capture_output=True, text=True, check=False)
                self.assertEqual(1, run.returncode)
                result = json.loads(output.read_text())
                self.assertEqual("Fail", result["status"])
                self.assertTrue(result["blockers"])


    def test_audit_plan_pairs_root_nested_and_deferred(self):
        from dependency_audit_plan import plan
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = {
                "composer.json": '{"require":{"vendor/lib":"1.2"}}',
                "composer.lock": '{"packages":[{"name":"vendor/lib","version":"1.2"}],"packages-dev":[]}',
                "nested/package.json": '{"dependencies":{"example":"1.0"}}',
                "nested/package-lock.json": '{"lockfileVersion":3,"packages":{"":{},"node_modules/example":{"version":"1.0"}}}',
                "security/requirements.txt": "semgrep==1.188.0",
                "version.php": "$plugin->requires = 2026042000;",
            }
            for name, content in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
            records = classify(root, files)
            _, extraction = collect_packages(root, records, 2000)
            entries, counts = plan({"records": records, "extraction": extraction})
            self.assertEqual({"Candidate": 1, "Deferred": 2, "Existing root audit": 1}, counts)
            self.assertEqual(sorted(files), sorted(s for e in entries for s in e["sources"]))
            self.assertTrue(all(e["executionAuthorized"] is False for e in entries))
            self.assertEqual("npm Audit", next(e["tool"] for e in entries if e["decision"] == "Candidate"))

    def test_audit_plan_withholds_missing_ambiguous_unsafe_and_orphan(self):
        from dependency_audit_plan import plan
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = {
                "missing/package.json": "{}",
                "ambiguous/package.json": "{}",
                "ambiguous/package-lock.json": '{"lockfileVersion":3,"packages":{}}',
                "ambiguous/npm-shrinkwrap.json": '{"lockfileVersion":3,"packages":{}}',
                "orphan/composer.lock": '{"packages":[],"packages-dev":[]}',
                "unsafe/package.json": "{}",
                "malformed/package.json": "{}",
                "malformed/package-lock.json": "{",
            }
            for name, content in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
            (root / "unsafe/package-lock.json").symlink_to(root / "ambiguous/package-lock.json")
            names = list(files) + ["unsafe/package-lock.json"]
            records = classify(root, names)
            _, extraction = collect_packages(root, records, 2000)
            entries, counts = plan({"records": records, "extraction": extraction})
            self.assertEqual({"Withheld": 7}, counts)
            self.assertEqual(sorted(names), sorted(s for e in entries for s in e["sources"]))
            self.assertIn("Ambiguous tracked lock candidates", [e["reason"] for e in entries])
            self.assertIn("Lock extraction incomplete or unsafe", [e["reason"] for e in entries])

    def test_audit_plan_missing_inventory_fails_without_authorization(self):
        import os
        import subprocess
        import sys
        script = Path(__file__).resolve().with_name("dependency_audit_plan.py")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "plan.json"
            run = subprocess.run([sys.executable, str(script), str(root), str(root / "missing.json"), str(output)],
                                 env=dict(os.environ, GITHUB_SHA="a" * 40, GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="1"),
                                 capture_output=True, text=True, check=False)
            self.assertEqual(1, run.returncode)
            result = json.loads(output.read_text())
            self.assertEqual("Fail", result["status"])
            self.assertEqual([], result["entries"])
            self.assertTrue(result["blockers"])


    def test_audit_boundary_stages_only_synthetic_inputs(self):
        from dependency_audit_boundary import staged_fixture
        manifest = '{"dependencies":{"example":"1.2.3"}}'
        lock = '{"lockfileVersion":3,"packages":{"":{"dependencies":{"example":"1.2.3"}},"node_modules/example":{"version":"1.2.3"}}}'
        with staged_fixture("npm", manifest, lock) as work:
            self.assertEqual({"package.json", "package-lock.json"}, {p.name for p in work.iterdir()})
            self.assertEqual(json.loads(manifest), json.loads((work / "package.json").read_text()))
        self.assertFalse(work.exists())

    def test_audit_boundary_rejects_unsupported_inputs(self):
        from dependency_audit_boundary import prepare
        manifest = {"dependencies": {"example": "1.2.3"}}
        lock = {"lockfileVersion": 3, "packages": {"": manifest, "node_modules/example": {"version": "1.2.3"}}}
        cases = [
            (dict(manifest, scripts={"install": "unexpected"}), lock),
            (dict(manifest, workspaces=["child"]), lock),
            (manifest, dict(lock, extra="unexpected")),
            (manifest, dict(lock, packages={"": manifest, "node_modules/example": {"version": "1.2.3", "resolved": "https://example.invalid/private"}})),
            (manifest, dict(lock, packages={"": manifest, "node_modules/example": {"version": "2.0.0"}})),
            ({"dependencies": {"private": "1.2.3"}}, lock),
            (manifest, dict(lock, packages={"": manifest, "../example": {"version": "1.2.3"}})),
        ]
        for m, l in cases:
            with self.assertRaises(ValueError):
                prepare("npm", json.dumps(m), json.dumps(l))
        with self.assertRaises(ValueError):
            prepare("npm", " " * 65537, "{}")
        with self.assertRaises(ValueError):
            prepare("npm", '{"dependencies":{},"dependencies":{}}', "{}")

    def test_audit_boundary_composer_fixture(self):
        from dependency_audit_boundary import prepare
        manifest = '{"require":{"example/library":"1.2.3"}}'
        lock = '{"packages":[{"name":"example/library","version":"1.2.3"}],"packages-dev":[]}'
        self.assertEqual({"composer.json", "composer.lock"}, set(prepare("composer", manifest, lock)))
        with self.assertRaises(ValueError):
            prepare("composer", '{"repositories":[],"require":{"example/library":"1.2.3"}}', lock)
        with self.assertRaises(ValueError):
            prepare("composer", manifest, '{"packages":[{"name":"example/library","version":"1.2.3","type":"composer-plugin"}],"packages-dev":[]}')


    def test_public_npm_advisory_control_outcomes(self):
        from dependency_npm_controls import evaluate, ADVISORY
        advisory = {"name": "lodash", "url": "https://github.com/advisories/" + ADVISORY}
        data = {"auditReportVersion": 2, "vulnerabilities": {"lodash": {"name": "lodash",
                "isDirect": True, "nodes": ["node_modules/lodash"], "via": [advisory]}},
                "metadata": {"vulnerabilities": {"total": 1}, "dependencies": {"prod": 2}}}
        self.assertEqual("Pass", evaluate(json.dumps(data).encode(), 1, "4.17.20")["status"])
        self.assertEqual("Fail", evaluate(json.dumps(data).encode(), 1, "4.17.21")["status"])
        advisory["url"] = "https://github.com/advisories/GHSA-other"
        self.assertEqual("Pass", evaluate(json.dumps(data).encode(), 1, "4.17.21")["status"])
        self.assertEqual("Fail", evaluate(json.dumps(data).encode(), 1, "4.17.20")["status"])
        with self.assertRaises(ValueError):
            evaluate(json.dumps(data).encode(), 0, "4.17.20")
        with self.assertRaises(ValueError):
            evaluate(b'{"error":"unavailable"}', 1, "4.17.20")


    def test_public_npm_diagnostics_do_not_expose_response(self):
        from dependency_npm_controls import evaluate, ControlEvidenceError
        for raw, expected in ((b'{"error":{"message":"private value"}}', "Audit response unavailable or unsupported"),
                              (b'not JSON private value', "Malformed audit JSON")):
            with self.assertRaises(ControlEvidenceError) as caught:
                evaluate(raw, 1, "4.17.20")
            self.assertEqual(expected, str(caught.exception))
            self.assertNotIn("private value", str(caught.exception))


    def test_public_npm_config_paths_are_distinct(self):
        from unittest.mock import patch
        from dependency_npm_controls import run_control, ADVISORY
        import subprocess
        def fake_run(args, **kwargs):
            env = kwargs["env"]
            user = Path(env["NPM_CONFIG_USERCONFIG"])
            global_config = Path(env["NPM_CONFIG_GLOBALCONFIG"])
            self.assertNotEqual(user, global_config)
            self.assertTrue(user.is_file() and global_config.is_file())
            self.assertEqual("", user.read_text())
            self.assertEqual("", global_config.read_text())
            data = {"auditReportVersion": 2, "vulnerabilities": {"lodash": {"name": "lodash",
                    "isDirect": True, "nodes": ["node_modules/lodash"],
                    "via": [{"name": "lodash", "url": "https://github.com/advisories/" + ADVISORY}]}},
                    "metadata": {"vulnerabilities": {"total": 1}, "dependencies": {"prod": 2}}}
            raw = json.dumps(data).encode()
            return raw, b"", 1, {"elapsedMs": 1, "stdoutBytes": len(raw), "stderrBytes": 0}
        with patch("dependency_npm_controls.capture", side_effect=fake_run):
            self.assertEqual("Pass", run_control("/usr/bin/npm", "4.17.20")["status"])


    def test_public_composer_advisory_outcomes(self):
        from dependency_composer_controls import evaluate, PACKAGE, TARGET, EvidenceError
        row = {"packageName": PACKAGE, "advisoryId": "PKSA-fixture", "cve": TARGET}
        data = {"advisories": {PACKAGE: [row]}, "abandoned": []}
        self.assertEqual("Pass", evaluate(json.dumps(data).encode(), 1, "7.4.4")["status"])
        self.assertEqual("Fail", evaluate(json.dumps(data).encode(), 1, "7.4.5")["status"])
        row["cve"] = "CVE-other"
        self.assertEqual("Pass", evaluate(json.dumps(data).encode(), 1, "7.4.5")["status"])
        self.assertEqual("Fail", evaluate(json.dumps(data).encode(), 1, "7.4.4")["status"])
        self.assertEqual("Pass", evaluate(b'{"advisories":[],"abandoned":[]}', 0, "7.4.5")["status"])
        for raw, code in ((b'{}', 0), (b'not JSON', 1), (json.dumps(data).encode(), 0),
                          (b'{"advisories":[],"abandoned":{"example/private":null}}', 1)):
            with self.assertRaises(EvidenceError):
                evaluate(raw, code, "7.4.5")

    def test_public_composer_fixture_and_isolation(self):
        from unittest.mock import patch
        import subprocess
        from dependency_composer_controls import run_control, PACKAGE, TARGET
        def fake_run(args, **kwargs):
            work = kwargs["cwd"]
            self.assertEqual({"composer.json", "composer.lock", "response"} - {"response"},
                             {p.name for p in work.iterdir()})
            self.assertEqual({PACKAGE: "7.4.4"}, json.loads((work / "composer.json").read_text())["require"])
            self.assertIn("--no-plugins", args)
            self.assertIn("--no-scripts", args)
            self.assertIn("--locked", args)
            self.assertNotIn("COMPOSER_AUTH", kwargs["env"])
            self.assertNotIn("GITHUB_TOKEN", kwargs["env"])
            raw = json.dumps({"advisories": {PACKAGE: [
                {"packageName": PACKAGE, "advisoryId": "PKSA-fixture", "cve": TARGET}]},
                "abandoned": []}).encode()
            return raw, b"", 1, {"elapsedMs": 1, "stdoutBytes": len(raw), "stderrBytes": 0}
        with patch("dependency_composer_controls.capture", side_effect=fake_run):
            self.assertEqual("Pass", run_control("/usr/bin/composer", "7.4.4")["status"])


    def test_native_control_evidence_identity_and_completeness(self):
        import copy
        from dependency_control_validate import validate_record, SPECS
        identity = {"testedRevision": "a" * 40, "runId": "123", "runAttempt": "1"}
        for ecosystem, (versions, target, tool) in SPECS.items():
            scope = "Fixed public " + ("Composer" if ecosystem == "composer" else "npm") + " controls only; no project assessment"
            data = {"schemaVersion": 2, **identity, "status": "Pass", "target": target,
                    "scope": scope, tool: "2.3.4", "completedAt": "2026-12-16T10:00:00+00:00",
                    "controls": [{"version": v, "targetDetected": i == 0,
                                  "otherFindingsPossible": True, "status": "Pass",
                                  "elapsedMs": 10, "stdoutBytes": 100, "stderrBytes": 0}
                                 for i, v in enumerate(versions)]}
            self.assertIsNone(validate_record(data, ecosystem, identity))
            for key, value in (("testedRevision", "b" * 40), ("runId", "456"), ("runAttempt", "2"),
                               ("schemaVersion", True), ("status", "Review required"), ("target", "other"),
                               ("scope", "project"), (tool, "unknown"), ("completedAt", "invalid"),
                               ("controls", []), ("controls", [data["controls"][0]] * 2)):
                broken = copy.deepcopy(data)
                broken[key] = value
                self.assertIsNotNone(validate_record(broken, ecosystem, identity))
            broken = copy.deepcopy(data)
            broken["controls"][0]["targetDetected"] = 1
            self.assertIsNotNone(validate_record(broken, ecosystem, identity))
            broken = copy.deepcopy(data)
            broken["controls"][1]["targetDetected"] = True
            self.assertIsNotNone(validate_record(broken, ecosystem, identity))
            for key, value in (("elapsedMs", -1), ("stdoutBytes", 1000001), ("stderrBytes", True)):
                broken = copy.deepcopy(data)
                broken["controls"][0][key] = value
                self.assertIsNotNone(validate_record(broken, ecosystem, identity))

    def test_native_control_evidence_missing_malformed_and_oversized(self):
        from dependency_control_validate import validate, MAX_BYTES
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for contents in (None, "{", '{"status":"Pass","status":"Pass"}', " " * (MAX_BYTES + 1)):
                if contents is not None:
                    (root / "npm.json").write_text(contents)
                rows = validate(root, {})
                self.assertEqual(["Fail", "Fail"], [r["status"] for r in rows])
                self.assertEqual([0, 0], [r["verifiedControls"] for r in rows])


    def test_native_capture_metrics_and_limits(self):
        import os
        import sys
        from dependency_control_capture import capture, CaptureLimitError, MAX_STDOUT, MAX_STDERR
        with tempfile.TemporaryDirectory() as tmp:
            def run(script):
                return capture([sys.executable, "-c", script], cwd=tmp, env=dict(os.environ), timeout=5)
            stdout, stderr, code, metrics = run("import sys; sys.stdout.write('ok'); sys.stderr.write('note')")
            self.assertEqual((b"ok", b"note", 0), (stdout, stderr, code))
            self.assertEqual(2, metrics["stdoutBytes"])
            self.assertEqual(4, metrics["stderrBytes"])
            self.assertGreaterEqual(metrics["elapsedMs"], 0)
            for stream, limit in (("stdout", MAX_STDOUT), ("stderr", MAX_STDERR)):
                with self.assertRaises(CaptureLimitError) as caught:
                    run(f"import sys; sys.{stream}.write('x' * {limit + 1})")
                self.assertEqual("Scanner output exceeded capture limit", str(caught.exception))

    def test_native_capture_timeout(self):
        import os
        import sys
        import subprocess
        from dependency_control_capture import capture
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(subprocess.TimeoutExpired):
                capture([sys.executable, "-c", "import time; time.sleep(5)"],
                        cwd=tmp, env=dict(os.environ), timeout=0.2)


    def test_public_python_osv_outcomes(self):
        from dependency_python_controls import evaluate, TARGET, EvidenceError
        raw = json.dumps({"vulns": [{"id": TARGET, "aliases": ["CVE-2024-35195"]}]}).encode()
        self.assertEqual("Pass", evaluate(raw, 0, "2.31.0")["status"])
        self.assertEqual("Fail", evaluate(raw, 0, "2.32.0")["status"])
        self.assertEqual("Pass", evaluate(b'{}', 0, "2.32.0")["status"])
        self.assertEqual("Fail", evaluate(b'{}', 0, "2.31.0")["status"])
        self.assertEqual("Pass", evaluate(b'{"vulns":[{"id":"OTHER"}]}', 0, "2.32.0")["status"])
        for raw, code in ((b'{}', 1), (b'not JSON', 0), (b'{"next_page_token":"private"}', 0),
                          (b'{"vulns":[{"id":"x"},{"id":"x"}]}', 0)):
            with self.assertRaises(EvidenceError):
                evaluate(raw, code, "2.32.0")

    def test_public_python_osv_fixed_request(self):
        from unittest.mock import patch, MagicMock
        from dependency_python_controls import query, ENDPOINT, EvidenceError
        response = MagicMock()
        response.status = 200
        response.headers.get_content_type.return_value = "application/json"
        response.read.return_value = b'{}'
        opener = MagicMock()
        opener.open.return_value.__enter__.return_value = response
        with patch("dependency_python_controls.urllib.request.build_opener", return_value=opener):
            self.assertEqual(b'{}', query("2.32.0"))
            request = opener.open.call_args.args[0]
            self.assertEqual(ENDPOINT, request.full_url)
            self.assertEqual({"package": {"name": "requests", "ecosystem": "PyPI"},
                              "version": "2.32.0"}, json.loads(request.data))
            with self.assertRaises(EvidenceError):
                query("9.9.9")
            self.assertEqual(1, opener.open.call_count)


    def test_osv_scanner_fixed_cross_ecosystem_outcomes(self):
        from dependency_osv_controls import fixture, evaluate, SPECS, EvidenceError
        for index in (0, 1):
            data = fixture(index)
            packages = data["results"][0]["packages"]
            if index == 0:
                for row, spec in zip(packages, SPECS):
                    row["vulnerabilities"] = [{"id": sorted(spec[3])[0]}]
            raw = json.dumps(data).encode()
            self.assertEqual(["Pass"] * 3, [r["status"] for r in evaluate(raw, int(index == 0), index)])
            with self.assertRaises(EvidenceError):
                evaluate(raw, int(index != 0), index)
            packages.pop()
            with self.assertRaises(EvidenceError):
                evaluate(json.dumps(data).encode(), int(index == 0), index)
        with self.assertRaises(EvidenceError):
            fixture(2)

    def test_osv_scanner_binary_rejects_unverified_file(self):
        from dependency_osv_controls import verify_binary, EvidenceError
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scanner"
            path.write_bytes(b"not a scanner")
            with self.assertRaises(EvidenceError):
                verify_binary(path)


    def test_osv_dependency_file_fixture_versions(self):
        from dependency_osv_controls import dependency_files, SPECS, EvidenceError
        for index in (0, 1):
            files = dependency_files(index)
            self.assertEqual({"package.json", "package-lock.json", "composer.json",
                              "composer.lock", "requirements.txt"}, set(files))
            npm, composer, python = (spec[2][index] for spec in SPECS)
            self.assertEqual({"lodash": npm}, json.loads(files["package.json"])["dependencies"])
            self.assertEqual(npm, json.loads(files["package-lock.json"])["packages"]["node_modules/lodash"]["version"])
            self.assertEqual({"guzzlehttp/guzzle": composer}, json.loads(files["composer.json"])["require"])
            self.assertEqual(composer, json.loads(files["composer.lock"])["packages"][0]["version"])
            self.assertEqual("requests==" + python + "\n", files["requirements.txt"])
        with self.assertRaises(EvidenceError):
            dependency_files(2)

    def test_osv_dependency_file_execution_boundary(self):
        from unittest.mock import patch
        from dependency_osv_controls import run_dependency_files, fixture, SPECS
        def fake_capture(args, **kwargs):
            root = kwargs["cwd"]
            expected = {"package-lock.json", "composer.lock", "requirements.txt"}
            selected = [Path(args[i + 1]) for i, arg in enumerate(args) if arg == "--lockfile"]
            self.assertEqual(expected, {p.name for p in selected})
            self.assertEqual(3, len(selected))
            self.assertTrue(all(p.parent == root and p.is_file() for p in selected))
            self.assertIn("--no-resolve", args)
            self.assertIn("--no-call-analysis=all", args)
            self.assertNotIn("GITHUB_TOKEN", kwargs["env"])
            self.assertEqual("", (root / "osv-scanner.toml").read_text())
            data = fixture(0)
            for row, spec in zip(data["results"][0]["packages"], SPECS):
                row["vulnerabilities"] = [{"id": sorted(spec[3])[0]}]
            from dependency_osv_controls import FILE_SOURCES
            data["results"] = [{"source": {"path": str(root / FILE_SOURCES[row["package"]["ecosystem"]])},
                                "packages": [row]} for row in data["results"][0]["packages"]]
            raw = json.dumps(data).encode()
            return raw, b"", 1, {"elapsedMs": 1, "stdoutBytes": len(raw), "stderrBytes": 0}
        with patch("dependency_osv_controls.capture", side_effect=fake_capture):
            result = run_dependency_files(Path("/unused/scanner"), 0)
            self.assertEqual(["Pass"] * 3, [r["status"] for r in result["controls"]])


    def test_comparative_evidence_requires_all_eighteen_controls(self):
        import copy
        from dependency_comparative_validate import compare, validate_osv
        from dependency_osv_controls import SPECS, RELEASE, DIGEST, SIZE, FILE_SOURCES
        from dependency_control_validate import SPECS as NATIVE
        from dependency_python_controls import TARGET
        identity = {"testedRevision": "a" * 40, "runId": "123", "runAttempt": "1"}
        stamp = "2026-12-16T13:00:00+00:00"
        metrics = {"elapsedMs": 10, "stdoutBytes": 100, "stderrBytes": 0}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for i, name in enumerate(("npm", "composer", "python")):
                _, _, versions, _ = SPECS[i]
                target, tool = NATIVE[name][1:] if name != "python" else (TARGET, "pythonVersion")
                scope = ("Fixed public Python OSV API controls only; no project assessment" if name == "python"
                         else "Fixed public " + ("Composer" if name == "composer" else "npm") +
                         " controls only; no project assessment")
                data = {"schemaVersion": 2, **identity, "status": "Pass", "target": target,
                        "scope": scope, tool: "2.3.4", "completedAt": stamp,
                        "controls": [{"version": v, "targetDetected": j == 0,
                                      "otherFindingsPossible": True, "status": "Pass", **metrics}
                                     for j, v in enumerate(versions)]}
                (root / (name + ".json")).write_text(json.dumps(data))
            for files, name in ((False, "osv"), (True, "osv-files")):
                data = {"schemaVersion": 2 if files else 1, **identity, "status": "Pass",
                        "scope": ("Fixed public OSV-Scanner dependency file fixtures only; no project assessment"
                                  if files else "Fixed public OSV-Scanner custom package records only; no project assessment"),
                        "mode": "online", "scannerVersion": RELEASE, "scannerSha256": DIGEST,
                        "scannerBytes": SIZE, "digestVerified": True, "completedAt": stamp,
                        "sets": [{"controls": [{"ecosystem": e, "package": n, "version": vs[j],
                                   "targetDetected": j == 0, "otherFindingsPossible": True, "status": "Pass",
                                   **({"sourceFile": FILE_SOURCES[e]} if files else {})}
                                   for e, n, vs, _ in SPECS], **metrics} for j in (0, 1)]}
                self.assertIsNone(validate_osv(data, identity, files))
                for key, value in (("scannerSha256", "incorrect"), ("digestVerified", 1),
                                   ("runAttempt", "2"), ("sets", [])):
                    broken = copy.deepcopy(data)
                    broken[key] = value
                    self.assertIsNotNone(validate_osv(broken, identity, files))
                (root / (name + ".json")).write_text(json.dumps(data))
            results, agreement = compare(root, identity)
            self.assertTrue(agreement)
            self.assertEqual(18, sum(r["verifiedControls"] for r in results))
            data["sets"][0]["controls"][0]["sourceFile"] = "composer.lock"
            (root / "osv-files.json").write_text(json.dumps(data))
            self.assertFalse(compare(root, identity)[1])
            (root / "python.json").unlink()
            self.assertFalse(compare(root, identity)[1])

    def test_osv_source_attribution_rejects_mismatch(self):
        from dependency_osv_controls import fixture, evaluate, EvidenceError, FILE_SOURCES
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = fixture(1)
            data["results"] = [{"source": {"path": str(root / FILE_SOURCES[row["package"]["ecosystem"]])},
                                "packages": [row]} for row in data["results"][0]["packages"]]
            self.assertEqual(3, len(evaluate(json.dumps(data).encode(), 0, 1, root)))
            data["results"][0]["source"]["path"] = str(root / "composer.lock")
            with self.assertRaises(EvidenceError):
                evaluate(json.dumps(data).encode(), 0, 1, root)


    def test_osv_archive_member_validation(self):
        import zipfile
        from dependency_osv_archive import inspect_archive, EvidenceError
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("OSV-TEST.json", '{"id":"OSV-TEST"}')
            result = inspect_archive(path)
            self.assertEqual(1, result["advisoryCount"])
            self.assertEqual(64, len(result["sha256"]))
            for name, content in (("../OSV-TEST.json", '{"id":"OSV-TEST"}'),
                                  ("OSV-TEST.json", '{"id":"OTHER"}'),
                                  ("nested/OSV-TEST.json", '{"id":"OSV-TEST"}')):
                with zipfile.ZipFile(path, "w") as archive:
                    archive.writestr(name, content)
                with self.assertRaises(EvidenceError):
                    inspect_archive(path)

    def test_osv_archive_freshness(self):
        from datetime import datetime, timezone
        from dependency_osv_archive import freshness, EvidenceError
        now = datetime(2026, 12, 16, 12, tzinfo=timezone.utc)
        self.assertEqual("2026-12-16T11:00:00+00:00",
                         freshness("Wed, 16 Dec 2026 11:00:00 GMT", now))
        for value in ("invalid", "Tue, 01 Dec 2026 00:00:00 GMT",
                      "Thu, 17 Dec 2026 00:00:00 GMT"):
            with self.assertRaises(EvidenceError):
                freshness(value, now)


    def test_osv_archive_download_diagnostic(self):
        from dependency_osv_archive import download_diagnostic
        self.assertEqual("Advisory archive exceeds download limit", download_diagnostic(63))
        self.assertEqual("Advisory host returned HTTP error", download_diagnostic(22))
        self.assertEqual("Public advisory archive download unsuccessful", download_diagnostic(999))


    def test_osv_preflight_records_over_budget_without_download(self):
        from datetime import datetime, timezone
        from dependency_osv_archive import parse_preflight, EvidenceError, DOWNLOAD_BUDGETS
        now = datetime(2026, 12, 16, 12, tzinfo=timezone.utc)
        for ecosystem, budget in DOWNLOAD_BUDGETS.items():
            for size, allowed in ((budget, True), (budget + 1, False)):
                raw = (f"HTTP/2 200\r\ncontent-length: {size}\r\n"
                       "last-modified: Wed, 16 Dec 2026 11:00:00 GMT\r\n\r\n").encode("ascii")
                result = parse_preflight(raw, now, ecosystem)
                self.assertEqual(size, result["publishedBytes"])
                self.assertEqual(budget, result["downloadBudgetBytes"])
                self.assertIs(allowed, result["withinDownloadBudget"])
        for bad in (raw.replace(b"200", b"302", 1), raw.replace(b"content-length:", b"x-length:"),
                    raw + b"content-length: 5\r\n"):
            with self.assertRaises(EvidenceError):
                parse_preflight(bad, now, "npm")

    def test_osv_synthetic_archive_fixture_scope(self):
        from dependency_osv_archive import fixture_check, ECOSYSTEMS
        with tempfile.TemporaryDirectory() as tmp:
            rows = fixture_check(Path(tmp))
            self.assertEqual(list(ECOSYSTEMS), [r["ecosystem"] for r in rows])
            self.assertEqual([1, 1, 1], [r["advisoryCount"] for r in rows])


    def test_osv_preflight_summary_preserves_over_budget_and_partial_results(self):
        from dependency_osv_archive import summarize_preflight, ECOSYSTEMS, DOWNLOAD_BUDGETS
        rows = [{"ecosystem": e, "status": "Measured", "publishedBytes": size,
                 "withinDownloadBudget": size <= DOWNLOAD_BUDGETS[e]}
                for e, size in zip(ECOSYSTEMS, (320000000, 20000000, 30000000))]
        summary = summarize_preflight(rows)
        self.assertTrue(summary["complete"])
        self.assertEqual(370000000, summary["totalPublishedBytes"])
        self.assertFalse(summary["allWithinDownloadBudget"])
        self.assertFalse(summary["archiveBodyDownloaded"])
        self.assertIsNone(summarize_preflight(rows[:2])["totalPublishedBytes"])
        self.assertFalse(summarize_preflight(rows[:2])["complete"])

    def test_osv_preflight_continues_after_individual_failure(self):
        from unittest.mock import patch
        from dependency_osv_archive import measure_preflight, EvidenceError, ECOSYSTEMS
        def fake(ecosystem, root):
            if ecosystem == "npm":
                raise EvidenceError("Advisory host returned HTTP error")
            return {"ecosystem": ecosystem, "publishedBytes": 1, "withinDownloadBudget": True}
        with tempfile.TemporaryDirectory() as tmp, patch("dependency_osv_archive.preflight", side_effect=fake) as mock:
            rows = measure_preflight(Path(tmp))
            self.assertEqual(3, mock.call_count)
            self.assertEqual(list(ECOSYSTEMS), [r["ecosystem"] for r in rows])
            self.assertEqual(["Unavailable", "Measured", "Measured"], [r["status"] for r in rows])


    def test_osv_measured_baseline_fits_central_budget(self):
        from dependency_osv_archive import summarize_preflight, DOWNLOAD_BUDGETS, ECOSYSTEMS, MAX_TOTAL_DOWNLOAD
        rows = [{"ecosystem": e, "status": "Measured", "publishedBytes": size}
                for e, size in zip(ECOSYSTEMS, (224502164, 11570163, 38716833))]
        summary = summarize_preflight(rows)
        self.assertTrue(summary["allWithinDownloadBudget"])
        self.assertEqual(274789160, summary["totalPublishedBytes"])
        self.assertEqual(MAX_TOTAL_DOWNLOAD, sum(DOWNLOAD_BUDGETS.values()))
        for row in rows:
            original = row["publishedBytes"]
            row["publishedBytes"] = DOWNLOAD_BUDGETS[row["ecosystem"]] + 1
            self.assertFalse(summarize_preflight(rows)["allWithinDownloadBudget"])
            row["publishedBytes"] = original


    def test_osv_offline_synthetic_archives_are_small_and_reproducible(self):
        import zipfile
        from dependency_osv_offline import create_archives, SPECS, VERSIONS, FIXTURE_LIMIT
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            root = Path(a)
            rows = create_archives(root)
            self.assertEqual(rows, create_archives(Path(b)))
            self.assertEqual(3, len(rows))
            for (ecosystem, name, advisory), row in zip(SPECS, rows):
                self.assertEqual(ecosystem, row["ecosystem"])
                self.assertEqual(1, row["advisoryCount"])
                self.assertLess(row["archiveBytes"], FIXTURE_LIMIT)
                with zipfile.ZipFile(root / "osv-scalibr" / ecosystem / "all.zip") as archive:
                    self.assertEqual([advisory + ".json"], archive.namelist())
                    data = json.loads(archive.read(advisory + ".json"))
                    self.assertEqual(advisory, data["id"])
                    self.assertEqual([{"package": {"ecosystem": ecosystem, "name": name},
                                       "versions": [VERSIONS[0]]}], data["affected"])

    def test_osv_offline_evidence_requires_all_affected_and_unaffected_packages(self):
        from dependency_osv_offline import fixture, evaluate, SPECS, EvidenceError
        def result(index, findings):
            data = fixture(index)
            for row, (_, _, advisory), found in zip(data["results"][0]["packages"], SPECS, findings):
                if found:
                    row["vulnerabilities"] = [{"id": advisory}]
            return data
        def check(data, code, index):
            return evaluate(json.dumps(data).encode(), code, index)
        positive = result(0, (True, True, True))
        negative = result(1, (False, False, False))
        self.assertEqual(["Pass"] * 3, [c["status"] for c in check(positive, 1, 0)])
        self.assertEqual(["Pass"] * 3, [c["status"] for c in check(negative, 0, 1)])
        self.assertEqual(["Pass", "Fail", "Pass"],
                         [c["status"] for c in check(result(0, (True, False, True)), 1, 0)])
        self.assertEqual(["Fail", "Pass", "Pass"],
                         [c["status"] for c in check(result(1, (True, False, False)), 1, 1)])
        with self.assertRaises(EvidenceError):
            check(positive, 0, 0)
        with self.assertRaises(EvidenceError):
            check(negative, 127, 1)
        positive["results"][0]["packages"][0]["vulnerabilities"][0]["id"] = "UNEXPECTED"
        with self.assertRaises(EvidenceError):
            check(positive, 1, 0)
        negative["results"][0]["packages"].pop()
        with self.assertRaises(EvidenceError):
            check(negative, 0, 1)
        duplicate = result(1, (False, False, False))
        duplicate["results"][0]["packages"].append(duplicate["results"][0]["packages"][0])
        with self.assertRaises(EvidenceError):
            check(duplicate, 0, 1)

    def test_osv_offline_invocation_uses_only_local_fixtures(self):
        from unittest.mock import patch
        from dependency_osv_offline import create_archives, run_set, fixture
        def fake(args, *, cwd, env, timeout):
            self.assertIn("--offline", args)
            self.assertNotIn("--download-offline-databases", args)
            self.assertNotIn("--offline-vulnerabilities", args)
            self.assertIn("--no-resolve", args)
            self.assertEqual(str(db_root), args[args.index("--local-db-path") + 1])
            self.assertEqual({"PATH", "HOME", "XDG_CACHE_HOME", "TMPDIR"}, set(env))
            self.assertEqual(20, timeout)
            source = args[args.index("--lockfile") + 1]
            self.assertEqual("osv-scanner:" + str(cwd / "osv-scanner.json"), source)
            self.assertEqual(fixture(1), json.loads((cwd / "osv-scanner.json").read_text()))
            return json.dumps(fixture(1)).encode(), b"", 0, {
                "elapsedMs": 1, "stdoutBytes": 10, "stderrBytes": 0}
        with tempfile.TemporaryDirectory() as tmp:
            db_root = Path(tmp)
            create_archives(db_root)
            with patch("dependency_osv_offline.capture", side_effect=fake) as mock:
                run = run_set(Path("/scanner"), db_root, 1)
            self.assertEqual(1, mock.call_count)
            self.assertEqual("unaffected", run["set"])
            self.assertEqual(0, run["exitCode"])
            self.assertEqual(["Pass"] * 3, [c["status"] for c in run["controls"]])


    def test_osv_network_namespace_requires_loopback_only_and_dropped_privileges(self):
        from dependency_network_isolation import validate_context, IsolationError
        status = "\n".join(["NoNewPrivs:\t1"] +
                           [k + ":\t0000000000000000" for k in
                            ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")])
        valid = ["net:[123]", "net:[456]", ["lo"], (1001,) * 3, (1001,) * 3, [], status]
        validate_context(*valid)
        for index, bad in (
                (0, "invalid"), (1, valid[0]), (2, ["eth0", "lo"]), (2, []),
                (3, (0, 0, 0)), (3, (1001, 1001, 0)), (4, (0, 0, 0)), (5, [1001]),
                (6, status.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0")),
                (6, status.replace("CapBnd:\t0000000000000000", "CapBnd:\t0000000000000001")),
                (6, status.replace("CapAmb", "MissingCapAmb"))):
            candidate = valid.copy()
            candidate[index] = bad
            with self.subTest(index=index, bad=bad), self.assertRaises(IsolationError):
                validate_context(*candidate)

    def test_osv_network_route_tables_reject_external_and_indirect_routes(self):
        from dependency_network_isolation import validate_routes, IsolationError, MAX_ROUTE_EVIDENCE
        for family, local in ((4, "127.0.0.1"), (6, "::1")):
            accepted = [{"type": "local", "dst": local, "dev": "lo"},
                        {"type": "unreachable", "dst": "default", "dev": "lo"},
                        {"type": "blackhole", "dst": "default"}]
            self.assertEqual({"status": "No external route", "entryCount": 0},
                             validate_routes(b"[]", family))
            self.assertEqual(3, validate_routes(json.dumps(accepted).encode(), family)["entryCount"])
            for bad in (
                    [{"dst": "default", "dev": "eth0"}],
                    [{"dst": "default", "dev": "lo"}],
                    [{"dst": local}],
                    [{"dst": local, "dev": "lo", "gateway": local}],
                    [{"type": "unreachable", "dst": "default", "nexthops": []}],
                    [{"type": "local", "dst": "192.0.2.0/24", "dev": "lo"}],
                    [{"type": "unknown", "dst": local, "dev": "lo"}],
                    [{"dev": "lo", "dst": local, "nhid": 1}],
                    [None], {}, ["unexpected"]):
                with self.subTest(family=family, bad=bad), self.assertRaises(IsolationError):
                    validate_routes(json.dumps(bad).encode(), family)
            for malformed in (b"", b"not JSON", b" " * (MAX_ROUTE_EVIDENCE + 1)):
                with self.assertRaises(IsolationError):
                    validate_routes(malformed, family)

    def test_osv_network_route_inspection_checks_all_tables_without_connections(self):
        import subprocess
        from unittest.mock import patch
        from dependency_network_isolation import inspect_routes, IsolationError
        from dependency_control_capture import CaptureLimitError
        with patch("dependency_network_isolation.capture", return_value=(b"[]", b"", 0, {})) as mock:
            for family in (4, 6):
                self.assertEqual("No external route", inspect_routes(family)["status"])
                args, kwargs = mock.call_args
                self.assertEqual(["/usr/sbin/ip", "-j", "-" + str(family), "route", "show", "table", "all"],
                                 args[0])
                self.assertEqual(5, kwargs["timeout"])
            for output in ((b"[]", b"", 1, {}), (b"[]", b"warning", 0, {}),
                           (b'{"unexpected":true}', b"", 0, {})):
                mock.return_value = output
                with self.assertRaises(IsolationError):
                    inspect_routes(4)
            for exc in (OSError("unavailable"), subprocess.TimeoutExpired("ip", 5), CaptureLimitError("limit")):
                mock.side_effect = exc
                with self.assertRaises(IsolationError):
                    inspect_routes(6)


    def test_osv_offline_rejects_failed_isolation_before_and_after_scan(self):
        from unittest.mock import patch
        from dependency_osv_offline import main, IsolationError
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "evidence.json"
            argv = ["offline", "/scanner", str(output), "--parent-network-namespace", "net:[123]"]
            failure = IsolationError("Unexpected external network route")
            with patch("sys.argv", argv), patch("dependency_osv_offline.verify_network_isolation",
                                               side_effect=failure), \
                    patch("dependency_osv_offline.verify_binary") as verify, \
                    patch("dependency_osv_offline.run_set") as scan:
                self.assertEqual(1, main())
                verify.assert_not_called()
                scan.assert_not_called()
            result = json.loads(output.read_text())
            self.assertEqual("Review required", result["status"])
            self.assertFalse(result["networkIsolationVerified"])
            self.assertEqual({}, result["isolationChecks"])
            self.assertEqual("before", result["isolationPhase"])
            before = {"namespaceSeparated": True}
            with patch("sys.argv", argv), patch("dependency_osv_offline.verify_network_isolation",
                                               side_effect=[before, failure]), \
                    patch("dependency_osv_offline.verify_binary"), \
                    patch("dependency_osv_offline.run_set",
                          return_value={"controls": [{"status": "Pass"}] * 3}) as scan:
                self.assertEqual(1, main())
                self.assertEqual(2, scan.call_count)
            result = json.loads(output.read_text())
            self.assertEqual("Review required", result["status"])
            self.assertFalse(result["networkIsolationVerified"])
            self.assertTrue(result["archivesUnchanged"])
            self.assertEqual({"before": before}, result["isolationChecks"])
            self.assertEqual("after", result["isolationPhase"])


    def test_osv_snapshot_negative_controls_reject_all_nine_before_scanner(self):
        from unittest.mock import patch
        from dependency_osv_offline import SPECS, NEGATIVE_CASES, run_negative_control
        with patch("dependency_osv_offline.run_set") as scan:
            for ecosystem, _, _ in SPECS:
                for case, issue in NEGATIVE_CASES.items():
                    with self.subTest(ecosystem=ecosystem, case=case):
                        result = run_negative_control(ecosystem, case)
                        self.assertEqual("Pass", result["status"])
                        self.assertEqual("Review required", result["assessment"])
                        self.assertEqual(issue, result["observedIssue"])
                        self.assertTrue(result["preflightRejected"])
            scan.assert_not_called()

    def test_osv_snapshot_rejects_incomplete_manifest_and_post_scan_changes(self):
        from unittest.mock import patch
        from dependency_osv_offline import (create_archives, verify_snapshot, archive_path,
                                            run_guarded_set, SnapshotError)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            expected = create_archives(root)
            verify_snapshot(root, expected)
            for manifest in (None, expected[:2], [expected[0]] * 3,
                             [dict(expected[0], sha256="not-a-digest"), *expected[1:]]):
                with self.subTest(manifest=manifest), self.assertRaises(SnapshotError) as error:
                    verify_snapshot(root, manifest)
                self.assertEqual("manifest", error.exception.issue)
            def fake_scan(binary, db_root, index):
                archive_path(db_root, "PyPI").unlink()
                return {"controls": [{"status": "Pass"}] * 3}
            with patch("dependency_osv_offline.run_set", side_effect=fake_scan) as scan:
                with self.assertRaises(SnapshotError) as error:
                    run_guarded_set(Path("/scanner"), root, 1, expected)
                self.assertEqual("missing", error.exception.issue)
                self.assertEqual("PyPI", error.exception.ecosystem)
                self.assertEqual("after", error.exception.phase)
                scan.assert_called_once()

    def test_osv_snapshot_missing_or_unsafe_archive_cannot_return_clean_evidence(self):
        from unittest.mock import patch
        from dependency_osv_offline import (create_archives, verify_snapshot, archive_path,
                                            SnapshotError, main)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            expected = create_archives(root)
            path = archive_path(root, "npm")
            path.unlink()
            path.symlink_to(archive_path(root, "PyPI"))
            with self.assertRaises(SnapshotError) as error:
                verify_snapshot(root, expected)
            self.assertEqual("invalid", error.exception.issue)
            self.assertEqual("npm", error.exception.ecosystem)
            output = root / "evidence.json"
            argv = ["offline", "/scanner", str(output), "--parent-network-namespace", "net:[123]"]
            def missing_positive_archive(db_root):
                manifest = create_archives(db_root)
                if db_root.name.startswith("osv-synthetic-db-"):
                    archive_path(db_root, "npm").unlink()
                return manifest
            with patch("sys.argv", argv), patch("dependency_osv_offline.verify_network_isolation",
                                               return_value={"namespaceSeparated": True}), \
                    patch("dependency_osv_offline.verify_binary"), \
                    patch("dependency_osv_offline.create_archives", side_effect=missing_positive_archive), \
                    patch("dependency_osv_offline.run_set") as scan:
                self.assertEqual(1, main())
                scan.assert_not_called()
            evidence = json.loads(output.read_text())
            self.assertEqual("Review required", evidence["status"])
            self.assertFalse(evidence["snapshotVerified"])
            self.assertEqual("missing", evidence["snapshotIssue"])
            self.assertEqual("npm", evidence["snapshotEcosystem"])
            self.assertEqual("before", evidence["snapshotPhase"])
            self.assertEqual([], evidence["sets"])
            self.assertEqual(9, len(evidence["negativeControls"]))
            self.assertTrue(all(row["status"] == "Pass" for row in evidence["negativeControls"]))

    def test_osv_snapshot_negative_control_failure_blocks_positive_scan(self):
        from unittest.mock import patch
        from dependency_osv_offline import main
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "evidence.json"
            argv = ["offline", "/scanner", str(output), "--parent-network-namespace", "net:[123]"]
            failure = {"status": "Fail", "assessment": "Unavailable", "preflightRejected": False}
            with patch("sys.argv", argv), patch("dependency_osv_offline.verify_network_isolation",
                                               return_value={"namespaceSeparated": True}), \
                    patch("dependency_osv_offline.verify_binary"), \
                    patch("dependency_osv_offline.run_negative_control", return_value=failure), \
                    patch("dependency_osv_offline.run_set") as scan:
                self.assertEqual(1, main())
                scan.assert_not_called()
            evidence = json.loads(output.read_text())
            self.assertEqual("Review required", evidence["status"])
            self.assertFalse(evidence["snapshotVerified"])
            self.assertFalse(evidence["networkIsolationVerified"])
            self.assertEqual([failure], evidence["negativeControls"])
            self.assertEqual([], evidence["sets"])


    def test_central_osv_snapshot_fixture_selects_only_required_ecosystems(self):
        from datetime import datetime, timezone
        from dependency_osv_snapshot import fixture_pilot, validate_manifest, ManifestError, REPOSITORY
        identity = {"repository": REPOSITORY, "revision": "a" * 40, "runId": "123", "runAttempt": "1"}
        now = datetime(2026, 12, 17, 12, tzinfo=timezone.utc)
        result = fixture_pilot(identity, now)
        manifest = result["manifest"]
        self.assertEqual("fixture", manifest["kind"])
        self.assertEqual(3, len(set(r["sha256"] for r in manifest["archives"])))
        self.assertEqual(["npm", "Packagist", "PyPI"], result["allSelected"]["requiredEcosystems"])
        self.assertEqual([["npm"], ["Packagist"], ["PyPI"]],
                         [r["requiredEcosystems"] for r in result["singleSelections"]])
        self.assertEqual(manifest["totalArchiveBytes"],
                         sum(r["verifiedArchiveBytes"] for r in result["singleSelections"]))
        for row in result["singleSelections"]:
            self.assertEqual(1, len(row["verifiedArchives"]))
        with self.assertRaises(ManifestError):
            validate_manifest(manifest, identity, now)

    def test_central_osv_snapshot_manifest_rejects_stale_ambiguous_or_wrong_producer(self):
        from datetime import datetime, timezone, timedelta
        from dependency_osv_snapshot import fixture_pilot, validate_manifest, ManifestError, REPOSITORY
        from dependency_osv_archive import DOWNLOAD_BUDGETS
        identity = {"repository": REPOSITORY, "revision": "a" * 40, "runId": "123", "runAttempt": "1"}
        now = datetime(2026, 12, 17, 12, tzinfo=timezone.utc)
        manifest = fixture_pilot(identity, now)["manifest"]
        for expected in (dict(identity, runId="124"), dict(identity, runAttempt="2"),
                         dict(identity, revision="b" * 40), dict(identity, repository="other/repo")):
            with self.assertRaises(ManifestError):
                validate_manifest(manifest, expected, now, kind="fixture")
        with self.assertRaises(ManifestError):
            validate_manifest(manifest, identity, now + timedelta(days=7, seconds=1), kind="fixture")
        variants = []
        for key, value in (("artifactName", "other"), ("archiveFile", "../npm.zip"), ("source", "wrong"),
                           ("sha256", "bad"), ("archiveBytes", DOWNLOAD_BUDGETS["npm"] + 1),
                           ("sourceLastModified", (now - timedelta(days=8)).isoformat()),
                           ("retrievedAt", (now + timedelta(minutes=6)).isoformat()),
                           ("advisoryCount", True)):
            bad = json.loads(json.dumps(manifest))
            bad["archives"][0][key] = value
            variants.append(bad)
        bad = json.loads(json.dumps(manifest))
        bad["archives"][1] = bad["archives"][0]
        variants.append(bad)
        variants.append(dict(manifest, totalArchiveBytes=0))
        variants.append(dict(manifest, archives=manifest["archives"][:2]))
        for bad in variants:
            with self.subTest(bad=bad), self.assertRaises(ManifestError):
                validate_manifest(bad, identity, now, kind="fixture")

    def test_central_osv_snapshot_publication_and_selective_reverification(self):
        import shutil
        from datetime import datetime, timezone
        from dependency_osv_snapshot import (fixture_archives, manifest_from_acquisition, verify_publication,
                                             verify_selected, ManifestError, REPOSITORY)
        from dependency_osv_archive import BASE
        identity = {"repository": REPOSITORY, "revision": "a" * 40, "runId": "123", "runAttempt": "1"}
        now = datetime(2026, 12, 17, 12, tzinfo=timezone.utc)
        stamp = now.isoformat()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Mock acquisition evidence over tiny local fixtures; no real public database.
            rows = [{**r, "source": BASE + r["ecosystem"] + "/all.zip",
                     "retrievedAt": stamp, "sourceLastModified": stamp} for r in fixture_archives(root)]
            acquisition = {"schemaVersion": 1, "mode": "acquire", "status": "Pass",
                           "liveDatabaseVerified": True, "testedRevision": identity["revision"],
                           "runId": identity["runId"], "runAttempt": identity["runAttempt"],
                           "archives": rows, "completedAt": stamp}
            for bad in (dict(acquisition, mode="fixture"), dict(acquisition, status="Review required"),
                        dict(acquisition, runId="999"), dict(acquisition, liveDatabaseVerified=False)):
                with self.assertRaises(ManifestError):
                    manifest_from_acquisition(bad, identity, now)
            manifest = manifest_from_acquisition(acquisition, identity, now)
            verify_publication(root, manifest, identity, now)
            selected = root / "selected"
            selected.mkdir()
            shutil.copyfile(root / "Packagist.zip", selected / "Packagist.zip")
            verified = verify_selected(selected, manifest, identity, ["Packagist"], now)
            self.assertEqual(["Packagist"], verified["requiredEcosystems"])
            for selection in ([], ["npm"], ["Packagist", "Packagist"], ["unknown"]):
                with self.assertRaises(ManifestError):
                    verify_selected(selected, manifest, identity, selection, now)
            # A valid ZIP for a different ecosystem is not the expected archive.
            shutil.copyfile(root / "npm.zip", selected / "Packagist.zip")
            with self.assertRaises(ManifestError):
                verify_selected(selected, manifest, identity, ["Packagist"], now)
            raw = (root / "PyPI.zip").read_bytes()
            (root / "PyPI.zip").write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
            with self.assertRaises(ManifestError):
                verify_publication(root, manifest, identity, now)

    def test_central_osv_snapshot_record_rejects_unsafe_or_ambiguous_json(self):
        from dependency_osv_snapshot import read_record, ManifestError, MAX_MANIFEST_BYTES
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "manifest.json"
            for raw in (b'{"kind":"live","kind":"fixture"}', b"[]", b" " * (MAX_MANIFEST_BYTES + 1)):
                path.write_bytes(raw)
                with self.assertRaises(ManifestError):
                    read_record(path)
            path.write_text('{"kind":"fixture"}')
            self.assertEqual({"kind": "fixture"}, read_record(path))
            symlink = root / "link"
            symlink.symlink_to(path)
            with self.assertRaises(ManifestError):
                read_record(symlink)


    def test_central_osv_metadata_selects_completed_main_run_and_required_artifacts(self):
        from datetime import datetime, timezone
        from dependency_osv_metadata import fixture_metadata, fixture_pilot, select_plan
        now = datetime(2026, 12, 17, 12, tzinfo=timezone.utc)
        result = fixture_pilot(now)
        plan = result["plan"]
        self.assertEqual([102, 101], result["syntheticCandidateRunIds"])
        self.assertEqual("101", plan["producer"]["runId"])
        self.assertEqual("1", plan["producer"]["runAttempt"])
        self.assertEqual("central-osv-snapshot-manifest", plan["manifestArtifact"]["name"])
        self.assertEqual(["Packagist"], plan["requiredEcosystems"])
        self.assertEqual(["central-osv-packagist"], [r["name"] for r in plan["selectedArchives"]])
        self.assertEqual(3024, plan["plannedArtifactBytes"])
        workflow, runs, metadata = fixture_metadata(now)
        plan = select_plan(workflow, runs, metadata.__getitem__, ["npm", "PyPI"], now)
        self.assertEqual([202, 204], [a["artifactId"] for a in plan["selectedArchives"]])
        self.assertEqual(5024, plan["plannedArtifactBytes"])

    def test_central_osv_metadata_rejects_untrusted_stale_or_ambiguous_runs(self):
        from datetime import datetime, timezone, timedelta
        from dependency_osv_metadata import fixture_metadata, eligible_run, select_plan, PlanError
        now = datetime(2026, 12, 17, 12, tzinfo=timezone.utc)
        workflow, runs, artifacts = fixture_metadata(now)
        valid = runs["workflow_runs"][-1]
        self.assertIsNotNone(eligible_run(valid, 42, now))
        for k, value in (("head_branch", "feature"), ("event", "pull_request"), ("status", "in_progress"),
                         ("conclusion", "failure"), ("path", ".github/workflows/other.yml"),
                         ("workflow_id", 43), ("run_attempt", 2), ("run_attempt", True),
                         ("head_sha", "invalid"), ("repository", {"id": 99, "full_name": "other/repo"}),
                         ("head_repository", {"id": 99, "full_name": "other/repo"}),
                         ("updated_at", (now - timedelta(days=8)).isoformat())):
            with self.subTest(field=k):
                self.assertIsNone(eligible_run(dict(valid, **{k: value}), 42, now))
        def no_request(_):
            self.fail("Ineligible run must not request artifact metadata")
        with self.assertRaises(PlanError):
            select_plan(workflow, runs, no_request, ["Packagist"], now + timedelta(days=8))
        for wrong in (dict(workflow, state="disabled_manually"), dict(workflow, path="wrong"),
                      dict(workflow, url="https://example.invalid/workflow")):
            with self.assertRaises(PlanError):
                select_plan(wrong, runs, no_request, ["Packagist"], now)
        for wrong in (dict(runs, total_count=2), dict(runs, workflow_runs=[valid] * 5)):
            with self.assertRaises(PlanError):
                select_plan(workflow, wrong, no_request, ["Packagist"], now)

    def test_central_osv_metadata_rejects_partial_duplicate_expired_and_mismatched_artifacts(self):
        from copy import deepcopy
        from datetime import datetime, timezone, timedelta
        from dependency_osv_metadata import fixture_metadata, select_plan, PlanError, WRAPPER_ALLOWANCE
        from dependency_osv_archive import DOWNLOAD_BUDGETS
        now = datetime(2026, 12, 17, 12, tzinfo=timezone.utc)
        workflow, runs, metadata = fixture_metadata(now)
        for field, value in (("expired", True), ("digest", "invalid"),
                             ("size_in_bytes", DOWNLOAD_BUDGETS["npm"] + WRAPPER_ALLOWANCE + 1),
                             ("archive_download_url", "https://example.invalid/artifact"),
                             ("expires_at", (now - timedelta(seconds=1)).isoformat()),
                             ("created_at", (now - timedelta(hours=4)).isoformat())):
            bad = deepcopy(metadata)
            bad[101]["artifacts"][1][field] = value
            with self.subTest(field=field), self.assertRaises(PlanError):
                # npm is unselected, but the entire central publication must be consistent.
                select_plan(workflow, runs, bad.__getitem__, ["Packagist"], now)
        for field, value in (("id", 999), ("repository_id", 99), ("head_repository_id", 99),
                             ("head_branch", "feature"), ("head_sha", "c" * 40)):
            bad = deepcopy(metadata)
            bad[101]["artifacts"][1]["workflow_run"][field] = value
            with self.subTest(field=field), self.assertRaises(PlanError):
                select_plan(workflow, runs, bad.__getitem__, ["Packagist"], now)
        bad = deepcopy(metadata)
        bad[101]["artifacts"].pop(1)
        bad[101]["total_count"] -= 1
        with self.assertRaises(PlanError):
            select_plan(workflow, runs, bad.__getitem__, ["Packagist"], now)
        bad = deepcopy(metadata)
        bad[101]["artifacts"].append(bad[101]["artifacts"][0])
        bad[101]["total_count"] += 1
        with self.assertRaises(PlanError):
            select_plan(workflow, runs, bad.__getitem__, ["Packagist"], now)
        bad = deepcopy(metadata)
        bad[101]["total_count"] += 1
        with self.assertRaises(PlanError):
            select_plan(workflow, runs, bad.__getitem__, ["Packagist"], now)

    def test_central_osv_metadata_resolver_only_requests_fixed_public_metadata(self):
        from datetime import datetime, timezone
        from unittest.mock import patch
        from dependency_osv_metadata import (fixture_metadata, public_plan, get_metadata, PlanError,
                                              WORKFLOW_FILE, RUN_QUERY, ARTIFACT_QUERY, API)
        now = datetime(2026, 12, 17, 12, tzinfo=timezone.utc)
        workflow, runs, artifacts = fixture_metadata(now)
        with patch("dependency_osv_metadata.get_metadata",
                   side_effect=[workflow, runs, artifacts[102], artifacts[101]]) as mock:
            result = public_plan(["Packagist"], now)
            self.assertEqual("101", result["producer"]["runId"])
            self.assertEqual(["/actions/workflows/" + WORKFLOW_FILE,
                              "/actions/workflows/42/runs" + RUN_QUERY,
                              "/actions/runs/102/artifacts" + ARTIFACT_QUERY,
                              "/actions/runs/101/artifacts" + ARTIFACT_QUERY],
                             [call.args[0] for call in mock.call_args_list])
        with tempfile.TemporaryDirectory() as tmp, patch("dependency_osv_metadata.capture") as mock:
            root = Path(tmp)
            valid = "/actions/workflows/" + WORKFLOW_FILE
            mock.return_value = (b'{"id":42}\n200', b"", 0, {})
            self.assertEqual({"id": 42}, get_metadata(valid, root))
            args, kwargs = mock.call_args
            self.assertEqual(API + valid, args[0][-1])
            self.assertNotIn("--location", args[0])
            self.assertFalse(any("Authorization" in a for a in args[0]))
            self.assertEqual({"PATH", "HOME"}, set(kwargs["env"]))
            self.assertEqual(15, kwargs["timeout"])
            for bad in ((b'{"id":42}\n302', b"", 0, {}), (b'{"id":42}\n200', b"", 22, {}),
                        (b'{"id":1,"id":2}\n200', b"", 0, {})):
                mock.return_value = bad
                with self.assertRaises(PlanError):
                    get_metadata(valid, root)
            mock.reset_mock()
            for endpoint in ("/actions/artifacts/201/zip", "https://example.invalid", "/actions/runs/101/artifacts"):
                with self.assertRaises(PlanError):
                    get_metadata(endpoint, root)
            mock.assert_not_called()


    def test_central_osv_manifest_gate_fixture_rejections(self):
        from datetime import datetime, timezone
        from dependency_osv_manifest_gate import fixture_pilot
        now = datetime(2026, 12, 17, 12, tzinfo=timezone.utc)
        result, controls = fixture_pilot(now)
        self.assertTrue(result["manifestVerified"])
        self.assertFalse(result["archiveRetrievalPermitted"])
        self.assertFalse(result["readyForScanning"])
        self.assertEqual(["Packagist"], result["requiredEcosystems"])
        self.assertEqual("101", result["producer"]["runId"])
        self.assertEqual(1, len(result["selectedArchives"]))
        expected = result["selectedArchives"][0]["expectedArchive"]
        self.assertEqual("Packagist", expected["ecosystem"])
        self.assertEqual(expected["archiveBytes"], result["selectedInnerArchiveBytes"])
        self.assertEqual({"digestMismatch", "extraMember", "producerMismatch"},
                         {row["case"] for row in controls})
        self.assertTrue(all(row["status"] == "Pass" and row["assessment"] == "Review required"
                            for row in controls))

    def test_central_osv_manifest_gate_rejects_unsafe_wrappers(self):
        from datetime import datetime, timezone
        import stat
        import zipfile
        from dependency_osv_manifest_gate import (fixture_plan, write_fixture_wrapper, plan_with_fixture_wrapper,
                                                   verify_manifest_wrapper, GateError, MAX_MANIFEST_BYTES)
        now = datetime(2026, 12, 17, 12, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wrapper, plan, manifest = fixture_plan(root, now, ["Packagist"])
            payload = json.dumps(manifest).encode()
            for members in ([("../snapshot.json", payload)], [("snapshot.json/", payload)],
                            [("snapshot.json", payload), ("extra", b"x")],
                            [("snapshot.json", b"x" * (MAX_MANIFEST_BYTES + 1))],
                            [("snapshot.json", b'{"kind":"fixture","kind":"live"}')]):
                bad = root / "bad.zip"
                write_fixture_wrapper(bad, members)
                with self.subTest(members=[m[0] for m in members]), self.assertRaises(GateError):
                    verify_manifest_wrapper(bad, plan_with_fixture_wrapper(plan, bad), now, kind="fixture")
            info = zipfile.ZipInfo("snapshot.json")
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            with zipfile.ZipFile(bad, "w") as archive:
                archive.writestr(info, payload)
            with self.assertRaises(GateError):
                verify_manifest_wrapper(bad, plan_with_fixture_wrapper(plan, bad), now, kind="fixture")
            bad.write_bytes(b"not a ZIP")
            with self.assertRaises(GateError):
                verify_manifest_wrapper(bad, plan_with_fixture_wrapper(plan, bad), now, kind="fixture")
            bad.write_bytes(wrapper.read_bytes()[:-1])
            with self.assertRaises(GateError):
                verify_manifest_wrapper(bad, plan, now, kind="fixture")
            link = root / "link.zip"
            link.symlink_to(wrapper)
            with self.assertRaises(GateError):
                verify_manifest_wrapper(link, plan, now, kind="fixture")

    def test_central_osv_manifest_gate_binds_identity_timing_and_wrapper_size(self):
        from copy import deepcopy
        from datetime import datetime, timezone, timedelta
        from dependency_osv_manifest_gate import (fixture_plan, write_fixture_wrapper, plan_with_fixture_wrapper,
                                                   verify_manifest_wrapper, GateError, PlanError, ManifestError)
        now = datetime(2026, 12, 17, 12, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wrapper, plan, manifest = fixture_plan(root, now, ["Packagist"])
            for field, value in (("artifactId", plan["manifestArtifact"]["artifactId"]),
                                 ("downloadUrl", "https://example.invalid/"),
                                 ("expiresAt", now.isoformat()),
                                 ("createdAt", (now - timedelta(hours=4)).isoformat())):
                bad = deepcopy(plan)
                bad["selectedArchives"][0][field] = value
                with self.subTest(field=field), self.assertRaises((GateError, PlanError)):
                    verify_manifest_wrapper(wrapper, bad, now, kind="fixture")
            bad = deepcopy(plan)
            ref = bad["selectedArchives"][0]
            ref["sizeBytes"] = next(r["archiveBytes"] for r in manifest["archives"]
                                    if r["ecosystem"] == "Packagist") - 1
            bad["plannedArtifactBytes"] = bad["manifestArtifact"]["sizeBytes"] + ref["sizeBytes"]
            with self.assertRaises(GateError):
                verify_manifest_wrapper(wrapper, bad, now, kind="fixture")
            bad = deepcopy(plan)
            bad["producer"]["revision"] = "d" * 40
            with self.assertRaises(ManifestError):
                verify_manifest_wrapper(wrapper, bad, now, kind="fixture")
            wrong = deepcopy(manifest)
            early = (now - timedelta(hours=1)).isoformat()
            wrong["createdAt"] = early
            for row in wrong["archives"]:
                row["retrievedAt"] = row["sourceLastModified"] = early
            bad_zip = root / "early.zip"
            write_fixture_wrapper(bad_zip, [("snapshot.json", json.dumps(wrong).encode())])
            with self.assertRaises(GateError):
                verify_manifest_wrapper(bad_zip, plan_with_fixture_wrapper(plan, bad_zip), now, kind="fixture")
            with self.assertRaises(ManifestError):
                verify_manifest_wrapper(wrapper, plan, now)

    def test_central_osv_manifest_gate_live_contract_and_failed_resolution(self):
        from datetime import datetime, timezone
        from unittest.mock import patch
        from dependency_osv_archive import BASE
        from dependency_osv_snapshot import artifact_name
        from dependency_osv_manifest_gate import (fixture_plan, write_fixture_wrapper, plan_with_fixture_wrapper,
                                                   verify_manifest_wrapper, main, PlanError)
        now = datetime.now(timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wrapper, plan, manifest = fixture_plan(root, now, ["Packagist"])
            # Mock a live-shaped manifest only in this test; do not publish or download anything.
            manifest["kind"] = "live"
            for row in manifest["archives"]:
                row["source"] = BASE + row["ecosystem"] + "/all.zip"
                row["artifactName"] = artifact_name(row["ecosystem"], "live")
            write_fixture_wrapper(wrapper, [("snapshot.json", json.dumps(manifest).encode())])
            plan = plan_with_fixture_wrapper(plan, wrapper)
            result = verify_manifest_wrapper(wrapper, plan, now)
            self.assertTrue(result["archiveRetrievalPermitted"])
            self.assertFalse(result["readyForScanning"])
            output = root / "evidence.json"
            argv = ["gate", str(output), "--mode", "verify", "--manifest-zip", str(wrapper),
                    "--ecosystem", "Packagist"]
            with patch("sys.argv", argv), patch("dependency_osv_manifest_gate.public_plan",
                                                side_effect=PlanError("No eligible publication")) as resolver, \
                    patch("dependency_osv_manifest_gate.verify_manifest_wrapper") as gate:
                self.assertEqual(1, main())
                resolver.assert_called_once()
                gate.assert_not_called()
            evidence = json.loads(output.read_text())
            self.assertEqual("Review required", evidence["status"])
            self.assertFalse(evidence["archiveRetrievalPermitted"])
            self.assertFalse(evidence["manifestVerified"])
            self.assertFalse(evidence["artifactBodiesDownloaded"])


    def test_central_osv_manifest_transport_fixture_controls(self):
        from datetime import datetime, timezone
        from dependency_osv_manifest_transport import fixture_pilot
        result, controls, size = fixture_pilot(datetime(2026, 12, 17, 12, tzinfo=timezone.utc))
        self.assertTrue(result["manifestVerified"])
        self.assertFalse(result["archiveRetrievalPermitted"])
        self.assertFalse(result["readyForScanning"])
        self.assertEqual(["Packagist"], result["requiredEcosystems"])
        self.assertEqual(result["manifestArtifact"]["sizeBytes"], size)
        self.assertEqual({"unexpectedRedirectHost": 1, "redirectChain": 2,
                          "shortBody": 2, "digestMismatch": 2},
                         {r["case"]: r["simulatedRequests"] for r in controls})
        self.assertTrue(all(r["status"] == "Pass" and r["assessment"] == "Review required" for r in controls))

    def test_central_osv_manifest_transport_rejects_untrusted_routes_and_response_headers(self):
        from dependency_osv_manifest_transport import signed_storage_url, response, fixture_http, TransportError
        good = "https://fixturestorage.blob.core.windows.net/container/file.zip?sig=synthetic%2Bencoded"
        self.assertEqual(good, signed_storage_url(good))
        for bad in (good.replace("https:", "http:"), good.replace(".net/", ".net.example.invalid/"),
                    good.replace(".net/", ".net:443/"), good.replace("fixturestorage", "user@fixturestorage"),
                    good.replace("fixturestorage", "127.0.0.1"), good.split("?")[0],
                    good + "#fragment", good + '\nheader = "injection"', good + "\\", good + " ",
                    "https://results-receiver.actions.githubusercontent.com/file?x=1"):
            with self.subTest(route=bad), self.assertRaises(TransportError):
                signed_storage_url(bad)
        for raw in (fixture_http(302, extra=[(b"Location", good.encode()), (b"Location", good.encode())]),
                    fixture_http(302, extra=[(b"Content-Encoding", b"gzip")]),
                    fixture_http(302, extra=[(b"Content-Range", b"bytes 0-1/2")]),
                    fixture_http(302, extra=[(b"Transfer-Encoding", b"chunked")]),
                    fixture_http(302, extra=[(b"Content-Length", b"0")]),
                    b"HTTP/1.1 302 Found\r\nLocation: x\r\n folded: bad\r\n\r\n",
                    b"HTTP/1.1 302 Found\r\nContent-Length: 2\r\n\r\nx",
                    b"HTTP/1.1 302 Found\r\nX-Long: " + b"x" * 32769 + b"\r\n\r\n",
                    fixture_http(302, b"x" * 8193),
                    fixture_http(200)):
            with self.assertRaises(TransportError):
                response(raw, 302, 8192)

    def test_central_osv_manifest_transport_keeps_credentials_out_of_argv_env_and_second_request(self):
        from datetime import datetime, timezone
        from unittest.mock import Mock
        from dependency_osv_manifest_gate import fixture_plan
        from dependency_osv_manifest_transport import download_manifest, fixture_http, TransportError
        from dependency_osv_metadata import API
        import subprocess
        now = datetime(2026, 12, 17, 12, tzinfo=timezone.utc)
        token = "synthetic_not_a_real_credential_123"
        url = "https://fixturestorage.blob.core.windows.net/artifacts/manifest.zip?sig=not-real"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wrapper, plan, _ = fixture_plan(root, now, ["Packagist"])
            raw = wrapper.read_bytes()
            mock = Mock(side_effect=[(fixture_http(302, extra=[(b"Location", url.encode())]), b"", 0, {}),
                                     (fixture_http(200, raw), b"", 0, {})])
            self.assertEqual(raw, download_manifest(plan, token, root, now, capture_fn=mock).read_bytes())
            self.assertEqual(2, mock.call_count)
            first, second = mock.call_args_list
            for call in (first, second):
                self.assertEqual({"PATH", "HOME"}, set(call.kwargs["env"]))
                self.assertEqual(15, call.kwargs["timeout"])
                self.assertNotIn(token, repr(call.args))
                self.assertNotIn(url, repr(call.args))
                self.assertNotIn("--location", call.args[0])
                self.assertEqual(["curl", "--disable", "--config", "-"], call.args[0][:4])
                self.assertIn("--max-filesize", call.args[0])
            self.assertIn((API + "/actions/artifacts/").encode(), first.kwargs["stdin_bytes"])
            self.assertIn(("Authorization: Bearer " + token).encode(), first.kwargs["stdin_bytes"])
            self.assertEqual(('url = "' + url + '"\n').encode(), second.kwargs["stdin_bytes"])
            self.assertIn(str(len(raw)), second.args[0])
            mock.reset_mock(side_effect=True)
            with self.assertRaises(TransportError):
                download_manifest(plan, "invalid", root, now, capture_fn=mock)
            mock.assert_not_called()
            mock.side_effect = subprocess.TimeoutExpired(cmd=["curl"], timeout=15, output=url.encode(),
                                                        stderr=token.encode())
            with self.assertRaisesRegex(TransportError, "^Manifest HTTP transfer failed or exceeded bounds$"):
                download_manifest(plan, token, root, now, capture_fn=mock)
            self.assertEqual(1, mock.call_count)

    def test_central_osv_manifest_transport_cli_is_fail_closed(self):
        import os
        from unittest.mock import patch
        from dependency_osv_manifest_transport import main, TOKEN_ENV
        from dependency_osv_metadata import PlanError
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "transport.json"
            args = ["transport", str(output), "--mode", "retrieve", "--ecosystem", "Packagist"]
            with patch("sys.argv", args), patch.dict(os.environ, {}, clear=True), \
                    patch("dependency_osv_manifest_transport.public_plan") as resolver:
                self.assertEqual(1, main())
                resolver.assert_not_called()
            evidence = json.loads(output.read_text())
            self.assertEqual("Review required", evidence["status"])
            self.assertFalse(evidence["manifestTransferAttempted"])
            self.assertFalse(evidence["archiveRetrievalPermitted"])
            token = "synthetic_not_a_real_credential_123"
            with patch("sys.argv", args), patch.dict(os.environ, {TOKEN_ENV: token}, clear=True), \
                    patch("dependency_osv_manifest_transport.public_plan",
                          side_effect=PlanError("No eligible publication")) as resolver, \
                    patch("dependency_osv_manifest_transport.download_manifest") as download:
                self.assertEqual(1, main())
                self.assertNotIn(TOKEN_ENV, os.environ)
                resolver.assert_called_once()
                download.assert_not_called()
            self.assertNotIn(token, output.read_text())
            evidence = json.loads(output.read_text())
            self.assertFalse(evidence["manifestVerified"])
            self.assertFalse(evidence["advisoryArchiveRetrievalAttempted"])
            self.assertFalse(evidence["readyForScanning"])

    def test_bounded_subprocess_capture_accepts_small_stdin_and_preserves_limits(self):
        import os
        import sys
        from dependency_control_capture import capture, CaptureLimitError
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            args = [sys.executable, "-c", "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"]
            value = b"x" * 16384
            raw, err, code, _ = capture(args, cwd=root, env={"PATH": os.defpath}, timeout=3,
                                        stdin_bytes=value, stdout_limit=len(value))
            self.assertEqual((value, b"", 0), (raw, err, code))
            with self.assertRaises(CaptureLimitError):
                capture(args, cwd=root, env={}, timeout=3, stdin_bytes=value, stdout_limit=100)
            with self.assertRaises(CaptureLimitError):
                capture(args, cwd=root, env={}, timeout=3, stdin_bytes=value + b"x")


    def test_central_osv_selected_archive_fixture_controls(self):
        from datetime import datetime, timezone
        from dependency_osv_selected_archives import fixture_pilot
        result, controls = fixture_pilot(datetime(2026, 12, 17, 12, tzinfo=timezone.utc))
        self.assertEqual(["Packagist"], result["requiredEcosystems"])
        self.assertTrue(result["manifestVerified"])
        self.assertTrue(result["selectedArchivesVerified"])
        self.assertFalse(result["archiveRetrievalPermitted"])
        self.assertFalse(result["readyForScanning"])
        self.assertEqual(["Packagist"], [r["ecosystem"] for r in result["verifiedArchives"]])
        self.assertEqual(result["verifiedArchives"][0]["archiveBytes"], result["verifiedArchiveBytes"])
        self.assertEqual(result["verifiedArchives"][0]["wrapperBytes"], result["verifiedArchiveWrapperBytes"])
        self.assertEqual({"outerDigestMismatch": 4, "innerDigestMismatch": 4, "extraWrapperMember": 4,
                          "bodyOverrun": 4, "manifestBlocksArchive": 2},
                         {r["case"]: r["simulatedRequests"] for r in controls})
        self.assertTrue(all(r["assessment"] == "Review required" and r["status"] == "Pass" for r in controls))

    def test_central_osv_selected_archive_retrieves_only_explicit_multiple_ecosystems(self):
        from datetime import datetime, timezone
        from unittest.mock import Mock
        from dependency_osv_manifest_gate import fixture_plan
        from dependency_osv_manifest_transport import fixture_http
        from dependency_osv_selected_archives import retrieve_selected, ArchiveError
        now = datetime(2026, 12, 17, 12, tzinfo=timezone.utc)
        token = "synthetic_only_not_a_real_credential"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest, plan, _ = fixture_plan(root, now, ["npm", "PyPI"])
            queue = []
            for ref in plan["selectedArchives"]:
                url = "https://fixturestorage.blob.core.windows.net/a?fixture=" + str(ref["artifactId"])
                queue.append((ref["downloadUrl"], True, fixture_http(302, extra=[(b"Location", url.encode())])))
                archive_raw = (root / ("wrapper-" + ref["ecosystem"] + ".zip")).read_bytes()
                queue.append((url, False, fixture_http(200, archive_raw)))
            expected = [q[0] for q in queue]
            seen = []
            def fake(args, **kw):
                url, api, raw = queue.pop(0)
                seen.append(url)
                self.assertIn(('url = "' + url + '"\n').encode(), kw["stdin_bytes"])
                self.assertEqual(api, b"Authorization: Bearer " in kw["stdin_bytes"])
                self.assertIn("--globoff", args)
                self.assertNotIn(url, repr(args))
                self.assertNotIn(token, repr(args))
                self.assertEqual({"PATH", "HOME"}, set(kw["env"]))
                if api:
                    self.assertNotIn("stdout_sink", kw)
                    return raw, b"", 0, {}
                for i in range(0, len(raw), 7):
                    kw["stdout_sink"](raw[i:i+7])
                return b"", b"", 0, {}
            with tempfile.TemporaryDirectory(dir=root) as work:
                work = Path(work)
                with self.assertRaises(ArchiveError):
                    retrieve_selected(manifest, plan, token, work, clock=lambda: now, kind="fixture")
                result = retrieve_selected(manifest, plan, token, work, clock=lambda: now,
                                           kind="fixture", capture_fn=fake)
                self.assertEqual(expected, seen)
                self.assertFalse(queue)
                self.assertEqual(["npm", "PyPI"], [r["ecosystem"] for r in result["verifiedArchives"]])
                self.assertEqual({"npm.zip", "PyPI.zip"}, {p.name for p in work.iterdir()})
                self.assertEqual(sum(r["archiveBytes"] for r in result["verifiedArchives"]),
                                 result["verifiedArchiveBytes"])

    def test_central_osv_selected_archive_stream_bounds_and_cleanup(self):
        from datetime import datetime, timezone
        from io import BytesIO
        from unittest.mock import Mock
        from dependency_osv_manifest_gate import fixture_plan, verify_manifest_wrapper
        from dependency_osv_manifest_transport import fixture_http, TransportError
        from dependency_osv_selected_archives import BoundedBody, stream_wrapper, ArchiveError
        from dependency_control_capture import CaptureLimitError
        output = BytesIO()
        body = BoundedBody(output, 3)
        for chunk in [b"HTTP/1.1 200 OK\r\nContent-Length: 3\r", b"\n\r", b"\na", b"bc"]:
            body.feed(chunk)
        body.finish()
        self.assertEqual(b"abc", output.getvalue())
        for raw in (b"HTTP/1.1 200 OK\r\nX-A: " + b"x" * 32772,
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nab",
                    b"HTTP/1.1 302 Found\r\n\r\nabc",
                    b"HTTP/1.1 200 OK\r\nLocation: x\r\n\r\nabc",
                    b"HTTP/1.1 200 OK\r\n\r\nabcd"):
            with self.assertRaises((ArchiveError, TransportError)):
                BoundedBody(BytesIO(), 3).feed(raw)
        body = BoundedBody(BytesIO(), 3)
        body.feed(b"HTTP/1.1 200 OK\r\n\r\nab")
        with self.assertRaises(ArchiveError):
            body.finish()
        now = datetime(2026, 12, 17, 12, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest, plan, _ = fixture_plan(root, now, ["Packagist"])
            selected = verify_manifest_wrapper(manifest, plan, now, kind="fixture")["selectedArchives"][0]
            url = b"https://fixturestorage.blob.core.windows.net/a?fixture=synthetic"
            def fake(args, **kwargs):
                if "stdout_sink" not in kwargs:
                    return fixture_http(302, extra=[(b"Location", url)]), b"", 0, {}
                kwargs["stdout_sink"](b"HTTP/1.1 200 OK\r\n\r\npart")
                raise CaptureLimitError("synthetic transfer failed")
            with self.assertRaises(ArchiveError):
                stream_wrapper(selected, "synthetic_only_not_a_real_credential", root, capture_fn=fake)
            self.assertFalse((root / "Packagist.artifact.zip").exists())

    def test_central_osv_selected_archive_rejects_unsafe_members_and_wrong_metrics(self):
        import stat
        import zipfile
        from copy import deepcopy
        from datetime import datetime, timezone
        from dependency_osv_manifest_gate import fixture_plan, verify_manifest_wrapper, write_fixture_wrapper, sha256_ref
        from dependency_osv_selected_archives import verify_wrapper, ArchiveError
        now = datetime(2026, 12, 17, 12, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest, plan, _ = fixture_plan(root, now, ["Packagist"])
            selected = verify_manifest_wrapper(manifest, plan, now, kind="fixture")["selectedArchives"][0]
            inner = (root / "Packagist.zip").read_bytes()
            wrapper = root / "bad.zip"
            with tempfile.TemporaryDirectory(dir=root) as work:
                work = Path(work)
                def reject(expected, path):
                    bad = deepcopy(expected)
                    raw = path.read_bytes()
                    bad["artifact"].update({"sizeBytes": len(raw), "artifactDigest": sha256_ref(raw)})
                    with self.assertRaises(ArchiveError):
                        verify_wrapper(path, bad, work)
                    self.assertFalse((work / "Packagist.zip").exists())
                for member in ("../Packagist.zip", "Packagist.zip/", "npm.zip"):
                    write_fixture_wrapper(wrapper, [(member, inner)])
                    reject(selected, wrapper)
                write_fixture_wrapper(wrapper, [("Packagist.zip", inner[:-1])])
                reject(selected, wrapper)
                entry = zipfile.ZipInfo("Packagist.zip")
                entry.create_system = 3
                entry.external_attr = (stat.S_IFLNK | 0o777) << 16
                with zipfile.ZipFile(wrapper, "w") as z:
                    z.writestr(entry, inner)
                reject(selected, wrapper)
                wrapper.write_bytes(b"not a zip")
                reject(selected, wrapper)
                good = root / "wrapper-Packagist.zip"
                mismatch = deepcopy(selected)
                mismatch["expectedArchive"]["advisoryCount"] += 1
                reject(mismatch, good)
                mismatch = deepcopy(selected)
                mismatch["expectedArchive"]["expandedBytes"] += 1
                reject(mismatch, good)

    def test_bounded_subprocess_stream_sink_not_retained_and_overflow_stops(self):
        import os
        import sys
        from dependency_control_capture import capture, CaptureLimitError, MAX_STDOUT
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            size = MAX_STDOUT + 50_000
            args = [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'x' * " + str(size) + ")"]
            count = [0]
            def sink(chunk):
                count[0] += len(chunk)
            out, err, code, metrics = capture(args, cwd=root, env={"PATH": os.defpath}, timeout=5,
                                              stdout_limit=size, stdout_sink=sink)
            self.assertEqual((b"", b"", 0), (out, err, code))
            self.assertEqual(size, count[0])
            self.assertEqual(size, metrics["stdoutBytes"])
            count[0] = 0
            with self.assertRaises(CaptureLimitError):
                capture(args, cwd=root, env={}, timeout=5, stdout_limit=50_000, stdout_sink=sink)
            self.assertLessEqual(count[0], 50_000)
            with self.assertRaises(CaptureLimitError):
                capture(args, cwd=root, env={}, timeout=5, stdout_limit=size)

    def test_central_osv_selected_archive_cli_blocks_before_any_archive_request(self):
        import os
        from datetime import datetime, timezone
        from unittest.mock import patch
        from dependency_osv_manifest_gate import fixture_plan
        from dependency_osv_selected_archives import main, TOKEN_ENV
        from dependency_osv_metadata import PlanError
        token = "synthetic_only_not_a_real_credential"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "selected.json"
            args = ["selected", str(output), "--mode", "retrieve", "--ecosystem", "Packagist"]
            with patch("sys.argv", args), patch.dict(os.environ, {}, clear=True), \
                    patch("dependency_osv_selected_archives.public_plan") as resolver:
                self.assertEqual(1, main())
                resolver.assert_not_called()
            with patch("sys.argv", args), patch.dict(os.environ, {TOKEN_ENV: token}, clear=True), \
                    patch("dependency_osv_selected_archives.public_plan", side_effect=PlanError("No eligible snapshot")), \
                    patch("dependency_osv_selected_archives.download_manifest") as download:
                self.assertEqual(1, main())
                download.assert_not_called()
                self.assertNotIn(TOKEN_ENV, os.environ)
            now = datetime.now(timezone.utc)
            wrapper, plan, _ = fixture_plan(root, now, ["Packagist"])
            with patch("sys.argv", args), patch.dict(os.environ, {TOKEN_ENV: token}, clear=True), \
                    patch("dependency_osv_selected_archives.public_plan", return_value=plan), \
                    patch("dependency_osv_selected_archives.download_manifest", return_value=wrapper), \
                    patch("dependency_osv_selected_archives.retrieve_selected") as archives:
                # A synthetic manifest cannot authorize an actual retrieval.
                self.assertEqual(1, main())
                archives.assert_not_called()
            evidence = json.loads(output.read_text())
            self.assertEqual("Review required", evidence["status"])
            self.assertFalse(evidence["archiveRetrievalStageStarted"])
            self.assertFalse(evidence["archiveRetrievalPermitted"])
            self.assertFalse(evidence["selectedArchivesVerified"])
            self.assertFalse(evidence["readyForScanning"])
            self.assertNotIn(token, output.read_text())


    def test_central_selected_offline_stages_only_verified_matching_archive(self):
        from copy import deepcopy
        from datetime import datetime, timezone
        import zipfile
        from dependency_osv_offline import SPECS, VERSIONS, archive_path
        from dependency_osv_selected_offline import receive_fixture, stage_verified, verify_staged, StageError
        now = datetime(2026, 12, 17, 12, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            publish, receive, db = root / "publish", root / "receive", root / "db"
            publish.mkdir()
            receive.mkdir()
            path, plan, result, calls = receive_fixture(publish, receive, now, ["Packagist"])
            self.assertEqual(4, calls)
            self.assertTrue(result["selectedArchivesVerified"])
            self.assertFalse(result["archiveRetrievalPermitted"])
            self.assertEqual({"received-manifest.zip", "Packagist.zip"}, {p.name for p in receive.iterdir()})
            for field, value in (("selectedArchivesVerified", False), ("requiredEcosystems", ["npm"]),
                                 ("verifiedArchiveBytes", 0), ("verifiedArchives", [])):
                wrong = dict(result, **{field: value})
                with self.subTest(field=field), self.assertRaises(StageError):
                    stage_verified(receive, db, path, plan, wrong, now, kind="fixture")
                self.assertFalse(db.exists())
            wrong = deepcopy(result)
            wrong["verifiedArchives"][0]["artifactId"] += 1
            with self.assertRaises(StageError):
                stage_verified(receive, db, path, plan, wrong, now, kind="fixture")
            (receive / "npm.zip").write_bytes(b"unexpected")
            with self.assertRaises(StageError):
                stage_verified(receive, db, path, plan, result, now, kind="fixture")
            (receive / "npm.zip").unlink()
            file = receive / "Packagist.zip"
            raw = file.read_bytes()
            file.unlink()
            file.symlink_to(publish / "Packagist.zip")
            with self.assertRaises(StageError):
                stage_verified(receive, db, path, plan, result, now, kind="fixture")
            file.unlink()
            file.write_bytes(raw)
            stage = stage_verified(receive, db, path, plan, result, now, kind="fixture")
            self.assertEqual(stage, verify_staged(db, path, plan, now, kind="fixture"))
            self.assertEqual({"received-manifest.zip"}, {p.name for p in receive.iterdir()})
            self.assertEqual({"Packagist"}, {p.name for p in (db / "osv-scalibr").iterdir()})
            self.assertFalse(archive_path(db, "npm").exists())
            self.assertFalse(archive_path(db, "PyPI").exists())
            _, name, advisory = next(spec for spec in SPECS if spec[0] == "Packagist")
            with zipfile.ZipFile(archive_path(db, "Packagist")) as archive:
                data = json.loads(archive.read(advisory + ".json"))
            self.assertEqual(name, data["affected"][0]["package"]["name"])
            self.assertEqual([VERSIONS[0]], data["affected"][0]["versions"])

    def test_central_selected_offline_preflight_and_post_scan_integrity_guards(self):
        from datetime import datetime, timezone
        from unittest.mock import patch
        from dependency_network_isolation import IsolationError
        from dependency_osv_offline import archive_path
        from dependency_osv_selected_offline import (receive_fixture, stage_verified, verify_staged,
                                                     guarded_set, reject_changed_stage, StageError)
        now = datetime(2026, 12, 17, 12, tzinfo=timezone.utc)
        parent = "net:[123]"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            publish, receive, db = root / "publish", root / "receive", root / "db"
            publish.mkdir()
            receive.mkdir()
            path, plan, result, _ = receive_fixture(publish, receive, now, ["Packagist"])
            stage = stage_verified(receive, db, path, plan, result, now, kind="fixture")
            with patch("dependency_osv_selected_offline.verify_network_isolation"), \
                    patch("dependency_osv_selected_offline.run_set") as scan:
                controls = reject_changed_stage(db, path, plan, stage, parent, lambda: now)
                self.assertEqual(3, len(controls))
                self.assertTrue(all(c["status"] == "Pass" and c["preflightRejected"] for c in controls))
                scan.assert_not_called()
            self.assertEqual(stage, verify_staged(db, path, plan, now, kind="fixture"))
            with patch("dependency_osv_selected_offline.verify_network_isolation",
                       side_effect=IsolationError("Unexpected external network route")), \
                    patch("dependency_osv_selected_offline.run_set") as scan:
                with self.assertRaises(IsolationError):
                    guarded_set(Path("/scanner"), db, path, plan, stage, 0, parent, clock=lambda: now)
                scan.assert_not_called()
            with patch("dependency_osv_selected_offline.verify_network_isolation",
                       side_effect=[{}, IsolationError("Unexpected external network route")]), \
                    patch("dependency_osv_selected_offline.run_set", return_value={"controls": []}) as scan:
                with self.assertRaises(IsolationError):
                    guarded_set(Path("/scanner"), db, path, plan, stage, 0, parent, clock=lambda: now)
                scan.assert_called_once_with(Path("/scanner"), db, 0, required=["Packagist"])
            def mutate(*args, **kwargs):
                p = archive_path(db, "Packagist")
                raw = p.read_bytes()
                p.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
                return {"controls": []}
            with patch("dependency_osv_selected_offline.verify_network_isolation"), \
                    patch("dependency_osv_selected_offline.run_set", side_effect=mutate) as scan:
                with self.assertRaisesRegex(StageError, "fingerprint changed"):
                    guarded_set(Path("/scanner"), db, path, plan, stage, 1, parent, clock=lambda: now)
                scan.assert_called_once()

    def test_osv_selected_offline_scanner_input_and_result_scope(self):
        from unittest.mock import patch
        from dependency_osv_offline import fixture, evaluate, run_set, SPECS, EvidenceError
        required = ["Packagist"]
        _, name, advisory = next(spec for spec in SPECS if spec[0] == "Packagist")
        for index in (0, 1):
            data = fixture(index, required)
            packages = data["results"][0]["packages"]
            self.assertEqual(["Packagist"], [row["package"]["ecosystem"] for row in packages])
            if index == 0:
                packages[0]["vulnerabilities"] = [{"id": advisory}]
            raw = json.dumps(data).encode()
            self.assertEqual(["Pass"], [row["status"] for row in evaluate(raw, int(index == 0), index, required)])
            with self.assertRaises(EvidenceError):
                evaluate(raw, int(index == 0), index)
            def fake(args, **kw):
                self.assertIn("--offline", args)
                self.assertIn("--no-resolve", args)
                self.assertNotIn("--download-offline-databases", args)
                source = Path(args[args.index("--lockfile") + 1].removeprefix("osv-scanner:"))
                self.assertEqual(fixture(index, required), json.loads(source.read_text()))
                self.assertEqual({"PATH", "HOME", "XDG_CACHE_HOME", "TMPDIR"}, set(kw["env"]))
                return raw, b"", int(index == 0), {}
            with tempfile.TemporaryDirectory() as tmp, patch("dependency_osv_offline.capture", side_effect=fake):
                result = run_set(Path("/scanner"), Path(tmp), index, required)
                self.assertEqual([name], [row["package"] for row in result["controls"]])
        for invalid in ([], ["npm", "npm"], ["unsupported"]):
            with self.assertRaises(EvidenceError):
                fixture(0, invalid)

    def test_central_selected_offline_cli_requires_isolation_and_all_guards(self):
        from unittest.mock import patch
        from dependency_network_isolation import IsolationError
        from dependency_osv_offline import fixture, evaluate, SPECS
        from dependency_osv_selected_offline import main
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "selected-offline.json"
            argv = ["selected-offline", "/scanner", str(output), "--parent-network-namespace", "net:[123]"]
            with patch("sys.argv", argv), patch("dependency_osv_selected_offline.verify_network_isolation",
                                                side_effect=IsolationError("Unexpected external network route")), \
                    patch("dependency_osv_selected_offline.verify_binary") as verify, \
                    patch("dependency_osv_selected_offline.receive_fixture") as receive:
                self.assertEqual(1, main())
                verify.assert_not_called()
                receive.assert_not_called()
            evidence = json.loads(output.read_text())
            self.assertFalse(evidence["networkIsolationVerified"])
            self.assertFalse(evidence["stageVerified"])
            def mocked_scan(binary, db, index, required):
                self.assertEqual(["Packagist"], required)
                self.assertEqual({"Packagist"}, {p.name for p in (db / "osv-scalibr").iterdir()})
                data = fixture(index, required)
                if index == 0:
                    advisory = next(a for e, _, a in SPECS if e == "Packagist")
                    data["results"][0]["packages"][0]["vulnerabilities"] = [{"id": advisory}]
                return {"controls": evaluate(json.dumps(data).encode(), int(index == 0), index, required)}
            with patch("sys.argv", argv), patch("dependency_osv_selected_offline.verify_network_isolation", return_value={}), \
                    patch("dependency_osv_selected_offline.verify_binary"), \
                    patch("dependency_osv_selected_offline.run_set", side_effect=mocked_scan) as scan:
                self.assertEqual(0, main())
                self.assertEqual(2, scan.call_count)
            evidence = json.loads(output.read_text())
            self.assertEqual("Pass", evidence["status"])
            self.assertTrue(evidence["stageVerified"])
            self.assertTrue(evidence["archivesUnchanged"])
            self.assertTrue(evidence["networkIsolationVerified"])
            self.assertEqual(4, evidence["simulatedRequests"])
            self.assertFalse(evidence["liveDatabaseVerified"])
            self.assertFalse(evidence["advisoryArchiveBodiesDownloaded"])
            self.assertFalse(evidence["readyForScanning"])


if __name__ == "__main__":
    unittest.main()
