"""Synthetic inventory tests: no imports or execution of candidate tools."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import dependency_container_verifier_inventory as p


class InventoryTests(unittest.TestCase):
    def test_npm_known_manifest_only(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            cli = root / "bin/npm-cli.js"
            cli.parent.mkdir()
            cli.write_text("throw new Error('must not run')")
            (root / "package.json").write_text(json.dumps({"name": "npm", "version": "10.9.9"}))
            pkg = root / "node_modules/@sigstore/verify/package.json"
            pkg.parent.mkdir(parents=True)
            pkg.write_text(json.dumps({"name": "@sigstore/verify", "version": "2.1.1"}))
            result = p.npm_inventory(cli)
            self.assertEqual(result["npm"], "10.9.9")
            self.assertEqual(result["bundled"]["@sigstore/verify"], "2.1.1")
            self.assertIsNone(result["bundled"]["sigstore"])

    def test_outside_symlink_and_oversize(self):
        with tempfile.TemporaryDirectory() as folder:
            parent = Path(folder)
            root = parent / "npm"
            root.mkdir()
            outside = parent / "other.json"
            outside.write_text('{"name":"npm","version":"11.0.0"}')
            path = root / "package.json"
            path.symlink_to(outside)
            self.assertIsNone(p.read_version(root, "package.json", "npm"))
            path.unlink()
            path.write_bytes(b" " * (p.MAX_MANIFEST + 1))
            self.assertIsNone(p.read_version(root, "package.json", "npm"))
            path.write_text('{"name":"other","version":"1.0.0"}')
            self.assertIsNone(p.read_version(root, "package.json", "npm"))

    def test_version_sanitization(self):
        for value in ("https://somewhere", "1\nsecret", 7, "", "1" * 65):
            self.assertIsNone(p.clean_version(value))
        self.assertEqual(p.clean_version("4.6.0"), "4.6.0")

    @patch.object(p.importlib.metadata, "version")
    def test_python_allowlist_only(self, version):
        version.side_effect = lambda name: "4.6.0" if name == "sigstore" else None
        row = p.python_inventory()
        self.assertEqual(row["sigstore"], "4.6.0")
        self.assertEqual(set(row), set(p.PY_NAMES))
        self.assertEqual(version.call_count, len(p.PY_NAMES))

    @patch.object(p, "npm_inventory")
    @patch.object(p, "python_inventory")
    @patch.object(p.shutil, "which")
    def test_inventory_never_grants_assurance(self, which, python, npm):
        which.return_value = "/example/tool"
        python.return_value = {"sigstore": "4.6.0"}
        npm.return_value = {"npm": "10.9.9"}
        result = p.collect()
        self.assertTrue(result["cosignOnPath"])
        self.assertFalse(result["verifierTrusted"])
        self.assertFalse(result["publisherSignatureVerified"])
        self.assertFalse(result["downloadAuthorized"])
        self.assertEqual(result["vulnerabilityAssessment"], "Not assessed")

    def test_dispatch_guard(self):
        env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": p.REPO,
               "GITHUB_REPOSITORY_ID": "1483418602", "GITHUB_REF": "refs/heads/main",
               "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
               "GITHUB_WORKFLOW_REF": p.REPO + "/" + p.WORKFLOW + "@refs/heads/main",
               "VERIFIER_INVENTORY_CONFIRMED": "true"}
        p.approved(env)
        for key in env:
            with self.subTest(key=key), self.assertRaises(ValueError):
                p.approved({**env, key: ""})


if __name__ == "__main__":
    unittest.main()
