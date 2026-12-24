"""Offline synthetic registry signature and runtime boundary checks."""
import base64
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
import dependency_container_verifier_credentials_preflight as p


def signed(key=None):
    key = key if key is not None else ec.generate_private_key(ec.SECP256R1())
    der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    signature = key.sign(("npm@" + p.metadata.VERSION + ":" + p.EXPECTED_SRI).encode("ascii"),
                         ec.ECDSA(hashes.SHA256()))
    data = {"name": "npm", "version": p.metadata.VERSION, "engines": {"node": p.metadata.ENGINES},
            "dist": {"tarball": p.metadata.ARCHIVE, "integrity": p.EXPECTED_SRI,
                     "signatures": [{"keyid": p.KEY_ID, "sig": base64.b64encode(signature).decode()}]}}
    return data, base64.b64encode(der).decode()


class CredentialsTests(unittest.TestCase):
    def test_node_version_boundaries(self):
        for version, expected in (("22.22.1", False), ("22.22.2", True), ("23.0.0", False),
                                  ("24.14.9", False), ("24.15.0", True), ("25.99.99", False),
                                  ("26.0.0", True), ("27.0.0", True)):
            self.assertEqual(p.node_requirement(("v" + version + "\n").encode())["declaredRequirementMet"], expected)
        for value in (b"v26.0.0-rc.1", b"node 24", b"v24.15.0\nunexpected"):
            with self.assertRaisesRegex(ValueError, "node_version_unavailable"):
                p.node_requirement(value)

    def test_registry_signature_crypto(self):
        data, key = signed()
        with patch.object(p, "KEY", key):
            self.assertTrue(p.registry_signature(data)["registrySignatureMatchesReviewedCorepackKey"])
        with self.assertRaisesRegex(ValueError, "registry_signature_mismatch"):
            p.registry_signature(data)

    def test_reject_changed_integrity_and_identity(self):
        data, key = signed()
        data["dist"]["integrity"] = "sha512-" + base64.b64encode(b"x" * 64).decode()
        with patch.object(p, "KEY", key), self.assertRaisesRegex(ValueError, "observed_integrity_changed"):
            p.registry_signature(data)
        data["version"] = "other"
        with self.assertRaisesRegex(ValueError, "candidate_identity"):
            p.registry_signature(data)

    def test_reject_wrong_duplicate_missing_key(self):
        data, _ = signed()
        sig = data["dist"]["signatures"][0]
        for rows, reason in (([], "registry_signature_missing"),
                             ([{**sig, "keyid": "unknown"}], "reviewed_key_signature_unavailable"),
                             ([sig, sig], "reviewed_key_signature_unavailable"),
                             ([{**sig, "sig": "not base64"}], "signature_format")):
            data["dist"]["signatures"] = rows
            with self.assertRaisesRegex(ValueError, reason):
                p.registry_signature(data)

    def test_signature_inventory_bounded_and_filtered(self):
        data, _ = signed()
        sig = data["dist"]["signatures"][0]
        other = "SHA256:" + base64.b64encode(b"x" * 32).decode().rstrip("=")
        data["dist"]["signatures"] = [sig, sig, {"keyid": other, "sig": "not reported"},
                                      {"keyid": "untrusted text\n"}, {"keyid": "SHA256:" + "B" * 43}]
        row = p.signature_inventory(data)
        self.assertEqual(row["signatureCount"], 5)
        self.assertEqual(row["reviewedKeyMatchCount"], 2)
        self.assertEqual(row["invalidKeyIdCount"], 2)
        self.assertEqual(row["reportedKeyIds"], sorted([other, p.KEY_ID]))
        self.assertNotIn("untrusted", json.dumps(row))
        self.assertNotIn("not reported", json.dumps(row))
        for rows in (None, [], [sig] * 9, "invalid"):
            data["dist"]["signatures"] = rows
            self.assertEqual(p.signature_inventory(data), {"inventoryAvailable": False})

    @patch.object(p, "runtime")
    @patch.object(p.metadata.Transport, "request")
    def test_unreviewed_key_remains_unavailable_with_inventory(self, request, runtime):
        data, _ = signed()
        other = "SHA256:" + base64.b64encode(b"y" * 32).decode().rstrip("=")
        data["dist"]["signatures"][0]["keyid"] = other
        request.return_value = data
        runtime.return_value = {"available": True, "declaredRequirementMet": True}
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "result.json"
            with patch.object(p, "approved"), patch("sys.argv", ["probe", str(file)]):
                self.assertEqual(p.main(), 1)
            report = json.loads(file.read_text())
        request.assert_called_once_with(p.metadata.METADATA)
        self.assertEqual(report["failureCode"], "reviewed_key_signature_unavailable")
        self.assertEqual(report["registrySignatureInventory"]["reportedKeyIds"], [other])
        self.assertEqual(report["registrySignatureInventory"]["reviewedKeyMatchCount"], 0)
        for field in ("registrySignatureMatchesReviewedCorepackKey", "registryTrustAnchorAuthenticated",
                      "publisherSignatureVerified", "archiveIntegrityVerified", "runtimeCompatibilityVerified",
                      "downloadAuthorized", "verifierTrusted", "scannerExecuted"):
            self.assertFalse(report[field])

    def test_duplicate_signature_evidence_identical_and_distinct(self):
        private = ec.generate_private_key(ec.SECP256R1())
        data, key = signed(private)
        first = data["dist"]["signatures"][0]
        second = signed(private)[0]["dist"]["signatures"][0]
        with patch.object(p, "KEY", key):
            for rows, comparison in (([first, first], "Identical"), ([first, second], "Distinct")):
                data["dist"]["signatures"] = rows
                result = p.duplicate_signature_evidence(data)
                self.assertEqual(result["comparison"], comparison)
                self.assertEqual(result["validCount"], 2)
                self.assertEqual(result["invalidCount"], 0)
                self.assertNotIn(first["sig"], json.dumps(result))
                with self.assertRaisesRegex(ValueError, "reviewed_key_signature_unavailable"):
                    p.registry_signature(data)

    def test_duplicate_signature_evidence_invalid_malformed_unavailable(self):
        data, key = signed()
        first = data["dist"]["signatures"][0]
        wrong = signed()[0]["dist"]["signatures"][0]
        with patch.object(p, "KEY", key):
            data["dist"]["signatures"] = [first, wrong]
            result = p.duplicate_signature_evidence(data)
            self.assertEqual(result["comparison"], "Distinct")
            self.assertEqual(result["validCount"], 1)
            self.assertEqual(result["invalidCount"], 1)
            data["dist"]["signatures"] = [first, {**first, "sig": "bad"}]
            result = p.duplicate_signature_evidence(data)
            self.assertEqual(result["comparison"], "Unavailable")
            self.assertEqual(result["malformedCount"], 1)
            self.assertEqual(result["validCount"], 1)
        data["dist"]["signatures"] = [first, first]
        with patch.object(p, "registry_signature", side_effect=ImportError):
            result = p.duplicate_signature_evidence(data)
            self.assertEqual(result["comparison"], "Identical")
            self.assertEqual(result["unavailableCount"], 2)
            self.assertEqual(result["validCount"], 0)
        for rows in ([first], [first] * 3, [first, {**first, "keyid": "other"}]):
            data["dist"]["signatures"] = rows
            self.assertEqual(p.duplicate_signature_evidence(data), {"applicable": False})

    @patch.object(p, "runtime")
    @patch.object(p.metadata.Transport, "request")
    def test_duplicate_valid_rows_do_not_change_main_failure(self, request, runtime):
        data, key = signed()
        data["dist"]["signatures"] *= 2
        request.return_value = data
        runtime.return_value = {"available": True, "declaredRequirementMet": True}
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "result.json"
            with patch.object(p, "approved"), patch.object(p, "KEY", key), patch("sys.argv", ["probe", str(file)]):
                self.assertEqual(p.main(), 1)
            report = json.loads(file.read_text())
        request.assert_called_once_with(p.metadata.METADATA)
        self.assertEqual(report["status"], "Unavailable")
        self.assertEqual(report["failureCode"], "reviewed_key_signature_unavailable")
        self.assertEqual(report["duplicateSignatureEvidence"]["validCount"], 2)
        for field in ("registrySignatureMatchesReviewedCorepackKey", "registryTrustAnchorAuthenticated",
                      "publisherSignatureVerified", "archiveIntegrityVerified", "runtimeCompatibilityVerified",
                      "downloadAuthorized", "verifierTrusted", "scannerExecuted"):
            self.assertFalse(report[field])

    def test_attestation_not_followed_or_asserted(self):
        data, _ = signed()
        self.assertFalse(p.attestation_marker(data)["attestationMetadataPresent"])
        data["dist"]["attestations"] = {"url": "https://elsewhere.invalid/private", "provenance": {}}
        row = p.attestation_marker(data)
        self.assertTrue(row["attestationMetadataPresent"])
        self.assertFalse(row["expectedAttestationLocatorReported"])
        self.assertNotIn("elsewhere", json.dumps(row))

    def test_dispatch_scope(self):
        env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": p.metadata.REPO,
               "GITHUB_REPOSITORY_ID": "1483418602", "GITHUB_REF": "refs/heads/main",
               "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
               "GITHUB_WORKFLOW_REF": p.metadata.REPO + "/" + p.WORKFLOW + "@refs/heads/main",
               "VERIFIER_CREDENTIALS_CONFIRMED": "true"}
        p.approved(env)
        for key in env:
            with self.assertRaisesRegex(ValueError, "dispatch_rejected"):
                p.approved({**env, key: ""})

    @patch.object(p, "runtime")
    @patch.object(p.metadata.Transport, "request")
    def test_main_only_fixed_metadata_and_no_assurance(self, request, runtime):
        data, key = signed()
        request.return_value = data
        runtime.return_value = {"available": True, "declaredRequirementMet": True}
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "result.json"
            with patch.object(p, "approved"), patch.object(p, "KEY", key), patch("sys.argv", ["probe", str(file)]):
                self.assertEqual(p.main(), 0)
            report = json.loads(file.read_text())
        request.assert_called_once_with(p.metadata.METADATA)
        self.assertTrue(report["registrySignatureMatchesReviewedCorepackKey"])
        for field in ("publisherSignatureVerified", "registryTrustAnchorAuthenticated",
                      "archiveIntegrityVerified", "runtimeCompatibilityVerified", "downloadAuthorized", "verifierTrusted"):
            self.assertFalse(report[field])

    @patch.object(p, "runtime")
    @patch.object(p.metadata.Transport, "request")
    def test_rejected_dispatch_never_runs(self, request, runtime):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "result.json"
            with patch.object(p.os, "environ", {}), patch("sys.argv", ["probe", str(file)]):
                self.assertEqual(p.main(), 1)
            report = json.loads(file.read_text())
        runtime.assert_not_called()
        request.assert_not_called()
        self.assertEqual(report["failureCode"], "dispatch_rejected")


if __name__ == "__main__":
    unittest.main()
