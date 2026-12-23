"""Offline checks using synthetic material, no verifier or network."""
import hashlib
import unittest
from unittest.mock import patch

import dependency_container_publisher_plan as p


def asset(data):
    return (len(data), "sha256:" + hashlib.sha256(data).hexdigest(), 1)


def manifest(digest=None):
    return ((digest or p.ASSETS[p.ARCHIVE][1][7:]) + "  " + p.ARCHIVE + "\n").encode()


class PublisherPlanTests(unittest.TestCase):
    def inspection(self, checksums, bundle=b"fixture-bundle", actual_checksums=None, actual_bundle=None):
        with patch.object(p, "ASSETS", {**p.ASSETS, p.CHECKSUMS: asset(checksums), p.BUNDLE: asset(bundle)}):
            return p.inspect_material(checksums if actual_checksums is None else actual_checksums,
                                      bundle if actual_bundle is None else actual_bundle)

    def test_expected_identity_and_blocker(self):
        row = p.contract()
        self.assertEqual(row["certificateIdentity"],
                         "https://github.com/anchore/grype/.github/workflows/release.yaml@refs/heads/main")
        self.assertEqual(row["oidcIssuer"], "https://token.actions.githubusercontent.com")
        self.assertEqual(row["minimumTransparencyEntries"], 1)
        self.assertTrue(row["requireIndependentTrustedRoot"])
        self.assertFalse(row["candidateFitsOverhead"])
        self.assertEqual(row["status"], "Review required")

    def test_matching_material_not_signature(self):
        row = self.inspection(manifest())
        self.assertTrue(row["checksumMaterialMatched"])
        self.assertTrue(row["bundleMaterialMatched"])
        self.assertTrue(row["manifestArchiveDigestMatched"])
        for key in ("verifierTrusted", "publisherSignatureVerified", "archiveVerified",
                    "downloadAuthorized", "scannerExecuted"):
            self.assertFalse(row[key])
        self.assertEqual(row["vulnerabilityAssessment"], "Not assessed")

    def test_mismatched_material(self):
        for kwargs in ({"actual_checksums": b"x"}, {"actual_bundle": b"fixture-bundlf"},
                       {"actual_bundle": bytearray(b"fixture-bundle")}):
            with self.subTest(kwargs=kwargs):
                row = self.inspection(manifest(), **kwargs)
                self.assertFalse(row["manifestArchiveDigestMatched"])

    def test_invalid_or_ambiguous_manifest(self):
        for data in (manifest("a" * 64), manifest() * 2, manifest().replace(b"grype_", b"../grype_"),
                     b"bad", b"\xff", b""):
            with self.subTest(data=data):
                row = self.inspection(data)
                self.assertFalse(row["manifestArchiveDigestMatched"])
                self.assertFalse(row["publisherSignatureVerified"])

    def test_other_safe_filename_and_binary_marker(self):
        data = b"a" * 64 + b"  other.tar.gz\n" + manifest().replace(b"  ", b" *")
        self.assertTrue(self.inspection(data)["manifestArchiveDigestMatched"])


if __name__ == "__main__":
    unittest.main()
