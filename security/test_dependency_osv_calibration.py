"""Calibration controls: per-ecosystem archive and manifest limits stay consistent."""
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from dependency_osv_archive import (
    BASE, DOWNLOAD_BUDGETS, ENTRY_BUDGETS, EXPANDED_BUDGETS,
    EvidenceError, MAX_ENTRIES, MAX_EXPANDED, archive_structure_limits, inspect_archive,
)
from dependency_osv_snapshot import (
    REPOSITORY, ManifestError, make_manifest, validate_manifest, verify_selected, fixture_archives,
)


class ArchiveCalibrationTest(unittest.TestCase):
    def test_measured_structure_fits_fixed_limits(self):
        measured = {"npm": (234574, 399218414), "Packagist": (7651, 28272887),
                    "PyPI": (27311, 84026104)}
        for ecosystem, (count, expanded) in measured.items():
            with self.subTest(ecosystem=ecosystem):
                self.assertLess(count, ENTRY_BUDGETS[ecosystem])
                self.assertLess(expanded, EXPANDED_BUDGETS[ecosystem])
        self.assertEqual(archive_structure_limits(), (MAX_ENTRIES, MAX_EXPANDED))
        self.assertEqual(DOWNLOAD_BUDGETS, {"npm": 300000000, "Packagist": 20000000, "PyPI": 50000000})
        with self.assertRaises(EvidenceError):
            archive_structure_limits("unknown")

    def test_inspection_enforces_ecosystem_caps_before_opening_members(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "archive.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("OSV-A.json", '{"id":"OSV-A"}')
                archive.writestr("OSV-B.json", '{"id":"OSV-B"}')
            expected = inspect_archive(path)
            self.assertEqual(expected["advisoryCount"], 2)
            for ecosystem in ENTRY_BUDGETS:
                with self.subTest(ecosystem=ecosystem):
                    with patch.dict(ENTRY_BUDGETS, {ecosystem: 2}):
                        self.assertEqual(inspect_archive(path, ecosystem=ecosystem), expected)
                    with patch.dict(ENTRY_BUDGETS, {ecosystem: 1}), patch.object(
                            zipfile.ZipFile, "open", side_effect=AssertionError("member opened")):
                        with self.assertRaisesRegex(EvidenceError, "entry count"):
                            inspect_archive(path, ecosystem=ecosystem)
                    with patch.dict(EXPANDED_BUDGETS, {ecosystem: expected["expandedBytes"]}):
                        self.assertEqual(inspect_archive(path, ecosystem=ecosystem), expected)
                    with patch.dict(EXPANDED_BUDGETS, {ecosystem: expected["expandedBytes"] - 1}), patch.object(
                            zipfile.ZipFile, "open", side_effect=AssertionError("member opened")):
                        with self.assertRaisesRegex(EvidenceError, "Expanded archive"):
                            inspect_archive(path, ecosystem=ecosystem)

    def test_manifest_caps_agree_with_acquisition_and_selected_verification(self):
        now = datetime.now(timezone.utc)
        stamp = now.isoformat()
        identity = {"repository": REPOSITORY, "revision": "a" * 40, "runId": "1", "runAttempt": "1"}
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            rows = [{**row, "source": BASE + row["ecosystem"] + "/all.zip",
                     "sourceLastModified": stamp, "retrievedAt": stamp}
                    for row in fixture_archives(root)]
            manifest = make_manifest(rows, identity, stamp, now, kind="live")
            for row in manifest["archives"]:
                ecosystem = row["ecosystem"]
                for metric, limit in (("advisoryCount", ENTRY_BUDGETS[ecosystem]),
                                      ("expandedBytes", EXPANDED_BUDGETS[ecosystem])):
                    saved = row[metric]
                    row[metric] = limit
                    validate_manifest(manifest, identity, now)
                    row[metric] = limit + 1
                    with self.assertRaises(ManifestError):
                        validate_manifest(manifest, identity, now)
                    row[metric] = saved
            for ecosystem in ENTRY_BUDGETS:
                with patch("dependency_osv_snapshot.inspect_archive", wraps=inspect_archive) as check:
                    result = verify_selected(root, manifest, identity, [ecosystem], now)
                    self.assertEqual(result["requiredEcosystems"], [ecosystem])
                    self.assertEqual(check.call_args.kwargs["ecosystem"], ecosystem)


if __name__ == "__main__":
    unittest.main()
