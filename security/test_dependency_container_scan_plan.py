"""Offline tests; no live downloads/scanner execution."""
import copy
import unittest
from unittest.mock import patch
from datetime import datetime, timezone, timedelta
import dependency_container_scan_plan as p


NOW = datetime(2026, 12, 23, 12, tzinfo=timezone.utc)
DB = {"status": "active", "schemaVersion": "v6.1.11", "built": "2026-12-23T06:20:21Z",
      "path": "vulnerability-db_v6.1.11_2026-12-23T00:18:35Z_1798006821.tar.zst",
      "checksum": "sha256:" + "a"*64}


def release():
    return {"tag_name": p.RELEASE, "draft": False, "prerelease": False, "assets": [
        {"name": k, "size": v[0], "digest": v[1], "id": v[2],
         "browser_download_url": "https://github.com/anchore/grype/releases/download/" + p.RELEASE + "/" + k}
        for k, v in p.ASSETS.items()]}


class ContainerPlanTest(unittest.TestCase):
    def check_no_assurance(self, r):
        for key in ("downloadAuthorized", "scannerExecuted", "signatureVerified", "databaseVerified",
                    "runtimeIsolationVerified", "readyForScanning", "imageExecuted"):
            self.assertIs(r[key], False)
        self.assertEqual(r["vulnerabilityAssessment"], "Not assessed")

    def test_budget_is_not_authorization(self):
        r = p.plan(p.IMAGE, release(), DB, 180_000_000, NOW)
        self.assertEqual(r["status"], "Within proposed budget")
        self.assertEqual(r["plannedMaximumBytes"], 322_689_303)
        self.check_no_assurance(r)

    def test_approved_budget_and_observed_size(self):
        self.assertEqual((p.IMAGE_CAP, p.TOOL_CAP, p.DB_CAP, p.OTHER_CAP, p.TOTAL_CAP),
                         (120_000_000, 40_000_000, 250_000_000, 5_000_000, 400_000_000))
        # HEAD Content-Length from the 23 December metadata-only run.
        r = p.plan(p.IMAGE, release(), DB, 241_386_685, NOW)
        self.assertEqual(r["status"], "Within proposed budget")
        self.assertEqual(r["plannedMaximumBytes"], 384_075_988)
        self.check_no_assurance(r)
        r = p.plan(p.IMAGE, release(), DB, 250_000_000, NOW)
        self.assertEqual(r["status"], "Within proposed budget")
        self.assertEqual(r["plannedMaximumBytes"], 392_689_303)
        self.check_no_assurance(r)
        r = p.plan(p.IMAGE, release(), DB, 250_000_001, NOW)
        self.assertEqual(r["status"], "Not assessed")
        self.check_no_assurance(r)

    def test_aggregate_guard_independent_of_component_caps(self):
        # The fixed image/tool sizes cannot exceed the aggregate on their own.
        # Lower the aggregate in this offline test to exercise the separate gate.
        with patch.object(p, "TOTAL_CAP", 384_075_987):
            r = p.plan(p.IMAGE, release(), DB, 241_386_685, NOW)
        self.assertEqual(r["status"], "Not assessed")
        self.check_no_assurance(r)

    def test_missing_database_size(self):
        r = p.plan(p.IMAGE, release(), DB, None, NOW)
        self.assertEqual(r["status"], "Review required")
        self.check_no_assurance(r)

    def test_wrong_or_mutable_image(self):
        for k in p.IMAGE:
            row = dict(p.IMAGE, **{k: None})
            r = p.plan(row, release(), DB, 1, NOW)
            self.assertEqual(r["status"], "Not assessed")
            self.check_no_assurance(r)

    def test_changed_or_missing_asset(self):
        for k in ("size", "digest", "id", "browser_download_url"):
            r = release()
            r["assets"][0][k] = None
            self.assertEqual(p.plan(p.IMAGE, r, DB, 1, NOW)["status"], "Not assessed")
        for mutate in (lambda a: a.pop(), lambda a: a.append(copy.deepcopy(a[0]))):
            r = release()
            mutate(r["assets"])
            self.assertEqual(p.plan(p.IMAGE, r, DB, 1, NOW)["status"], "Not assessed")

    def test_nonstable_release(self):
        for k, v in (("tag_name", "latest"), ("draft", True), ("prerelease", True)):
            r = dict(release(), **{k: v})
            self.assertEqual(p.plan(p.IMAGE, r, DB, 1, NOW)["status"], "Not assessed")

    def test_db_bounds_and_staleness(self):
        for size in (0, -1, True, p.DB_CAP + 1, "100"):
            self.assertEqual(p.plan(p.IMAGE, release(), DB, size, NOW)["status"], "Not assessed")
        for date in (NOW - timedelta(days=1), NOW + timedelta(days=4), NOW.replace(tzinfo=None)):
            self.assertEqual(p.plan(p.IMAGE, release(), DB, 1, date)["status"], "Not assessed")

    def test_db_path_and_metadata(self):
        for overrides in ({"path": "../" + DB["path"]}, {"path": "https://example.org/" + DB["path"]},
                          {"path": DB["path"] + "?x=1"}, {"schemaVersion": "v7.0.0"},
                          {"schemaVersion": "v6.1.12"}, {"checksum": "sha256:bad"},
                          {"status": "inactive"}, {"built": "2026-02-30T00:00:00Z"}):
            r = p.plan(p.IMAGE, release(), dict(DB, **overrides), 1, NOW)
            self.assertEqual(r["status"], "Not assessed")
            self.check_no_assurance(r)


if __name__ == "__main__":
    unittest.main()
