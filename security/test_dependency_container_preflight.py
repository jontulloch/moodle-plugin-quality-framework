"""Offline tests: never contact the scanner publisher."""
import json
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import dependency_container_preflight as p
from dependency_container_scan_plan import ASSETS, DB_CAP

NOW = datetime(2026, 12, 23, 12, tzinfo=timezone.utc)


def fixture():
    release = {"id": p.RELEASE_ID, "immutable": True, "tag_name": p.RELEASE,
               "draft": False, "prerelease": False, "assets": [
                   {"name": name, "size": size, "digest": digest, "id": asset_id,
                    "browser_download_url": "https://github.com/anchore/grype/releases/download/" + p.RELEASE + "/" + name}
                   for name, (size, digest, asset_id) in ASSETS.items()]}
    return [
        release,
        {"ref": "refs/tags/" + p.RELEASE, "object": {"type": "tag", "sha": p.TAG_SHA, "url": p.GETS[2]}},
        {"sha": p.TAG_SHA, "tag": p.RELEASE, "object": {"type": "commit", "sha": p.COMMIT_SHA, "url": p.GETS[3]},
         "verification": {"verified": False}},
        {"sha": p.COMMIT_SHA, "verification": {"verified": True}},
        {"status": "active", "schemaVersion": p.SCHEMA, "built": "2026-12-23T00:18:35Z",
         "path": "vulnerability-db_v6.1.11_2026-12-23T00:18:35Z_1798006821.tar.zst",
         "checksum": "sha256:" + "a" * 64},
    ]


class Fake(p.Transport):
    def __init__(self, rows, size=190_000_000):
        super().__init__(Path("/tmp"))
        self.rows = rows
        self.size = size
        self.calls = []

    def request(self, url, head=False):
        self.calls.append((url, head))
        return self.size if head else self.rows[p.GETS.index(url)]


class PreflightTests(unittest.TestCase):
    def test_exact_scope(self):
        t = Fake(fixture())
        result = p.collect(t, NOW)
        self.assertEqual(t.calls, [(url, False) for url in p.GETS] + [(t.archive, True)])
        self.assertEqual(result["archiveHeadBytes"], 190_000_000)
        self.assertFalse(result["tagSignatureReportedVerified"])
        self.assertFalse(result["planning"]["downloadAuthorized"])
        self.assertFalse(result["planning"]["readyForScanning"])
        self.assertEqual(result["planning"]["vulnerabilityAssessment"], "Not assessed")

    def test_observed_database_size_fits_revised_plan(self):
        result = p.collect(Fake(fixture(), 241_386_685), NOW)
        self.assertEqual(result["archiveHeadBytes"], 241_386_685)
        self.assertEqual(result["planning"]["status"], "Within proposed budget")
        self.assertEqual(result["planning"]["plannedMaximumBytes"], 384_075_988)
        self.assertFalse(result["planning"]["downloadAuthorized"])
        self.assertFalse(result["planning"]["readyForScanning"])
        self.assertEqual(result["planning"]["vulnerabilityAssessment"], "Not assessed")

    def test_budget_exceeded_still_not_authorized(self):
        result = p.collect(Fake(fixture(), DB_CAP + 1), NOW)
        self.assertEqual(result["archiveHeadBytes"], DB_CAP + 1)
        self.assertEqual(result["planning"]["status"], "Not assessed")
        self.assertFalse(result["planning"]["downloadAuthorized"])

    def test_bad_metadata_stops_before_head(self):
        for index, key, value in [(0, "immutable", False), (1, "ref", "other"), (2, "sha", "other"),
                                  (3, "verification", {"verified": False}), (4, "schemaVersion", "v6.2.0"),
                                  (4, "path", "../elsewhere"), (4, "built", "2026-12-01T00:00:00Z")]:
            with self.subTest(key=key):
                rows = fixture()
                rows[index][key] = value
                fake = Fake(rows)
                with self.assertRaises(ValueError):
                    p.collect(fake, NOW)
                self.assertFalse(any(head for _, head in fake.calls))

    def test_json_parser(self):
        body = json.dumps({"status": "active"}).encode()
        raw = b"HTTP/2 200\r\nContent-Type: application/json\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
        self.assertEqual(p.parse(raw), {"status": "active"})
        for invalid in (raw.replace(b"200", b"302"), raw + b"x", raw.replace(b"application/json", b"text/html"),
                        b"HTTP/2 200\r\nContent-Type: application/json\r\n\r\n{\"a\":1,\"a\":2}"):
            with self.assertRaises(ValueError):
                p.parse(invalid)

    def test_head_parser(self):
        header = b"HTTP/2 200\r\nContent-Type: application/octet-stream\r\nContent-Length: 200000001\r\n"
        self.assertEqual(p.parse(header + b"\r\n", True), 200_000_001)
        for tail in (b"Content-Length: 42\r\n\r\n", b"Location: https://example.org\r\n\r\n",
                     b"Content-Range: bytes 0-1/3\r\n\r\n", b"Content-Encoding: gzip\r\n\r\n",
                     b"Transfer-Encoding: chunked\r\n\r\n", b"\r\nbody"):
            with self.assertRaises(ValueError):
                p.parse(header + tail, True)
        for invalid in (header.replace(b"200000001", b"0"), header.replace(b"200000001", b"-1"),
                        header.replace(b"application/octet-stream", b"text/html"),
                        b"HTTP/2 200\r\nContent-Type: application/zstd\r\n"):
            with self.assertRaises(ValueError):
                p.parse(invalid + b"\r\n", True)

    @patch.object(p, "capture")
    def test_transport_head_only_and_no_credentials(self, capture):
        t = p.Transport(Path("/tmp"))
        listing = fixture()[4]
        archive = p.DB_BASE + listing["path"]
        with self.assertRaises(ValueError):
            t.request(archive, head=True)
        t.set_archive(listing, NOW)
        with self.assertRaises(ValueError):
            t.request(archive)
        capture.return_value = (b"HTTP/2 200\r\nContent-Type: application/zstd\r\nContent-Length: 100\r\n\r\n", b"", 0, {})
        self.assertEqual(t.request(archive, head=True), 100)
        args = capture.call_args.args[0]
        self.assertEqual(args[:2], ["curl", "--disable"])
        self.assertIn("--head", args)
        self.assertNotIn("--location", args)
        self.assertNotIn("--request", args)
        self.assertEqual(set(capture.call_args.kwargs["env"]), {"PATH", "HOME"})
        self.assertEqual(capture.call_args.kwargs["stdout_limit"], p.MAX_HEAD)
        with self.assertRaises(ValueError):
            t.request(archive, head=True)
        self.assertEqual(capture.call_count, 1)

    def test_dispatch_guard(self):
        env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": p.REPO,
               "GITHUB_REPOSITORY_ID": "1483418602", "GITHUB_REF": "refs/heads/main",
               "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
               "GITHUB_WORKFLOW_REF": p.REPO + "/" + p.WORKFLOW + "@refs/heads/main",
               "CONTAINER_PREFLIGHT_CONFIRMED": "true", "GITHUB_SHA": "a" * 40, "GITHUB_RUN_ID": "123"}
        p.approved(env)
        for key in env:
            with self.subTest(key=key), self.assertRaises(ValueError):
                p.approved({**env, key: ""})


if __name__ == "__main__":
    unittest.main()
