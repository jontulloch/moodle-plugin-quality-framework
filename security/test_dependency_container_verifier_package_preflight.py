"""Offline metadata and scope tests."""
import base64
import unittest
from pathlib import Path
from unittest.mock import patch

import dependency_container_verifier_package_preflight as p

INTEGRITY = "sha512-" + base64.b64encode(b"x" * 64).decode()


def metadata():
    return {"name": "npm", "version": p.VERSION, "engines": {"node": p.ENGINES},
            "dist": {"tarball": p.ARCHIVE, "integrity": INTEGRITY}}


class Fake:
    def __init__(self, data, size=4_000_000):
        self.data, self.size, self.calls = data, size, []

    def request(self, url, head=False):
        self.calls.append((url, head))
        return self.size if head else self.data


class CandidateTests(unittest.TestCase):
    def test_fixed_scope_and_cost(self):
        for size, fits in ((4_000_000, True), (5_000_001, False)):
            t = Fake(metadata(), size)
            result = p.collect(t)
            self.assertEqual(t.calls, [(p.METADATA, False), (p.ARCHIVE, True)])
            self.assertEqual(result["archiveAloneFitsOverhead"], fits)
            self.assertFalse(result["trustMaterialAndTotalCostVerified"])

    def test_bad_identity_no_head(self):
        for row in ({**metadata(), "version": "latest"}, {**metadata(), "deprecated": "yes"},
                    {**metadata(), "engines": {"node": "*"}},
                    {**metadata(), "dist": {"tarball": "https://example.org", "integrity": INTEGRITY}},
                    {**metadata(), "dist": {"tarball": p.ARCHIVE, "integrity": "sha512-bad"}}):
            t = Fake(row)
            with self.assertRaises(ValueError):
                p.collect(t)
            self.assertEqual(t.calls, [(p.METADATA, False)])

    def test_gzip_head_explicit_only(self):
        raw = b"HTTP/2 200\r\nContent-Type: application/gzip\r\nContent-Length: 100\r\n\r\n"
        with self.assertRaises(ValueError):
            p.parse(raw, head=True)
        self.assertEqual(p.parse(raw, head=True, head_types=("application/gzip",)), 100)
        with self.assertRaises(ValueError):
            p.parse(raw + b"body", head=True, head_types=("application/gzip",))

    @patch.object(p, "capture")
    def test_transport_no_archive_get_or_redirect(self, capture):
        t = p.Transport(Path("/tmp"))
        for url, head in ((p.ARCHIVE, False), (p.ARCHIVE, True), ("https://example.org", False)):
            with self.assertRaises(ValueError):
                t.request(url, head=head)
        capture.assert_not_called()
        capture.return_value = (b"HTTP/2 200\r\nContent-Type: application/json\r\n\r\n{}", b"", 0, {})
        t.request(p.METADATA)
        capture.return_value = (b"HTTP/2 200\r\nContent-Type: application/gzip\r\nContent-Length: 100\r\n\r\n", b"", 0, {})
        self.assertEqual(t.request(p.ARCHIVE, head=True), 100)
        args = capture.call_args.args[0]
        self.assertIn("--head", args)
        self.assertNotIn("--location", args)
        self.assertEqual(set(capture.call_args.kwargs["env"]), {"PATH", "HOME"})
        with self.assertRaises(ValueError):
            t.request(p.ARCHIVE, head=True)

    def test_dispatch_guard(self):
        env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": p.REPO,
               "GITHUB_REPOSITORY_ID": "1483418602", "GITHUB_REF": "refs/heads/main",
               "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
               "GITHUB_WORKFLOW_REF": p.REPO + "/" + p.WORKFLOW + "@refs/heads/main",
               "VERIFIER_METADATA_CONFIRMED": "true"}
        p.approved(env)
        for key in env:
            with self.subTest(key=key), self.assertRaises(ValueError):
                p.approved({**env, key: ""})


if __name__ == "__main__":
    unittest.main()
