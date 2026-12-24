"""Offline range-preflight regression tests; no real network."""
import base64
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import dependency_container_verifier_range_preflight as p
from dependency_control_capture import CaptureLimitError

ROOT = Path("/tmp")
GOOD = (b"HTTP/2 206\r\nContent-Type: application/octet-stream\r\n"
        b"Content-Length: 1\r\nContent-Range: bytes 0-0/4000000\r\n\r\n\x1f")


def meta():
    return {"name": "npm", "version": p.metadata.VERSION,
            "engines": {"node": p.metadata.ENGINES},
            "dist": {"tarball": p.metadata.ARCHIVE,
                     "integrity": "sha512-" + base64.b64encode(b"a" * 64).decode()}}


class RangeTests(unittest.TestCase):
    def test_exact_range(self):
        self.assertEqual(p.parse_range(GOOD), 4_000_000)
        self.assertEqual(p.parse_range(GOOD.replace(b"4000000", b"5000001")), 5_000_001)

    def test_reject_ignored_redirect_or_unsatisfiable(self):
        for status in (b"200", b"302", b"416"):
            with self.subTest(status=status), self.assertRaisesRegex(ValueError, "range_not_honored"):
                p.parse_range(GOOD.replace(b"206", status))

    def test_reject_invalid_or_ambiguous_range(self):
        candidates = [
            GOOD.replace(b"0-0/4000000", b"0-1/4000000"),
            GOOD.replace(b"0-0/4000000", b"0-0/*"),
            GOOD.replace(b"0-0/4000000", b"0-0/1"),
            GOOD.replace(b"Content-Range:", b"X-Content-Range:"),
            GOOD.replace(b"Content-Length: 1", b"Content-Length: 2"),
            GOOD.replace(b"Content-Length: 1\r\n", b""),
            GOOD.replace(b"Content-Length: 1", b"Content-Length: 1\r\nContent-Length: 1"),
            GOOD.replace(b"Content-Range:", b"Content-Range: bytes 0-0/4000000\r\nContent-Range:"),
            GOOD.replace(b"Content-Length: 1", b"Content-Length: 1\r\nTransfer-Encoding: chunked"),
            GOOD.replace(b"Content-Length: 1", b"Content-Length: 1\r\nContent-Encoding: gzip"),
            GOOD.replace(b"Content-Length: 1", b"Content-Length: 1\r\nLocation: https://example.org"),
            GOOD.replace(b"application/octet-stream", b"multipart/byteranges"),
            GOOD[:-1], GOOD + b"x", GOOD + b"x" * p.MAX_HEAD,
        ]
        for raw in candidates:
            with self.subTest(raw=raw[:120]), self.assertRaises(ValueError):
                p.parse_range(raw)

    @patch.object(p, "capture")
    def test_range_fixed_request(self, capture):
        capture.return_value = (GOOD, b"not logged", 0, {"stdoutBytes": len(GOOD)})
        record = {"completed": False}
        self.assertEqual(p.range_once(ROOT, record), 4_000_000)
        args = capture.call_args.args[0]
        self.assertEqual(args[-1], p.metadata.ARCHIVE)
        self.assertEqual(args[args.index("--range") + 1], "0-0")
        self.assertEqual(args[args.index("--max-filesize") + 1], "1")
        for flag in ("--location", "--retry", "--compressed", "--output"):
            self.assertNotIn(flag, args)
        self.assertEqual(capture.call_args.kwargs["stdout_limit"], p.MAX_HEAD + 1)
        self.assertEqual(set(capture.call_args.kwargs["env"]), {"PATH", "HOME"})
        self.assertTrue(record["completed"])
        self.assertEqual(record["acceptedPayloadBytes"], 1)
        self.assertNotIn("not logged", json.dumps(record))
        capture.assert_called_once()

    @patch.object(p, "capture")
    def test_abort_on_curl_failure_or_capture_limit(self, capture):
        record = {"completed": False}
        capture.return_value = (GOOD, b"", 63, {})
        with self.assertRaisesRegex(ValueError, "range_curl_failed"):
            p.range_once(ROOT, record)
        self.assertFalse(record["completed"])
        self.assertNotIn("acceptedPayloadBytes", record)
        capture.side_effect = CaptureLimitError("not logged")
        with self.assertRaisesRegex(ValueError, "range_capture_limit"):
            p.range_once(ROOT, record)
        self.assertEqual(capture.call_count, 2)

    @patch.object(p, "capture")
    def test_curl_minimum_version(self, capture):
        for version in (b"curl 8.3.0 (Linux)", b"bad", b"curl 7.99.9 (Linux)"):
            capture.return_value = (version, b"", 0, {})
            with self.assertRaisesRegex(ValueError, "curl_size_limit_unavailable"):
                p.check_curl(ROOT)
        capture.return_value = (b"curl 8.4.0 (Linux)", b"", 0, {})
        p.check_curl(ROOT)

    @patch.object(p, "range_once")
    @patch.object(p.metadata.Transport, "request")
    @patch.object(p, "check_curl")
    def test_metadata_validated_before_range(self, curl, request, probe):
        request.return_value = {**meta(), "version": "latest"}
        with self.assertRaisesRegex(ValueError, "candidate_identity"):
            p.collect(ROOT, {})
        probe.assert_not_called()
        request.return_value = meta()
        probe.return_value = 5_000_001
        report = {}
        result = p.collect(ROOT, report)
        self.assertFalse(result["archiveAloneFitsOverhead"])
        self.assertFalse(result["trustMaterialAndTotalCostVerified"])
        self.assertEqual(result["archiveRangeAdvertisedBytes"], 5_000_001)
        self.assertTrue(report["curlSizeLimitSupported"])
        request.assert_called_with(p.metadata.METADATA)
        probe.assert_called_once()

    @patch.object(p.metadata.Transport, "request")
    @patch.object(p, "check_curl", side_effect=p.metadata.PreflightError("curl_size_limit_unavailable"))
    def test_no_network_without_size_limit(self, curl, request):
        with self.assertRaisesRegex(ValueError, "curl_size_limit_unavailable"):
            p.collect(ROOT, {})
        request.assert_not_called()

    def test_dispatch_guard(self):
        env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": p.metadata.REPO,
               "GITHUB_REPOSITORY_ID": "1483418602", "GITHUB_REF": "refs/heads/main",
               "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
               "GITHUB_WORKFLOW_REF": p.metadata.REPO + "/" + p.WORKFLOW + "@refs/heads/main",
               "VERIFIER_RANGE_CONFIRMED": "true"}
        p.approved(env)
        for key in env:
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "dispatch_rejected"):
                p.approved({**env, key: ""})

    @patch.object(p, "collect")
    def test_unapproved_dispatch_and_report(self, collect):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "result.json"
            with patch.object(p.os, "environ", {}), patch("sys.argv", ["probe", str(out)]):
                self.assertEqual(p.main(), 1)
            report = json.loads(out.read_text())
        collect.assert_not_called()
        self.assertEqual(report["failureCode"], "dispatch_rejected")
        for key in ("downloadAuthorized", "scannerExecuted", "verifierTrusted",
                    "publisherSignatureVerified", "dispatchApproved"):
            self.assertFalse(report[key])


if __name__ == "__main__":
    unittest.main()
