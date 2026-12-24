"""Offline tests of public attestation metadata inventory and transport bounds."""
import base64
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import dependency_container_verifier_attestation_preflight as p


def row(kind=p.PUBLISH, subject=p.SUBJECT, digest=p.EXPECTED_DIGEST, predicate=None):
    statement = {"_type": "https://in-toto.io/Statement/v1",
                 "predicateType": predicate if predicate is not None else kind,
                 "subject": [{"name": subject, "digest": {"sha512": digest}}],
                 "predicate": {"untrusted": "https://elsewhere.invalid/private"}}
    return {"predicateType": kind, "bundle": {"dsseEnvelope": {
        "payloadType": "application/vnd.in-toto+json",
        "payload": base64.b64encode(json.dumps(statement).encode()).decode(),
        "signatures": [{"sig": "synthetic-only"}]},
        "verificationMaterial": {"tlogEntries": [{"untrusted": "private"}]}}}


def response(data, status="200 OK", extra=""):
    body = json.dumps(data).encode()
    return (f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n{extra}\r\n").encode() + body


class AttestationTests(unittest.TestCase):
    def test_recognized_metadata_counts_and_no_untrusted_output(self):
        report = p.inventory({"attestations": [row(), row(p.PROVENANCE, digest=p.EXPECTED_SRI[7:])]})
        self.assertEqual(report["publishSubjectDigestClaimCount"], 1)
        self.assertEqual(report["provenanceSubjectDigestClaimCount"], 1)
        self.assertEqual(report["recognizedEnvelopeRows"], 2)
        self.assertEqual(report["signatureMaterialPresentRows"], 2)
        self.assertEqual(report["transparencyEntriesPresentRows"], 2)
        self.assertNotIn("private", json.dumps(report))
        self.assertNotIn("synthetic-only", json.dumps(report))
        self.assertNotIn(p.EXPECTED_DIGEST, json.dumps(report))

    def test_mismatched_subject_digest_and_predicate(self):
        report = p.inventory({"attestations": [
            row(subject="pkg:npm/other@12.2.3"), row(p.PROVENANCE, digest="wrong"),
            row(predicate=p.PROVENANCE), row("unexpected")]})
        self.assertEqual(report["publishSubjectDigestClaimCount"], 0)
        self.assertEqual(report["provenanceSubjectDigestClaimCount"], 0)
        self.assertEqual(report["malformedRows"], 1)
        self.assertEqual(report["unrecognizedRows"], 1)

    def test_bounds_and_invalid_statement(self):
        for data in ({}, {"attestations": "untrusted"}, {"attestations": [row()] * 9}):
            with self.assertRaisesRegex(ValueError, "attestation_rows"):
                p.inventory(data)
        for value in ("not base64", "A" * 90000,
                      base64.b64encode(b'{"_type":"x","_type":"y"}').decode()):
            r = row()
            r["bundle"]["dsseEnvelope"]["payload"] = value
            self.assertEqual(p.inventory({"attestations": [r]})["malformedRows"], 1)
        self.assertEqual(p.inventory({"attestations": []})["rowCount"], 0)

    @patch.object(p, "capture")
    def test_transport_single_fixed_get(self, capture):
        data = {"attestations": [row()]}
        capture.return_value = (response(data), b"", 0, {"stdoutBytes": 400, "stderrBytes": 0})
        transport = p.Transport(Path("/tmp"))
        self.assertEqual(transport.request(), data)
        with self.assertRaisesRegex(ValueError, "request_scope"):
            transport.request()
        capture.assert_called_once()
        args = capture.call_args.args[0]
        self.assertEqual(args[-1], p.ENDPOINT)
        self.assertEqual([x for x in args if x.startswith("https://")], [p.ENDPOINT])
        self.assertIn("--disable", args)
        self.assertIn("--max-filesize", args)
        self.assertIn("--max-redirs", args)
        self.assertIn("GET", args)
        for flag in ("--location", "-L", "--user", "--oauth2-bearer", "--head", "--data"):
            self.assertNotIn(flag, args)
        self.assertEqual(capture.call_args.kwargs["stdout_limit"], p.MAX_GET)
        self.assertEqual(set(capture.call_args.kwargs["env"]), {"PATH", "HOME"})

    @patch.object(p, "capture")
    def test_transport_rejects_redirect_partial_and_other_responses(self, capture):
        for raw in (response({}, "302 Found", "Location: https://elsewhere.invalid/\r\n"),
                    response({}, "206 Partial Content"), response({}, extra="Link: <https://elsewhere.invalid/>\r\n"),
                    response({}, extra="Content-Type: application/json\r\n"),
                    b"x" * (p.MAX_GET + 1)):
            capture.return_value = (raw, b"", 0, {})
            with self.assertRaisesRegex(ValueError, "response_rejected"):
                p.Transport(Path("/tmp")).request()

    @patch.object(p, "capture")
    def test_capture_failures_do_not_retry(self, capture):
        for error in (p.CaptureLimitError("untrusted"), subprocess.TimeoutExpired(["curl"], 1)):
            capture.reset_mock()
            capture.side_effect = error
            transport = p.Transport(Path("/tmp"))
            with self.assertRaises(ValueError):
                transport.request()
            with self.assertRaisesRegex(ValueError, "request_scope"):
                transport.request()
            capture.assert_called_once()

    def test_dispatch_scope(self):
        env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": p.REPO,
               "GITHUB_REPOSITORY_ID": "1483418602", "GITHUB_REF": "refs/heads/main",
               "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
               "GITHUB_WORKFLOW_REF": p.REPO + "/" + p.WORKFLOW + "@refs/heads/main",
               "VERIFIER_ATTESTATION_CONFIRMED": "true"}
        p.approved(env)
        for field in env:
            with self.assertRaisesRegex(ValueError, "dispatch_rejected"):
                p.approved({**env, field: ""})

    @patch.object(p.Transport, "request")
    def test_main_metadata_only_never_asserts_trust(self, request):
        for rows, expected in (([row(), row(p.PROVENANCE)], 0), ([row()], 1),
                               ([], 1), ([row(), row(), row(p.PROVENANCE)], 1)):
            request.reset_mock()
            request.return_value = {"attestations": rows}
            with tempfile.TemporaryDirectory() as tmp:
                output = Path(tmp) / "result.json"
                with patch.object(p, "approved"), patch("sys.argv", ["probe", str(output)]):
                    self.assertEqual(p.main(), expected)
                report = json.loads(output.read_text())
            request.assert_called_once_with()
            self.assertEqual(report["status"], "Review required" if expected == 0 else "Unavailable")
            for field in ("attestationCryptographicallyVerified", "publisherSignatureVerified",
                          "registryTrustAnchorAuthenticated", "archiveIntegrityVerified",
                          "runtimeCompatibilityVerified", "downloadAuthorized", "verifierTrusted", "scannerExecuted"):
                self.assertFalse(report[field])

    @patch.object(p.Transport, "request")
    def test_unapproved_dispatch_never_requests(self, request):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "result.json"
            with patch.object(p.os, "environ", {}), patch("sys.argv", ["probe", str(output)]):
                self.assertEqual(p.main(), 1)
            report = json.loads(output.read_text())
        request.assert_not_called()
        self.assertEqual(report["failureCode"], "dispatch_rejected")


if __name__ == "__main__":
    unittest.main()
