"""Fixed public npm attestation metadata inventory; no verification or acquisition."""
import argparse
import base64
import binascii
import json
import os
import subprocess
import tempfile
from pathlib import Path

from dependency_container_preflight import MAX_GET, parse
from dependency_control_capture import CaptureLimitError, capture
from dependency_packages import unique
from dependency_container_verifier_credentials_preflight import EXPECTED_SRI
from dependency_container_verifier_package_preflight import REPO, VERSION, PreflightError

WORKFLOW = ".github/workflows/container-verifier-attestation-preflight.yml"
ENDPOINT = "https://registry.npmjs.org/-/npm/v1/attestations/npm@12.2.3"
PUBLISH = "https://github.com/npm/attestation/tree/main/specs/publish/v0.1"
PROVENANCE = "https://slsa.dev/provenance/v1"
SUBJECT = "pkg:npm/npm@" + VERSION
EXPECTED_DIGEST = base64.b64decode(EXPECTED_SRI[7:], validate=True).hex()
MAX_PAYLOAD = 65536
MAX_ROWS = 8


def approved(env):
    expected = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": REPO,
                "GITHUB_REPOSITORY_ID": "1483418602", "GITHUB_REF": "refs/heads/main",
                "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_WORKFLOW_REF": REPO + "/" + WORKFLOW + "@refs/heads/main",
                "VERIFIER_ATTESTATION_CONFIRMED": "true"}
    if any(env.get(k) != v for k, v in expected.items()):
        raise PreflightError("dispatch_rejected")


class Transport:
    """A single hardcoded GET; no parameter permitting another destination."""
    def __init__(self, root):
        self.root = root
        self.records = []

    def request(self):
        if self.records:
            raise PreflightError("request_scope")
        record = {"request": "fixed_attestation_metadata", "completed": False}
        self.records.append(record)
        args = ["curl", "--disable", "--silent", "--fail", "--proto", "=https",
                "--noproxy", "*", "--max-redirs", "0", "--connect-timeout", "5",
                "--max-time", "15", "--request", "GET", "--include", "--max-filesize",
                str(MAX_GET), "--header", "Accept-Encoding: identity",
                "--header", "Accept: application/json", ENDPOINT]
        try:
            raw, _, status, metrics = capture(
                args, cwd=self.root, env={"PATH": os.defpath, "HOME": str(self.root)},
                timeout=20, stdout_limit=MAX_GET)
        except CaptureLimitError:
            raise PreflightError("capture_limit") from None
        except subprocess.TimeoutExpired:
            raise PreflightError("capture_timeout") from None
        except (OSError, RuntimeError, subprocess.SubprocessError):
            raise PreflightError("transport_unavailable") from None
        record["curlExitCode"] = status
        record["metrics"] = {k: metrics[k] for k in ("elapsedMs", "stdoutBytes", "stderrBytes")
                             if k in metrics}
        if status:
            raise PreflightError("curl_failed")
        try:
            data = parse(raw)
        except (ValueError, UnicodeError, RecursionError):
            raise PreflightError("response_rejected") from None
        record["completed"] = True
        return data


def statement(envelope):
    if not isinstance(envelope, dict) or envelope.get("payloadType") != "application/vnd.in-toto+json":
        raise PreflightError("statement_format")
    payload = envelope.get("payload")
    if not isinstance(payload, str) or not 1 <= len(payload) <= 4 * ((MAX_PAYLOAD + 2) // 3):
        raise PreflightError("statement_format")
    try:
        raw = base64.b64decode(payload, validate=True)
        if not 0 < len(raw) <= MAX_PAYLOAD or base64.b64encode(raw).decode("ascii") != payload:
            raise ValueError()
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    except (ValueError, binascii.Error, UnicodeError, RecursionError):
        raise PreflightError("statement_format") from None
    if not isinstance(data, dict) or data.get("_type") not in (
            "https://in-toto.io/Statement/v0.1", "https://in-toto.io/Statement/v1"):
        raise PreflightError("statement_format")
    return data


def inventory(data):
    """Emit only bounded counts of unauthenticated, recognized claims."""
    rows = data.get("attestations") if isinstance(data, dict) else None
    if not isinstance(rows, list) or len(rows) > MAX_ROWS:
        raise PreflightError("attestation_rows")
    report = {"rowCount": len(rows), "publishRows": 0, "provenanceRows": 0,
              "unrecognizedRows": 0, "malformedRows": 0,
              "recognizedEnvelopeRows": 0, "publishSubjectDigestClaimCount": 0,
              "provenanceSubjectDigestClaimCount": 0, "signatureMaterialPresentRows": 0,
              "verificationMaterialPresentRows": 0,
              "transparencyEntriesPresentRows": 0}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("predicateType"), str):
            report["malformedRows"] += 1
            continue
        kind = row["predicateType"]
        if kind not in (PUBLISH, PROVENANCE):
            report["unrecognizedRows"] += 1
            continue
        prefix = "publish" if kind == PUBLISH else "provenance"
        report[prefix + "Rows"] += 1
        bundle = row.get("bundle")
        if not isinstance(bundle, dict):
            report["malformedRows"] += 1
            continue
        envelope = bundle.get("dsseEnvelope")
        try:
            claim = statement(envelope)
            if claim.get("predicateType") != kind:
                raise PreflightError("statement_format")
        except PreflightError:
            report["malformedRows"] += 1
            continue
        report["recognizedEnvelopeRows"] += 1
        signatures = envelope.get("signatures")
        if isinstance(signatures, list) and 1 <= len(signatures) <= MAX_ROWS and all(
                isinstance(sig, dict) and isinstance(sig.get("sig"), str)
                and 1 <= len(sig["sig"]) <= 1024 for sig in signatures):
            report["signatureMaterialPresentRows"] += 1
        material = bundle.get("verificationMaterial")
        if isinstance(material, dict) and material:
            report["verificationMaterialPresentRows"] += 1
            entries = material.get("tlogEntries")
            if isinstance(entries, list) and entries:
                report["transparencyEntriesPresentRows"] += 1
        subjects = claim.get("subject")
        if isinstance(subjects, list) and len(subjects) == 1 and isinstance(subjects[0], dict):
            subject = subjects[0]
            digest = subject.get("digest")
            if subject.get("name") == SUBJECT and isinstance(digest, dict):
                # Only exact known SHA-512 representations; no arbitrary digest output.
                if digest.get("sha512") in (EXPECTED_DIGEST, EXPECTED_SRI[7:]):
                    report[prefix + "SubjectDigestClaimCount"] += 1
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    report = {"status": "Unavailable", "dispatchApproved": False, "requests": [],
              "attestationCryptographicallyVerified": False, "publisherSignatureVerified": False,
              "registryTrustAnchorAuthenticated": False, "archiveIntegrityVerified": False,
              "runtimeCompatibilityVerified": False, "downloadAuthorized": False,
              "verifierTrusted": False, "scannerExecuted": False, "vulnerabilityAssessment": "Not assessed"}
    try:
        approved(os.environ)
        report["dispatchApproved"] = True
        with tempfile.TemporaryDirectory() as tmp:
            transport = Transport(Path(tmp))
            report["requests"] = transport.records
            evidence = inventory(transport.request())
            report["attestationInventory"] = evidence
            if (evidence["malformedRows"] or evidence["unrecognizedRows"]
                    or evidence["publishRows"] != 1 or evidence["provenanceRows"] != 1
                    or evidence["publishSubjectDigestClaimCount"] != 1
                    or evidence["provenanceSubjectDigestClaimCount"] != 1
                    or evidence["signatureMaterialPresentRows"] != 2
                    or evidence["verificationMaterialPresentRows"] != 2
                    or evidence["transparencyEntriesPresentRows"] != 2):
                raise PreflightError("attestation_evidence_unavailable")
        report["status"] = "Review required"
    except PreflightError as exc:
        report["failureCode"] = str(exc)
    except (OSError, ValueError, TypeError, AttributeError, RuntimeError, subprocess.SubprocessError):
        report["failureCode"] = "local_evidence_unavailable"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "Review required" else 1


if __name__ == "__main__":
    raise SystemExit(main())
