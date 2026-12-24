"""Read-only runtime and registry signature evidence, not publisher approval."""
import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import dependency_container_verifier_package_preflight as metadata
from dependency_control_capture import capture

WORKFLOW = ".github/workflows/container-verifier-credentials-preflight.yml"
EXPECTED_SRI = "sha512-ovmNRRe76Jvcp1E6iOePQ6H9Zr4XMOrqgfaeGNhtRvP3XSl2Lo/a9C1N5/jRlLLrsqCem/omgGdZHpZ5a6yn1Q=="
# Reviewed public Corepack source at immutable reference, not a dynamically
# downloaded key or independently authenticated publisher trust root.
REFERENCE = "8dd7b42c562746e1b12ce73f771baab807b67375"
KEY_ID = "SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U"
KEY = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEY6Ya7W++7aUPzvMTrezH6Ycx3c+HOKYCcNGybJZSCJq/fd7Qa8uuAKtdIkUQtQiEKERhAmE5lMMJhP8OkDOa2g=="
ATTESTATION = "https://registry.npmjs.org/-/npm/v1/attestations/npm@12.2.3"


def approved(env):
    expected = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": metadata.REPO,
                "GITHUB_REPOSITORY_ID": "1483418602", "GITHUB_REF": "refs/heads/main",
                "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_WORKFLOW_REF": metadata.REPO + "/" + WORKFLOW + "@refs/heads/main",
                "VERIFIER_CREDENTIALS_CONFIRMED": "true"}
    if any(env.get(k) != v for k, v in expected.items()):
        raise metadata.PreflightError("dispatch_rejected")


def node_requirement(raw):
    match = re.fullmatch(rb"v([0-9]{1,3})\.([0-9]{1,4})\.([0-9]{1,4})\n?", raw)
    if not match:
        raise metadata.PreflightError("node_version_unavailable")
    version = tuple(int(x) for x in match.groups())
    major, minor, patch = version
    fits = ((major == 22 and (minor, patch) >= (22, 2))
            or (major == 24 and (minor, patch) >= (15, 0))
            or major >= 26)
    return {"version": ".".join(str(n) for n in version), "declaredRequirementMet": fits}


def runtime(root):
    executable = shutil.which("node")
    if executable is None:
        return {"available": False, "declaredRequirementMet": False}
    path = Path(executable).resolve(strict=True)
    # Never execute a checkout or home-directory executable.
    if not any(path.is_relative_to(Path(prefix)) for prefix in
               ("/usr/bin", "/usr/local/bin", "/opt/hostedtoolcache/node")):
        raise metadata.PreflightError("node_path_unreviewed")
    raw, _, status, _ = capture([str(path), "--version"], cwd=root,
                                env={"PATH": os.defpath, "HOME": str(root)},
                                timeout=5, stdout_limit=128)
    if status:
        raise metadata.PreflightError("node_version_unavailable")
    return {"available": True, **node_requirement(raw)}


def strict_base64(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 256:
        raise metadata.PreflightError("signature_format")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        raise metadata.PreflightError("signature_format") from None
    if not decoded or base64.b64encode(decoded).decode("ascii") != value:
        raise metadata.PreflightError("signature_format")
    return decoded


def signature_inventory(data):
    """Report bounded public key fingerprints, not trust or raw signatures."""
    rows = data["dist"].get("signatures")
    if not isinstance(rows, list) or not 1 <= len(rows) <= 8:
        return {"inventoryAvailable": False}
    ids = []
    invalid = 0
    for row in rows:
        key_id = row.get("keyid") if isinstance(row, dict) else None
        if not isinstance(key_id, str) or not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", key_id):
            invalid += 1
            continue
        encoded = key_id[7:]
        decoded = base64.b64decode(encoded + "=", validate=True)
        if len(decoded) != 32 or base64.b64encode(decoded).decode("ascii").rstrip("=") != encoded:
            invalid += 1
            continue
        ids.append(key_id)
    return {"inventoryAvailable": True, "signatureCount": len(rows),
            "reportedKeyIds": sorted(set(ids)), "invalidKeyIdCount": invalid,
            "reviewedKeyMatchCount": ids.count(KEY_ID)}


def registry_signature(data):
    integrity = metadata.validate_metadata(data)
    if integrity != EXPECTED_SRI:
        raise metadata.PreflightError("observed_integrity_changed")
    rows = data["dist"].get("signatures")
    if not isinstance(rows, list) or not 1 <= len(rows) <= 8:
        raise metadata.PreflightError("registry_signature_missing")
    if any(not isinstance(row, dict) or not isinstance(row.get("keyid"), str)
           for row in rows):
        raise metadata.PreflightError("signature_format")
    matching = [row for row in rows if row["keyid"] == KEY_ID]
    if len(matching) != 1:
        raise metadata.PreflightError("reviewed_key_signature_unavailable")
    signature = strict_base64(matching[0].get("sig"))
    if not 8 <= len(signature) <= 80:
        raise metadata.PreflightError("signature_format")
    # Use the runner's pre-existing cryptographic library, not npm/Sigstore.
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    der = strict_base64(KEY)
    key = serialization.load_der_public_key(der)
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise metadata.PreflightError("reviewed_key_invalid")
    try:
        key.verify(signature, ("npm@" + metadata.VERSION + ":" + integrity).encode("ascii"),
                   ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise metadata.PreflightError("registry_signature_mismatch") from None
    return {"registrySignatureMatchesReviewedCorepackKey": True,
            "keyReference": REFERENCE, "keyId": KEY_ID,
            "keyDerSha256": hashlib.sha256(der).hexdigest()}


def duplicate_signature_evidence(data):
    """Compare precisely two reviewed-key rows without altering the gate."""
    rows = data["dist"].get("signatures")
    if not isinstance(rows, list) or len(rows) != 2 or any(
            not isinstance(row, dict) or row.get("keyid") != KEY_ID for row in rows):
        return {"applicable": False}
    evidence = {"applicable": True, "comparison": "Unavailable",
                "validCount": 0, "invalidCount": 0, "malformedCount": 0,
                "unavailableCount": 0}
    decoded = []
    for row in rows:
        try:
            signature = strict_base64(row.get("sig"))
            if not 8 <= len(signature) <= 80:
                raise metadata.PreflightError("signature_format")
        except metadata.PreflightError:
            evidence["malformedCount"] += 1
            continue
        decoded.append(signature)
        # Reuse the exact existing cryptographic check on a diagnostic copy
        # of each row. Never pass its assurance fields to the outer report.
        diagnostic = {**data, "dist": {**data["dist"], "signatures": [row]}}
        try:
            registry_signature(diagnostic)
            evidence["validCount"] += 1
        except metadata.PreflightError as exc:
            if str(exc) == "registry_signature_mismatch":
                evidence["invalidCount"] += 1
            else:
                evidence["unavailableCount"] += 1
        except (ImportError, OSError, ValueError, TypeError, AttributeError, RuntimeError):
            evidence["unavailableCount"] += 1
    if len(decoded) == 2:
        evidence["comparison"] = "Identical" if decoded[0] == decoded[1] else "Distinct"
    return evidence


def attestation_marker(data):
    # Metadata claim only. Never follow any URL supplied by an external response.
    row = data["dist"].get("attestations")
    provenance = row.get("provenance") if isinstance(row, dict) else None
    return {"attestationMetadataPresent": isinstance(row, dict),
            "expectedAttestationLocatorReported": isinstance(row, dict) and row.get("url") == ATTESTATION,
            "slsaV1ProvenanceReported": isinstance(provenance, dict)
            and provenance.get("predicateType") == "https://slsa.dev/provenance/v1"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    report = {"status": "Unavailable", "dispatchApproved": False, "requests": [],
              "registrySignatureMatchesReviewedCorepackKey": False,
              "registryTrustAnchorAuthenticated": False, "publisherSignatureVerified": False,
              "archiveIntegrityVerified": False, "runtimeCompatibilityVerified": False,
              "downloadAuthorized": False, "verifierTrusted": False,
              "scannerExecuted": False, "vulnerabilityAssessment": "Not assessed"}
    try:
        approved(os.environ)
        report["dispatchApproved"] = True
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report["node"] = runtime(root)
            transport = metadata.Transport(root)
            report["requests"] = transport.records
            data = transport.request(metadata.METADATA)
            metadata.validate_metadata(data)
            if data["dist"]["integrity"] != EXPECTED_SRI:
                raise metadata.PreflightError("observed_integrity_changed")
            report.update(attestation_marker(data))
            report["registrySignatureInventory"] = signature_inventory(data)
            try:
                report.update(registry_signature(data))
            except metadata.PreflightError as exc:
                if str(exc) == "reviewed_key_signature_unavailable":
                    report["duplicateSignatureEvidence"] = duplicate_signature_evidence(data)
                raise  # Preserve the original fail-closed decision.
        report["status"] = "Review required"
    except metadata.PreflightError as exc:
        report["failureCode"] = str(exc)
    except (ImportError, OSError, ValueError, TypeError, AttributeError, RuntimeError, subprocess.SubprocessError):
        report["failureCode"] = "local_evidence_unavailable"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "Review required" else 1


if __name__ == "__main__":
    raise SystemExit(main())
