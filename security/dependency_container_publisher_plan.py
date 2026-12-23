"""Offline publisher verification contract, not a signature verifier."""
import hashlib
import hmac
import re

from dependency_container_scan_plan import ASSETS, OTHER_CAP

ARCHIVE = "grype_0.124.0_linux_amd64.tar.gz"
CHECKSUMS = "grype_0.124.0_checksums.txt"
BUNDLE = "grype_0.124.0_checksums.txt.sigstore.json"
SIGNER = "https://github.com/anchore/grype/.github/workflows/release.yaml@refs/heads/main"
ISSUER = "https://token.actions.githubusercontent.com"
SOURCE_COMMIT = "f28c64817b91de352e6ecc6e90303b644c627b70"
VERIFIER_CANDIDATE = {
    "release": "v3.1.7",
    "asset": "cosign-linux-amd64",
    "assetId": 896918533,
    "declaredBytes": 147611357,
    "sha256": "sha256:51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe",
}
CHECKSUM_LINE = re.compile(r"([a-f0-9]{64}) (?: |\*)([A-Za-z0-9][A-Za-z0-9_.-]{0,179})")


def contract():
    """Describe the pinned identity and the unresolved verifier bootstrap."""
    return {"sourceCommit": SOURCE_COMMIT, "certificateIdentity": SIGNER,
            "oidcIssuer": ISSUER, "minimumTransparencyEntries": 1,
            "requireIndependentTrustedRoot": True, "requireIsolatedVerification": True,
            "verifierCandidate": dict(VERIFIER_CANDIDATE), "overheadCap": OTHER_CAP,
            "candidateFitsOverhead": VERIFIER_CANDIDATE["declaredBytes"] <= OTHER_CAP,
            "status": "Review required", "verifierTrusted": False,
            "publisherSignatureVerified": False, "archiveVerified": False,
            "downloadAuthorized": False, "scannerExecuted": False,
            "vulnerabilityAssessment": "Not assessed"}


def _match_asset(name, data):
    size, digest, _ = ASSETS[name]
    return (type(data) is bytes and len(data) == size
            and hmac.compare_digest("sha256:" + hashlib.sha256(data).hexdigest(), digest))


def _manifest_has_archive(data):
    """Parse exact filenames as data; never resolve paths or execute sha256sum."""
    rows = {}
    for line in data.decode("ascii").splitlines():
        match = CHECKSUM_LINE.fullmatch(line)
        if not match or match[2] in rows or len(rows) >= 128:
            raise ValueError("Invalid checksum manifest")
        rows[match[2]] = "sha256:" + match[1]
    return hmac.compare_digest(rows.get(ARCHIVE, ""), ASSETS[ARCHIVE][1])


def inspect_material(checksums, bundle):
    """Check pinned bytes and selected manifest entry, not cryptographic signatures."""
    result = contract()
    result.update(checksumMaterialMatched=False, bundleMaterialMatched=False,
                  manifestArchiveDigestMatched=False)
    try:
        result["checksumMaterialMatched"] = _match_asset(CHECKSUMS, checksums)
        result["bundleMaterialMatched"] = _match_asset(BUNDLE, bundle)
        if result["checksumMaterialMatched"] and result["bundleMaterialMatched"]:
            result["manifestArchiveDigestMatched"] = _manifest_has_archive(checksums)
    except (ValueError, TypeError):
        pass
    return result
