"""Offline planning contract for one fixed historical public CI container.

No network, scanner execution, credential access or acquisition authorization.
Metadata must be independently obtained/verified; this is a budget check only.
"""
import re
from datetime import datetime, timezone, timedelta

SOURCE_RUN = 50348094089
IDENTITY_RUN = 50679970738
IMAGE = {
    "repository": "library/mariadb", "declaredTag": "10.11",
    "observedPullDigest": "sha256:c337adf7a93246ddfda55015e45c8c7a0c7cb04674e4fcde7f8c471dd4f1cf71",
    "platformManifestDigest": "sha256:db58a052f4740723862050c7593098a2948c798e65d61d7be224211659f05779",
    "configDigest": "sha256:8d3cac5e0b39f6fb7d4de62596ae3b5e7ea22c7f2c5cdd37dd26098c51a083d9",
    "observedInRun": SOURCE_RUN, "platform": "linux/amd64",
    "identityStatus": "Registry metadata verified", "vulnerabilityAssessment": "Not assessed",
    "pullDigestVerified": True, "layerCount": 8, "declaredLayerBytes": 104567050,
}
RELEASE = "v0.124.0"
ASSETS = {
    "grype_0.124.0_linux_amd64.tar.gz": (33110825, "sha256:eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe", 896061407),
    "grype_0.124.0_checksums.txt": (1468, "sha256:42cbbc26798703a3281e72cf008336b01cbcd6c1f1f3884595e1ebe8f6ab6c38", 896062059),
    "grype_0.124.0_checksums.txt.sigstore.json": (9960, "sha256:1a7463df36a1115859c0764a18b9fd55c6db0b3ec13a71313a9abd452237d427", 896062067),
}
IMAGE_CAP = 120_000_000
TOOL_CAP = 40_000_000
DB_CAP = 200_000_000
OTHER_CAP = 5_000_000
TOTAL_CAP = 350_000_000
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
SCHEMA = re.compile(r"v6\.[0-9]{1,3}\.[0-9]{1,3}")
DB_PATH = re.compile(r"vulnerability-db_(v6\.[0-9]{1,3}\.[0-9]{1,3})_"
                     r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z_[0-9]{1,20}\.tar\.zst")


def validate_image(row):
    if not isinstance(row, dict) or any(type(row.get(k)) is not type(v) or row[k] != v
                                       for k, v in IMAGE.items()):
        raise ValueError("Image identity does not equal the reviewed historical record")
    return row["declaredLayerBytes"]


def validate_release(data):
    if (not isinstance(data, dict) or data.get("tag_name") != RELEASE
            or data.get("draft") is not False or data.get("prerelease") is not False
            or not isinstance(data.get("assets"), list) or len(data["assets"]) > 128):
        raise ValueError("Release metadata is not the fixed stable candidate")
    found = {}
    for row in data["assets"]:
        if not isinstance(row, dict) or not isinstance(row.get("name"), str):
            raise ValueError("Invalid release asset")
        name = row["name"]
        if name not in ASSETS:
            continue
        if name in found:
            raise ValueError("Duplicate candidate asset")
        expected = ASSETS[name]
        if (type(row.get("size")) is not int or type(row.get("id")) is not int
                or (row["size"], row.get("digest"), row["id"]) != expected
                or row.get("browser_download_url") !=
                "https://github.com/anchore/grype/releases/download/" + RELEASE + "/" + name):
            raise ValueError("Candidate release asset identity mismatch")
        found[name] = row["size"]
    if set(found) != set(ASSETS):
        raise ValueError("Required candidate verification asset absent")
    return sum(found.values())


def validate_db(data, now):
    if (not isinstance(data, dict) or data.get("status") != "active"
            or not isinstance(data.get("schemaVersion"), str)
            or not SCHEMA.fullmatch(data["schemaVersion"])
            or not isinstance(data.get("path"), str)
            or not isinstance(data.get("checksum"), str)
            or not DIGEST.fullmatch(data["checksum"])):
        raise ValueError("Invalid DB listing metadata")
    match = DB_PATH.fullmatch(data["path"])
    if not match or match[1] != data["schemaVersion"]:
        raise ValueError("Unsafe or inconsistent DB archive path")
    built = data.get("built")
    if not isinstance(built, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", built):
        raise ValueError("Invalid DB build time")
    build = datetime.strptime(built, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    if not isinstance(now, datetime) or now.tzinfo is None or not timedelta(0) <= now - build <= timedelta(days=3):
        raise ValueError("Stale or future DB metadata")
    return {"schemaVersion": data["schemaVersion"], "built": built, "checksum": data["checksum"]}


def plan(image, release, db=None, db_bytes=None, now=None):
    """Compute proposed payload budget; never grants permission or asserts scanner readiness."""
    result = {"schemaVersion": 1, "status": "Not assessed", "downloadAuthorized": False,
              "scannerExecuted": False, "vulnerabilityAssessment": "Not assessed",
              "imageExecuted": False, "signatureVerified": False, "databaseVerified": False,
              "runtimeIsolationVerified": False, "readyForScanning": False,
              "imageCap": IMAGE_CAP, "toolCap": TOOL_CAP, "dbCap": DB_CAP,
              "otherCap": OTHER_CAP, "aggregateCap": TOTAL_CAP}
    try:
        image_bytes = validate_image(image)
        tool_bytes = validate_release(release)
        result.update(imageBytes=image_bytes, toolBytes=tool_bytes)
        if image_bytes > IMAGE_CAP or tool_bytes > TOOL_CAP:
            raise ValueError("Fixed target outside proposed budget")
        if db is None or db_bytes is None:
            result.update(status="Review required", reason="Database metadata or independent archive size unavailable")
            return result
        result["database"] = validate_db(db, now)
        if type(db_bytes) is not int or not 0 < db_bytes <= DB_CAP:
            raise ValueError("Database size outside proposed budget")
        total = image_bytes + tool_bytes + db_bytes + OTHER_CAP
        result.update(dbBytes=db_bytes, plannedMaximumBytes=total)
        if total > TOTAL_CAP:
            raise ValueError("Aggregate proposed budget exceeded")
        result.update(status="Within proposed budget", reason="Planning only; acquisition, provenance, compatibility and isolation not verified")
    except (ValueError, TypeError, OverflowError):
        result["reason"] = "Candidate identity, freshness or size budget not validated"
    return result
