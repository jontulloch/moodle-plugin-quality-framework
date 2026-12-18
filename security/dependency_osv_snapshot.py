"""Central OSV snapshot manifest contract and selective local verification."""
import argparse
import hashlib
import json
import os
import re
import shutil
import tempfile
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from dependency_osv_archive import (BASE, ECOSYSTEMS, DOWNLOAD_BUDGETS, MAX_TOTAL_DOWNLOAD,
                                    MAX_AGE, archive_structure_limits, inspect_archive)
from dependency_packages import parse_json

REPOSITORY = "jontulloch/moodle-plugin-quality-framework"
MAX_MANIFEST_BYTES = 65_536
CLOCK_TOLERANCE = timedelta(minutes=5)
METRICS = ("sha256", "archiveBytes", "expandedBytes", "advisoryCount")


class ManifestError(ValueError):
    """Fixed diagnostics only; never retain raw files or untrusted paths."""


def validate_identity(identity):
    if (not isinstance(identity, dict) or set(identity) != {"repository", "revision", "runId", "runAttempt"}
            or identity.get("repository") != REPOSITORY
            or not isinstance(identity.get("revision"), str)
            or not re.fullmatch(r"[0-9a-f]{40}", identity["revision"])
            or any(not isinstance(identity.get(k), str) or not re.fullmatch(r"[1-9][0-9]{0,19}", identity[k])
                   for k in ("runId", "runAttempt"))):
        raise ManifestError("Snapshot producer identity missing or invalid")


def identity_from_env():
    identity = {"repository": os.getenv("GITHUB_REPOSITORY", ""),
                "revision": os.getenv("GITHUB_SHA", ""), "runId": os.getenv("GITHUB_RUN_ID", ""),
                "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", "")}
    validate_identity(identity)
    return identity


def timestamp(value, now):
    try:
        if not isinstance(value, str) or len(value) > 40:
            raise ValueError()
        stamp = datetime.fromisoformat(value)
        if stamp.utcoffset() != timedelta(0) or not -CLOCK_TOLERANCE <= now - stamp <= MAX_AGE:
            raise ValueError()
        return stamp
    except (ValueError, TypeError, OverflowError):
        raise ManifestError("Snapshot timestamp missing, stale or in the future") from None


def artifact_name(ecosystem, kind):
    return ("central-osv-" if kind == "live" else "synthetic-osv-") + ecosystem.lower()


def validate_manifest(manifest, expected_identity, now, *, kind="live"):
    """Validate metadata against a caller-supplied expected identity, not self-assertion."""
    validate_identity(expected_identity)
    if (kind not in ("live", "fixture") or not isinstance(manifest, dict)
            or set(manifest) != {"schemaVersion", "kind", "producer", "createdAt", "archives", "totalArchiveBytes"}
            or type(manifest["schemaVersion"]) is not int or manifest["schemaVersion"] != 1
            or manifest["kind"] != kind or manifest["producer"] != expected_identity):
        raise ManifestError("Snapshot kind, schema or producer identity mismatch")
    created = timestamp(manifest["createdAt"], now)
    rows = manifest["archives"]
    if not isinstance(rows, list) or len(rows) != len(ECOSYSTEMS):
        raise ManifestError("Snapshot ecosystem coverage incomplete")
    by_ecosystem = {}
    for row in rows:
        if (not isinstance(row, dict) or set(row) != {"ecosystem", "source", "sourceLastModified", "retrievedAt",
                                                       "archiveFile", "artifactName", *METRICS}
                or not isinstance(row.get("ecosystem"), str) or row["ecosystem"] not in ECOSYSTEMS
                or row["ecosystem"] in by_ecosystem):
            raise ManifestError("Snapshot ecosystem coverage ambiguous or invalid")
        ecosystem = row["ecosystem"]
        source = BASE + ecosystem + "/all.zip" if kind == "live" else "synthetic"
        if (row["source"] != source or row["archiveFile"] != ecosystem + ".zip"
                or row["artifactName"] != artifact_name(ecosystem, kind)):
            raise ManifestError("Snapshot source or archive reference mismatch")
        modified = timestamp(row["sourceLastModified"], now)
        retrieved = timestamp(row["retrievedAt"], now)
        if modified > retrieved + CLOCK_TOLERANCE or retrieved > created:
            raise ManifestError("Snapshot timestamp ordering inconsistent")
        max_entries, max_expanded = archive_structure_limits(ecosystem)
        if (not isinstance(row["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"])
                or any(type(row[k]) is not int or not 0 < row[k] <= limit for k, limit in
                       (("archiveBytes", DOWNLOAD_BUDGETS[ecosystem]), ("expandedBytes", max_expanded),
                        ("advisoryCount", max_entries)))):
            raise ManifestError("Snapshot integrity metadata missing or outside budget")
        by_ecosystem[ecosystem] = row
    total = sum(r["archiveBytes"] for r in rows)
    if type(manifest["totalArchiveBytes"]) is not int or manifest["totalArchiveBytes"] != total or total > MAX_TOTAL_DOWNLOAD:
        raise ManifestError("Snapshot combined archive budget or size inconsistent")
    return by_ecosystem


def make_manifest(rows, identity, created_at, now, *, kind):
    if not isinstance(rows, list) or len(rows) != len(ECOSYSTEMS):
        raise ManifestError("Snapshot ecosystem coverage incomplete")
    manifest_rows = []
    for row in rows:
        if (not isinstance(row, dict) or not isinstance(row.get("ecosystem"), str)
                or row["ecosystem"] not in ECOSYSTEMS
                or any(k not in row for k in ("source", "sourceLastModified", "retrievedAt", *METRICS))
                or type(row["archiveBytes"]) is not int):
            raise ManifestError("Snapshot acquisition row invalid")
        ecosystem = row["ecosystem"]
        manifest_rows.append({"ecosystem": ecosystem, "source": row["source"],
                              "sourceLastModified": row["sourceLastModified"], "retrievedAt": row["retrievedAt"],
                              "archiveFile": ecosystem + ".zip", "artifactName": artifact_name(ecosystem, kind),
                              **{key: row[key] for key in METRICS}})
    manifest = {"schemaVersion": 1, "kind": kind, "producer": identity, "createdAt": created_at,
                "archives": manifest_rows, "totalArchiveBytes": sum(r["archiveBytes"] for r in manifest_rows)}
    validate_manifest(manifest, identity, now, kind=kind)
    return manifest


def manifest_from_acquisition(acquisition, identity, now):
    """Build a live snapshot only from successful actual acquisition in this run."""
    validate_identity(identity)
    if (not isinstance(acquisition, dict) or type(acquisition.get("schemaVersion")) is not int
            or acquisition["schemaVersion"] != 1
            or acquisition.get("mode") != "acquire" or acquisition.get("status") != "Pass"
            or acquisition.get("liveDatabaseVerified") is not True
            or any(acquisition.get(k) != identity[v] for k, v in
                   (("testedRevision", "revision"), ("runId", "runId"), ("runAttempt", "runAttempt")))):
        raise ManifestError("Successful same-run acquisition evidence required")
    return make_manifest(acquisition.get("archives"), identity, acquisition.get("completedAt"), now, kind="live")


def archive_file(root, row):
    path = root / row["archiveFile"]
    if (root.is_symlink() or not root.is_dir() or path.is_symlink() or not path.is_file()
            or path.stat().st_size != row["archiveBytes"]):
        raise ManifestError("Required snapshot archive missing, unsafe or wrong size")
    return path


def verify_publication(root, manifest, expected_identity, now):
    """Rehash verified acquisition bytes before publishing; do not decompress twice."""
    rows = validate_manifest(manifest, expected_identity, now)
    for row in rows.values():
        with archive_file(root, row).open("rb") as handle:
            digest = hashlib.file_digest(handle, "sha256").hexdigest()
        if digest != row["sha256"]:
            raise ManifestError("Snapshot archive fingerprint changed before publication")


def verify_selected(root, manifest, expected_identity, required, now, *, kind="live"):
    """Recheck only requested archive bytes and ZIP integrity, never download or scan."""
    rows = validate_manifest(manifest, expected_identity, now, kind=kind)
    if (not isinstance(required, (list, tuple)) or not required
            or not all(isinstance(e, str) and e in rows for e in required)
            or len(set(required)) != len(required)):
        raise ManifestError("Required ecosystem selection invalid")
    verified = []
    for ecosystem in required:
        row = rows[ecosystem]
        try:
            actual = inspect_archive(archive_file(root, row), DOWNLOAD_BUDGETS[ecosystem], ecosystem=ecosystem)
        except ManifestError:
            raise
        except (OSError, ValueError, TypeError, RuntimeError, RecursionError, zipfile.BadZipFile):
            raise ManifestError("Required snapshot archive integrity check failed") from None
        if any(actual[k] != row[k] for k in METRICS):
            raise ManifestError("Required snapshot archive differs from manifest")
        verified.append({"ecosystem": ecosystem, **actual})
    return {"requiredEcosystems": list(required), "verifiedArchives": verified,
            "verifiedArchiveBytes": sum(r["archiveBytes"] for r in verified)}


def read_record(path):
    if path.is_symlink() or not path.is_file():
        raise ManifestError("Snapshot evidence file missing or unsafe")
    with path.open("rb") as handle:
        raw = handle.read(MAX_MANIFEST_BYTES + 1)
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ManifestError("Snapshot evidence file oversized")
    try:
        return parse_json(raw.decode("utf-8"))
    except (ValueError, TypeError, RecursionError):
        raise ManifestError("Snapshot evidence JSON invalid") from None


def fixture_archives(root):
    """Distinct tiny archives for manifest/selection tests, not advisory matching."""
    rows = []
    for ecosystem in ECOSYSTEMS:
        advisory = "OSV-TEST-" + ecosystem.upper()
        path = root / (ecosystem + ".zip")
        with zipfile.ZipFile(path, "w") as archive:
            entry = zipfile.ZipInfo(advisory + ".json", date_time=(2026, 1, 1, 0, 0, 0))
            archive.writestr(entry, json.dumps({"id": advisory, "summary": "Synthetic snapshot fixture"}),
                             compress_type=zipfile.ZIP_DEFLATED)
        rows.append({"ecosystem": ecosystem, **inspect_archive(path, 4096)})
    return rows


def fixture_pilot(identity, now):
    with tempfile.TemporaryDirectory(prefix="osv-central-snapshot-fixture-") as directory:
        root = Path(directory)
        stamp = now.isoformat()
        rows = [{**r, "source": "synthetic", "retrievedAt": stamp, "sourceLastModified": stamp}
                for r in fixture_archives(root)]
        manifest = make_manifest(rows, identity, stamp, now, kind="fixture")
        all_selected = verify_selected(root, manifest, identity, list(ECOSYSTEMS), now, kind="fixture")
        selections = []
        for ecosystem in ECOSYSTEMS:
            selected = root / ("only-" + ecosystem)
            selected.mkdir()
            shutil.copyfile(root / (ecosystem + ".zip"), selected / (ecosystem + ".zip"))
            selections.append(verify_selected(selected, manifest, identity, [ecosystem], now, kind="fixture"))
        return {"manifest": manifest, "allSelected": all_selected, "singleSelections": selections}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--mode", choices=("fixture", "publish"), default="fixture")
    parser.add_argument("--acquisition", type=Path)
    parser.add_argument("--archive-dir", type=Path)
    args = parser.parse_args()
    if args.mode == "publish" and (args.acquisition is None or args.archive_dir is None):
        parser.error("publish mode requires acquisition evidence and archive directory")
    evidence = {"schemaVersion": 1, "status": "Review required", "syntheticOnly": True,
                "scope": "Local snapshot manifest contract; no project assessment or live download",
                "testedRevision": os.getenv("GITHUB_SHA", ""), "runId": os.getenv("GITHUB_RUN_ID", ""),
                "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", "")}
    try:
        identity = identity_from_env()
        now = datetime.now(timezone.utc)
        if args.mode == "publish":
            manifest = manifest_from_acquisition(read_record(args.acquisition), identity, now)
            verify_publication(args.archive_dir, manifest, identity, now)
            with args.output.open("x", encoding="utf-8") as handle:
                handle.write(json.dumps(manifest, indent=2) + "\n")
            print("Central OSV snapshot manifest: Pass")
            return 0
        evidence.update(fixture_pilot(identity, now))
        evidence["status"] = "Pass"
    except ManifestError as error:
        evidence["reason"] = str(error)
    except (OSError, ValueError, TypeError, KeyError, RecursionError, RuntimeError, zipfile.BadZipFile):
        evidence["reason"] = "Snapshot evidence or archive verification unsuccessful"
    if args.mode == "publish":
        print("Central OSV snapshot manifest: Review required -", evidence.get("reason", "Unavailable"))
        return 1
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print("Central OSV snapshot contract fixtures:", evidence["status"])
    if "reason" in evidence:
        print("Snapshot diagnostic:", evidence["reason"])
    return 0 if evidence["status"] == "Pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
