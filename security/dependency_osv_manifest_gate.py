"""Verify the selected central snapshot manifest ZIP before archive retrieval."""
import argparse
import hashlib
import io
import json
import os
import re
import stat
import tempfile
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from dependency_osv_archive import ECOSYSTEMS, DOWNLOAD_BUDGETS, MAX_AGE
from dependency_osv_metadata import (API, MANIFEST_NAME, WRAPPER_ALLOWANCE, positive_id, fresh, utc_time,
                                     fixture_metadata, select_plan, public_plan, PlanError)
from dependency_osv_snapshot import (MAX_MANIFEST_BYTES, CLOCK_TOLERANCE, ManifestError, validate_identity,
                                     validate_manifest, timestamp, artifact_name, fixture_archives, make_manifest)
from dependency_packages import parse_json

MAX_WRAPPER_BYTES = MAX_MANIFEST_BYTES + WRAPPER_ALLOWANCE
REFERENCE_FIELDS = {"artifactId", "name", "sizeBytes", "artifactDigest", "createdAt", "expiresAt", "downloadUrl"}


class GateError(ValueError):
    """Fixed diagnostic; no raw archive data or untrusted path information."""


def validate_reference(ref, name, limit, started, completed, now):
    if (not isinstance(ref, dict) or set(ref) != REFERENCE_FIELDS or ref["name"] != name
            or not positive_id(ref["artifactId"]) or type(ref["sizeBytes"]) is not int
            or not 0 < ref["sizeBytes"] <= limit or not isinstance(ref["artifactDigest"], str)
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", ref["artifactDigest"])
            or ref["downloadUrl"] != API + "/actions/artifacts/" + str(ref["artifactId"]) + "/zip"):
        raise GateError("Selected artifact reference invalid")
    created = fresh(ref["createdAt"], now)
    expires = utc_time(ref["expiresAt"])
    if (not started - CLOCK_TOLERANCE <= created <= completed + CLOCK_TOLERANCE
            or not now < expires <= created + MAX_AGE + CLOCK_TOLERANCE or expires <= created):
        raise GateError("Selected artifact expired or inconsistent with run timing")
    return created


def validate_plan(plan, now):
    """Recheck a resolver result; this does NOT authenticate a caller-supplied plan file."""
    if (not isinstance(plan, dict) or set(plan) != {"producer", "workflowId", "runStartedAt", "runCompletedAt",
                                                   "publicationComplete", "manifestArtifact", "requiredEcosystems",
                                                   "selectedArchives", "plannedArtifactBytes"}
            or plan["publicationComplete"] is not True or not positive_id(plan["workflowId"])):
        raise GateError("Selected central snapshot plan incomplete")
    validate_identity(plan["producer"])
    if plan["producer"]["runAttempt"] != "1":
        raise GateError("Selected producer attempt not eligible")
    started = fresh(plan["runStartedAt"], now)
    completed = fresh(plan["runCompletedAt"], now)
    if completed < started:
        raise GateError("Selected run timing inconsistent")
    required = plan["requiredEcosystems"]
    refs = plan["selectedArchives"]
    if (not isinstance(required, list) or not required or not all(isinstance(e, str) and e in ECOSYSTEMS for e in required)
            or len(set(required)) != len(required) or not isinstance(refs, list) or len(refs) != len(required)):
        raise GateError("Selected ecosystem coverage invalid")
    manifest_ref = plan["manifestArtifact"]
    manifest_published = validate_reference(manifest_ref, MANIFEST_NAME, MAX_WRAPPER_BYTES, started, completed, now)
    ids = {manifest_ref["artifactId"]}
    total = manifest_ref["sizeBytes"]
    for ecosystem, row in zip(required, refs):
        if not isinstance(row, dict) or row.get("ecosystem") != ecosystem:
            raise GateError("Selected ecosystem artifact mismatch")
        ref = {k: v for k, v in row.items() if k != "ecosystem"}
        published = validate_reference(ref, artifact_name(ecosystem, "live"),
                                       DOWNLOAD_BUDGETS[ecosystem] + WRAPPER_ALLOWANCE, started, completed, now)
        if ref["artifactId"] in ids or published > manifest_published + CLOCK_TOLERANCE:
            raise GateError("Selected artifact identity or publication order inconsistent")
        ids.add(ref["artifactId"])
        total += ref["sizeBytes"]
    if type(plan["plannedArtifactBytes"]) is not int or plan["plannedArtifactBytes"] != total:
        raise GateError("Selected artifact transfer plan size inconsistent")
    return started, completed


def sha256_ref(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def read_manifest_wrapper(path, ref):
    """Check exact stored artifact bytes before opening an in-memory single-member ZIP."""
    if path.is_symlink() or not path.is_file() or path.stat().st_size != ref["sizeBytes"]:
        raise GateError("Manifest artifact missing, unsafe or wrong size")
    with path.open("rb") as handle:
        raw = handle.read(MAX_WRAPPER_BYTES + 1)
    if not 0 < len(raw) <= MAX_WRAPPER_BYTES or len(raw) != ref["sizeBytes"]:
        raise GateError("Manifest artifact size mismatch")
    if sha256_ref(raw) != ref["artifactDigest"]:
        raise GateError("Manifest artifact digest mismatch")
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            entries = archive.infolist()
            if len(entries) != 1:
                raise GateError("Manifest artifact must contain exactly one snapshot.json member")
            entry = entries[0]
            mode = entry.external_attr >> 16
            if (entry.filename != "snapshot.json" or entry.orig_filename != "snapshot.json"
                    or entry.is_dir() or stat.S_IFMT(mode) not in (0, stat.S_IFREG)
                    or entry.flag_bits & 1 or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    or not 0 < entry.file_size <= MAX_MANIFEST_BYTES):
                raise GateError("Manifest artifact member unsafe or outside budget")
            with archive.open(entry) as member:
                payload = member.read(MAX_MANIFEST_BYTES + 1)
            if len(payload) != entry.file_size:
                raise GateError("Manifest artifact member size mismatch")
        return parse_json(payload.decode("utf-8"))
    except GateError:
        raise
    except (OSError, ValueError, TypeError, RuntimeError, RecursionError, zipfile.BadZipFile,
            NotImplementedError):
        raise GateError("Manifest artifact ZIP or JSON invalid") from None


def verify_manifest_wrapper(path, plan, now, *, kind="live"):
    """Bind verified manifest content to an independently resolved central run."""
    started, completed = validate_plan(plan, now)
    manifest = read_manifest_wrapper(path, plan["manifestArtifact"])
    rows = validate_manifest(manifest, plan["producer"], now, kind=kind)
    created = timestamp(manifest["createdAt"], now)
    manifest_published = utc_time(plan["manifestArtifact"]["createdAt"])
    if not started - CLOCK_TOLERANCE <= created <= min(completed, manifest_published) + CLOCK_TOLERANCE:
        raise GateError("Manifest creation does not match selected run")
    for row in rows.values():
        if timestamp(row["retrievedAt"], now) < started - CLOCK_TOLERANCE:
            raise GateError("Manifest archive acquisition precedes selected run")
    selected = []
    for ref in plan["selectedArchives"]:
        ecosystem = ref["ecosystem"]
        row = rows[ecosystem]
        if kind == "live" and ref["name"] != row["artifactName"]:
            raise GateError("Selected archive artifact does not match manifest")
        if (not row["archiveBytes"] <= ref["sizeBytes"] <= row["archiveBytes"] + WRAPPER_ALLOWANCE
                or utc_time(ref["createdAt"]) + CLOCK_TOLERANCE < created):
            raise GateError("Selected archive wrapper size or timing inconsistent with manifest")
        selected.append({"ecosystem": ecosystem, "artifact": ref, "expectedArchive": row})
    return {"producer": plan["producer"], "manifestVerified": True, "manifestKind": kind,
            "manifestArtifact": plan["manifestArtifact"], "verifiedManifest": manifest,
            "requiredEcosystems": plan["requiredEcosystems"], "selectedArchives": selected,
            "selectedInnerArchiveBytes": sum(r["expectedArchive"]["archiveBytes"] for r in selected),
            "archiveRetrievalPermitted": kind == "live", "readyForScanning": False}


def write_fixture_wrapper(path, members):
    """Create tiny local synthetic wrappers; no network or real advisory archive."""
    with zipfile.ZipFile(path, "w") as archive:
        for filename, payload in members:
            info = zipfile.ZipInfo(filename, date_time=(2026, 1, 1, 0, 0, 0))
            archive.writestr(info, payload, compress_type=zipfile.ZIP_STORED)


def fixture_plan(root, now, required, *, build_archives=fixture_archives):
    workflow, runs, artifacts = fixture_metadata(now)
    run = runs["workflow_runs"][-1]
    producer = {"repository": run["repository"]["full_name"], "revision": run["head_sha"],
                "runId": str(run["id"]), "runAttempt": str(run["run_attempt"])}
    started = utc_time(run["run_started_at"])
    retrieved = (started + timedelta(seconds=10)).isoformat()
    created = (started + timedelta(seconds=20)).isoformat()
    rows = [{**r, "source": "synthetic", "retrievedAt": retrieved, "sourceLastModified": retrieved}
            for r in build_archives(root)]
    manifest = make_manifest(rows, producer, created, now, kind="fixture")
    wrapper = root / "manifest.zip"
    write_fixture_wrapper(wrapper, [("snapshot.json", json.dumps(manifest).encode("utf-8"))])
    for artifact in artifacts[101]["artifacts"]:
        if artifact["name"] == MANIFEST_NAME:
            raw = wrapper.read_bytes()
            uploaded = started + timedelta(seconds=50)
        else:
            ecosystem = next(e for e in ECOSYSTEMS if artifact["name"] == artifact_name(e, "live"))
            temp_zip = root / ("wrapper-" + ecosystem + ".zip")
            write_fixture_wrapper(temp_zip, [(ecosystem + ".zip", (root / (ecosystem + ".zip")).read_bytes())])
            raw = temp_zip.read_bytes()
            uploaded = started + timedelta(seconds=40)
        artifact.update({"size_in_bytes": len(raw), "digest": sha256_ref(raw),
                         "created_at": uploaded.isoformat(), "expires_at": (uploaded + MAX_AGE).isoformat()})
    return wrapper, select_plan(workflow, runs, artifacts.__getitem__, required, now), manifest


def plan_with_fixture_wrapper(plan, path):
    """Model new API digest/size for negative fixtures, not an operational trust path."""
    raw = path.read_bytes()
    ref = dict(plan["manifestArtifact"], sizeBytes=len(raw), artifactDigest=sha256_ref(raw))
    return dict(plan, manifestArtifact=ref, plannedArtifactBytes=ref["sizeBytes"] +
                sum(r["sizeBytes"] for r in plan["selectedArchives"]))


def fixture_pilot(now):
    with tempfile.TemporaryDirectory(prefix="osv-manifest-wrapper-fixture-") as directory:
        root = Path(directory)
        wrapper, plan, manifest = fixture_plan(root, now, ["Packagist"])
        result = verify_manifest_wrapper(wrapper, plan, now, kind="fixture")
        controls = []
        def reject(case, path, altered_plan, expected):
            try:
                verify_manifest_wrapper(path, altered_plan, now, kind="fixture")
            except (GateError, ManifestError, PlanError) as error:
                if str(error) == expected:
                    controls.append({"case": case, "assessment": "Review required", "status": "Pass"})
                    return
            raise GateError("Synthetic manifest rejection control did not reject as expected")
        raw = wrapper.read_bytes()
        changed = root / "changed.zip"
        changed.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        reject("digestMismatch", changed, plan, "Manifest artifact digest mismatch")
        extra = root / "extra.zip"
        write_fixture_wrapper(extra, [("snapshot.json", json.dumps(manifest).encode()), ("extra.txt", b"extra")])
        reject("extraMember", extra, plan_with_fixture_wrapper(plan, extra),
               "Manifest artifact must contain exactly one snapshot.json member")
        wrong = root / "wrong-run.zip"
        wrong_manifest = dict(manifest, producer=dict(manifest["producer"], runId="999"))
        write_fixture_wrapper(wrong, [("snapshot.json", json.dumps(wrong_manifest).encode())])
        reject("producerMismatch", wrong, plan_with_fixture_wrapper(plan, wrong),
               "Snapshot kind, schema or producer identity mismatch")
        return result, controls


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--mode", choices=("fixture", "verify"), default="fixture")
    parser.add_argument("--manifest-zip", type=Path)
    parser.add_argument("--ecosystem", action="append", choices=ECOSYSTEMS)
    args = parser.parse_args()
    if args.mode == "verify" and (args.manifest_zip is None or not args.ecosystem):
        parser.error("verify requires a local artifact ZIP and explicit ecosystem selection")
    evidence = {"schemaVersion": 1, "status": "Review required", "syntheticOnly": args.mode == "fixture",
                "scope": "Manifest wrapper verification, not artifact retrieval or project assessment",
                "manifestVerified": False, "archiveRetrievalPermitted": False, "readyForScanning": False,
                "artifactBodiesDownloaded": False, "testedRevision": os.getenv("GITHUB_SHA", ""),
                "runId": os.getenv("GITHUB_RUN_ID", ""), "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", "")}
    try:
        now = datetime.now(timezone.utc)
        if args.mode == "fixture":
            result, controls = fixture_pilot(now)
            evidence["negativeControls"] = controls
        else:
            # Never trust a local selection-plan JSON as provenance; query GitHub independently.
            plan = public_plan(args.ecosystem, now)
            result = verify_manifest_wrapper(args.manifest_zip, plan, datetime.now(timezone.utc))
        evidence.update(result)
        evidence["status"] = "Pass"
    except (GateError, ManifestError, PlanError) as error:
        evidence["reason"] = str(error)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, RecursionError, zipfile.BadZipFile):
        evidence["reason"] = "Central manifest verification unavailable or inconsistent"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print("Central OSV manifest wrapper verification:", evidence["status"])
    if "reason" in evidence:
        print("Manifest diagnostic:", evidence["reason"])
    return 0 if evidence["status"] == "Pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
