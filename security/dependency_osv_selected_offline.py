"""Stage only verified selected central archives and prove isolated synthetic matching."""
import argparse
import hashlib
import json
import os
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from dependency_control_capture import CaptureLimitError
from dependency_network_isolation import verify_network_isolation, IsolationError
from dependency_osv_archive import inspect_archive
from dependency_osv_controls import DIGEST, RELEASE, SIZE, verify_binary, EvidenceError
from dependency_osv_manifest_gate import (GateError, ManifestError, fixture_plan, verify_manifest_wrapper)
from dependency_osv_manifest_transport import (TransportError, download_manifest, fixture_http)
from dependency_osv_metadata import PlanError
from dependency_osv_offline import (SPECS, FIXTURE_LIMIT, archive_path, write_advisory_archive, run_set)
from dependency_osv_selected_archives import ArchiveError, retrieve_selected

METRICS = ("sha256", "archiveBytes", "expandedBytes", "advisoryCount")
FIXTURE_REQUIRED = ("Packagist",)


class StageError(ValueError):
    """Fixed diagnostic only; no local paths, raw data or credentials."""


def exact_directory(path, names):
    if path.is_symlink() or not path.is_dir() or {p.name for p in path.iterdir()} != set(names):
        raise StageError("Selected database layout inconsistent")


def verify_bytes(path, row):
    """The retrieved archive was structurally verified; rehash without decompressing again."""
    if path.is_symlink() or not path.is_file() or path.stat().st_size != row["archiveBytes"]:
        raise StageError("Selected database archive missing, unsafe or wrong size")
    with path.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    if digest != row["sha256"]:
        raise StageError("Selected database archive fingerprint changed")


def expected_records(gate):
    return [{"ecosystem": item["ecosystem"], "artifactId": item["artifact"]["artifactId"],
             "wrapperBytes": item["artifact"]["sizeBytes"], "wrapperDigest": item["artifact"]["artifactDigest"],
             **{key: item["expectedArchive"][key] for key in METRICS}}
            for item in gate["selectedArchives"]]


def verify_staged(db_root, manifest_path, plan, now, *, kind="live"):
    """Rebind each fixed local path to the independently resolved manifest and archive metrics."""
    gate = verify_manifest_wrapper(manifest_path, plan, now, kind=kind)
    expected = expected_records(gate)
    exact_directory(db_root, ["osv-scalibr"])
    base = db_root / "osv-scalibr"
    exact_directory(base, gate["requiredEcosystems"])
    for row in expected:
        path = archive_path(db_root, row["ecosystem"])
        exact_directory(path.parent, ["all.zip"])
        verify_bytes(path, row)
    return {"producer": gate["producer"], "manifestKind": gate["manifestKind"],
            "manifestArtifactDigest": gate["manifestArtifact"]["artifactDigest"],
            "requiredEcosystems": gate["requiredEcosystems"], "verifiedArchives": expected,
            "verifiedArchiveBytes": sum(row["archiveBytes"] for row in expected),
            "stageVerified": True}


def stage_verified(source_root, db_root, manifest_path, plan, retrieved, now, *, kind="live"):
    """In-process handoff only: never accept an evidence JSON file as proof of provenance."""
    gate = verify_manifest_wrapper(manifest_path, plan, now, kind=kind)
    expected = expected_records(gate)
    if (not isinstance(retrieved, dict) or retrieved.get("selectedArchivesVerified") is not True
            or any(retrieved.get(k) != v for k, v in gate.items())
            or retrieved.get("verifiedArchives") != expected
            or retrieved.get("verifiedArchiveBytes") != sum(r["archiveBytes"] for r in expected)
            or retrieved.get("verifiedArchiveWrapperBytes") != sum(r["wrapperBytes"] for r in expected)):
        raise StageError("Selected database retrieval evidence inconsistent")
    if manifest_path != source_root / "received-manifest.zip" or db_root.parent != source_root.parent:
        raise StageError("Selected database staging location inconsistent")
    names = [item["expectedArchive"]["archiveFile"] for item in gate["selectedArchives"]]
    exact_directory(source_root, ["received-manifest.zip", *names])
    # Check every selected ZIP before moving any; stage only from the private same-filesystem directory.
    for item in gate["selectedArchives"]:
        row = item["expectedArchive"]
        verify_bytes(source_root / row["archiveFile"], row)
    db_root.mkdir()
    for item in gate["selectedArchives"]:
        row = item["expectedArchive"]
        path = archive_path(db_root, row["ecosystem"])
        path.parent.mkdir(parents=True)
        (source_root / row["archiveFile"]).rename(path)
    return verify_staged(db_root, manifest_path, plan, now, kind=kind)


def guarded_set(binary, db_root, manifest_path, plan, staged, index, parent_namespace, *, clock):
    """Only fixed synthetic inputs are permitted; verify state and OS isolation before/after."""
    verify_network_isolation(parent_namespace)
    before = verify_staged(db_root, manifest_path, plan, clock(), kind="fixture")
    if before != staged:
        raise StageError("Selected database stage evidence inconsistent")
    result = run_set(binary, db_root, index, required=before["requiredEcosystems"])
    after = verify_staged(db_root, manifest_path, plan, clock(), kind="fixture")
    if after != before:
        raise StageError("Selected database changed during scanner execution")
    verify_network_isolation(parent_namespace)
    return result


def matching_fixture_archives(root):
    """Use the existing synthetic matching records, not upstream advisory data."""
    rows = []
    for ecosystem, name, advisory in SPECS:
        path = root / (ecosystem + ".zip")
        write_advisory_archive(path, ecosystem, name, advisory)
        rows.append({"ecosystem": ecosystem, **inspect_archive(path, FIXTURE_LIMIT)})
    return rows


def receive_fixture(publish, receive, now, required):
    """Run the actual bounded manifest/archive transport path with simulated HTTP only."""
    manifest, plan, _ = fixture_plan(publish, now, required, build_archives=matching_fixture_archives)
    token = "synthetic_only_not_a_real_credential"
    queue = []

    def pair(ref, raw, stream=False):
        url = "https://fixturestorage.blob.core.windows.net/artifacts/fixture.zip?fixture=" + str(ref["artifactId"])
        queue.append((ref["downloadUrl"], True, False, fixture_http(302, extra=[(b"Location", url.encode())])))
        queue.append((url, False, stream, fixture_http(200, raw)))

    pair(plan["manifestArtifact"], manifest.read_bytes())
    for ref in plan["selectedArchives"]:
        pair(ref, (publish / ("wrapper-" + ref["ecosystem"] + ".zip")).read_bytes(), stream=True)
    expected_calls = len(queue)
    calls = 0

    def simulate(args, **kwargs):
        nonlocal calls
        if not queue:
            raise StageError("Unexpected synthetic transport request")
        url, auth, stream, raw = queue.pop(0)
        config = kwargs["stdin_bytes"]
        if (('url = "' + url + '"\n').encode() not in config
                or (("Authorization: Bearer " + token).encode() in config) != auth
                or (not auth and b"Authorization" in config) or set(kwargs["env"]) != {"PATH", "HOME"}
                or url in " ".join(args) or token in " ".join(args)
                or "--location" in args or "--globoff" not in args or ("stdout_sink" in kwargs) != stream):
            raise StageError("Synthetic transport did not respect selected archive boundary")
        calls += 1
        if stream:
            for i in range(0, len(raw), 23):
                kwargs["stdout_sink"](raw[i:i+23])
            return b"", b"", 0, {"stdoutBytes": len(raw)}
        return raw, b"", 0, {}

    path = download_manifest(plan, token, receive, now, capture_fn=simulate)
    retrieved = retrieve_selected(path, plan, token, receive, clock=lambda: now,
                                  kind="fixture", capture_fn=simulate)
    if queue or calls != expected_calls or retrieved["requiredEcosystems"] != list(required):
        raise StageError("Synthetic archive retrieval did not match selection")
    return path, plan, retrieved, calls


def reject_changed_stage(db_root, manifest_path, plan, staged, parent, clock):
    """Independent negative controls: reject before attempting to launch a nonexistent scanner."""
    ecosystem = staged["requiredEcosystems"][0]
    path = archive_path(db_root, ecosystem)
    raw = path.read_bytes()
    controls = []
    for case, diagnostic in (("missingSelectedArchive", "Selected database layout inconsistent"),
                             ("changedSelectedArchive", "Selected database archive fingerprint changed"),
                             ("unexpectedEcosystem", "Selected database layout inconsistent")):
        other = db_root / "osv-scalibr" / next(e for e, _, _ in SPECS if e not in staged["requiredEcosystems"])
        try:
            if case == "missingSelectedArchive":
                path.unlink()
            elif case == "changedSelectedArchive":
                path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
            else:
                other.mkdir()
                (other / "all.zip").write_bytes(raw)
            try:
                guarded_set(db_root / "must-not-launch", db_root, manifest_path, plan,
                            staged, 1, parent, clock=clock)
            except StageError as error:
                if str(error) != diagnostic:
                    raise StageError("Synthetic stage rejected for unexpected reason") from None
                controls.append({"case": case, "assessment": "Review required",
                                 "preflightRejected": True, "status": "Pass"})
            else:
                raise StageError("Synthetic stage negative control accepted")
        finally:
            if case == "unexpectedEcosystem":
                (other / "all.zip").unlink(missing_ok=True)
                other.rmdir()
            else:
                path.write_bytes(raw)
    return controls


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--parent-network-namespace", required=True)
    args = parser.parse_args()
    evidence = {"schemaVersion": 1, "status": "Review required",
                "scope": "Synthetic central selected archive to isolated scanner integration only",
                "syntheticOnly": True, "liveDatabaseVerified": False, "networkIsolationVerified": False,
                "networkIsolationMode": "linux-network-namespace", "isolationChecks": {},
                "scannerVersion": RELEASE, "scannerSha256": DIGEST, "scannerBytes": SIZE,
                "digestVerified": False, "stageVerified": False, "archivesUnchanged": False,
                "readyForScanning": False, "requiredEcosystems": list(FIXTURE_REQUIRED),
                "advisoryArchiveBodiesDownloaded": False, "negativeControls": [], "sets": [],
                "testedRevision": os.getenv("GITHUB_SHA", ""), "runId": os.getenv("GITHUB_RUN_ID", ""),
                "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", "")}
    try:
        clock = lambda: datetime.now(timezone.utc)
        parent = args.parent_network_namespace
        evidence["isolationChecks"]["before"] = verify_network_isolation(parent)
        verify_binary(args.binary)
        evidence["digestVerified"] = True
        with tempfile.TemporaryDirectory(prefix="osv-central-selected-pilot-") as directory:
            root = Path(directory)
            publish, receive, db = root / "publish", root / "receive", root / "db"
            publish.mkdir()
            receive.mkdir()
            path, plan, retrieved, calls = receive_fixture(publish, receive, clock(), FIXTURE_REQUIRED)
            evidence["simulatedRequests"] = calls
            evidence["manifestVerified"] = retrieved["manifestVerified"]
            evidence["selectedArchivesVerified"] = retrieved["selectedArchivesVerified"]
            staged = stage_verified(receive, db, path, plan, retrieved, clock(), kind="fixture")
            evidence["stage"] = staged
            evidence["negativeControls"] = reject_changed_stage(db, path, plan, staged, parent, clock)
            for index in (0, 1):
                evidence["sets"].append(guarded_set(args.binary.resolve(), db, path, plan, staged,
                                                    index, parent, clock=clock))
            evidence["stageVerified"] = True
            evidence["archivesUnchanged"] = True
        evidence["isolationChecks"]["after"] = verify_network_isolation(parent)
        evidence["networkIsolationVerified"] = True
        controls = [c for row in evidence["sets"] for c in row["controls"]]
        evidence["status"] = "Pass" if (len(controls) == 2 and all(c["status"] == "Pass" for c in controls)
                                       and len(evidence["negativeControls"]) == 3
                                       and all(c["status"] == "Pass" for c in evidence["negativeControls"])) else "Fail"
    except (StageError, ArchiveError, TransportError, GateError, ManifestError, PlanError,
            EvidenceError, CaptureLimitError, IsolationError) as error:
        evidence["reason"] = str(error)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, RecursionError, subprocess.SubprocessError):
        evidence["reason"] = "Selected isolated scanner integration unavailable or inconsistent"
    evidence["completedAt"] = datetime.now(timezone.utc).isoformat()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print("Synthetic central selected archive isolated scanner:", evidence["status"])
    print("OS-level network isolation verified:", evidence["networkIsolationVerified"])
    if "reason" in evidence:
        print("Selected scanner diagnostic:", evidence["reason"])
    return 0 if evidence["status"] == "Pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
