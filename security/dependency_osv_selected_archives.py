"""Retrieve and verify only selected central OSV archive artifacts; never scan."""
import argparse
import hashlib
import json
import os
import stat
import struct
import subprocess
import tempfile
import zipfile
import zlib
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path

from dependency_control_capture import capture, CaptureLimitError
from dependency_osv_archive import ECOSYSTEMS, DOWNLOAD_BUDGETS, EvidenceError, inspect_archive
from dependency_osv_metadata import WRAPPER_ALLOWANCE, PlanError, public_plan
from dependency_osv_snapshot import validate_manifest
from dependency_osv_manifest_gate import (GateError, ManifestError, fixture_plan, validate_plan,
                                          verify_manifest_wrapper, write_fixture_wrapper, sha256_ref)
from dependency_osv_manifest_transport import (TOKEN_ENV, TOKEN_FORMAT, MAX_REDIRECT_BODY, MAX_HEADERS,
                                               TransportError, curl_args, signed_storage_url,
                                               response_headers, request, download_manifest, fixture_http)

STREAM_SECONDS = 75
CAPTURE_SECONDS = 90
CHUNK_BYTES = 65_536


class ArchiveError(ValueError):
    """Fixed diagnostic only; do not report untrusted responses or credentials."""


class BoundedBody:
    """Consume HTTP headers once, then stream the exact expected body to a private file."""
    def __init__(self, handle, expected):
        self.handle = handle
        self.expected = expected
        self.prefix = bytearray()
        self.headers_seen = False
        self.count = 0

    def feed(self, chunk):
        if not self.headers_seen:
            self.prefix.extend(chunk)
            headers, sep, body = self.prefix.partition(b"\r\n\r\n")
            if not sep:
                if len(self.prefix) > MAX_HEADERS + 3:
                    raise ArchiveError("Selected archive response headers exceed budget")
                return
            fields = response_headers(bytes(headers), 200, self.expected)
            if "location" in fields:
                raise ArchiveError("Selected archive response routing inconsistent")
            self.headers_seen = True
            self.prefix.clear()
            chunk = body
        if self.count + len(chunk) > self.expected:
            raise ArchiveError("Selected archive response exceeds expected size")
        self.handle.write(chunk)
        self.count += len(chunk)

    def finish(self):
        if not self.headers_seen or self.count != self.expected:
            raise ArchiveError("Selected archive response incomplete")


def stream_wrapper(selected, token, root, *, capture_fn=capture):
    """One explicit API request and one credential-free, bounded storage request."""
    ecosystem = selected["ecosystem"]
    ref = selected["artifact"]
    expected = ref["sizeBytes"]
    if (ecosystem not in ECOSYSTEMS or type(expected) is not int
            or not 0 < expected <= DOWNLOAD_BUDGETS[ecosystem] + WRAPPER_ALLOWANCE):
        raise ArchiveError("Selected archive transfer outside budget")
    if not isinstance(token, str) or not TOKEN_FORMAT.fullmatch(token):
        raise ArchiveError("Dedicated Actions read credential missing or invalid")
    headers, _ = request(ref["downloadUrl"], root, MAX_REDIRECT_BODY, 302, token, capture_fn=capture_fn)
    location = headers.get("location", [])
    if len(location) != 1:
        raise ArchiveError("Selected archive redirect missing or ambiguous")
    url = signed_storage_url(location[0])
    path = root / (ecosystem + ".artifact.zip")
    created = False
    try:
        with path.open("xb") as handle:
            created = True
            sink = BoundedBody(handle, expected)
            # Same flags as the manifest transport; no URL or credentials on argv/env.
            args = curl_args(expected, STREAM_SECONDS)
            _, _, code, _ = capture_fn(args, cwd=root, env={"PATH": os.defpath, "HOME": str(root)},
                                        timeout=CAPTURE_SECONDS, stdin_bytes=('url = "' + url + '"\n').encode("ascii"),
                                        stdout_limit=MAX_HEADERS + 4 + expected, stdout_sink=sink.feed)
            if code != 0:
                raise ArchiveError("Selected archive transfer failed or exceeded bounds")
            sink.finish()
        return path
    except (OSError, subprocess.SubprocessError, CaptureLimitError):
        if created:
            path.unlink(missing_ok=True)
        raise ArchiveError("Selected archive transfer failed or exceeded bounds") from None
    except (ArchiveError, TransportError):
        if created:
            path.unlink(missing_ok=True)
        raise


def verify_wrapper(path, selected, root):
    """Check complete outer fingerprint, fixed single member, inner SHA/CRC and advisory structure."""
    ref = selected["artifact"]
    row = selected["expectedArchive"]
    inner = root / row["archiveFile"]
    created = False
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size != ref["sizeBytes"]:
            raise ArchiveError("Selected archive wrapper missing, unsafe or wrong size")
        with path.open("rb") as handle:
            digest = hashlib.file_digest(handle, "sha256").hexdigest()
        if "sha256:" + digest != ref["artifactDigest"]:
            raise ArchiveError("Selected archive wrapper fingerprint mismatch")
        with zipfile.ZipFile(path) as archive:
            entries = archive.infolist()
            if len(entries) != 1:
                raise ArchiveError("Selected archive wrapper must contain exactly one member")
            entry = entries[0]
            mode = entry.external_attr >> 16
            if (entry.filename != row["archiveFile"] or entry.orig_filename != row["archiveFile"]
                    or entry.is_dir() or stat.S_IFMT(mode) not in (0, stat.S_IFREG)
                    or entry.flag_bits & 1 or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    or entry.file_size != row["archiveBytes"]):
                raise ArchiveError("Selected archive wrapper member unsafe or wrong size")
            with archive.open(entry) as source, inner.open("xb") as target:
                created = True
                count = 0
                while chunk := source.read(CHUNK_BYTES):
                    count += len(chunk)
                    if count > row["archiveBytes"]:
                        raise ArchiveError("Selected inner archive exceeds expected size")
                    target.write(chunk)
                if count != row["archiveBytes"]:
                    raise ArchiveError("Selected inner archive size mismatch")
        # Inspect only after the inner fingerprint matches the verified manifest.
        actual = inspect_archive(inner, DOWNLOAD_BUDGETS[row["ecosystem"]], expected_sha256=row["sha256"],
                                 ecosystem=row["ecosystem"])
        if any(actual[k] != row[k] for k in ("sha256", "archiveBytes", "expandedBytes", "advisoryCount")):
            raise ArchiveError("Selected inner archive metrics differ from manifest")
        return {"ecosystem": row["ecosystem"], "artifactId": ref["artifactId"],
                "wrapperBytes": ref["sizeBytes"], "wrapperDigest": ref["artifactDigest"], **actual}
    except (ArchiveError, EvidenceError) as error:
        if created:
            inner.unlink(missing_ok=True)
        raise ArchiveError(str(error)) from None
    except (OSError, ValueError, TypeError, RuntimeError, RecursionError, zipfile.BadZipFile,
            NotImplementedError, EOFError, OverflowError, struct.error, zlib.error):
        if created:
            inner.unlink(missing_ok=True)
        raise ArchiveError("Selected archive ZIP or advisory contents invalid") from None


def retrieve_selected(manifest_path, plan, token, root, *, clock, kind="live", capture_fn=capture):
    """Never trust a saved selection plan: caller independently resolves it, then verify the manifest."""
    if kind == "fixture" and capture_fn is capture:
        raise ArchiveError("Synthetic selection requires simulated transport")
    result = verify_manifest_wrapper(manifest_path, plan, clock(), kind=kind)
    if kind == "live" and result["archiveRetrievalPermitted"] is not True:
        raise ArchiveError("Manifest did not authorize selected archive retrieval")
    verified = []
    for selected in result["selectedArchives"]:
        current = clock()
        validate_plan(plan, current)
        validate_manifest(result["verifiedManifest"], plan["producer"], current, kind=kind)
        wrapper = stream_wrapper(selected, token, root, capture_fn=capture_fn)
        try:
            verified.append(verify_wrapper(wrapper, selected, root))
        finally:
            # Keep only verified inner ZIPs in the private temporary directory.
            wrapper.unlink(missing_ok=True)
    current = clock()
    validate_plan(plan, current)
    validate_manifest(result["verifiedManifest"], plan["producer"], current, kind=kind)
    return {**result, "selectedArchivesVerified": True, "verifiedArchives": verified,
            "verifiedArchiveBytes": sum(r["archiveBytes"] for r in verified),
            "verifiedArchiveWrapperBytes": sum(r["wrapperBytes"] for r in verified),
            "readyForScanning": False}


def modified_fixture_plan(plan, raw):
    """Recompute fake API metadata for structural/inner integrity rejection controls only."""
    updated = deepcopy(plan)
    ref = updated["selectedArchives"][0]
    ref.update({"sizeBytes": len(raw), "artifactDigest": sha256_ref(raw)})
    updated["plannedArtifactBytes"] = updated["manifestArtifact"]["sizeBytes"] + sum(
        r["sizeBytes"] for r in updated["selectedArchives"])
    return updated


def fixture_pilot(now):
    with tempfile.TemporaryDirectory(prefix="osv-selected-archive-fixture-") as directory:
        root = Path(directory)
        manifest, plan, _ = fixture_plan(root, now, ["Packagist"])
        manifest_raw = manifest.read_bytes()
        archive_raw = (root / "wrapper-Packagist.zip").read_bytes()
        token = "synthetic_only_not_a_real_credential"
        controls = []

        def run(case, current_plan, manifest_body, archive_body, diagnostic=None, *, overrun=False, manifest_only=False):
            expected = []
            def pair(ref, body, *, stream=False):
                url = ("https://fixturestorage.blob.core.windows.net/artifacts/fixture.zip"
                       + "?fixture=" + str(ref["artifactId"]))
                redirect = fixture_http(302, extra=[(b"Location", url.encode())])
                expected.append((ref["downloadUrl"], True, redirect, False))
                payload = fixture_http(200, body)
                if stream and overrun:
                    payload += b"x"
                expected.append((url, False, payload, stream))
            pair(current_plan["manifestArtifact"], manifest_body)
            if not manifest_only:
                pair(current_plan["selectedArchives"][0], archive_body, stream=True)
            seen = []
            def fake(args, **kwargs):
                if not expected:
                    raise ArchiveError("Unexpected synthetic archive request")
                url, authenticated, raw, stream = expected.pop(0)
                config = kwargs["stdin_bytes"]
                if (('url = "' + url + '"\n').encode() not in config
                        or (("Authorization: Bearer " + token).encode() in config) != authenticated
                        or (not authenticated and b"Authorization" in config)
                        or set(kwargs["env"]) != {"PATH", "HOME"}
                        or any(x in " ".join(args) for x in (token, url))
                        or "--location" in args or "--globoff" not in args
                        or ("stdout_sink" in kwargs) != stream):
                    raise ArchiveError("Synthetic archive transport boundary failed")
                seen.append(1)
                if stream:
                    # Deliberately split HTTP header delimiters and body across chunks.
                    for i in range(0, len(raw), 17):
                        kwargs["stdout_sink"](raw[i:i+17])
                    return b"", b"", 0, {"stdoutBytes": len(raw)}
                return raw, b"", 0, {}
            with tempfile.TemporaryDirectory(dir=root) as work:
                try:
                    work = Path(work)
                    path = download_manifest(current_plan, token, work, now, capture_fn=fake)
                    result = retrieve_selected(path, current_plan, token, work, clock=lambda: now,
                                               kind="fixture", capture_fn=fake)
                except (ArchiveError, TransportError, GateError, ManifestError, PlanError) as error:
                    if diagnostic is None or str(error) != diagnostic:
                        raise ArchiveError("Synthetic archive unexpected rejection") from None
                    result = None
                if expected or (diagnostic is not None and result is not None):
                    raise ArchiveError("Synthetic archive control failed")
                if diagnostic is not None:
                    controls.append({"case": case, "status": "Pass", "assessment": "Review required",
                                     "simulatedRequests": len(seen)})
                elif (not (work / "Packagist.zip").is_file() or (work / "npm.zip").exists()
                      or (work / "PyPI.zip").exists() or (work / "Packagist.artifact.zip").exists()):
                    raise ArchiveError("Synthetic archive selection or cleanup failed")
                return result

        result = run("selectedArtifact", plan, manifest_raw, archive_raw)
        changed = bytes([archive_raw[0] ^ 1]) + archive_raw[1:]
        run("outerDigestMismatch", plan, manifest_raw, changed, "Selected archive wrapper fingerprint mismatch")
        inner_raw = (root / "Packagist.zip").read_bytes()
        bad = root / "bad-inner.zip"
        write_fixture_wrapper(bad, [("Packagist.zip", bytes([inner_raw[0] ^ 1]) + inner_raw[1:])])
        raw = bad.read_bytes()
        run("innerDigestMismatch", modified_fixture_plan(plan, raw), manifest_raw, raw,
            "Required advisory archive fingerprint differs from manifest")
        extra = root / "extra-member.zip"
        write_fixture_wrapper(extra, [("Packagist.zip", inner_raw), ("extra.txt", b"x")])
        raw = extra.read_bytes()
        run("extraWrapperMember", modified_fixture_plan(plan, raw), manifest_raw, raw,
            "Selected archive wrapper must contain exactly one member")
        run("bodyOverrun", plan, manifest_raw, archive_raw, "Selected archive response exceeds expected size", overrun=True)
        bad_manifest = bytes([manifest_raw[0] ^ 1]) + manifest_raw[1:]
        run("manifestBlocksArchive", plan, bad_manifest, archive_raw, "Manifest artifact digest mismatch", manifest_only=True)
        return result, controls


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--mode", choices=("fixture", "retrieve"), default="fixture")
    parser.add_argument("--ecosystem", action="append", choices=ECOSYSTEMS)
    args = parser.parse_args()
    if args.mode == "retrieve" and not args.ecosystem:
        parser.error("retrieve requires explicit ecosystem selection")
    token = os.environ.pop(TOKEN_ENV, None) if args.mode == "retrieve" else None
    evidence = {"schemaVersion": 1, "status": "Review required", "syntheticOnly": args.mode == "fixture",
                "scope": "Selected advisory archive retrieval and verification; no scanner or project assessment",
                "manifestTransferAttempted": False, "manifestVerified": False, "archiveRetrievalStageStarted": False,
                "archiveRetrievalPermitted": False, "selectedArchivesVerified": False, "readyForScanning": False,
                "testedRevision": os.getenv("GITHUB_SHA", ""), "runId": os.getenv("GITHUB_RUN_ID", ""),
                "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", "")}
    try:
        clock = lambda: datetime.now(timezone.utc)
        if args.mode == "fixture":
            result, controls = fixture_pilot(clock())
            evidence["negativeControls"] = controls
        else:
            if not isinstance(token, str) or not TOKEN_FORMAT.fullmatch(token):
                raise ArchiveError("Dedicated Actions read credential missing or invalid")
            plan = public_plan(args.ecosystem, clock())
            with tempfile.TemporaryDirectory(prefix="osv-selected-archive-") as directory:
                root = Path(directory)
                evidence["manifestTransferAttempted"] = True
                path = download_manifest(plan, token, root, clock())
                verify_manifest_wrapper(path, plan, clock())
                evidence["manifestVerified"] = True
                evidence["archiveRetrievalStageStarted"] = True
                result = retrieve_selected(path, plan, token, root, clock=clock)
        evidence.update(result)
        evidence["status"] = "Pass"
    except (ArchiveError, TransportError, GateError, ManifestError, PlanError) as error:
        evidence["reason"] = str(error)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, RecursionError, subprocess.SubprocessError):
        evidence["reason"] = "Selected central archive retrieval unavailable or inconsistent"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print("Central OSV selected archive verification:", evidence["status"])
    if "reason" in evidence:
        print("Selected archive diagnostic:", evidence["reason"])
    return 0 if evidence["status"] == "Pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
