"""Bounded acquisition of public OSV ecosystem archives; no project inputs."""
import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
import time
import zipfile
from datetime import datetime, timezone, timedelta
from email.utils import parsedate_to_datetime
from pathlib import Path
from dependency_control_capture import CaptureLimitError

ECOSYSTEMS = ("npm", "Packagist", "PyPI")
BASE = "https://osv-vulnerabilities.storage.googleapis.com/"
# Compressed-byte limits based on run 107, rounded up with modest growth headroom.
DOWNLOAD_BUDGETS = {"npm": 300_000_000, "Packagist": 20_000_000, "PyPI": 50_000_000}
MAX_TOTAL_DOWNLOAD = 370_000_000
MAX_DOWNLOAD = 100_000_000  # Default for synthetic/standalone archive inspection.
MAX_EXPANDED = 500_000_000
MAX_MEMBER = 4_000_000
MAX_ENTRIES = 100_000  # Default for synthetic/standalone inspection.
# Live ZIP directory measurement, run 50276331363 (2026-12-18).
# npm: 234,574 entries / 399,218,414 declared expanded bytes.
# Packagist: 7,651 / 28,272,887; PyPI: 27,311 / 84,026,104.
# Rounded, fixed limits with growth headroom; never derived from incoming metadata.
ENTRY_BUDGETS = {"npm": 300_000, "Packagist": 10_000, "PyPI": 40_000}
EXPANDED_BUDGETS = {"npm": 500_000_000, "Packagist": 40_000_000, "PyPI": 120_000_000}
MAX_AGE = timedelta(days=7)


class EvidenceError(ValueError):
    """Fixed diagnostic only."""


def freshness(value, now):
    try:
        stamp = parsedate_to_datetime(value)
        if stamp.tzinfo is None or not -timedelta(minutes=5) <= now - stamp <= MAX_AGE:
            raise ValueError()
        return stamp.astimezone(timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError):
        raise EvidenceError("Missing, stale or future archive modification time") from None


def archive_structure_limits(ecosystem=None):
    if ecosystem is None:
        return MAX_ENTRIES, MAX_EXPANDED
    if ecosystem not in ECOSYSTEMS:
        raise EvidenceError("Unsupported advisory ecosystem")
    return ENTRY_BUDGETS[ecosystem], EXPANDED_BUDGETS[ecosystem]


def inspect_archive(path, max_download=MAX_DOWNLOAD, *, expected_sha256=None, ecosystem=None):
    """Validate flat advisory JSON members without extracting to disk."""
    max_entries, max_expanded = archive_structure_limits(ecosystem)
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= max_download:
        raise EvidenceError("Unsafe or oversized archive")
    with path.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    if expected_sha256 is not None and digest != expected_sha256:
        raise EvidenceError("Required advisory archive fingerprint differs from manifest")
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        if not 0 < len(entries) <= max_entries:
            raise EvidenceError("Invalid archive entry count")
        # Reject excessive declared expansion before opening any member.
        if sum(entry.file_size for entry in entries) > max_expanded:
            raise EvidenceError("Expanded archive exceeds limit")
        seen = set()
        total = 0
        for entry in entries:
            name = entry.filename
            mode = entry.external_attr >> 16
            if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*\.json", name)
                    or name != entry.orig_filename or name in seen
                    or stat.S_IFMT(mode) not in (0, stat.S_IFREG)
                    or entry.flag_bits & 1 or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    or not 0 < entry.file_size <= MAX_MEMBER):
                raise EvidenceError("Unsafe or unsupported archive member")
            seen.add(name)
            total += entry.file_size
            if total > max_expanded:
                raise EvidenceError("Expanded archive exceeds limit")
            with archive.open(entry) as member:
                raw = member.read(MAX_MEMBER + 1)
            if len(raw) != entry.file_size:
                raise EvidenceError("Archive member size mismatch")
            # Reading each member verifies the ZIP CRC; validate basic advisory identity.
            data = json.loads(raw)
            if not isinstance(data, dict) or data.get("id") != name[:-5]:
                raise EvidenceError("Unexpected advisory identity")
    return {"sha256": digest, "archiveBytes": path.stat().st_size,
            "expandedBytes": total, "advisoryCount": len(entries)}


def download_diagnostic(code):
    return {
        6: "Advisory host DNS resolution failed",
        7: "Advisory host connection failed",
        22: "Advisory host returned HTTP error",
        23: "Archive write failed",
        28: "Advisory download timed out",
        35: "Advisory TLS connection failed",
        60: "Advisory TLS certificate verification failed",
        63: "Advisory archive exceeds download limit",
    }.get(code, "Public advisory archive download unsuccessful")


def acquire(ecosystem, root):
    if ecosystem not in ECOSYSTEMS:
        raise EvidenceError("Unsupported advisory ecosystem")
    start = time.monotonic()
    url = BASE + ecosystem + "/all.zip"
    path = root / (ecosystem + ".zip")
    headers = root / (ecosystem + ".headers")
    env = {"PATH": os.defpath, "HOME": str(root)}
    # No redirect, inherited proxy configuration or credentials; curl also bounds transfer.
    args = ["curl", "--disable", "--fail", "--silent", "--proto", "=https",
            "--connect-timeout", "15", "--max-time", "75", "--max-filesize", str(DOWNLOAD_BUDGETS[ecosystem]),
            "--dump-header", str(headers), "--output", str(path), url]
    run = subprocess.run(args, cwd=root, env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=80, check=False)
    if run.returncode != 0:
        raise EvidenceError(download_diagnostic(run.returncode))
    with headers.open("rb") as handle:
        raw = handle.read(65537)
    if len(raw) > 65536:
        raise EvidenceError("Oversized response headers")
    now = datetime.now(timezone.utc)
    metadata = parse_preflight(raw, now, ecosystem)
    if not metadata["withinDownloadBudget"] or metadata["publishedBytes"] != path.stat().st_size:
        raise EvidenceError("Archive download size differs from approved metadata")
    modified = metadata["sourceLastModified"]
    result = inspect_archive(path, DOWNLOAD_BUDGETS[ecosystem], ecosystem=ecosystem)
    headers.unlink()
    return {"ecosystem": ecosystem, "source": url, "retrievedAt": now.isoformat(),
            "sourceLastModified": modified, "elapsedMs": round((time.monotonic() - start) * 1000),
            **result}


def parse_preflight(raw, now, ecosystem):
    if ecosystem not in DOWNLOAD_BUDGETS:
        raise EvidenceError("Unsupported advisory ecosystem")
    if len(raw) > 65536:
        raise EvidenceError("Oversized response headers")
    if not re.match(rb"HTTP/\S+ 200(?:[ \r\n]|$)", raw):
        raise EvidenceError("Unexpected preflight HTTP status")
    lengths = re.findall(rb"(?im)^content-length:[ \t]*([0-9]+)[ \t]*\r?$", raw)
    stamps = re.findall(rb"(?im)^last-modified:[ \t]*([^\r\n]+)", raw)
    if len(lengths) != 1 or len(stamps) != 1 or len(lengths[0]) > 15:
        raise EvidenceError("Missing or ambiguous archive metadata")
    size = int(lengths[0])
    if size <= 0:
        raise EvidenceError("Invalid archive size")
    return {"publishedBytes": size, "sourceLastModified": freshness(stamps[0].decode("ascii"), now),
            "downloadBudgetBytes": DOWNLOAD_BUDGETS[ecosystem],
            "withinDownloadBudget": size <= DOWNLOAD_BUDGETS[ecosystem]}


def preflight(ecosystem, root):
    from dependency_control_capture import capture
    if ecosystem not in ECOSYSTEMS:
        raise EvidenceError("Unsupported advisory ecosystem")
    url = BASE + ecosystem + "/all.zip"
    raw, _, code, metrics = capture(
        ["curl", "--disable", "--head", "--fail", "--silent", "--proto", "=https",
         "--connect-timeout", "10", "--max-time", "20", url],
        cwd=root, env={"PATH": os.defpath, "HOME": str(root)}, timeout=25)
    if code:
        raise EvidenceError(download_diagnostic(code))
    now = datetime.now(timezone.utc)
    return {"ecosystem": ecosystem, "source": url, "checkedAt": now.isoformat(),
            **parse_preflight(raw, now, ecosystem), "elapsedMs": metrics["elapsedMs"]}


def measure_preflight(root):
    """Collect independent results; one unavailable ecosystem must not hide the others."""
    rows = []
    for ecosystem in ECOSYSTEMS:
        try:
            rows.append({"status": "Measured", **preflight(ecosystem, root)})
        except EvidenceError as error:
            rows.append({"ecosystem": ecosystem, "status": "Unavailable", "reason": str(error)})
        except (OSError, ValueError, TypeError, subprocess.SubprocessError, CaptureLimitError):
            rows.append({"ecosystem": ecosystem, "status": "Unavailable",
                         "reason": "Public archive metadata request unsuccessful"})
    return rows


def summarize_preflight(rows):
    measured = [r for r in rows if r["status"] == "Measured"]
    complete = (len(rows) == len(ECOSYSTEMS) and len(measured) == len(ECOSYSTEMS)
                and {r["ecosystem"] for r in measured} == set(ECOSYSTEMS))
    total = sum(r["publishedBytes"] for r in measured) if complete else None
    return {"complete": complete, "measuredEcosystems": len(measured),
            "totalPublishedBytes": total,
            "allWithinDownloadBudget": complete and total <= MAX_TOTAL_DOWNLOAD
            and all(0 < r["publishedBytes"] <= DOWNLOAD_BUDGETS[r["ecosystem"]] for r in measured),
            "perEcosystemBudgetBytes": DOWNLOAD_BUDGETS,
            "totalDownloadBudgetBytes": MAX_TOTAL_DOWNLOAD,
            "archiveBodyDownloaded": False}


def fixture_check(root):
    """Synthetic archive integrity checks; no live advisory coverage."""
    rows = []
    for ecosystem in ECOSYSTEMS:
        path = root / (ecosystem + ".zip")
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            info = zipfile.ZipInfo("OSV-TEST.json", date_time=(2020, 1, 1, 0, 0, 0))
            archive.writestr(info, json.dumps({"id": "OSV-TEST", "summary": "Synthetic fixture"}),
                             compress_type=zipfile.ZIP_DEFLATED)
        rows.append({"ecosystem": ecosystem, **inspect_archive(path)})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--mode", choices=("fixture", "preflight", "acquire"), default="fixture")
    parser.add_argument("--archive-dir", type=Path)
    args = parser.parse_args()
    if args.mode == "acquire" and args.archive_dir is None:
        parser.error("acquire mode requires a new archive directory")
    evidence = {"schemaVersion": 1, "status": "Review required",
                "scope": "Public advisory archive infrastructure only; no project assessment",
                "mode": args.mode, "liveDatabaseVerified": False,
                "testedRevision": os.getenv("GITHUB_SHA", ""), "runId": os.getenv("GITHUB_RUN_ID", ""),
                "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", ""), "archives": [],
                "maxAgeDays": MAX_AGE.days, "downloadBudgetBytes": DOWNLOAD_BUDGETS,
                "totalDownloadBudgetBytes": MAX_TOTAL_DOWNLOAD, "expandedBudgetPerArchiveBytes": MAX_EXPANDED,
                "entryBudgetByEcosystem": ENTRY_BUDGETS, "expandedBudgetBytesByEcosystem": EXPANDED_BUDGETS}
    try:
        with tempfile.TemporaryDirectory(prefix="osv-archive-acquisition-") as directory:
            root = Path(directory)
            if args.mode == "fixture":
                evidence["archives"] = fixture_check(root)
            else:
                evidence["preflight"] = measure_preflight(root)
                evidence["preflightSummary"] = summarize_preflight(evidence["preflight"])
                if not evidence["preflightSummary"]["complete"]:
                    raise EvidenceError("Incomplete public archive metadata")
                if args.mode == "acquire":
                    if not evidence["preflightSummary"]["allWithinDownloadBudget"]:
                        raise EvidenceError("Published archive exceeds approved download budget")
                    for ecosystem in ECOSYSTEMS:
                        evidence["activeEcosystem"] = ecosystem
                        evidence["archives"].append(acquire(ecosystem, root))
                    if sum(r["archiveBytes"] for r in evidence["archives"]) > MAX_TOTAL_DOWNLOAD:
                        raise EvidenceError("Combined archive budget exceeded")
                    args.archive_dir.mkdir(mode=0o700, parents=False, exist_ok=False)
                    for ecosystem in ECOSYSTEMS:
                        (root / (ecosystem + ".zip")).replace(args.archive_dir / (ecosystem + ".zip"))
                    evidence["liveDatabaseVerified"] = True
        evidence.pop("activeEcosystem", None)
        evidence["status"] = "Pass"
    except EvidenceError as error:
        evidence["reason"] = str(error)
    except (OSError, ValueError, TypeError, RuntimeError, RecursionError, zipfile.BadZipFile,
            subprocess.SubprocessError):
        evidence["reason"] = "Advisory acquisition or archive verification unsuccessful"
    evidence["completedAt"] = datetime.now(timezone.utc).isoformat()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print("Public OSV archive " + args.mode + ":", evidence["status"])
    for row in evidence.get("preflight", []):
        print("OSV archive metadata:", json.dumps(row, sort_keys=True))
    if "preflightSummary" in evidence:
        print("OSV archive metadata summary:", json.dumps(evidence["preflightSummary"], sort_keys=True))
    if "reason" in evidence:
        print("Archive diagnostic:", evidence.get("activeEcosystem", "setup"), "-", evidence["reason"])
    return 0 if evidence["status"] == "Pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
