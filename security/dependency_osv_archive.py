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

ECOSYSTEMS = ("npm", "Packagist", "PyPI")
BASE = "https://osv-vulnerabilities.storage.googleapis.com/"
MAX_DOWNLOAD = 100_000_000
MAX_EXPANDED = 500_000_000
MAX_MEMBER = 4_000_000
MAX_ENTRIES = 100_000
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


def inspect_archive(path):
    """Validate flat advisory JSON members without extracting to disk."""
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_DOWNLOAD:
        raise EvidenceError("Unsafe or oversized archive")
    with path.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        if not 0 < len(entries) <= MAX_ENTRIES:
            raise EvidenceError("Invalid archive entry count")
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
            if total > MAX_EXPANDED:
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
            "--connect-timeout", "15", "--max-time", "75", "--max-filesize", str(MAX_DOWNLOAD),
            "--dump-header", str(headers), "--output", str(path), url]
    run = subprocess.run(args, cwd=root, env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=80, check=False)
    if run.returncode != 0:
        raise EvidenceError(download_diagnostic(run.returncode))
    with headers.open("rb") as handle:
        raw = handle.read(65537)
    if len(raw) > 65536:
        raise EvidenceError("Oversized response headers")
    matches = re.findall(rb"(?im)^last-modified:[ \t]*([^\r\n]+)", raw)
    if len(matches) != 1:
        raise EvidenceError("Missing or ambiguous archive modification time")
    now = datetime.now(timezone.utc)
    modified = freshness(matches[0].decode("ascii"), now)
    result = inspect_archive(path)
    headers.unlink()
    return {"ecosystem": ecosystem, "source": url, "retrievedAt": now.isoformat(),
            "sourceLastModified": modified, "elapsedMs": round((time.monotonic() - start) * 1000),
            **result}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    evidence = {"schemaVersion": 1, "status": "Review required",
                "scope": "Public ecosystem archive acquisition only; no project assessment",
                "testedRevision": os.getenv("GITHUB_SHA", ""), "runId": os.getenv("GITHUB_RUN_ID", ""),
                "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", ""), "archives": [],
                "maxAgeDays": MAX_AGE.days}
    try:
        with tempfile.TemporaryDirectory(prefix="osv-archive-acquisition-") as directory:
            root = Path(directory)
            for ecosystem in ECOSYSTEMS:
                evidence["activeEcosystem"] = ecosystem
                evidence["archives"].append(acquire(ecosystem, root))
                (root / (ecosystem + ".zip")).unlink()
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
    print("Public OSV archive acquisition:", evidence["status"])
    if "reason" in evidence:
        print("Archive diagnostic:", evidence.get("activeEcosystem", "setup"), "-", evidence["reason"])
    return 0 if evidence["status"] == "Pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
