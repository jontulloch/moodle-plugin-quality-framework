"""Measure public OSV ZIP directory metadata, not vulnerability coverage.

A bounded, HTTPS-only range reader reads ZIP indexes (including ZIP64 metadata).
No member is opened, decompressed, extracted, retained or published.
"""
import argparse
import http.client
import json
import os
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from dependency_osv_archive import (
    DOWNLOAD_BUDGETS, ECOSYSTEMS, EvidenceError, freshness,
)

HOST = "osv-vulnerabilities.storage.googleapis.com"
PER_ARCHIVE_DIRECTORY_BUDGET = 20_000_000
TOTAL_DIRECTORY_BUDGET = 40_000_000
MAX_REQUESTS = 10


def header(response, name):
    values = [value for key, value in response.getheaders()
              if key.lower() == name.lower()]
    if len(values) != 1 or len(values[0]) > 256:
        raise EvidenceError("Missing or ambiguous ZIP metadata header")
    return values[0]


def content_length(response):
    value = header(response, "Content-Length")
    if not re.fullmatch(r"[0-9]{1,15}", value):
        raise EvidenceError("Invalid ZIP metadata length")
    return int(value)


def identity_encoding(response):
    values = [value for key, value in response.getheaders()
              if key.lower() == "content-encoding"]
    if values not in ([], ["identity"]):
        raise EvidenceError("Unexpected ZIP metadata content encoding")


class TransferBudget:
    def __init__(self, limit=TOTAL_DIRECTORY_BUDGET):
        self.limit = limit
        self.requested = 0

    def reserve(self, size):
        if size <= 0 or self.requested + size > self.limit:
            raise EvidenceError("Combined ZIP metadata transfer budget exceeded")
        # Reserve even on failed requests; never retry or silently download a full ZIP.
        self.requested += size


class ArchiveRangeReader:
    def __init__(self, ecosystem, budget, *, connection_factory=http.client.HTTPSConnection):
        if ecosystem not in ECOSYSTEMS:
            raise EvidenceError("Unsupported advisory ecosystem")
        self.ecosystem = ecosystem
        self.path = "/" + ecosystem + "/all.zip"
        self.budget = budget
        self.connection_factory = connection_factory
        self.requested = 0
        self.requests = 0
        self.position = 0
        self.size, self.etag, self.modified = self.head()

    def connect(self):
        # Direct HTTPS with the standard certificate verifier; no redirect or proxy.
        return self.connection_factory(HOST, timeout=15)

    def head(self):
        conn = self.connect()
        try:
            conn.request("HEAD", self.path, headers={"Accept-Encoding": "identity"})
            res = conn.getresponse()
            if res.status != 200:
                raise EvidenceError("Unexpected ZIP metadata HEAD status")
            identity_encoding(res)
            size = content_length(res)
            if not 0 < size <= DOWNLOAD_BUDGETS[self.ecosystem]:
                raise EvidenceError("Published ZIP exceeds current download budget")
            etag = header(res, "ETag")
            if not re.fullmatch(r'"[A-Za-z0-9+/=._:-]{1,128}"', etag):
                raise EvidenceError("Missing strong ZIP object fingerprint")
            modified = freshness(header(res, "Last-Modified"), datetime.now(timezone.utc))
            return size, etag, modified
        finally:
            conn.close()

    def tell(self):
        return self.position

    def seekable(self):
        return True

    def seek(self, offset, whence=os.SEEK_SET):
        if whence not in (os.SEEK_SET, os.SEEK_CUR, os.SEEK_END):
            raise OSError("Unsupported seek")
        origin = {os.SEEK_SET: 0, os.SEEK_CUR: self.position, os.SEEK_END: self.size}[whence]
        position = origin + offset
        if not 0 <= position <= self.size:
            raise OSError("Seek outside archive")
        self.position = position
        return position

    def read(self, size=-1):
        remaining = self.size - self.position
        size = remaining if size < 0 else min(size, remaining)
        if not size:
            return b""
        if (self.requested + size > PER_ARCHIVE_DIRECTORY_BUDGET
                or self.requests >= MAX_REQUESTS):
            raise EvidenceError("Per-archive ZIP metadata transfer budget exceeded")
        self.budget.reserve(size)
        self.requested += size
        self.requests += 1
        start = self.position
        end = start + size - 1
        conn = self.connect()
        try:
            conn.request("GET", self.path, headers={
                "Range": f"bytes={start}-{end}",
                "If-Match": self.etag,
                "Accept-Encoding": "identity",
            })
            res = conn.getresponse()
            if res.status != 206:
                raise EvidenceError("ZIP metadata range request not honoured")
            identity_encoding(res)
            if (header(res, "ETag") != self.etag
                    or header(res, "Content-Range") != f"bytes {start}-{end}/{self.size}"
                    or content_length(res) != size):
                raise EvidenceError("ZIP metadata range or object changed")
            data = res.read(size)
            if len(data) != size:
                raise EvidenceError("Incomplete ZIP metadata range")
            self.position += size
            return data
        finally:
            conn.close()


def measure_structure(reader):
    # zipfile reads only end records and the central directory when opening a ZIP.
    # Declared member sizes are not verified; CRC/content checks remain separate.
    with zipfile.ZipFile(reader) as archive:
        entries = archive.infolist()
        if not entries:
            raise EvidenceError("Empty ZIP directory")
        return {
            "declaredEntryCount": len(entries),
            "declaredExpandedBytes": sum(entry.file_size for entry in entries),
            "largestDeclaredMemberBytes": max(entry.file_size for entry in entries),
        }


def collect():
    budget = TransferBudget()
    rows = []
    for ecosystem in ECOSYSTEMS:
        reader = None
        try:
            reader = ArchiveRangeReader(ecosystem, budget)
            metrics = measure_structure(reader)
            rows.append({
                "ecosystem": ecosystem, "status": "Measured",
                "publishedBytes": reader.size, "sourceLastModified": reader.modified,
                "requestedMetadataBytes": reader.requested, **metrics,
            })
        except EvidenceError as error:
            rows.append({"ecosystem": ecosystem, "status": "Unavailable",
                         "reason": str(error)})
        except (OSError, ValueError, TypeError, RuntimeError, zipfile.BadZipFile,
                http.client.HTTPException):
            rows.append({"ecosystem": ecosystem, "status": "Unavailable",
                         "reason": "Public ZIP directory measurement unsuccessful"})
    complete = all(row["status"] == "Measured" for row in rows)
    return {
        "schemaVersion": 1,
        "status": "Measured" if complete else "Review required",
        "scope": "Public ZIP directory metadata only; no member validation or dependency scan",
        "liveDatabaseVerified": False, "memberContentOpened": False,
        "testedRevision": os.getenv("GITHUB_SHA", ""),
        "runId": os.getenv("GITHUB_RUN_ID", ""),
        "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", ""),
        "perArchiveMetadataBudgetBytes": PER_ARCHIVE_DIRECTORY_BUDGET,
        "totalMetadataBudgetBytes": TOTAL_DIRECTORY_BUDGET,
        "totalRequestedMetadataBytes": budget.requested,
        "archives": rows,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    evidence = collect()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print("ZIP directory measurement:", json.dumps(evidence, sort_keys=True))
    return 0 if evidence["status"] == "Measured" else 1


if __name__ == "__main__":
    raise SystemExit(main())
