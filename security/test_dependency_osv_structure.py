"""Synthetic tests for bounded ZIP directory measurement; no network."""
import io
import unittest
import zipfile
from datetime import datetime, timezone
from email.utils import format_datetime
from unittest.mock import patch

from dependency_osv_archive import EvidenceError
from dependency_osv_structure import ArchiveRangeReader, TransferBudget, measure_structure


class FakeResponse:
    def __init__(self, status, headers, data=b""):
        self.status = status
        self.headers = headers
        self.data = data
        self.reads = []

    def getheaders(self):
        return list(self.headers.items())

    def read(self, size):
        self.reads.append(size)
        return self.data[:size]


class FakeOrigin:
    def __init__(self, data):
        self.data = data
        self.requests = []
        self.responses = []
        self.etag = '"synthetic-object"'
        self.change = None

    def connect(self, host, timeout):
        self.assert_host = host
        return self

    def request(self, method, path, headers):
        self.requests.append((method, path, headers))
        base = {"ETag": self.etag,
                "Last-Modified": format_datetime(datetime.now(timezone.utc), usegmt=True)}
        if method == "HEAD":
            base["Content-Length"] = str(len(self.data))
            response = FakeResponse(200, base)
        else:
            start, end = map(int, headers["Range"].removeprefix("bytes=").split("-"))
            body = self.data[start:end + 1]
            base.update({"Content-Length": str(len(body)),
                         "Content-Range": f"bytes {start}-{end}/{len(self.data)}"})
            response = FakeResponse(206, base, body)
            if self.change == "full":
                response.status = 200
            elif self.change == "etag":
                response.headers["ETag"] = '"different"'
            elif self.change == "range":
                response.headers["Content-Range"] = "bytes 0-1/2"
            elif self.change == "short":
                response.data = body[:-1]
        self.responses.append(response)

    def getresponse(self):
        return self.responses[-1]

    def close(self):
        pass


def fixture():
    buf = io.BytesIO()
    # Deliberately large stored member to verify we do not read entry bodies.
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("OSV-TEST-1.json", b"a" * 100_000)
        archive.writestr("OSV-TEST-2.json", b"b" * 500)
    return buf.getvalue()


class StructureTest(unittest.TestCase):
    def reader(self, origin, budget=None):
        return ArchiveRangeReader("npm", budget or TransferBudget(),
                                  connection_factory=origin.connect)

    def test_measures_directory_without_opening_members(self):
        origin = FakeOrigin(fixture())
        reader = self.reader(origin)
        with patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("member opened")):
            result = measure_structure(reader)
        self.assertEqual(result, {"declaredEntryCount": 2, "declaredExpandedBytes": 100500,
                                 "largestDeclaredMemberBytes": 100000})
        self.assertLess(reader.requested, 1000)
        self.assertEqual(reader.budget.requested, reader.requested)
        self.assertEqual(origin.requests[0][0], "HEAD")
        for method, path, headers in origin.requests[1:]:
            self.assertEqual(method, "GET")
            self.assertEqual(path, "/npm/all.zip")
            self.assertEqual(headers["If-Match"], origin.etag)

    def test_http_200_or_changed_object_rejected_before_read(self):
        for change in ("full", "etag", "range"):
            with self.subTest(change=change):
                origin = FakeOrigin(fixture())
                origin.change = change
                reader = self.reader(origin)
                with self.assertRaises(EvidenceError):
                    reader.read(22)
                self.assertEqual(origin.responses[-1].reads, [])
                self.assertEqual(reader.budget.requested, 22)

    def test_short_range_rejected(self):
        origin = FakeOrigin(fixture())
        origin.change = "short"
        with self.assertRaises(EvidenceError):
            self.reader(origin).read(22)

    def test_combined_and_per_archive_limits_reject_before_request(self):
        origin = FakeOrigin(fixture())
        reader = self.reader(origin, TransferBudget(limit=21))
        with self.assertRaises(EvidenceError):
            reader.read(22)
        self.assertEqual(len(origin.requests), 1)
        reader = self.reader(origin)
        with patch("dependency_osv_structure.PER_ARCHIVE_DIRECTORY_BUDGET", 21):
            with self.assertRaises(EvidenceError):
                reader.read(22)
        self.assertEqual(reader.budget.requested, 0)

    def test_request_count_bounded(self):
        origin = FakeOrigin(fixture())
        reader = self.reader(origin)
        with patch("dependency_osv_structure.MAX_REQUESTS", 1):
            reader.read(1)
            with self.assertRaises(EvidenceError):
                reader.read(1)

    def test_zip64_directory(self):
        buf = io.BytesIO()
        with patch("zipfile.ZIP64_LIMIT", 100):
            with zipfile.ZipFile(buf, "w", allowZip64=True) as archive:
                archive.writestr("OSV-ZIP64.json", b"x" * 1000)
        reader = self.reader(FakeOrigin(buf.getvalue()))
        self.assertEqual(measure_structure(reader)["declaredExpandedBytes"], 1000)
        self.assertLessEqual(reader.requests, 10)


if __name__ == "__main__":
    unittest.main()
