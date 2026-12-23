"""Offline integrity tests with tiny fixtures; no external requests."""
import hashlib
import unittest
from unittest.mock import patch

import dependency_container_payload_integrity as p


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


class PayloadLedgerTests(unittest.TestCase):
    def test_success_is_not_authorization(self):
        ledger = p.PayloadLedger()
        result = ledger.verify("tool", "a", 3, sha(b"abc"), [b"a", b"bc"])
        self.assertTrue(result["digestMatched"])
        self.assertFalse(result["downloadAuthorized"])
        self.assertFalse(result["signatureVerified"])
        self.assertEqual(ledger.evidence()["categoryBytes"]["tool"], 3)
        self.assertEqual(ledger.evidence()["vulnerabilityAssessment"], "Not assessed")

    def test_wrong_digest_truncation_and_extra_bytes(self):
        for chunks, want, digest in (([b"abd"], 3, sha(b"abc")), ([b"ab"], 3, sha(b"abc")),
                                     ([b"abcd"], 3, sha(b"abc"))):
            with self.subTest(chunks=chunks):
                ledger = p.PayloadLedger()
                with self.assertRaises(p.IntegrityError):
                    ledger.verify("tool", "a", want, digest, chunks)
                self.assertEqual(ledger.evidence()["totalBytes"], len(chunks[0]))
                self.assertTrue(ledger.evidence()["failed"])
                with self.assertRaises(p.IntegrityError):
                    ledger.verify("tool", "b", 3, sha(b"abc"), [b"abc"])

    def test_expected_size_rejected_before_iteration(self):
        reads = []

        def never_read():
            reads.append(True)
            yield b"x"
        for size in (p.CAPS["tool"] + 1, 0, -1, True):
            ledger = p.PayloadLedger()
            with self.assertRaises(p.IntegrityError):
                ledger.verify("tool", "a", size, sha(b"x"), never_read())
            self.assertEqual(ledger.evidence()["totalBytes"], 0)
            self.assertEqual(reads, [])

    def test_cumulative_component_and_aggregate_limits(self):
        for caps, total in (({"tool": 5}, 20), ({"tool": 20}, 5)):
            with patch.object(p, "CAPS", caps), patch.object(p, "TOTAL_CAP", total):
                ledger = p.PayloadLedger()
                ledger.verify("tool", "a", 3, sha(b"abc"), [b"abc"])
                ledger.verify("tool", "b", 2, sha(b"de"), [b"de"])
                with self.assertRaises(p.IntegrityError):
                    ledger.verify("tool", "c", 1, sha(b"f"), [b"f"])
                self.assertEqual(ledger.evidence()["totalBytes"], 5)

    def test_bad_chunk_or_source_error(self):
        def broken():
            yield b"a"
            raise OSError("private transport detail")
        for chunks, counted in (([b""], 0), ([bytearray(b"a")], 0),
                                ([b"x" * (p.CHUNK_CAP + 1)], p.CHUNK_CAP + 1), (broken(), 1)):
            ledger = p.PayloadLedger()
            with self.assertRaisesRegex(p.IntegrityError, "^Payload verification failed$"):
                ledger.verify("database", "a", p.CHUNK_CAP + 1, sha(b"a"), chunks)
            self.assertEqual(ledger.evidence()["totalBytes"], counted)
            self.assertTrue(ledger.evidence()["failed"])

    def test_invalid_or_duplicate_identity(self):
        for category, identity, digest in (("arbitrary", "a", sha(b"a")),
                                             ("tool", "../a", sha(b"a")),
                                             ("tool", "a", "sha256:bad")):
            ledger = p.PayloadLedger()
            with self.assertRaises(p.IntegrityError):
                ledger.verify(category, identity, 1, digest, [b"a"])
        ledger = p.PayloadLedger()
        ledger.verify("tool", "a", 1, sha(b"a"), [b"a"])
        with self.assertRaises(p.IntegrityError):
            ledger.verify("database", "a", 1, sha(b"a"), [b"a"])
        self.assertEqual(ledger.evidence()["totalBytes"], 1)


if __name__ == "__main__":
    unittest.main()
