"""Offline payload integrity/accounting primitives; no acquisition or execution.

A future reviewed transport must enforce limits before reading, independently
authenticate expected digests, and quarantine bytes until all checks succeed.
This module consumes bounded synthetic or already-available byte chunks only.
"""
import hashlib
import hmac
import re

from dependency_container_scan_plan import IMAGE_CAP, TOOL_CAP, DB_CAP, OTHER_CAP, TOTAL_CAP

CAPS = {"image": IMAGE_CAP, "tool": TOOL_CAP, "database": DB_CAP, "other": OTHER_CAP}
CHUNK_CAP = 65536


class IntegrityError(ValueError):
    """Fixed diagnostic, never includes payload data."""


class PayloadLedger:
    """Single-use per artifact; any failure invalidates the entire ledger."""

    def __init__(self):
        self._counts = dict.fromkeys(CAPS, 0)
        self._seen = set()
        self._failed = False

    def evidence(self):
        return {"categoryBytes": dict(self._counts), "totalBytes": sum(self._counts.values()),
                "failed": self._failed, "downloadAuthorized": False,
                "signatureVerified": False, "scannerExecuted": False,
                "vulnerabilityAssessment": "Not assessed"}

    def verify(self, category, identity, expected_size, expected_digest, chunks):
        """Check exact size and digest, not publisher identity or safe contents."""
        if self._failed:
            raise IntegrityError("Ledger already failed")
        try:
            if (not isinstance(category, str) or category not in CAPS
                    or not isinstance(identity, str) or not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,180}", identity)
                    or identity in self._seen or len(self._seen) >= 32
                    or type(expected_size) is not int or expected_size <= 0
                    or not isinstance(expected_digest, str)
                    or not re.fullmatch(r"sha256:[a-f0-9]{64}", expected_digest)):
                raise IntegrityError("Invalid or repeated artifact")
            if (self._counts[category] + expected_size > CAPS[category]
                    or sum(self._counts.values()) + expected_size > TOTAL_CAP):
                raise IntegrityError("Expected payload exceeds budget")
            self._seen.add(identity)
            digest = hashlib.sha256()
            size = 0
            for chunk in chunks:
                if type(chunk) is not bytes or not chunk:
                    raise IntegrityError("Invalid payload chunk")
                size += len(chunk)
                self._counts[category] += len(chunk)
                if (len(chunk) > CHUNK_CAP or size > expected_size
                        or self._counts[category] > CAPS[category]
                        or sum(self._counts.values()) > TOTAL_CAP):
                    raise IntegrityError("Observed payload exceeds limit")
                digest.update(chunk)
            if size != expected_size or not hmac.compare_digest("sha256:" + digest.hexdigest(), expected_digest):
                raise IntegrityError("Payload size or digest mismatch")
            return {"bytes": size, "digestMatched": True,
                    "downloadAuthorized": False, "signatureVerified": False}
        except Exception:
            self._failed = True
            raise IntegrityError("Payload verification failed") from None
