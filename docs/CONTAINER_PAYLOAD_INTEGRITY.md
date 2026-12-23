# Offline container payload integrity controls

The [second live metadata preflight](https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/51379586875)
completed successfully on 23 December 2026 at revision
`4aa9c8ff6c167d3e25142f301fdbffecd90fd5f0`. The reported compressed advisory
database length was 241,386,685 bytes; the estimated total with overhead is
384,075,988 bytes, within the approved 400,000,000-byte planning ceiling.
No archives were retrieved. Vulnerability assessment remains Not assessed.

## This increment

The offline payload ledger accepts an expected size and SHA-256 value from
a future independently reviewed evidence source and consumes bounded byte
chunks. It checks exact observed size and hash, per-category and aggregate
accounting, rejects duplicate artifact identities and latches any failure.
It will not read a stream when its expected size already exceeds the budget.
Failure cannot be retried on the same ledger. It counts received payload
bytes, even a chunk causing failure. It does not perform networking,
file extraction, writing or execution, and no live workflow invokes it.

This is a foundation for a later controlled transport, not a network
quota. The later transport must limit its reads before passing chunks,
bound time, headers and other traffic, use only reviewed fixed origins
and pinned assets, quarantine data, and clean up on failure. Do not treat
a matching SHA-256 as publisher authentication or archive safety.

## Verification gate before executing the scanner

[Anchore's release verification guide](https://oss.anchore.com/docs/installation/verification/)
describes a signed checksum manifest and Cosign verification followed by
checking the selected archive hash. For the fixed Grype release, the
reviewed asset metadata contains a Sigstore bundle, checksum manifest
and Linux amd64 archive. The next increment must determine the exact
expected signing workflow and identity for this release, obtain an
independently trusted pinned verifier and trust roots, and verify the
signature and transparency proof without bypass flags. The signed
manifest must agree with the separately pinned archive digest and the
actual archive bytes. Budget any additional verifier/trust data inside
the approved overhead; stop if it does not fit.

An archive size or digest asserted by the same source is not independent
provenance. For DB and image payloads use their exact validated metadata
and digests, check actual bytes, and validate compatibility and safe
bounded extraction separately. Do not execute image code or scanner
until provenance, acquisition and isolation controls are reviewed.
No real payload checks or signature verification are claimed by the
offline tests.
