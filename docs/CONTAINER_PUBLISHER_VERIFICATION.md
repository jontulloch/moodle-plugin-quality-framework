# Grype publisher signature verification contract

Phase 3B.5, research and offline checks only. The previous offline payload
integrity controls are merged. No real signature has been checked; no release
artifacts, trust roots, binaries or database have been downloaded.

## Exact signer identity

At the reviewed Grype release commit
`f28c64817b91de352e6ecc6e90303b644c627b70`, the
[installer source](https://github.com/anchore/grype/blob/f28c64817b91de352e6ecc6e90303b644c627b70/install.sh)
(blob dc0a345d34b7eba86ed303166fc5416bade5136b) identifies the exact
release workflow on main as the expected certificate identity, and GitHub's
OIDC issuer. It selects Sigstore bundles from v0.120.0 onwards.
The [release workflow](https://github.com/anchore/grype/blob/f28c64817b91de352e6ecc6e90303b644c627b70/.github/workflows/release.yaml)
declares OIDC permission for its release job, and
[GoReleaser configuration](https://github.com/anchore/grype/blob/f28c64817b91de352e6ecc6e90303b644c627b70/.goreleaser.yaml)
signs checksums with a Sigstore bundle. These are source observations only.

Require the exact identity
`https://github.com/anchore/grype/.github/workflows/release.yaml@refs/heads/main`
and issuer `https://token.actions.githubusercontent.com`, not a broad
repository regex. Require at least one verified transparency log entry
and independent trust roots. Do not bypass certificate or transparency
checks. Use [Anchore's verification documentation](https://oss.anchore.com/docs/installation/verification/)
and [the exact candidate verifier documentation](https://github.com/sigstore/cosign/blob/v3.1.7/doc/cosign_verify-blob.md)
for the subsequent implementation, not the upstream installer.

## Verifier bootstrap blocker

The [Cosign release v3.1.7](https://github.com/sigstore/cosign/releases/tag/v3.1.7)
public release metadata reviewed on 23 December lists asset
`cosign-linux-amd64` (ID 896918533, 147,611,357 bytes,
SHA-256 `51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe`).
This is a candidate, not an independently authenticated verifier.
It alone exceeds the 5,000,000-byte verification overhead allowance, and
the planned combined transfer would exceed the 400 MB ceiling even
before verifier trust material. The public Ubuntu 24.04 runner software
inventory reviewed did not list Cosign; it must not be assumed available
or trusted on the actual runner. The local execution environment did not
have Cosign or the Python Sigstore package available. Do not install
a verifier or silently increase any budget.

Options for separate review: a pre-provisioned independently authenticated
verifier and trust roots (preferred to avoid per-run acquisition); or a
separate explicit bootstrap plan with its own budget and independently
established provenance. A pinned GitHub asset checksum alone is not a
trust bootstrap. Sigstore documents an artifact-key-based bootstrap
approach before subsequent identity-based verification. Review the
independence and authenticity of that key before any use.

## Local checks

The offline contract checks exact pinned lengths and SHA-256 values for
the checksum manifest and bundle, then checks the selected archive entry
against the independently reviewed release metadata digest. It rejects
ambiguous or unsafe checksum rows and never resolves filenames as paths.
Tests use synthetic bytes, not release artifacts. Even matching metadata
and checksum material never asserts publisher signature verification,
verifier trust, archive verification, download authorization or scanner
readiness. The next increment must verify the actual bundle using a
trusted verifier in an isolated environment and then check the archive
itself before execution. No changes to CI gates or existing Moodle plugins.
