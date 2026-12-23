# Resource-efficient Sigstore verifier feasibility

Reviewed 23 December 2026, after PR #30. No verifier installed, executed or
trusted and no Grype signature verified. The 5 MB overhead and 400 MB
aggregate planning caps remain unchanged.

| Candidate | Observed evidence | Decision |
|---|---|---|
| Cosign v3.1.7 | Standalone linux-amd64 asset 147,611,357 bytes | Outside overhead |
| sigstore-python v4.6.0 | Wheel 116,700 bytes, but has 13 direct requirements; cryptography >=47 alone has a roughly 4.7 MB compatible example wheel | Evaluate existing dependencies; full fresh-install cost unknown |
| npm-bundled Sigstore JS | Published npm 10.9.9 source includes sigstore 3.1.0 and @sigstore/verify 2.1.1 | First inventory candidate, potential zero additional verifier package transfers; not approved for execution |
| sigstore-go / sigstore-rs | Reviewed v1.4.2 and v0.16.0 release metadata respectively list no standalone release assets | Not a ready-to-use bounded binary; building and dependency costs unresolved |

## Source evidence and limitations

- [Sigstore Python release](https://github.com/sigstore/sigstore-python/releases/tag/v4.6.0)
  lists the wheel (asset ID 780337589, SHA-256
  `df10bc2b87b821df0922405377305b875894e6ce6007175b3eddb3bcc9b23cfa`).
  The same [PyPI release](https://pypi.org/project/sigstore/4.6.0/) reports
  provenance. The [exact dependency declarations](https://github.com/sigstore/sigstore-python/blob/v4.6.0/pyproject.toml)
  and [verifier source](https://github.com/sigstore/sigstore-python/blob/v4.6.0/sigstore/verify/verifier.py)
  provide evidence of explicit trust-root and log proof checks. The
  [cryptography 47.0.0 release](https://pypi.org/project/cryptography/47.0.0/)
  lists the approximate 4.7 MB CPython ABI3 Linux x86-64 wheel. This
  is illustrative, not a resolved dependency set or recommendation to use
  an older dependency. No fresh installation is assumed in budget.
- The [Sigstore JS docs](https://docs.sigstore.dev/language_clients/javascript/)
  support arbitrary bundle verification; the exact
  [npm source package](https://github.com/npm/cli/blob/v10.9.9/node_modules/sigstore/package.json)
  and [verify package metadata](https://github.com/npm/cli/blob/v10.9.9/node_modules/@sigstore/verify/package.json)
  show included versions. The public [Ubuntu 24.04 runner inventory](https://github.com/actions/runner-images/blob/main/images/ubuntu/Ubuntu2404-Readme.md)
  reviewed lists Node and npm. Actual runner contents may differ.
- [GHSA-xgjw-pm74-86q4](https://github.com/sigstore/sigstore-js/security/advisories/GHSA-xgjw-pm74-86q4)
  is an example of why the exact library version and bundle compatibility
  must be assessed before use. The advisory identifies 3.1.0 of
  @sigstore/verify as affected and 3.1.1 as patched; do not infer that
  other versions are therefore suitable or secure. Review all relevant
  advisories and exact dependencies, trusted root handling, certificate
  identity/issuer and authenticated timestamps and transparency proofs.
  Do not use npm package provenance verification as a substitute for
  verification of the actual Grype checksum file.

## Read-only runner inventory

Add a manual-only central main-branch workflow. Inspect the version metadata
of a fixed allowlist of Python distributions and npm-bundled Sigstore packages,
and check whether node and Cosign executables are on PATH. Do not run npm,
node, Cosign, or import candidate Python packages. No package installation,
external candidate requests, environment dump or credential use. JSON
manifest reads are bounded and scoped to the resolved npm installation.
Record only sanitized versions and presence booleans; do not disclose
installation paths. Normal repository checkout and small evidence artifact
upload remain the only workflow service operations. Inventory results do
not assert trust, dependency completeness, compatibility or authorization.

## Next gate

After CI and merge, one manual dispatch can establish actual candidate
availability. If a suitable library is present, independently verify its
provenance and ask whether the exact supported API can enforce the
previously agreed Grype identity, issuer, trust roots, authenticated
timestamps and transparency proof with no network during verification.
Review its security advisories and complete dependency set. If absent or
incompatible, evaluate a small pinned dependency set including all
transitive dependencies, verify its provenance, and budget trust-root
material. Do not increase planning caps, compromise verification, or
install packages automatically. If neither option fits, return for a
separate bootstrap decision.
