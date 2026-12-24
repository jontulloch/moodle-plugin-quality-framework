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

## Sigstore Python feasibility outcome (24 December 2026)

Following PR #42, reviewed the existing [runner inventory run 51386927492](https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/51386927492), not a fresh execution. It reported Python 3.12.3, no Sigstore Python, no Cosign on PATH, and cryptography 41.0.7. Eight of the thirteen direct Sigstore 4.6.0 dependencies were absent (id, pydantic, rfc8785, rfc3161-client, sigstore-models, sigstore-rekor-types, tuf, securesystemslib); pydantic-core and cffi were absent too. PyJWT 2.7.0, rich 13.7.1, urllib3 2.0.7 and platformdirs 4.14.9 were observed, not independently authenticated or security-cleared. These are historical inventory observations, not a guarantee of the next runner.

Rechecked the [exact Sigstore v4.6.0 dependency declaration](https://github.com/sigstore/sigstore-python/blob/v4.6.0/pyproject.toml): Python >=3.11, cryptography >=47, Pydantic >=2 and <3. The existing cryptography version does not meet the requirement. Three illustrative published wheel sizes for the Linux x86-64 CPython 3.12 environment:

| Package example | Published approximate size |
|---|---:|
| [Sigstore 4.6.0](https://pypi.org/project/sigstore/4.6.0/) | 0.117 MB |
| [cryptography 47.0.0 cp311-abi3 manylinux 2.34 x86-64](https://pypi.org/project/cryptography/47.0.0/) | 4.7 MB |
| [pydantic-core 2.41.5 cp312 manylinux 2.17 x86-64](https://pypi.org/project/pydantic_core/2.41.5/) | 2.1 MB |
| Illustrative partial total | 6.9 MB |

The [Pydantic 2.12.5 declaration](https://github.com/pydantic/pydantic/blob/v2.12.5/pyproject.toml) pins that core version; this is an example, not an approved or proposed lockfile. The partial total already exceeds the 5 MB allowance before Pydantic itself, remaining dependencies, trust-root material and overhead. Public PyPI metadata reports a Sigstore publisher attestation, but this was not independently verified. A complete dependency resolution, advisory/provenance review and runtime/API/signature validation were intentionally not undertaken because the observed environment and sizes do not demonstrate a feasible acquisition within the existing constraints. This is not a mathematical lower bound for every possible package version, source build or future pre-provisioned runner; no safe, complete candidate has been demonstrated. No wheel files were retrieved or installed.

Decision: defer live Grype container vulnerability assessment, not the rest of Phase 3. Keep coverage Unavailable / Not assessed; never count as a pass or clean result. Record outstanding bootstrap work and explicit closure gates in [issue #43](https://github.com/jontulloch/moodle-plugin-quality-framework/issues/43), linked to the [Phase 3 assurance register issue #5](https://github.com/jontulloch/moodle-plugin-quality-framework/issues/5). Prefer a separately reviewed independently trusted pre-provisioned verifier if one becomes available; otherwise any revised bootstrap budget requires explicit approval. No further npm probes, package acquisition, execution, new trust root or resource increases. Existing offline controls remain unchanged. Recommended independent next work: review the API/deprecation and performance-scaling coverage listed in issue #5, with revision-specific evidence and no changes to existing plugins.
