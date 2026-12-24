# Verifier inventory outcome and alternative package-size preflight

The [read-only inventory](https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/51386927492)
completed successfully on 23 December 2026, main revision
`4081ae8dfb773b03337732489b2f9efbdaf5c390`. It observed npm 10.9.9,
Sigstore JS 3.1.0, @sigstore/verify 2.1.1, @sigstore/core 2.0.0,
@sigstore/bundle 3.1.0, @sigstore/tuf 3.1.1 and protobuf-specs 0.4.3.
Node was on PATH; Cosign and the Python Sigstore package were absent.
Python 3.12.3 has cryptography 41.0.7, below the examined Sigstore Python
4.6.0 requirement of cryptography >=47; other requirements are missing.

Do not approve the installed JS version: [GHSA-52v5-jr5w-gjxr](https://github.com/advisories/GHSA-52v5-jr5w-gjxr)
is high severity, affects sigstore <=4.1.0 and was patched in 4.1.1.
It concerns certificate extension policy enforcement, not proof that our
specific SAN/issuer-only contract would fail; nevertheless we will not
select the affected package as our trust verifier. Other component and
transitive advisories need review as well. Presence is not provenance.

## Candidate, not approved verifier

The [npm v12.2.3 source manifest](https://github.com/npm/cli/blob/v12.2.3/package.json)
declares Node ^22.22.2 || ^24.15.0 || >=26.0.0. Its
[Sigstore](https://github.com/npm/cli/blob/v12.2.3/node_modules/sigstore/package.json),
[verify](https://github.com/npm/cli/blob/v12.2.3/node_modules/@sigstore/verify/package.json)
and [core](https://github.com/npm/cli/blob/v12.2.3/node_modules/@sigstore/core/package.json)
manifests report versions 5.0.0, 4.1.0 and 4.0.1 respectively. These are
source-level observations, not verified packaged contents. The later
verify releases also include hardening changes. Do not assert that the
candidate is free from advisories or suitable for the exact Grype bundle.
Investigate the compressed npm distribution as a potential bundled
dependency source; this may be smaller than the standalone Cosign binary.
Never replace the runner's npm globally or run npm install in this pilot.

The proposed research workflow permits one fixed public registry metadata
GET, followed by one HEAD for the fixed archive only if identity and SRI
metadata pass. No archive GET or redirects, no npm execution, credentials
or installation, bounded capture and time. HEAD Content-Length is a
publisher claim, not an actual transfer. The 5 MB overhead and 400 MB
overall limits remain unchanged. Even a size within 5 MB does not establish
the full overhead (additional trust roots/metadata), archive provenance,
package integrity, compatibility or safety. Require independent provenance,
complete dependency/advisory review and exact API and isolation validation
before proposing controlled acquisition or verification. No download or
scanner execution authorization.

## First live metadata attempt

[Run 51389927176](https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/51389927176) returned Unavailable on 23 December 2026. No size or metadata was accepted. All authorization and verification flags remained false. The original report was insufficient to distinguish a guard, transport, HTTP response, candidate identity or HEAD size failure. The diagnostic revision adds fixed reason codes, request completion, curl exit code, capture counts and limited header-presence indicators; it does not log response bodies, arbitrary header values or credentials. The exact request scope, parsing rules, limits, and manual first-attempt-only guard remain unchanged. Do not retry the old run or download the package. A fresh confirmed run after CI and merge can establish the cause, not approve the verifier.

## One-byte size investigation (separate approved scope)

The [diagnostic run 51398945829](https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/51398945829) confirmed valid fixed package metadata and a successful archive HEAD with no Content-Length. It therefore stopped with head_size_unavailable; no archive contents were retrieved. Do not rerun that HEAD-only workflow expecting different evidence.

The maintainer approved a separate narrow range investigation. The old workflow remains unchanged. The new manual workflow on main requires explicit confirmation, first attempt, exact repository and workflow identity. It checks curl >=8.4.0 before any outbound request because [curl's documented maximum file size](https://curl.se/docs/manpage.html#--max-filesize) is enforced during transfer of unknown-length responses starting at that release. It repeats the fixed metadata GET and identity checks, then permits one GET to the exact archive with Range: bytes=0-0, maximum body size one byte and bounded captured headers/output/time. No retries, redirects, proxy, credentials, compression or package files. Require HTTP 206, one byte with Content-Length 1, identity encoding, recognized archive type and an unambiguous Content-Range bytes 0-0/TOTAL; otherwise stop. A server can ignore Range ([RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html#section-14)), so do not claim a strict one-byte wire quota: transport buffering may receive more before abort. No package contents are stored in files, logs or artifacts; the transient response is discarded. Only the claimed total, bounded aggregate capture counts and fixed diagnostic codes are recorded. The 5 MB other cap and 400 MB overall cap are unchanged. Neither a successful range response nor the approved probe grants full acquisition, installation, trust or execution approval. Compatibility, provenance, complete cost and vulnerability status remain unverified.

## Live range result: package alone fits, security review still required

[Run 51629271964](https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/51629271964) completed successfully on 24 December 2026, main revision `dabc8ee7d72a04dfbffec6e9bd185d37236d1c7f`. Both fixed requests completed, curl size limit supported, one accepted archive payload byte (735 captured stdout bytes including headers) and 68,229 captured metadata stdout bytes including headers. The registry advertised 3,072,353 compressed archive bytes: 61.45% of the 5,000,000-byte overhead allowance, leaving 1,927,647 bytes before any other overhead. This is a server-reported length, not a measured full download. The metadata SRI was `sha512-ovmNRRe76Jvcp1E6iOePQ6H9Zr4XMOrqgfaeGNhtRvP3XSl2Lo/a9C1N5/jRlLLrsqCem/omgGdZHpZ5a6yn1Q==`; it is a registry claim and not independently authenticated. No full archive was acquired, no verifier or scanner executed. The status was Review required; all authorization and assurance flags remain false.

### Source-level candidate review

The `npm/cli` tag `v12.2.3` package manifests were rechecked on 24 December 2026. They declare:

| Package | Observed source version |
| --- | --- |
| npm | 12.2.3 |
| sigstore | 5.0.0 |
| @sigstore/verify | 4.1.0 |
| @sigstore/core | 4.0.1 |
| @sigstore/bundle | 5.0.0 |
| @sigstore/tuf | 5.0.0 |
| @sigstore/sign | 5.0.0 |
| @sigstore/protobuf-specs | 0.5.1 |

The [npm manifest](https://github.com/npm/cli/blob/v12.2.3/package.json) and the main Sigstore package manifests require Node ^22.22.2 || ^24.15.0 || >=26.0.0; the earlier runner inventory did not establish the Node version. The `@sigstore/verify` source manifest lists three direct dependencies (bundle, core, protobuf-specs); this is not a complete inventory of the archive or of nested dependencies. No candidate source binaries or package archives have been acquired or executed.

### Next acceptance gates (not yet satisfied)

1. Observe the actual runner's Node version and supported crypto APIs without executing the candidate. No runtime download or global npm changes allowed; if incompatible, revisit the option and total cost.
2. Obtain fixed public metadata for the candidate's registry signature and, if present, publisher provenance. [npm documents registry signatures](https://docs.npmjs.com/cli/audit.html/#audit-signatures) over `name@version:integrity` and [separate provenance attestations](https://docs.npmjs.com/viewing-package-provenance/). Independently establish and pin the registry trust anchor and verify the signature using already-reviewed tooling; registry signing alone is not independent publisher provenance. Check the attestation's exact source commit, workflow identity, issuer, digest and trust chain, without relying on the as-yet-untrusted proposed verifier. Do not invoke npm install/ci or npm audit signatures in this research phase.
3. Review the exact bundled dependency versions, licenses, advisory status, applicable fixes, API behavior and the release's expected signing identity. The fixed version of the previously identified advisory is necessary but not sufficient. Source manifests do not prove archive contents; reconcile any independently authenticated package against source and complete dependency inventory before executing it.
4. Account for trust metadata, runtime if needed, and all other payloads in the existing caps. Reassess freshness of database metadata before any future acquisition. Do not assume that the remaining 1,927,647 bytes cover trust material or runtime.
5. Obtain separate approval for a bounded acquisition-only trial once these gates and the isolation design are reviewed; validate digest and publisher evidence before any candidate execution. No actual Grype or container execution until the separate signature and isolation controls are demonstrated.
