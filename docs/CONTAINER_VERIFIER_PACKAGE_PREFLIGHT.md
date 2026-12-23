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
