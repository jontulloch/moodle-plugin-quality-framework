# Public container scanner metadata preflight

Phase 3B.4: complement the offline planning contract in
[CONTAINER_SCANNER_EVALUATION.md](CONTAINER_SCANNER_EVALUATION.md).
This is not a vulnerability assessment and does not permit acquisition.

## Scope and safeguards

- Manual first-attempt dispatch on the central repository's main branch only;
  explicit confirmation required. No schedule, automatic retry or pull-request execution.
- Five anonymous HTTPS GETs: exact Grype release, tag reference, annotated tag,
  commit and current database listing. One HEAD request for the validated archive
  basename only; no GET fallback. No credentials, redirects, archives or scanner execution.
- Fixed destinations, isolated temporary working directory, minimal subprocess
  environment, per-request timeout and bounded captured output (256 KiB per GET,
  16 KiB for HEAD); no claim of a hard network-byte quota.
- Keep only selected metadata and a summary for seven days. Do not retain raw
  response bodies, headers, binary, database or container layers.
- Fail if identity, schema, freshness or size evidence is missing or inconsistent.
  An over-budget archive can be measured but never authorized.

## Reviewed candidate

The [Grype v0.124.0 release](https://github.com/anchore/grype/releases/tag/v0.124.0)
was reported immutable, with an annotated tag pointing at commit
`f28c64817b91de352e6ecc6e90303b644c627b70`. The tag was reported unsigned;
GitHub reported a verified commit. Neither assertion verifies the release binary.
The reviewed [DB schema constants](https://github.com/anchore/grype/blob/f28c64817b91de352e6ecc6e90303b644c627b70/grype/db/v6/db.go)
declare model 6, revision 1, addition 11; this is source-level evidence, not
runtime compatibility. The preflight checks exact schema v6.1.11 and a fresh,
active listing. An archive HEAD Content-Length is a server assertion, not
independently measured transfer or archive integrity.

## Interpretation and next gate

A completed metadata workflow means metadata was collected, not that the
container is safe. The approved revised offline budget is 120 MB for image layers, 40 MB for
tool assets, 250 MB for the compressed database and 5 MB overhead, with a
400 MB aggregate ceiling (decimal bytes). A missing or excessive size blocks
planning. Even an in-budget plan does not authorize execution or downloads.

The [first live metadata-only run](https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/51375531655)
completed on 23 December 2026. It reported 241,386,685 bytes for the database,
which exceeded the original 200 MB DB cap. The revised caps were explicitly
approved following review. The historical result is not retroactively changed.
Repeat the manual preflight after CI and merge to establish fresh evidence
under the revised planning limits. No automatic retries or cap increases.
Binary signature/identity, checksum and actual archive integrity, runtime
compatibility and isolation remain unverified. Any actual acquisition requires
a separately reviewed bounded workflow. No changes to Moodle plugins or
production systems.
