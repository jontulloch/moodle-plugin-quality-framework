# Phase 3B.4 — Container vulnerability scanner evaluation and bounded preflight

Reviewed 23 December 2026. This increment is research and an offline planning
contract only. No scanner binaries, vulnerability databases or image layers
are downloaded or executed. Existing CI requirements and consuming plugins
are unchanged.

## Verified starting evidence

The [container identity run](https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/50679970738)
completed on 20 December. Its 1,736-byte artifact was retrieved and its
SHA-256 checked against GitHub artifact metadata
(`bf95e7640daa5162d7c06feaa29873b371c3e86b6dc434c3dc92646fe47d0add`).
The historical observations describe selected linux/amd64 manifests, not
attested running containers or vulnerability assessments.

| Image | Declared compressed layer bytes |
|---|---:|
| MariaDB 10.11 | 104,567,050 |
| PostgreSQL 16 | 175,450,431 |
| Selenium standalone Chrome 4 | 1,059,532,459 |

Start with MariaDB only: the verified platform manifest is
`sha256:db58a052f4740723862050c7593098a2948c798e65d61d7be224211659f05779`.
These sizes are metadata, not measured network traffic or extraction sizes.
The first [scheduled public Action advisory refresh](https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/50854892539)
also completed successfully on 21 December. Its assurance remained Review required;
fresh evidence integration is separate.

## Candidate comparison (documentation and release metadata only)

| Candidate | Documented capabilities | Linux amd64 candidate archive | Decision |
|---|---|---:|---|
| [Grype 0.124.0](https://github.com/anchore/grype/releases/tag/v0.124.0) | Local image/OCI archive and SBOM vulnerability matching; separately maintained local advisory database | 33,110,825 bytes | First evaluation candidate |
| [Syft 1.58.0](https://github.com/anchore/syft/releases/tag/v1.58.0) | Package inventory/SBOM from OCI archives; optional enrichment must remain off | 31,785,991 bytes | Evaluate later for reusable SBOMs; not a vulnerability scanner by itself |
| [Trivy 0.77.0](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0) | Image vulnerability and additional scanning; separate vulnerability, Java and checks databases | 53,080,331 bytes | Retain as comparison candidate; additional tool/database overhead not yet measured |

All three upstream projects identify their source code as Apache-2.0 licensed.
That does not establish the licence of every bundled component or advisory
database, or permission to redistribute either. Review exact release licence,
third-party notices and database terms before redistribution. No vendored
binaries or database content are introduced.

Grype and Syft support a separate inventory/matching architecture; Grype
alone is the first candidate to avoid an additional binary transfer. Do not
infer accuracy, safety or lower full-run cost from binary sizes alone.
A benchmark and positive/negative matching controls are still required.
The release checksum and signature bundle are identified by pinned GitHub
release asset ID, size and SHA-256 in the planning code. This is an inventory
of public metadata, not a cryptographic verification of the signed release.
Do not run an installer script, pull a scanner container or select latest
at execution time. Verify the exact release checksum signature and identity,
and the downloaded asset hash, with independently trusted verification
tooling before execution; review any scanner advisories and the underlying
release provenance first.

Primary documentation consulted:
- [Grype targets](https://oss.anchore.com/docs/guides/vulnerability/scan-targets/)
- [Grype database](https://oss.anchore.com/docs/guides/vulnerability/database/)
- [Grype DB distribution](https://oss.anchore.com/docs/architecture/grype-db/)
- [Anchore release verification](https://oss.anchore.com/docs/installation/verification/)
- [Syft targets](https://oss.anchore.com/docs/guides/sbom/scan-targets/)
- [Syft local operation](https://oss.anchore.com/docs/guides/sbom/getting-started/)
- [Trivy database settings](https://trivy.dev/docs/dev/configuration/db/)
- [Trivy air-gap documentation](https://trivy.dev/docs/v0.57/guide/advanced/air-gap/) (historical version, reverify exact candidate flags before use)
- [Grype source licence](https://github.com/anchore/grype), [Syft licence](https://github.com/anchore/syft/blob/main/LICENSE), [Trivy licence](https://github.com/aquasecurity/trivy/blob/main/LICENSE).

## Proposed bounded metadata preflight

`security/dependency_container_scan_plan.py` is deliberately offline and
non-executing. It requires an exact historical image record and the fixed stable
Grype release metadata, including its three selected assets. It validates
the current schema-6 DB listing shape (strict basename, checksum, status,
build time and a three-day planning freshness window), never treats an
arbitrary URL as an archive source, and rejects missing, oversized or
inconsistent inputs.

The [public DB listing](https://grype.anchore.io/databases/v6/latest.json)
on 23 December returned an active v6.1.11 listing built 06:20:21 UTC with a
checksum and relative archive basename, but **no archive size**. The later [metadata-only preflight run](https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/51375531655)
on 23 December completed and reported an archive Content-Length of 241,386,685
bytes, above the original 200,000,000-byte DB cap. No archive was downloaded.
This is a publisher size assertion, not measured transfer or verified archive
integrity. The source-level schema check matched; binary signature and runtime
compatibility remain unverified. The revised planning limits below were
explicitly approved following that result. Recheck fresh metadata before any
acquisition proposal; no acquisition is authorized.

Approved revised planning payload caps, in decimal bytes, for a future explicitly bounded
one-image pilot:

| Component | Limit |
|---|---:|
| Declared compressed image layers | 120,000,000 |
| Candidate scanner and verification assets | 40,000,000 |
| Compressed advisory DB | 250,000,000 |
| Other metadata and verification overhead | 5,000,000 |
| Aggregate | 400,000,000 |

The image plus the three Grype assets account for 137,689,303 declared
bytes. With the observed DB size and the 5,000,000-byte overhead allowance,
the estimated total is 384,075,988 bytes. The separate aggregate ceiling
continues to apply even though individual ceilings sum to 415,000,000 bytes.
Caps are ceilings, not an estimate or approval to spend that budget.
A future runner must enforce per-transfer and total bytes while streaming,
bound decompressed bytes, file count, time, memory and disk usage, and
account for verifier acquisition within the overhead or revise the plan
explicitly before downloading. No retries or additional image selection.
A size over the cap remains Not assessed; missing size is Review required.
No automatic increases, retries or truncation of the advisory database.
The planning function can report Within proposed budget only when supplied
metadata and independent size satisfy the proposed limits; it still always
reports downloadAuthorized=false, scannerExecuted=false,
readyForScanning=false and vulnerabilityAssessment=Not assessed.
Neither metadata input authenticity nor compatibility is established by
this calculator. Offline tests use synthetic metadata plus the historical reported size; no network.

## Next increments

1. Repeat bounded source/size metadata checks under the revised planning
   limits. Verify the exact scanner release provenance and DB compatibility
   separately. Stop if not validated.
2. Separately stage one public image by exact platform digest, binary and
   verified DB archive with strict transfer/extraction limits; do not use
   Docker runtime, execute image code or access credentials.
3. Run the candidate against controlled positive/negative fixtures and the
   verified public image archive in an unprivileged network-isolated
   environment with automatic update/enrichment disabled. Validate isolation
   before and after. Record provenance, freshness, coverage and measured
   resource costs; do not publish raw package or sensitive results.
4. Compare observed coverage and costs before choosing an adoption strategy.
   Integrate scoped and dated evidence into the consolidated report only
   after validated end-to-end evidence. Missing/stale results stay Review required.

Nine offline regression methods verify fixed release/image identity,
missing size, mismatched assets, invalid DB paths, stale metadata and
budget handling. No production or private plugin input and no new gate.
