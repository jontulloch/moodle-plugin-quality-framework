# Phase 3B.4a: dependency and supply-chain gap analysis

Baseline: main `198f1efd9dcd28ff4cd874bbde510c5e4ad55fd3`, verified [CI run #82](https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/49560349337), 11/11 jobs, seven mandatory dynamic evidence artifacts Pass. Phase 3B.3 is closed. Review of tracked source and workflow definitions on 15 December 2026; not a vulnerability scan or a claim that dependencies are safe.

## Existing capability and gaps

| Area | Existing evidence | Gap / next action |
|---|---|---|
| Composer/npm advisory checks | .github/workflows/dependency-audit.yml runs Composer audit --locked with scripts/plugins disabled and npm audit --audit-level=high for root locks. | Root only; no lock means untested; no nested, Python, vendored or bundled inventory. No normalized artifact or independent coverage check. Preserve current gate while expanding. |
| Detection control | framework-pilot.yml creates isolated lodash 4.17.20 lock without lifecycle scripts or execution; requires npm advisory severity high/critical. | No clean control in that probe, no equivalent Composer control, no offline regression fixtures for malformed/unavailable advisory responses. Existing probe depends on live registry availability. |
| Browser tooling | ux/package.json pins five direct development dependency versions. Both browser jobs use npm install --ignore-scripts --no-audit. | No tracked npm lock identified at baseline; transitive graph can drift, current root audit misses this directory. Plan lock and npm ci only after compatibility verification. |
| Python security tooling | security/requirements.txt pins semgrep==1.188.0; security-pilot installs via pip in temporary venv. | No tracked complete transitive lock/hash set found; no Python advisory inventory. |
| Moodle and test tooling | moodle-ci uses moodlehq/moodle-plugin-ci ^4, moving MOODLE_502_STABLE; database tags MariaDB 10.11/PostgreSQL 16. Browser job clones same branch and installs Moodle dependencies. Dynamic runtime evidence captures actual versions. | Record resolved versions/digests and distinguish supported moving compatibility lane from reproducible baseline. Core/test infrastructure is not shipped plugin dependency scope. |
| Workflow actions | Reviewed workflow definitions use read-only permissions, pinned third-party action SHAs and nonpersistent checkout credentials; report has actions:read. | No automated repository-wide action/reference/permission inventory or verification of upstream ownership/signatures. Review reusable caller trust and releases separately. |
| Moodle plugin dependencies | Synthetic fixture version.php declares component, Moodle requirement and supported version range. | Inventory explicit plugin dependency declarations and core API assumptions separately from language packages; detect unrecognized/dynamic declarations as review required. |
| Bundled libraries | No systematic evidence found in reviewed dependency workflow. | Identify vendor assets and licence notices, distinguish bundled vs generated vs runtime dependencies; unknown version must remain unknown. |
| SBOM | No tracked SBOM generation or dependency schema identified in baseline tree. | Generate scoped inventory first; then evaluate CycloneDX/SPDX export and validation. |
| Licence review | Existing security rule source register records selected upstream licences and restrictions. | Not a package-level licence inventory or GPL compatibility decision. Record unknowns, human review of exceptions and redistribution obligations. |
| Monitoring | upstream-monitor.yml runs weekly and on demand for selected security rule/standard metadata. | Not a dependency advisory refresh; no package vulnerability monitoring or controlled package update proposal workflow established by this check. Reuse read-only pattern. |
| Reporting | Consolidated report includes existing technical and security evidence but no dedicated dependency section. | Include normalized coverage and advisory results, explicit untested scope, provenance and actionable findings; enforce only after controls verified. |

## Proposed staged delivery

1. 3B.4b: bounded, read-only inventory of tracked manifests/locks, Moodle version metadata, vendored indicators and CI/tooling references. Separate declared, resolved, bundled, development and infrastructure components. Do not execute package code or resolve dependencies during discovery. Report unsupported/ambiguous inputs and missing locks; tests with synthetic files.
2. 3B.4c: review and extend advisory adapters for discovered ecosystems. Keep package metadata disclosure explicit, no source upload or real credentials, distinguish tool/network failure from clean result; preserve existing npm/Composer gate and add clean/negative/error controls. Evaluate OSV or other tools only after version, licensing, data flows and cost review.
3. 3B.4d: standards-based SBOM from verified inventory, explicit scope and unknowns, validate format and consistency; no claim of complete inventory when coverage is incomplete.
4. 3B.4e: reproducibility assessment and targeted lockfile/tool/image pinning; retain separately identified moving Moodle compatibility lane where justified. Avoid breaking tested installation workflows.
5. 3B.4f: workflow dependency and permissions checks, untrusted inputs, action pin verification and release isolation; inventory first, evidence-based gating later.
6. 3B.4g: licence inventory, unknowns and human GPL compatibility review.
7. 3B.4h: scheduled advisory freshness checks, reviewable update recommendations, no automatic merge or privileged PR execution.
8. 3B.4i: consolidate normalized evidence and regression gates with positive/negative tests; preserve report generation on failures.
9. 3B.4j: final review, verify CI and document residual assurance before merge.

## Acceptance and boundaries

Use existing jobs where practical, bounded local parsing and no new paid services. No additional matrix cells by default. Compare incremental run time and artifact sizes before claiming efficiency gains. Do not change main, existing budgets, current dependency audit semantics or dynamic security gates in this documentation increment. No external tool selected yet; this is a source/configuration review, not a live advisory lookup, package resolution, licence determination or exhaustive audit of all workflows. Actual installed transitive versions and package provenance remain unverified. Reconcile residual M12 and other open assurance items rather than closing them on green CI. Visual redesign deferred.

3B.4a verified run 49562827117 (#83), consolidated workflow success.

### 3B.4b.1 tracked dependency discovery
Add bounded, local, tracked-file discovery for root/nested Composer, npm and Python manifests and lock indicators, Moodle version metadata candidates, vendored/thirdpartylibs indicators and workflow candidates. Record candidate lock relationships, unsupported formats, unsafe or oversized files and missing/ambiguous locks. No manifest content execution, package resolution, network requests or vulnerability verdict. Scope excludes untracked/generated dependencies and unrecognized names; file indicators are not dependency counts. Existing reusable audit remains unchanged for callers by default; opt-in inventory restricted to framework repository and runs in existing dependency job. Seven-day JSON artifact, no raw manifest contents. Synthetic tests cover nesting, missing/ambiguous locks, symlink and unsupported indicators. Discovery status is advisory, not a completeness or security claim. Next increment: parse declared/resolved package records with bounded strict formats and distinguish tool/runtime scopes. CI pending.


3B.4b.1 verified run 49564549543 (#84): 11/11 jobs, two discovery regression tests, 13 file indicators, inventory artifact 16891178434, seven mandatory dynamic artifacts Pass.

### 3B.4b.2 package extraction (first supported formats)
Inventory schema v2 adds separate package observations and per-source extraction coverage. Parse Composer declarations/lock package lists, npm declarations and v2/v3 lock package maps, and restricted simple Python requirements.txt expressions. A declared pin is not a resolved version; lock observations do not establish actual installation or manifest/lock consistency. Record purpose from source fields, not deployment scope; direct/indirect graph correlation deferred. Reject duplicate JSON keys, unsupported version expressions, links/workspaces and unsafe files; do not emit raw URLs or error contents. Bounded read and aggregate records. Unsupported Python locks, npm v1 and other formats, Moodle dependency declarations, bundled metadata and CI references remain review items. No network, installation or extra dependencies/jobs. Existing audit and gate semantics unchanged. Regression tests cover declarations/locks, unsupported inputs and unsafe sources. CI pending.


3B.4b.2 verified run 49567431930 (#85): 11/11 jobs, six inventory regression tests, 13 file indicators, six package observations, zero supported package extraction sources requiring review, artifact 16895200128, seven mandatory dynamic artifacts Pass.

### 3B.4b.3a Moodle, bundled and CI reference candidates
Schema v3 adds separate references and referenceExtraction arrays. Extract literal Moodle minimum core build and simple plugin dependency declarations without executing PHP; parse bounded thirdpartylibs.xml metadata without DTD/entity declarations; recognize simple workflow uses/image lines, local workflow references, commit-shaped action refs and digest-shaped or mutable image refs. All references are candidates requiring semantic review, not resolved versions or verified pins. Dynamic YAML expressions, shell-installed tools, complex PHP expressions, unsupported formats and vendor indicators remain explicit review items. No full YAML/PHP parsing, licence decisions, source/ownership verification or installed dependency claims. XML metadata names/versions only, no raw URLs or arbitrary diagnostics. Reuse existing CI job and standard library, no network or additional jobs; regression tests cover supported and rejected cases. CI pending.


3B.4b.3a run 49569922235 (#86) failed: the local-workflow candidate matched its dedicated pattern but was subsequently rejected by SAFE_NAME because the normalized path begins with .github. The same regression failed in both security and dependency jobs; missing security evidence then blocked the consolidated gate. Correct with a dedicated bounded local-workflow name pattern shared by recognition and validation; retain all other name restrictions. Add assertions for normalized path, unknown resolved version, and rejection of traversal, nested, hidden and out-of-scope paths. No test or gate relaxed. CI pending.


3B.4b.3a verified run 49572953476 (#87): 11/11 jobs, 11 inventory regression tests, 13 file indicators, six package observations, 34 reference candidates and 11 reference sources requiring review, artifact 16896297040, seven mandatory dynamic artifacts Pass.

### 3B.4b.3b conservative relationship and scope classification
Schema v4 adds classification per package/reference and aggregate counts. Explicit npm/Composer manifest requirements are direct-declared; supported lock observations with a unique completely extracted manifest/lock pair are direct or indirect candidates by name and npm root location only. Nested same-name occurrences, incomplete/ambiguous pairs and Python requirements lists remain unknown where evidence is insufficient. Platform/virtual, development, optional, peer, runtime/shared, bundled metadata, Moodle and infrastructure scopes are distinct; no production deployment inferred. Candidate relationships do not establish graph reachability, version compatibility, lock freshness or installed state. Preserve separate observations and avoid claiming unique components. Four additional synthetic tests; standard library, existing CI job, no change to gate semantics. CI pending.


3B.4b.3b verified run 49576633775 (#88): 11/11 jobs, 15 inventory tests, 40 observations (5 direct-declared, 34 reference candidates, 1 unknown), seven mandatory dynamic artifacts Pass, artifact 16897462379.

### 3B.4b.3c inventory validation
Add same-checkout consistency validation of schema v4, CI revision/run/attempt, checkout HEAD, discovered records, extraction coverage, observation lists and classification totals via bounded deterministic recomputation. Missing, extra or duplicate observations relative to source fail; legitimate repeated references remain allowed. Missing, malformed, oversized or inconsistent evidence fails the pilot dependency job and writes a bounded validation result before exit. Upload inventory and validation together even after failure. A consistency Pass is NOT a coverage or vulnerability Pass: unresolved versions, missing unique locks and review-required sources are separately counted. No new external dependency or CI job; existing root advisory audit and caller defaults unchanged. Tests exercise omitted/duplicated records, modified classification, changed source, stale identity and malformed/missing input. Same parser reuse cannot detect shared parser blind spots; checkout content is not independently attested, and cross-job artifact verification is deferred to reporting gates. CI pending.


3B.4b.3c verified run 49581044887 (#89): 11/11 jobs, 17 inventory tests, consistency Pass, 13 indicators, six package observations unresolved, 34 reference observations, 11 reference sources requiring review, two manifests without unique tracked locks, artifact 16898949826.

### Early 3B.4i reporting foundation (before 3B.4c)
Download dependency-inventory in the existing report job; present a separate Dependency assurance section and summary row. Distinguish consistency Pass from overall Review required, coverage and version resolution review, root-only vulnerability assessment and unassessed licence compatibility. Recompute inventory against report checkout and CI revision/run/attempt; compare validation coverage, reject malformed/duplicate/stale evidence and withhold counts/links when not verified. Missing evidence is Partial; inconsistent evidence is Fail in the report, not a new workflow enforcement step. No raw diagnostics or dependency values rendered. Retain existing design, jobs, gates, caller defaults and budgets. Three synthetic reporting test methods. Artifact identity is not cryptographic attestation; independent artifact API metadata and comprehensive dependency gates remain later work. CI pending.


Early 3B.4i verified run 49583882983 (#90): 11/11 jobs, 17 inventory tests, 37 report tests, inventory and dynamic evidence validation Pass, consolidated artifact 16900558454. Rendered HTML not independently inspected.

### 3B.4c.1 vulnerability assessment tool evaluation
See [tool evaluation and adoption boundaries](DEPENDENCY_VULNERABILITY_TOOL_EVALUATION.md). Retain native audits, evaluate OSV-Scanner as complementary candidate and Python pinned-input approach, optional GitHub dependency review. No scanner installed or new network activity enabled. Next: deterministic audit planning (3B.4c.2a), then controlled execution. CI pending.


3B.4c.1 verified run 49587192283 (#91): 11/11 jobs, 17 inventory tests, 37 report tests, inventory and dynamic evidence validation Pass.

### 3B.4c.2a local advisory assessment planning
Add audit-plan.json to existing pilot artifact. Revalidate inventory and checkout identity before creating deterministic source-level entries. Supported unique fully extracted nested Composer/npm pairs are candidates only; root pairs assigned to existing audit without a duplicate execution plan. Missing/ambiguous/unsafe/malformed locks or manifests and orphan locks withheld, Python and specialist/unsupported references deferred. Every discovered source accounted for, paired sources grouped, no package names or raw diagnostics added. All entries explicitly executionAuthorized false. No tool invocation, external requests, dependency installation, new jobs or caller default changes. Planning failure fails pilot job and preserves failure evidence. Three synthetic regression methods. Candidate status does not establish lock freshness, complete dependency graph, safe tool configuration, egress approval or advisory result. Report integration deferred to 3B.4c.5. CI pending.


3B.4c.2a verified run 49592961581 (#92): 11/11 jobs, 20 inventory tests, 37 report tests, inventory and dynamic evidence validation Pass. Plan accounts for 13 sources: 12 deferred, one withheld; no candidates or root pairs. Artifact 16903654340.

### 3B.4c.2b.1 offline synthetic audit preparation boundary
Add a strictly bounded synthetic-only input preparation module, using fixed file names and allowlisted example package identifiers and exact three-part versions. Reject unsupported fields, scripts, registry/repository configuration, URLs, workspace/link/path entries, duplicate JSON keys, mismatched pins and oversized fixtures. Stage only validated minimal JSON into a disposable private directory, automatically cleaned up. No command runner, package manager invocation, real-project input authorization or network interface. Three synthetic regression methods in existing inventory test suite. This is not a general lockfile sanitizer, full lock consistency verifier, sandbox or proof of network isolation. Real native advisory execution, tool-specific valid fixtures, external service configuration and explicit egress approval remain separate next steps. Existing CI gates, audit workflow, caller defaults and budgets unchanged. CI pending.


3B.4c.2b.1 verified run 49595847634 (#93): 11/11 jobs, 23 inventory tests, 37 report tests, inventory and dynamic evidence validation Pass.

### 3B.4c.2b.2a fixed public npm controls
Replace the existing npm-only positive probe with fixed public lodash 4.17.20 and 4.17.21 controls for GHSA-35jh-r3h4-6jhm (CVE-2021-23337; https://github.com/advisories/GHSA-35jh-r3h4-6jhm). Comparison version is not a clean package claim; other advisories may apply. Generate minimal lock/manifest without package installation, use isolated temporary config/cache/home and fixed public registry, no inherited credential environment or project configuration, scripts disabled, bounded time and response parsing, generic failure diagnostics. No actual project inventory input. Public npm endpoint may receive fixed package metadata and runner metadata; no network sandbox or exact tool pin verified. Record runner npm version and CI identity, target detection and completion time; retain separate seven-day artifact, reuse existing probe job and budget. Failed/unavailable or inconsistent control fails job. Offline synthetic boundary remains separate, not generalized for online execution. Composer controls, egress verification, hard output production limit and broader service failure tests remain pending. One additional regression method; CI pending.


3B.4c.2b.2a run 49761945066 (#94) failed in public npm control with generic Review required; report job also failed. Nine other jobs passed. Exact cause not established from logs. Improve fixed diagnostic categories for malformed response, missing coverage, unexpected package/exit and timeout; record active fixed public control. Prefer npm's own binary directory before system PATH in isolated environment to reduce Node/npm mismatch risk (hypothesis, not confirmed cause). Preserve strict target checks and failure policy; no raw response or arbitrary exception text emitted. Add diagnostic redaction regression. CI pending.


Run #95 (49763619074) failed with Malformed audit JSON for 4.17.20. Inspection identified a configuration flaw: both npm user and global config pointed at the same file, which npm may reject as double-loading configuration before emitting JSON. Use distinct empty files; capture temporary stderr only to classify empty output using fixed messages, without retaining raw text. Add mocked subprocess regression for distinct config paths. Exact runner cause not independently confirmed. Detection criteria and gates unchanged. CI pending.


3B.4c.2b.2a verified run 49765134147 (#96): 11/11 jobs, 26 inventory tests, 37 report tests, both public npm controls Pass, artifact 16983530223.

### 3B.4c.2b.2b fixed public Composer controls
Use fixed public guzzlehttp/guzzle 7.4.4 and 7.4.5 for CVE-2022-31090 (https://nvd.nist.gov/vuln/detail/CVE-2022-31090). Target-specific comparison, not clean package claim. Generate minimal metadata-only synthetic lock; no package installation or dependency resolution. Composer audit --locked --format=json with plugins/scripts disabled, temporary HOME/COMPOSER_HOME/cache, restricted environment, default public Packagist advisory service, bounded timeout and response read, no raw response artifacts. Record tool version, CI identity and target outcomes. Reject unexpected policy output, malformed response and inconsistent exit. Reuse existing dependency-probe job and ten-minute budget; pinned setup-php action already used elsewhere. Two additional unit methods; existing npm controls unchanged. No actual project assessment or general lockfile validation. Exact Composer version not pinned, network isolation not established, output generation not hard bounded, and no independent proof of advisory service completeness; CI pending.


3B.4c.2b.2b verified run 49770338199 (#97): 11/11 jobs, 28 inventory tests, 37 report tests, four native controls Pass; npm artifact 16985186249, Composer artifact 16983618709.

### 3B.4c.2b.3a native control evidence validation
Require both fixed public control records in existing probe job even after earlier failure. Check schema, revision/run/attempt, checkout HEAD, fixed scope/target, tool version, completion timestamp format, exact ordered positive/negative outcomes and typed values; reject missing, oversized, duplicate-key or inconsistent evidence. Emit bounded validation artifact with fixed diagnostics, evidence bytes and verified control counts; nonzero exit on failure. Two new synthetic test methods. Existing native scanner commands and thresholds unchanged. This validates structured same-job evidence, not independent advisory accuracy, artifact attestation or timestamp freshness. No project scans, new jobs or packages. Execution timing and hard scanner output limits remain next increment. CI pending.


3B.4c.2b.3a verified run 49779627427 (#98): 11/11 jobs, 30 inventory tests, 37 report tests, four native controls and shared validation Pass; artifact 16987533962.

### 3B.4c.2b.3b bounded capture and resource measurement
Replace native audit stdout/stderr file capture with bounded POSIX pipe capture (1,000,000 stdout bytes; 65,536 stderr bytes per control); terminate process group on overflow or existing 45s npm/60s Composer timeout. Record monotonic command elapsed milliseconds and captured byte counts in schema v2 control records; validate integer bounds and aggregate only verified measurements, alongside existing evidence file sizes. Two additional local subprocess regression methods, adapt mock and evidence tests. No raw output retained, no new jobs/packages, existing detection criteria and timeouts unchanged. Capture limits bound retained streams, not total process CPU/memory, cache/disk or network transfer; timing excludes setup and fixture creation, not a comparative benchmark. Linux pilot only, no full sandbox or general process-tree containment. Exact scanner pinning and project egress approval remain outstanding. CI pending.


3B.4c.2b.3b verified run 49782330797 (#99): 11/11 jobs, 32 inventory tests, 37 report tests, native validation Pass; 2299 ms total command time and 1549 bytes retained native control records. Artifact 16992665854.

### 3B.4c.3a Python public advisory API baseline
Use standard-library direct OSV API query for fixed public PyPI requests 2.31.0/2.32.0, target GHSA-9wx4-h78v-vm56 / CVE-2024-35195 (https://osv.dev/vulnerability/GHSA-9wx4-h78v-vm56). This is a low-overhead API baseline for later CLI comparison, not pip-audit or OSV-Scanner execution. No package installation/resolution or project metadata. Fixed HTTPS endpoint, no proxy inheritance or redirects, limited subprocess environment and response capture, 30s wall-time cap per query, reject pagination and invalid evidence, record target outcomes and resource metrics. Reuse probe job, separate seven-day evidence artifact, two unit test methods. Existing native validation remains unchanged; separate Python evidence provenance validator and cross-tool comparison pending. Public service receives fixed public metadata and network metadata; no network sandbox, independent advisory completeness or institutional egress approval. CI pending.


3B.4c.3a verified run 49792869918 (#100): 11/11 jobs, 34 inventory tests, 37 report tests, six live baseline controls Pass; Python artifact 16995499937.

### 3B.4c.3b.1 OSV-Scanner pinned online custom-record pilot
Use upstream v2.7.1 Linux amd64 release, 58187936 bytes, SHA-256 fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8 from GitHub release asset API metadata (https://api.github.com/repos/google/osv-scanner/releases/tags/v2.7.1). Verify digest before execution and record identity; not SLSA attestation verification. Fixed public custom OSV package records for existing six versions in two sets; no repository scan, installation, dependency resolution or call analysis. Explicit empty config, restricted environment, all-packages JSON, exact package/version coverage and target alias checks; bounded capture and 60s command timeout. Reuse existing probe job, no budget increase; new tool download ~58.2 MB, seven-day structured artifact. Two unit test methods. Online public metadata only; no egress isolation, independent evidence validation, real lockfile extraction test or offline database yet. Separate real-lockfile parser controls and cross-tool validation next. CI pending.


3B.4c.3b.1 verified run 49794714953 (#101): 11/11 jobs, 36 inventory tests, 37 report tests, twelve live controls Pass; OSV artifact 16997961665.

### 3B.4c.3b.2a OSV-Scanner dependency file controls
Generate fixed minimal npm v3 lock, Composer lock and pinned Python requirements fixtures with matching npm/Composer manifests in private disposable directories for the two existing public version sets. Invoke the already verified pinned binary with three explicit lockfile paths, no resolution or call analysis, empty configuration and bounded capture. Require exact existing six package identities and target outcomes using the existing evaluator; retain custom-record controls and separate seven-day evidence. Two regression methods for fixture consistency and command boundary. No package installation, actual project inputs, additional download, job or widened timeout. These are minimal parser fixtures, not complete dependency graphs; output matches expected package identities across files but does not yet independently validate each reported source path. Cross-tool evidence validation and source attribution checks remain next increment; no offline/egress guarantee. CI pending.


3B.4c.3b.2a verified run 49796983470 (#102): 11/11 jobs, 38 inventory tests, 37 report tests, eighteen live controls Pass; dependency file artifact 16998807705.

### 3B.4c.3b.2b comparative evidence validation
Require five bounded same-run records covering all eighteen fixed public control outcomes. Reuse native validator, add Python scope and timing validation, check OSV version/digest/size/verification flag, exact scopes, ordered sets, typed outcomes and resource bounds. File fixture evidence schema v2 checks scanner-reported source path against the expected staged path or exact relative filename and retains only fixed basename. Compare actual target detection maps for baseline/custom/file methods, verify checkout revision, aggregate metrics and evidence bytes; fail existing probe job if any required record or agreement missing, preserve seven-day validation artifact. Two new regression methods and adapt file execution mock. Same-job consistency only, not signed provenance, independent advisory accuracy, timestamp freshness or real dependency graph proof. No added downloads, network requests, jobs or budget increase. CI pending; live scanner source-path representation still requires verification.


3B.4c.3b.2b verified workflow run 49803955751 (#103): successful consolidated pilot at e44c697.

### 3B.4c.3c.1 public archive acquisition pilot
Acquire only npm, Packagist and PyPI all.zip from fixed https://storage.googleapis.com/osv-vulnerabilities/ ecosystem URLs, no project metadata or redirects, restricted curl environment. Sequential temporary archives, 100 MB compressed per ecosystem, 500 MB expanded per archive, 4 MB/member, 100000 members, 75s curl limit, 5-minute step within existing 10-minute probe job. Require Last-Modified within seven days (five-minute clock tolerance), record acquisition time, local SHA-256, bytes, advisory count and elapsed time. Inspect each flat JSON member and ZIP CRC without extracting to disk; reject traversal, duplicates, special files, unsupported compression, size or advisory identity mismatches. Delete archive after inspection; only structured evidence retained seven days. Two regression methods. Initial limits and freshness policy are provisional and may reject legitimate archives; upstream Last-Modified is publication metadata, not proof of completeness or freshness of individual advisories; calculated hash is a fingerprint, not independently authenticated publisher digest. No offline scan, persistent database, signature verification or network isolation yet. No added jobs or wider budget. CI pending.


Run #104 (49818476392): existing comparative validation Pass; new npm archive download failed before verification, generic diagnostic insufficient to distinguish HTTP, size or transport failure. Switch to official virtual-hosted GCS bucket URL (same bucket), classify fixed curl exit diagnostics, retain all existing resource and security limits. Actual root cause unconfirmed; CI pending.


Run #105 (49829596087): npm download exceeded 100 MB budget, comparative validation Pass. Split routine CI from central acquisition. Routine probe now requires synthetic ZIP inspection, explicitly not live database validation; all eighteen online controls remain mandatory. New central workflow weekly HEAD preflight only and manual full acquisition on main, conditional on all three published sizes within unchanged budget. Full acquisition verifies archives and publishes seven-day artifact for future consumers; no automatic full download until budget and reuse policy reviewed. Preflight success means metadata observed, not that budget fits; per-ecosystem withinDownloadBudget is explicit. New workflow will not schedule until on default branch; no consumer integration, offline scanner test or trusted reusable snapshot yet. Two regression methods. Central job is separate from routine CI; no additional routine jobs or changed timeout. CI pending.


Hybrid infrastructure verified run 49840238922 (#106): 11/11 jobs, 45 inventory tests, comparative validation and synthetic archive fixture Pass.

### 3B.4c.3c.1a live metadata-only resource baseline
Temporarily exercise existing HEAD-only preflight in framework pilot branch, as central workflow is not yet on default branch. Measure all three fixed public URLs independently, record published compressed bytes, publication time, elapsed time and current budget fit, with explicit incomplete evidence and no total unless all ecosystems measured. Print allowlisted metadata and retain seven-day preflight artifact. Out-of-budget size is an observation, not a preflight failure; missing/invalid/stale metadata fails measurement and blocks full acquisition. No archive body downloads, unchanged resource limits, no additional job. Two regression methods; remove temporary pilot preflight after baseline recorded and use central workflow for ongoing measurements. Compressed sizes do not establish expanded footprint, actual transfer costs or database completeness. CI pending.


### 3B.4c.3c.1b central acquisition resource policy
Verified run #107 (49847240371), 11/11 jobs, 47 inventory and 37 report tests, comparative/fixture/preflight/dynamic validation Pass. Artifact 17023986523. On 2026-12-16 published compressed bytes npm 224502164, Packagist 11570163, PyPI 38716833; total 274789160; HEAD times 107/86/78 ms, zero archive bodies. Proposed bounded central-only compressed caps 300/20/50 MB (decimal), total 370 MB, roughly 35% aggregate headroom; preflight and actual transfer/inspection enforce same ecosystem budget, HTTP 200 and content length match actual bytes, combined storage check before publish. Retain 500 MB expanded per archive, 4 MB/member, 100000 entries, 75s download, seven-day freshness, ten-minute central job and manual main-only acquisition; those limits are provisional and full live acquisition may still fail. No inference of expanded footprint or download throughput from HEAD. Remove temporary HEAD step from routine CI; scheduled central HEAD retained. No new routine jobs, no automatic full downloads, no project metadata. One additional regression method and adapted budget tests. CI pending; no live archive or offline scanner verified.


Run #108 (49853742403): one outdated preflight test assertion expected 100000001 bytes after fixture was changed to 300000001. Both regression suites failed; dependency probe and dynamic validation passed. Correct test to exercise exact limit and one byte over limit for each ecosystem using its configured budget, and align summary test fixture flags with individual budgets. No production code, workflow or resource policy changes. CI pending.
