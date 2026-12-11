# Phase 3B: security assurance architecture

Status: proposed architecture adopted for development; no new scanners or security gates are implemented by this document. The pilot remains synthetic and disposable. Phase 3A CI run 47831716154 is the starting point.

## Standards and scope
- Primary verification reference: OWASP ASVS stable 5.0.0 (https://asvs.owasp.org/). Proposed target is applicable Level 2 requirements, with risk-selected Level 3 requirements. Use version-qualified requirement identifiers after checking the stable inventory. Record inherited Moodle/hosting controls separately; a plugin test cannot certify a whole installation.
- OWASP Top 10 (https://owasp.org/www-project-top-ten/) is a risk-awareness reference, not a complete verification checklist.
- Moodle security guidance (https://docs.moodle.org/dev/Security) governs platform conventions. CWE (https://cwe.mitre.org/) classifies weaknesses. UK NCSC Software Security Code of Practice guidance (https://www.ncsc.gov.uk/collection/software-security-code-of-practice-implementation-guidance) informs lifecycle and supply-chain controls.
- No claims of OWASP certification, UK GDPR compliance, penetration-test completion or institutional acceptance from automated results. Obtain specialist review where warranted. Do not reproduce licensed standards without respecting their terms.

## Threat model and boundaries
Inventory entry points (web, AJAX, external functions, scheduled tasks, CLI, file callbacks, integrations), assets, actors, context and trust boundaries. Consider guest, student, non-editing teacher, editing teacher, category admin, site admin and service accounts where applicable; enrolment, group membership and capability are distinct. Protect student submissions, grades, anonymous marking, feedback, extension decisions, tokens and personal data. Assess cross-course and cross-user access, integrity of mutations, concurrency and failure modes. Use per-plugin risk profiles and document applicability; never infer N/A from absent tests.

## Stages and proposed tools
| Stage | Development | Acceptance evidence |
| --- | --- | --- |
| 3B.1 | Local SAST: evaluate Semgrep CE with pinned engine and reviewed local PHP/JS rules; retain existing Moodle PHPCS | Normal and deliberately flawed non-executed fixtures, scanner exit status, expected rule identity, coverage and machine-readable findings |
| 3B.2 | Moodle-specific review and custom checks | Entry-point inventory; login, context, capability, sesskey/POST, parameter validation, DML, output, file API, redirects and external function review; contextual checks remain manual where static patterns insufficient |
| 3B.3 | Authorisation and access-control integration tests | Disposable Moodle PHPUnit/Behat/Playwright tests for allowed and denied operations, cross-context boundaries and unchanged data after rejected mutations |
| 3B.4 | Dependency and supply chain | Expand Composer/npm auditing beyond root; evaluate OSV-Scanner, SBOM tooling such as Syft, lockfiles and action SHA review; record unresolved advisories and unscanned components |
| 3B.5 | Secrets and artifact protection | Evaluate local Gitleaks and workflow lint; synthetic canaries, redacted output, inspect artifacts for tokens/session state; address accessibility A12 |
| 3B.6 | Privacy and data protection | Extend existing Moodle privacy tests to actual export/deletion/retention and data-flow scenarios where applicable; manual UK GDPR assessment |
| 3B.7 | Evidence and reporting | Versioned JSON, threat model, risk register, ASVS mapping, human evidence and accessible HTML; no secret values or raw sensitive data |
| 3B.8 | Regression and release gates | Missing or failed required evidence blocks; reviewed exceptions bound to revision/scope, expiring and accountable; strict release connection in Phase 4 |
| 3B.9 | Framework audit | Challenge false negatives/positives, incomplete and malformed evidence, provenance, privacy, portability and performance; retain open findings |

Tools are candidates, not installed or verified. Review licenses, version compatibility, advisory data access, CI cost, pinning and false positives before adoption. Prefer no paid services or source upload. Local scanner execution with telemetry disabled where supported; advisory lookups may contact external databases and must be documented. No scanning live UEL systems. Do not execute vulnerable source fixtures or send test payloads to external systems. Dynamic tests only against authorised disposable fixtures, with synthetic users and data. Do not commit real secrets or sensitive reports.

## Evidence contract
Each assessment records schema version, subject component and revision, actual tested revision and run ID, tool/version/config digest, scope (including exclusions), execution outcome, result status, requirement references, evidence location and limitations. Findings include stable identifier/fingerprint, rule, CWE where supported, location, severity, confidence, applicability, triage status, owner, remediation and retest evidence. Distinguish scanner severity from verified risk; do not calculate compliance from counts. Controlled faults are isolated and never mixed with normal findings. No scan or missing rules is Untested, not Pass. Prefer sanitized JSON as source of truth; optional SARIF without requiring GitHub paid security features.

## Gate design
Pilot: block failed mandatory execution, missing/invalid evidence, confirmed blocking findings, failed fault detection and unreviewed high/critical findings under configured policy. Lower severity findings or uncertain applicability require review; severity is not the sole factor (student data, grades, anonymity and privileged actions are sensitive). No silent suppressions. Release: unresolved confirmed critical/high risk and missing mandatory security evidence block; other risks require documented acceptance by designated authority, expiry and revalidation. Do not allow a risk exception to silently override a failed scanner or missing evidence. No automatic release approval. Policy implementation and threshold validation are later stages.

## Existing baseline and gap
Phase 2 already runs PHP syntax, coding standards, PHPUnit, privacy-provider tests and root Composer/npm audit with a synthetic dependency probe. These are not full SAST, comprehensive dependency inventory or proof of access-control correctness. Phase 3A has structured evidence and regression gates to reuse as design patterns. Avoid duplicating existing tests. Keep reports offline-capable and structured for Phase 6. Baseline approvals, dependency lockfiles and portable UX scenarios remain open.

## First implementation
3B.1: select and pin scanner version, start with a small reviewed rule set and explicit clean/defective fixture pairs, verify exact detection and absence of false positives in controls, report coverage and findings. Keep scanner configuration under version control. Expand after pilot evidence. No production plugin changes.

## 3B.1 initial increment
See [static source security pilot](PHASE_3B_1.md). First five narrow rules, isolated controls and sanitized evidence implemented; runtime verification pending.

## Living security intelligence (agreed extension)
3B.1e: broaden original rules and strengthen controls. 3B.1f: evaluate external rule sources and their exact licences; no redistribution of restricted rule content, no external source upload, separate advisory candidate results, approved immutable references. 3B.1g: scheduled weekly metadata/change checks and reviewable update proposals, no automatic adoption. Use least-privilege read-only monitoring; isolate any future proposal writer, no automatic merges or privileged untrusted PR execution. Record upstream revision, licence, compatibility, changed coverage and regression results before approval. Dependency advisory freshness handled separately in 3B.4. Consider extending maintenance to other standards and tools. No schedule active until implementation and default-branch adoption.
