# Phase 3B.3 milestone review: dynamic security pilot

Review date: 15 December 2026. Verified implementation revision: `e2514921122a050ac0c9f8c9088811393da6c59b` (PR #7 head; workflow tests its merge revision). Evidence: [run #80](https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/49554722216). Status: implementation acceptance demonstrated for synthetic pilot; final documentation CI and main-branch verification outstanding. This is not approval to deploy any plugin.

## Acceptance evidence

| Objective | Verified scope |
|---|---|
| 3B.3a–g authorization, sessions, resources and academic integrity | Synthetic native Moodle and loopback browser cases; positive/negative checks and selected unchanged-state assertions; earlier increments documented in PHASE_3B_3.md. |
| 3B.3h external functions, integration resilience and privacy | Native contracts and simulated data/provider operations only; no live external services. |
| 3B.3i structured evidence | 35 PHPUnit catalogue cases across four PHP/database cells (140 records), seven browser cases, nine controlled fault records: 156 expected execution records in seven artifacts. |
| Completeness and provenance | Required IDs, statuses, checkout SHA, workflow run and attempt, artifact metadata, Moodle revision and runtime consistency. |
| Reporting | Consolidated HTML with coverage, scope, actions and limitations; user reviewed earlier report, visual redesign deferred. |
| Mandatory enforcement | Run #80 logs confirm --enforce and seven Pass artifacts; 11 jobs successful; security regression suite 76 tests, reporting/accessibility suite 34 tests. Negative gate behaviour tested by unit and CLI regression fixtures. |

## Reviewer instructions

Open the run summary, download consolidated-quality-report, extract ZIP and open index.html. Review dynamic security assurance, evidence coverage, actionable findings and verified software versions. A Pass means the defined synthetic assessment met its criteria, not certification. Review required or Fail requires investigation; run the whole workflow again on the intended revision rather than mixing attempts. Evidence is retained temporarily (consolidated report 14 days; individual dynamic artifacts 7 days). Record approval independently; do not rely on an expired report link.

## Residual assurance and boundaries

- Browser cases and controlled probes run in selected PHP 8.3/MariaDB environments only; normal PHPUnit spans four cells. No comprehensive role, endpoint, session, TLS/SSO, concurrency or deployment coverage.
- External integration tests simulate responses and local data changes; no actual provider, live API, transfer, retention or institutional data flow approval.
- GitHub metadata is not cryptographic artifact attestation; runtime versions sampled in the job, not a full dependency lock or independent environment attestation.
- Failed artifacts conservatively withhold individual observations; report usability and granular failure details remain refinements.
- Existing raw reports/logs have not undergone complete secret-canary and artifact privacy assessment. No real user data in public CI.
- No claim of GDPR, WCAG, OWASP or Moodle Marketplace certification. Production plugin threat model, contextual review, plugin-specific tests, privacy approval and formal release approval remain required.
- Mandatory gate applies to the consolidated framework pilot, not every consuming plugin; repository branch protection and release integration are distinct.

## Digital frugality

Use the existing four-cell matrix and installed browser job; no extra matrix cells or new paid services introduced by dynamic evidence capture. Use bounded JSON, short artifact retention and one atomic commit per increment. Run #68–70 cancellation and subsequent single-commit runs documented. Two additional targeted restored-control PHPUnit reruns and one browser version sample are intentional assurance costs. No comparative energy/CPU benchmark for this milestone; do not claim measured energy savings. Existing budgets unchanged.

## Next work

The security architecture enumerates 3B.4 dependency and supply chain, 3B.5 secrets and artifact protection, 3B.6 privacy, 3B.7 wider evidence/reporting, 3B.8 release gates and 3B.9 framework audit. These remain distinct from the completed 3B.3 synthetic dynamic pilot. Reconcile existing evidence against each before deciding remaining increments; do not close the residual assurance register merely because pilot CI passes. Packaging/release automation and portfolio adoption follow the wider roadmap.

## Merge checklist

- [x] Verified predecessor CI, mandatory gate and report artifact.
- [x] Record scope, residual assurance, reviewer instructions and outstanding work.
- [ ] Final documentation revision CI passes, including mandatory gate.
- [ ] Review PR #7 and obtain explicit merge decision.
- [ ] Verify main workflow at merged revision; record outcome.

No production changes or threshold relaxation in this milestone review.
