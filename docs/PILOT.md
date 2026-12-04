# Phase 2 pilot

The framework-pilot workflow runs the reusable Moodle 5.2 workflow against fixtures/local_qualitytest in all four PHP/database combinations. It exercises the reusable root dependency audit separately. A controlled npm lockfile-only probe verifies a known lodash advisory; no vulnerable package is executed.

Negative probes: wrong component and absent required PHPUnit files exercise the same validation functions as normal checks. On PHP 8.3/MariaDB only, after the normal checks pass, disposable copies are mutated to trigger PHP syntax, coding standards, actual PHPUnit assertion and privacy provider failures. The probe checks diagnostic output as well as nonzero exit status; restores files on exit. A failure in setup must not be treated as a successful negative test. Inspect logs, particularly privacy test counts and lint target paths; adjust probes if upstream tooling differs. No production access. No browser UI, performance or release packaging checks yet.

Acceptance: all positive matrix jobs pass; each expected fault is rejected for the intended reason; dependency probe identifies the advisory; maintainer reviews the logs. No observed run results are claimed until GitHub reports them. Do not adopt the workflow in production repositories before pilot acceptance.
