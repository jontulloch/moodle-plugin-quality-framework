# Phase 2: reusable CI pilot

Initial scope is Moodle 5.2, PHP 8.3/8.4 and MariaDB 10.11/PostgreSQL 16, adapted from the previously passing Turnitin Rubric Importer workflow. Other versions, dependencies and plugin layouts need separate validation. The workflow checks out the caller, not the central repository. See templates/moodle-ci.yml for a caller example; replace placeholders with the reviewed immutable commit and actual component.

Required: PHP lint, PHPCS, PHPDoc, validation, savepoint check, Grunt, applicable Mustache, PHPUnit by default, core privacy tests; Behat runs if features exist and may be required. PHPMD is advisory. Missing suites are explicitly reported; dependency audit is root lockfile only, not full source security analysis. Review reports and actual test counts. No production access or inherited secrets. Third-party action SHAs are carried over from the known workflow; Composer CI tool and database image tags remain moving dependencies and should be locked after pilot validation.

## Pilot acceptance
- Validate workflow syntax and caller resolution; run all four matrix combinations on an isolated synthetic plugin or a consenting pilot repository.
- Verify known passing and deliberately failing cases, required missing suites, component mismatch, and privacy filter matches actual tests.
- Verify dependency audit with vulnerable and clean fixtures; review skipped checks and permissions.
- Compare checks against the existing plugin workflow; keep existing required checks until parity is verified.
- Record exact commit, workflow URLs, results and limitations. Configure required check names only after observing them.
- Do not roll out until accepted. Future phases add browser UX, performance, source security analysis, consolidated reports and packaging.

References: https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows and https://moodlehq.github.io/moodle-plugin-ci/.
