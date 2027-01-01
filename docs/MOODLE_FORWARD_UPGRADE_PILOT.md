# Advisory Moodle core upgrade pilot

One independent, path-filtered workflow tests the fixed route from official
[Moodle 5.2.6+ (2aca8899)](https://github.com/moodle/moodle/tree/2aca889994f665a889f2264ad4123e257ce08b54)
to the previously reviewed [Moodle 5.3.2+ (e1db652a)](https://github.com/moodle/moodle/tree/e1db652ad257c0343e3fbb2c16c70629f91a551c).
Both snapshots identify build date 20261215. One Ubuntu runner, PHP 8.3 and
MariaDB 11.4 (already used in the forward smoke), 30-minute timeout.
No ordinary matrix expansion or periodic execution. Run manually from Actions
or in PRs changing its four implementation/test files.

- Install a fresh local 5.2 database using verified UTF-8 collation, isolated dataroot
  and synthetic credentials; install the unmodified local_qualitytest fixture.
- Use Moodle APIs to create one synthetic course (no enrolled students), one
  synthetic nonpersonal file and one nonpersonal plugin setting. Verify each
  by rereading storage, record course/context/file identifiers and runtime versions.
- Fetch and install locked production Composer dependencies for both pinned cores.
  Replace the entire source directory rather than overlay files; copy the same
  config and byte-identical plugin; preserve the same database and dataroot.
  Run Moodle's standard CLI upgrade, never reinstall or widen plugin support.
- Verify the stored setting, course and file contents, same record identifiers,
  exact expected core/plugin versions, and unchanged privacy provider and language
  operation. IDs and raw data are not retained in the evidence artifact.

A prerequisite/supply/setup failure means Untested; failure of the core upgrade
or post-upgrade probe after a verified baseline and source switch means Fail
for this selected test. Identity mismatch fails. Missing/malformed evidence
never passes. Seven-day bounded JSON and workflow summary only. No production
credentials, database dumps, files, raw config or institutional data retained.
The selected route is advisory; full compatibility, real-world data migrations,
assessment/security regression coverage for 5.3, and upgrade of a plugin's own
version remain Untested. The fixture's supported range remains 5.2 only.

The existing fresh-install checks and scheduled upstream watch remain unchanged.
