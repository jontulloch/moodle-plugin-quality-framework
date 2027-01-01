# Advisory plugin-version upgrade pilot

The independent path-filtered workflow uses the same reviewed official
[Moodle 5.2.6+ revision](https://github.com/moodle/moodle/tree/2aca889994f665a889f2264ad4123e257ce08b54)
as the core upgrade pilot. It uses PHP 8.3, MariaDB 11.4, one 20-minute
Ubuntu runner, isolated synthetic credentials and empty verified UTF-8
database, with locked production dependencies and pinned action SHAs.

The two dedicated fixture versions in security/fixtures/plugin-upgrade
are not releases or changes to any existing plugin. The first contains a
small table of nonpersonal demonstration records. The second adds a state
field and migrates existing pending records, with a standard Moodle XMLDB
savepoint; the fresh-install schema also contains that field.

The workflow installs version 2026120400, saves a nonpersonal setting and
two records, and verifies schema and baseline values. It replaces only the
plugin directory with version 2026120401 and runs the standard Moodle CLI
upgrade on the same database and dataroot. Verify original record identities,
values, setting, schema, migration, installed/disk versions and selected
privacy/language operations. Insert one new record without specifying state
to verify its database default. Run the upgrade command again and verify all
three records, identities, values and setting remain unchanged.

This tests a repeat CLI invocation after a successful savepoint, not forced
replay of the migration, interrupted-upgrade recovery, or rollback. Other database engines and real plugin upgrade
paths remain Untested. No production data or existing plugin is touched.

Missing or invalid prerequisite evidence is Untested; a failed upgrade or
verification after a verified baseline/source switch is Fail. Identity
mismatch is Fail. Seven-day sanitized JSON/summary records exact revisions,
stage outcomes and safe runtime facts, without raw record IDs, database
dumps, personal data or configuration. The workflow runs manually or when
its implementation/fixture files change; no new scheduled runs or ordinary
matrix expansion. Passing this pilot does not guarantee other plugin upgrades.

The initial pilot (run 53136514786) installed Moodle core but could not install
v1 because XMLDB PATH incorrectly included the full Frankenstyle component
under local/. Moodle checks the actual file path relative to its public
dirroot; both fixtures now declare local/qualityupgrade/db. A local regression
test checks this declared installation path in addition to XML structure.
The migration was Untested in that initial run.

The corrected plugin-version upgrade passed in run 53138037168, including
its repeat CLI verification.

## Fresh versus upgraded installation equivalence

The same runner now exercises a second, empty database and dataroot,
installing the identical v2 source directly on the same reviewed Moodle
5.2 core and locked dependencies. The first database and dataroot are
preserved. There is no second checkout, runner, schedule or ordinary
matrix expansion; the original 20-minute timeout is unchanged.

Compare actual MariaDB metadata of the single fixture table (ordered
columns with types, nullability, defaults, extras, character set/collation;
ordered index columns and uniqueness/primary role, index type, prefix and
direction; table engine/collation and constraint types). Ignore generated
index names, row counts and auto-increment counters. Both paths must have
the expected four columns and primary/unique indexes. Compare a SHA-256
digest of normalized metadata; neither the digest nor raw metadata is
retained in the seven-day parity artifact. Verify create/read, default,
update, delete and selected privacy/language behavior on both paths.
After the upgraded probe, recheck the original records and setting; their
identities and values must still match the previous upgrade evidence.

The historical rows intentionally differ on the two paths; only equivalent
schema and selected new-record behavior are claimed. No full database
comparison, rollback, interrupted upgrade, other database engine, or
real-plugin parity is established. The prior successful migration evidence
must be from the same revision/run/attempt. Setup failure is Untested;
post-setup plugin/probe failure or actual schema mismatch is Fail.

## Controlled interrupted upgrade recovery

Clean migration and fresh-install parity passed in run 53139756988.
After these independent controls, reuse the same 20-minute runner and pinned
core in a third empty database/dataroot. Install v1 and seed two nonpersonal
rows plus a setting. Switch to v2; introduce a controlled exception in the
installed copy only, first immediately after the new field is present, then
after migration of the data and before the savepoint. Require a nonzero
Moodle CLI exit and the exact expected marker for each interruption.
Restore byte-identical fixture source after each failure, including on shell
exit; no fault-injection code enters a release or the canonical fixture.

Inspect actual intermediate data: after the first interruption both original
rows must be pending and the database plugin version still v1; after the
second both must be migrated and the database version still v1. Original
IDs, quantities and settings must match throughout. Resume with normal
Moodle CLI and unmodified v2, verify the savepoint, original values and
identities, new-record default and selected privacy/language operations.
No direct version manipulation, upgrade-lock bypass, or destructive reset.

Retain only bounded seven-day JSON and summary. Prerequisite, missing or
invalid evidence is Untested; failed expected interruption or recovery
after the verified baseline is Fail. No raw logs or record IDs retained.
This is a controlled exception/retry experiment on MariaDB, not abrupt
process termination, a power/database failure, rollback or real-plugin proof.
No new runner, schedule, production data or normal CI matrix expansion.

## Consolidated report boundary

Run 53140862308 (attempt 1, framework revision
`ac09b6afcc6a7a030f31ec887ad4143537e15a4f`) passed migration, parity and
controlled recovery. The consolidated report presents these, the two fresh
installation smokes and the core upgrade as explicitly historical examples.
They are not current-run or individual-plugin outcomes and do not enter the
assessment row counts or release decisions. The bounded reference list in
`ux/compatibility_history.py` has one reviewed example per capability; it is
not a live status feed. Update it only in a reviewed PR after checking the
exact run, attempt, commit, pinned Moodle revisions and selected results.
Logs/artifacts may expire; rerun the relevant advisory workflow for new
evidence. No extra runners, archive search, downloads or retention changes.
