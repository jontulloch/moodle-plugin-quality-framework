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
replay of the migration, interrupted-upgrade recovery, or rollback. Fresh
v2 installation parity, other database engines and real plugin upgrade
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
