# Moodle 5.3 advisory installation smoke

This is a **separate** GitHub Actions workflow, not an expansion of the
mandatory 5.2 matrix. Trigger manually from Actions → Advisory Moodle 5.3
installation smoke → Run workflow. A pull request changing the workflow or
its three implementation/test files also runs it once for verification.
Ordinary plugin development does not trigger this extra environment.

The single 20-minute Ubuntu runner uses PHP 8.3 and the official MariaDB
11.4 image (5.3 raises the minimum from 10.11 to 11.4; see the
[Moodle 5.3 requirements](https://moodledev.io/general/releases/5.3)).
It shallow-fetches the previously reviewed official Moodle
[5.3.2+ commit](https://github.com/moodle/moodle/tree/e1db652ad257c0343e3fbb2c16c70629f91a551c)
and installs locked production Composer dependencies. The core install is
fresh, with an independent synthetic database and dataroot. Before installing,
verify that the fixed local database is empty, explicitly set its character set
and collation to `utf8mb4` / `utf8mb4_unicode_ci`, and verify that Moodle's
collation lookup can resolve that choice. The first trial (run 52991823551)
stopped on Moodle's Unicode environment check before any plugin was installed;
this configures only the disposable database and preserves that check. No browser,
test matrix, PHPUnit dependencies or institutional data is required.
The fixture is copied byte-for-byte after core installation; the standard
`admin/cli/upgrade.php --non-interactive` command installs the new plugin.
This does not exercise upgrade of an existing plugin or Moodle instance.

The final CLI check confirms installed/disk plugin versions match,
the original supported range [502, 502] is unchanged, the privacy provider
loads and returns the expected reason, and its Moodle language string
resolves. The fixed test fixture and Moodle pin must be reviewed together
when updating either. No declaration is widened to force a successful run.

A small, seven-day JSON artifact and workflow summary record the exact
framework/Moodle revisions, actual runtime versions and fixed stage
outcomes. Acquisition/dependency/core failure means plugin compatibility
is Untested; a plugin installation or smoke failure after successful core
setup is Fail for this advisory check. A successful smoke is only a
selected fresh install and PHP operation result: full compatibility and
upgrade tests remain Untested. Raw configuration, DB dumps, logs and
credentials are not added to retained artifacts.

The source-only forward preflight in the consolidated supported-version
report remains independent and continues to report runtime as Untested
for that run. No cross-run evidence is silently treated as a pass.
A separate live test on 6.0dev and periodic scheduling can be considered
after reviewing this smoke's result and resource use.
