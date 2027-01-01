# Moodle forward advisory installation smoke

This is a **separate** GitHub Actions workflow, not an expansion of the
mandatory 5.2 matrix. Trigger manually from Actions → Advisory Moodle forward
installation smoke → Run workflow, selecting either 5.3 (default) or 6.0dev.
A pull request changing the workflow or its implementation/test files or target registry
runs both snapshots for regression verification; manual execution uses one runner.
Ordinary plugin development does not trigger this extra environment.

Each 20-minute Ubuntu runner uses PHP 8.3 and the official MariaDB
11.4 image (5.3 raises the minimum from 10.11 to 11.4; see the
[Moodle 5.3 requirements](https://moodledev.io/general/releases/5.3)).
It shallow-fetches the previously reviewed official Moodle
[5.3.2+ commit](https://github.com/moodle/moodle/tree/e1db652ad257c0343e3fbb2c16c70629f91a551c)
or the reviewed [6.0dev commit](https://github.com/moodle/moodle/tree/a8cfae9d7aa3eab9c4771e5f667eef0f60c92b2c)
and installs locked production Composer dependencies. At that development pin,
Composer requires PHP 8.3 or newer and the latest environment-matrix entry
is 5.3 (MariaDB 11.4); these requirements may change before 6.0 is released.
Only the explicitly selected alpha snapshot receives Moodle's own
`--allow-unstable` flag for core install and plugin installation; all other
installer checks remain enabled. The core install is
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

A small JSON artifact (seven days for PR/manual runs, 35 days for monthly runs) and workflow summary record the exact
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
The 5.3 pilot passed in run 52993131331, including selected runtime operations.
The 6.0dev smoke is advisory and covers only the pinned development snapshot,
not the final 6.0 release. A separate artifact is retained for each snapshot.
Both smoke targets passed in run 52994529463 (31 December 2026).

## Periodic maintenance

- Tuesdays at 06:17 UTC: one five-minute maximum metadata job reads only two
  fixed public GitHub branch endpoints (Moodle 5.3 stable and Moodle main).
  It compares the observed SHA to the reviewed target registry. A change is
  Review required, not a compatibility failure or automatic pin update.
  Invalid/unavailable metadata is Check failed, not No change detected.
  The JSON report is retained for 14 days; the workflow summary records the
  outcome. No code is downloaded, executed or automatically adopted.
- First day of each month at 06:47 UTC: repeat both pinned installation smokes
  (two 20-minute maximum runners, 35-day JSON retention).
  This catches environment/dependency drift but does not test new upstream
  changes until their pins are manually reviewed and updated.
- Manual execution runs only the selected smoke. PR changes to this
  infrastructure verify both smokes and the metadata job. Ordinary plugin
  changes do not trigger any of these jobs.

Review changed branch metadata, check upstream version/requirements and
provenance, then update the reviewed target registry, workflow pins and
evidence validator together in a focused PR. Do not interpret a new branch
head as compatible; the dev branch may change release identity over time.
The monthly budget is at most 40 runner-minutes plus weekly metadata checks
(maximum five minutes per week), excluding on-demand and PR tests.
Scheduled runs execute only on the canonical repository's default main branch
and may be delayed by GitHub; no new trust roots or paid tools are added.
