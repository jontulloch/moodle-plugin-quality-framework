# Selected preservation comparison for an individual plugin

Use only after the offline [route preflight](INDIVIDUAL_PLUGIN_UPGRADE_TESTING.md)
and review. This narrowly targets a same-component release upgrade on the
pinned Moodle 5.2.6+ / PHP 8.3 / MariaDB 11.4 environment where both selected
schema/upgrade files are present and unchanged. It is not a migration or
interruption test. The comparator is independent of Moodle: the private
plugin-specific probe must produce observations from actual execution.
No new shared CI job, secrets, network access or package dependency.

## Private probe contract

Before runtime, independently verify source provenance and a disposable
environment with network egress denied. Review all code relevant to install,
upgrade, observer, scheduled task and chosen functional paths at both
revisions. Stage dependencies and both exact source revisions first; remove
acquisition credentials before execution. Do not run cron or use external
endpoints, production configurations or institutional data. Stop if these
controls cannot be established.

Seed a nonempty small fictional dataset in the older installed plugin and
verify its expected contents independently. Plan plugin-specific assertions
for one or more related Moodle core records, selected nonsecret settings,
actual schema (including defaults and indexes), and a meaningful local read
or nonmutating functional check. Record the baseline before replacing only
the installed copy with the reviewed target revision. Run Moodle's standard
CLI upgrade, check installed version, and collect the same observations.
Repeat the upgrade CLI command and observations again. Do not alter counts,
expected values, version numbers or schema to force a match. If the plugin
legitimately changes a field or adds a setting, a tailored migration test is
needed for that field, not a relaxed equality check.

For each of the four groups, the trusted private probe should normalize
selected rows in a deterministic order, include record identifiers and values
(or stable schema attributes), and compute a SHA-256 HMAC over canonical
UTF-8 JSON with one ephemeral randomly generated key for the trial. Use the
same selection, canonicalization and key at all three points. Counts must
be positive and at most 5000; verify actual expected counts in the baseline.
Do not fingerprint actual personal data or secrets. Store the key and
observations only in the restricted disposable environment, do not publish
them, and destroy them after evaluation. The comparator does not calculate
the HMAC or check canonicalization: the reviewed plugin-specific probe does.

## Input and output

Pass one bounded JSON object via stdin (16 KiB maximum):

```sh
python3 security/preservation_compare.py < private-observations.json
```

The exact top-level keys are:

- `route`: the complete source/target descriptor object accepted by
  `upgrade_route_preflight.py` (keep it private).
- `run`: one fresh random 32-character lowercase hexadecimal trial ID.
- `observations`: object with exactly `baseline`, `upgraded`, `repeated`.

Each observation has exactly the following fields:
- `phase`: corresponding observation label.
- `run`: same trial ID.
- `revision`, `installedVersion`: exact source commit/version for baseline,
  target for both later phases (from verified checkout and actual DB).
- `environment`: object with `coreRevision`, `coreBuild`, `phpVersion`,
  `databaseVersion` (exact actual normalized version, e.g. 8.3.28 and
  11.4.9-MariaDB); the same pinned environment is required for all phases.
- `groups`: object with exactly `pluginRecords`, `relatedCoreRecords`,
  `settings`, `schema`. Each is an object with integer `count` and
  `fingerprint` (64 lowercase hexadecimal characters).
- `operationsVerified`: boolean from the actual selected, independently
  defined functional assertions; it must be true at baseline.

Exit 0/Pass means the supplied selected observations matched in both comparisons
and functional assertions reported true; exit 1/Fail means a group or
selected operation differed after a valid baseline. Exit 2/Untested means
the route or observations were incomplete, inconsistent or outside this
narrow scope. A failed CLI command is independently recorded by the private
runner as a failed stage; missing output cannot be converted to a Pass.
Never substitute an observation, count or digest for a command that failed.

The comparison output contains only fixed status/reason values and individual
boolean outcomes; no component, revision, trial ID, counts, fingerprints,
source, raw records or settings. Retain exact route, environment, commands,
stage results and test assertions in a separate restricted reviewed record
as needed for reproducibility. The comparator cannot independently
authenticate any input, verify isolation or demonstrate that the trial ran.
These and overall runtime/compatibility remain Untested in its output.
Do not add its result to mandatory gates or aggregate current-run plugin scores.

The tests in the public framework are entirely fabricated. No private source,
test plan identifiers, or runtime observations are committed, and no existing
plugin is changed.
