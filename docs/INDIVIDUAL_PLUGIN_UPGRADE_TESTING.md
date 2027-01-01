# Read-only planning of an individual plugin upgrade

The synthetic upgrade, parity and recovery pilots are not proof of an upgrade
for any existing plugin. Start with a reviewed pair of **immutable revisions
of the same component**, not just the branch names or release labels. Start
on the existing pinned Moodle 5.2.6+ environment (PHP 8.3, MariaDB 11.4).
Do not add another runner, schedule, credential or repository integration
at this stage.

## Offline route preflight

Review both revisions' literal version.php declarations against their exact
Git commits using authorized read-only access. Record the version, minimum core
build, supported branch range and incompatible branch (null only if absent).
Record the Git blob identities for db/install.xml and db/upgrade.php
(null only when the named file is confirmed absent at that revision). These
are manually reviewed metadata descriptors, **not cryptographic source
attestation**. Missing, uncertain or dynamically computed declarations are
Untested; do not guess or widen a support range. If this pair cannot be
established, choose another reviewed route.

Use the standard-library-only local command:

```sh
python3 security/upgrade_route_preflight.py < reviewed-pair.json
```

Example input (fabricated identities, not a real plugin):

```json
{
  "source": {
    "revision": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "component": "local_example",
    "version": "2026100100",
    "requires": "2026042000",
    "supported": [502, 502],
    "incompatible": null,
    "installXml": "cccccccccccccccccccccccccccccccccccccccc",
    "upgradePhp": "dddddddddddddddddddddddddddddddddddddddd"
  },
  "target": {
    "revision": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "component": "local_example",
    "version": "2026100200",
    "requires": "2026042000",
    "supported": [502, 502],
    "incompatible": null,
    "installXml": "cccccccccccccccccccccccccccccccccccccccc",
    "upgradePhp": "dddddddddddddddddddddddddddddddddddddddd"
  }
}
```

The bounded tool reads only this descriptor from stdin, with no network,
checkout, PHP execution, or writes. It compares component, increasing
version, distinct revisions and both declared Moodle compatibility ranges
(and incompatible/minimum-build checks). Exit 0/Partial: metadata checks
met, review and runtime testing still required. Exit 1/Fail: one or more
declared route prerequisites not met. Exit 2/Untested: invalid or incomplete
descriptor. All runtime, source-authenticity and migration statuses remain
Untested. It is not a release gate or a complete dependency check, and
cannot verify that descriptor claims match Git objects.

Unchanged selected files can still accompany meaningful code changes.
Changed files do not prove a specific migration will execute: examine the
target's applicable savepoints against the source installed version, including
changes to other files and dependencies. Distinguish a release-to-release
data preservation route from a genuine schema/data migration route.

## Next stage: isolated execution design

- Review actual plugin dependencies, install/upgrade hooks, scheduled tasks,
  configuration defaults, outbound connections, calls with consequential
  effects, and existing relevant tests before any execution. Identify exact
  selected operations and expected preserved or intentionally reset settings.
- Acquire both authorized, reviewed sources before running code; verify
  commits and identity using a trusted acquisition process. Private source
  remains in its authorized private environment; do not store checkout
  credentials with executable code or expose them in CI. No copying private
  sources, identifiers, or artifacts into this public framework repository.
- Require an isolated disposable environment with outbound access denied
  during plugin execution, no production secrets, real users, institutional
  endpoints, or copied database, and no scheduled task or external service
  unless explicitly isolated and part of the test. If access or isolation
  cannot be established, stop with Untested rather than weakening safeguards.
- Install the old revision unchanged, seed a small fictional dataset using
  the old schema and verify the baseline. Replace only the installed copy
  with the exact target. Use Moodle's ordinary upgrade command and verify
  the target version and relevant record identities, values, settings and
  runtime behavior. Repeat the command and check no unintended changes.
- Test fresh-install parity, failure paths, migration/retry and other
  environments separately with plugin-specific assertions. Never claim
  interrupted upgrade recovery merely from a repeat invocation.
- Retain only minimal sanitized results in an approved location (exact
  versions/commits, core pin, environment, method and status as permitted).
  Exclude private sources, raw logs, identities, values, config and dumps.
  No automated release, deployment, new trust root or changes to the tested
  plugin repository.

This preflight is deliberately separate from consolidated report counts.
The unit tests use only fabricated descriptors. No actual plugin runtime
test or migration result is claimed.

A narrow unchanged-schema [preservation comparison contract](INDIVIDUAL_PLUGIN_PRESERVATION.md)
is available for private, plugin-specific observations; it does not run the plugin.
