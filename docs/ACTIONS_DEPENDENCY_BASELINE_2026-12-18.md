# Direct GitHub Actions dependency baseline (18 December 2026)

## Scope and assurance

This is a dated, read-only manual assessment of the framework repository itself
at revision [2f437d4733fbce76ccee65b875474ed87775dda2](https://github.com/jontulloch/moodle-plugin-quality-framework/tree/2f437d4733fbce76ccee65b875474ed87775dda2).
It is not an automated scanner, a complete advisory inventory, a plugin or
deployment assessment, or evidence of runtime safety. No plugin was modified,
installed or executed. Only tracked workflow text and public release/advisory
metadata were read. No private dependency identities were transferred.

The preceding synthetic [public advisory pilot run](https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/50344024463)
completed successfully and uploaded structured evidence. Its historical
download-artifact example is distinct from the real upload-artifact dependency.

## Actual references

All 15 directly listed workflow YAML files at the above revision were read.
A line-oriented count of literal `uses:` declarations found 58 external
occurrences (three unique exact commit pins) and seven local workflow call
occurrences. These are declarations, not counts of executed jobs. No floating
external action tag was observed in these lines. YAML semantics, dynamic
references, composite actions, reusable workflow transitive dependencies,
shell-installed tools, containers and runtime versions remain outside this
narrow count.

| External action | Occurrences | Exact upstream release | Full commit identity |
|---|---:|---|---|
| actions/checkout | 15 | v6.1.0 | `d23441a48e516b6c34aea4fa41551a30e30af803` |
| actions/upload-artifact | 39 | v7.0.2 | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` |
| shivammathur/setup-php | 4 | 2.40.0 | `eb7c497e18156a6bbabfef1d3a82760b9eda3962` |

Identity evidence: official GitHub public API tag references returned the
exact full commits for
[checkout](https://api.github.com/repos/actions/checkout/git/ref/tags/v6.1.0)
and [upload-artifact](https://api.github.com/repos/actions/upload-artifact/git/ref/tags/v7.0.2).
[Setup PHP's tag](https://api.github.com/repos/shivammathur/setup-php/git/ref/tags/2.40.0)
is annotated; its
[tag object](https://api.github.com/repos/shivammathur/setup-php/git/tags/4424c9aab975b57bd706ee5a39c6b4334d6e4f60)
returned the exact listed commit and GitHub verification true.
These metadata observations are not independent cryptographic verification,
and tag names/comments alone do not prove an identity.

## Initial direct advisory comparison

| Dependency | Reviewed advisory sample | Result |
|---|---|---|
| shivammathur/setup-php 2.40.0 | [GHSA-pqwm-q9pv-ph8r](https://github.com/advisories/GHSA-pqwm-q9pv-ph8r), [GHSA-5wxr-w449-57cm](https://github.com/advisories/GHSA-5wxr-w449-57cm) | No match in these two reviewed ranges |
| actions/checkout 6.1.0 | No catalogue evaluated in this sample | Not assessed |
| actions/upload-artifact 7.0.2 | No catalogue evaluated in this sample | Not assessed |
| Local calls | No independent package/version mapping | Not assessed |

Both selected Setup PHP advisories are GitHub-reviewed Moderate findings
with a fixed version of 2.37.1. The published affected ranges are
>=2.25.0, <2.37.1 and <2.37.1 respectively; the verified release 2.40.0
falls outside both. This does not establish that the actual PHP or Composer
versions, action internals, workflow configuration, or other advisories
are safe. The previous pilot's download-artifact advisory must never be
applied to upload-artifact on the basis of similar names.

Overall status: **Review required — partial coverage**. Neither no-match
nor a verified pin is a security pass.

## Per-file declaration counts

| Workflow | Checkout | Upload artifact | Setup PHP | Local calls |
|---|---:|---:|---:|---:|
| `calibration-review.yml` | 1 | 1 | 0 | 0 |
| `central-osv-advisories.yml` | 1 | 5 | 0 | 0 |
| `central-osv-live-inventory-pilot.yml` | 1 | 1 | 0 | 0 |
| `central-osv-live-scan.yml` | 1 | 1 | 0 | 0 |
| `central-osv-smoke.yml` | 1 | 1 | 0 | 0 |
| `dependency-audit.yml` | 1 | 1 | 1 | 0 |
| `framework-pilot.yml` | 1 | 15 | 1 | 2 |
| `github-actions-advisory-pilot.yml` | 1 | 1 | 0 | 0 |
| `moodle-ci.yml` | 1 | 4 | 1 | 0 |
| `moodle-core-advisory-pilot.yml` | 1 | 1 | 0 | 0 |
| `moodle-ux-pilot.yml` | 1 | 3 | 1 | 0 |
| `quality-pilot.yml` | 1 | 2 | 0 | 5 |
| `security-pilot.yml` | 1 | 1 | 0 | 0 |
| `upstream-monitor.yml` | 1 | 1 | 0 | 0 |
| `ux-pilot.yml` | 1 | 1 | 0 | 0 |
| Total | 15 | 39 | 4 | 7 |

## Recommended next increment

Implement a reusable, bounded, read-only assessment of exact direct action
identities and reviewed advisory sets using the existing reference inventory.
Add offline regression controls for correct package and commit identity,
annotated tag handling, stale or missing mappings, unsupported references,
and honest not-assessed status. Keep public metadata collection opt-in and
independent of existing required gates. Only after validating actual framework
results, consider read-only assessments of explicitly selected plugin
repositories. No automatic dependency changes or release decisions.
