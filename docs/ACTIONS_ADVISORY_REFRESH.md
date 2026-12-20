# Fixed public Actions advisory refresh

This optional next increment follows the [offline direct Actions review](ACTIONS_DEPENDENCY_REVIEW.md).
It automates the fresh collection of reviewed advisory results for the three
already reviewed public direct Action releases, not arbitrary plugin input.
The underlying endpoint and reviewed/advisory query parameters are described
in [GitHub's global security advisory API documentation](https://docs.github.com/en/rest/security-advisories/global-advisories).

The central main-only workflow runs weekly on Monday at 07:37 UTC, or on
an explicitly confirmed manual dispatch. Both accept only the first attempt;
other schedules, repositories, branches and events are rejected. It makes at most eight fixed public HTTPS GET requests: one version
filtered historical positive control, three tag references, one annotated
tag object, and three version-specific advisory queries. No credentials,
redirects, proxy or arbitrary input URLs are permitted. Each request is
capped at 256 KiB including headers, 15 seconds curl timeout/20 seconds
capture timeout; full output is bounded and the capture directory is
temporary. Only selected structured fields and counts are published, not raw
response descriptions. No target actions are downloaded or executed by the
checker. Standard checkout and artifact publishing use the existing pinned
infrastructure Actions.

The historical control requires the known reviewed download-artifact advisory
for 4.1.2 before any real query can be credited. Target release references
must still match the previously reviewed full pins, including the exact
annotated Setup PHP tag object. A moved tag, network failure, pagination,
saturated list, duplicate identity, inconsistent package or range,
unsupported version syntax, or malformed response results in Not assessed
or Unavailable, never a successful no-match conclusion. Nonempty results are
independently checked using narrow stable version comparisons. Results report
only GitHub-reviewed, non-withdrawn, non-malware advisories returned for the
three exact public releases; a zero result is not a security pass.
Unreviewed/malware advisories, transitive action internals, workflow
configuration, containers, runtime versions, and private plugins remain
outside coverage.

The JSON/Markdown output is retained 30 days and stays separate from
the offline review evidence. Successful generation is not a release gate.
This refresh does not change the offline catalogue date, trusted mappings, or
dependency versions. The first central main live refresh succeeded on 20 December 2026
([run and evidence](https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/50679857152));
periodic operation is now proposed with the same fixed request budget.
Scheduled results still need a first observed successful scheduled run. No existing required CI
checks are changed; the existing dependency test discovery runs seven new
offline cases. No real network calls were made in local regression tests.

## Next steps

After the scheduled pilot is observed: connect fresh results to actual reference inventory with explicit
timestamps and scope; preserve missing or stale evidence as Review required.
Do not send non-allowlisted dependency identities to the advisory API.

## Missed or incomplete refreshes

A queued run with no job is not evidence of a completed query. If a run remains
queued, inspect its status and job list before taking any recovery action. Do not
submit another dispatch while the original is queued or active; if cancellation
is unavailable, retain the pending run and investigate the queue. If a run has
ended unsuccessfully, diagnose the reason and budget before considering a fresh,
explicitly confirmed first-attempt dispatch. Do not retry an old attempt or
interpret missing, expired or stale evidence as a no-match result. The next
weekly run does not establish that a missed earlier refresh succeeded.
