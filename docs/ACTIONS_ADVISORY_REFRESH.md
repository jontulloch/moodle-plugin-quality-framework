# Fixed public Actions advisory refresh

This optional next increment follows the [offline direct Actions review](ACTIONS_DEPENDENCY_REVIEW.md).
It automates the fresh collection of reviewed advisory results for the three
already reviewed public direct Action releases, not arbitrary plugin input.
The underlying endpoint and reviewed/advisory query parameters are described
in [GitHub's global security advisory API documentation](https://docs.github.com/en/rest/security-advisories/global-advisories).

The central main-only workflow needs explicit confirmation on its first
attempt. It makes at most eight fixed public HTTPS GET requests: one version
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

The JSON/Markdown output is retained seven days and stays separate from
the offline review evidence. Successful generation is not a release gate.
This refresh does not change the offline catalogue date, trusted mappings, or
dependency versions. It is intentionally not scheduled yet: validate the
real API responses and control on central main before considering periodic
runs and integration with the consolidated report. No existing required CI
checks are changed; the existing dependency test discovery runs seven new
offline cases. No real network calls were made in local regression tests.

## Next steps

After a successful live control: schedule bounded public-only refreshes
and connect fresh results to actual reference inventory with explicit
timestamps and scope; preserve missing or stale evidence as Review required.
Do not send non-allowlisted dependency identities to the advisory API.
