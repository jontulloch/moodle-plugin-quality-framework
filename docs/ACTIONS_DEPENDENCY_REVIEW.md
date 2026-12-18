# Direct Actions offline dependency review

This is the first automated, read-only assessment of the framework's actual
literal direct Actions references, following the
[dated baseline](ACTIONS_DEPENDENCY_BASELINE_2026-12-18.md). The release identities
and two reviewed Setup PHP advisory ranges are a manually maintained sample
dated 18 December 2026. This is **not a comprehensive vulnerability scanner**.

## Run and read the result

On the central repository's main branch, open Actions → Direct Actions offline
dependency review → Run workflow. Select the confirmation for a read-only
review and run. This manual job has contents-read only permissions, checks
repository identity and branch, and neither changes dependencies nor executes
the Actions being assessed. Standard checkout and artifact publishing use the
existing pinned infrastructure Actions. The Python review itself has no
network access requirement and sends no dependencies to advisory services.

The job generates an inventory with the existing bounded extractor, verifies
the inventory against the tracked checkout and CI revision, and refuses a
dirty tracked checkout or mismatched inventory. It then matches each literal
external reference against the local reviewed package + full commit mapping.
The seven-day report artifact contains the review JSON and Markdown summary;
the source inventory is temporary and is not uploaded by this workflow.

| Result | Meaning |
|---|---|
| Advisory matched in sample | Selected verified release falls in a reviewed affected range. Investigate. |
| No match in sample | No match in the selected reviewed ranges only. Not proof of safety. |
| Not assessed | Local call, unsupported/unknown pin, stale/future sample, or no advisories evaluated for the release. |
| Unavailable | Checkout, inventory validation or matching could not complete; no security conclusion. |

Successful execution reports **Review required** and does not fail a release
because of an advisory match. A failed generation returns nonzero in this
separate optional workflow. Existing required quality checks are unchanged;
the existing dependency unit test discovery includes the new offline
regressions. No plugin is modified or assessed by this central-only workflow.

## Coverage and maintenance

The three reviewed release mappings were verified against public upstream tag
metadata in the baseline; the annotated Setup PHP tag was resolved through
its tag object. This checker does not fetch, revalidate or cryptographically
verify those identities at run time. The sample expires 30 days after the
reviewed date (future dates are also rejected); refresh only with new reviewed
identity and advisory evidence, not by changing the date alone. At expiry all
external mappings are Not assessed. There is no automated refresh yet.

Only the two selected Setup PHP advisory ranges are evaluated. Checkout and
Upload Artifact release identities are known, but their advisory catalogue
has not been assessed. Local reusable calls, unsupported/dynamic YAML,
nested/composite action internals, runtime dependencies, container images,
tool installations and private plugin repositories remain outside this
assessment. Occurrence counts are static inventory candidates, not executions.
Overall status stays Review required, even if there are zero matches.

## Regression and baseline validation

Eight focused offline regression tests cover actual reviewed identities,
synthetic affected version and exact range boundaries, package/commit
mismatch, mutable references, local calls, freshness, invalid advisory
ranges, repeated declarations, and checkout/inventory consistency.

A locally constructed Git fixture containing the 15 baseline workflow files
plus the proposed manual review workflow (16 files) produced 67 literal
Action/local call observations: 4 no match in sample (Setup PHP), 63 not
assessed (16 checkout, 40 upload artifact, seven local workflow calls), zero
matches. Other kinds of inventory references are not counted in this view.
The fixture was not a live CI run and did not execute workflow dependencies.

Next: extend reviewed advisory coverage and design a separately authorized,
bounded public metadata refresh before applying this to selected plugin
repositories. Extend container coverage and consolidate evidence without
interpreting no match as a security pass.
