# Outstanding assurance register
Static pilot evidence cannot establish actual control effectiveness. All rows are Untested until a reviewer or dynamic test produces revision-specific evidence. Use synthetic users and data in disposable environments only.

| Finding | Required evidence | Planned owner/workstream |
|---|---|---|
| M06 | Allowed and denied role, course, group, ownership, direct endpoint and invalid session-key requests; assert unchanged records after denial | 3B.3 |
| M07 | Anonymous marking identity disclosure channels, grade release, direct file access, extension and rubric integrity | 3B.3 and assessment review |
| M08 | Map service registration to callable and capability, validate parameters/context and outbound response contracts; simulated integrations | 3B.3 and 3B.6 |
| M09 | Verify actual capability scope, role overrides and defaults | 3B.3 |
| M10 | Pin core revision and verify API declarations, signatures, deprecation and call sites; contextual false positives | compatibility review |
| M11 | JavaScript, templates, indirect calls, route coverage and data flow | 3B.3 and 3B.7 |
| M12 | Representative scanner scaling and reproducible dependencies/environment | 3B.4 and performance review |
| M13 | Protected review and provenance, evidence schema details | 3B.7–8 |
| M14 | Required manual reviews and security release gates | 3B.8 and Phase 6 |
| M15 | Secret-free logs, bounded artifact handling and retention | 3B.5 |

M05 shared invocation and lexical helper verified in run 48529821050; batch PHP execution and token reuse remain optional optimisations pending measured benefit. Do not close findings solely because pilot CI passes.

## Dynamic pilot milestone update (15 December 2026)
Run 49554722216 (#80) provides scoped synthetic evidence for M06–M09 and parts of M11, M13–M15; all seven dynamic artifacts passed mandatory validation. See [milestone review](PHASE_3B_3_MILESTONE.md) for scope and residual work. No finding is closed by this pilot alone. M10 and M12 retain their separate review requirements; broader supply-chain, privacy, artifact protection and release assurance remain open.
