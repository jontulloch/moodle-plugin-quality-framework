# Phase 3B.2i internal audit

Basis: source inspection at a59ad409 and verified run 48362273192. This is a targeted internal audit, not independent certification or comprehensive Moodle API compatibility verification. Remediation committed, CI verification pending.

| ID | Severity | Finding and evidence | Disposition |
|---|---|---|---|
| M01 | High | Report could be generated despite missing or stale individual Moodle security JSON; no independent aggregate evidence gate. | Add current-run revision, job result, schema, component, exact control/normal signatures and unique row checks for eight domains. Gate fails CI, keeps report upload. |
| M02 | High | Alternative PHP control syntax can place a guard after a semicolon while brace depth is zero; authentication/capability scanners may label it early. | Conservative prior-control token detection; alternative syntax regression controls across all three guard scanners. |
| M03 | High | PHP first-class callable syntax resembles a guard call but does not invoke it. | Exclude literal ellipsis-only callable references; three regression controls. |
| M04 | Medium | Leaf-only recursive directory traversal can miss a symlinked directory; scope silently incomplete. | SELF_FIRST traversal rejects encountered directory/file symlinks; two regression tests. Duplicate excluded paths rejected. |
| M05 | Medium | Source-level signal scanners duplicate token, invocation and evidence plumbing. | Partial: common evidence gate added; shared parser/refactor deferred to avoid changing all lexical semantics simultaneously. |
| M06 | High | Context association is file-wide, not ordered or resource-bound; group and user references do not prove access checks. | Open: dynamic cross-resource/group/ownership tests 3B.3. |
| M07 | High | Academic anonymity/release indicators cannot prove direct file, AJAX or metadata protection. | Open: assessment review template and dynamic tests. |
| M08 | Medium | Registration keys and method names are not mapped to real service methods; external client names and parser calls may be unrelated. | Open: service mapping, actual exposure and integration tests. |
| M09 | Medium | Capability declarations are literal key heuristics; dynamic declarations, archetypes, risk flags and correct scope unresolved. | Open: contextual review and runtime capabilities. |
| M10 | Medium | No verified Moodle 5.2 API signature/deprecation inventory; generic member names can mislead. | Open: verify against pinned Moodle source, PHPCS and runtime integration tests. |
| M11 | Medium | PHP-only Moodle scans omit JS, templates and indirect bootstrap/mutations; SAST is limited. | Open: expand scope and dynamic coverage. |
| M12 | Medium | Repeated subprocess/file scanning and no measured scanner resource budget; moving environment and dependencies. | Open: benchmark before refactoring; pin environments and dependency locks. |
| M13 | Medium | Evidence gate verifies expected signatures and execution metadata, not all row details or independent authenticity; source and expectations can change together. | Partial: regression tests reject missing, stale, duplicate, wrong and failed-job evidence. Require protected review and stronger provenance later. |
| M14 | Medium | Report status remains Partial on scanner success; no completed release gate for security/manual reviews. | Open: 3B.7–8 and Phase 6. |
| M15 | Medium | Untrusted filenames, artifact size and trace handling not fully hardened. | Open: 3B.5; current synthetic scope only. |

No production plugin assurance is granted. The new gate is a pilot evidence integrity check, not a security certification. No external API compatibility audit, timing benchmark, or runtime exploitation was performed. Further targeted regression and source review may be needed after CI.

## Consolidation increment
M01–M04 initial regression checks verified in run 48364911928. M05: shared lexical helper, invocation, explicit session inventory reuse and four cache regression tests; partial until CI and further architectural review. M12: elapsed/process/cache instrumentation added; representative performance comparison and reproducible environment remain open. No performance improvement or security certification claimed. All other dispositions unchanged.

## Benchmark and compatibility increment
Run 48529821050 verified shared execution, all eight domains and seven inventory cache hits. M12: paired benchmark and advisory budgets implemented, CI verification pending; representative scaling, mode-specific memory and dependency pinning remain open. M10: [targeted pinned Moodle 5.2 declaration review](MOODLE_52_API_SOURCE_REVIEW.md) completed; protected assignment methods and three unresolved names documented; comprehensive compatibility/deprecation review remains open. See [outstanding assurance register](SECURITY_DYNAMIC_ASSURANCE_REGISTER.md) for dynamic and manual work. No scanner security certification or release approval.
