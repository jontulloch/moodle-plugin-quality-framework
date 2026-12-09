# Phase 3B.2: Moodle-specific security requirements

## 3B.2a: entry-point inventory pilot
Phase 3B.1g verified in CI run 48305849803: 11 jobs passed, 34 local probes, 19 security unit tests, four upstream sources checked. Schedule still requires default branch deployment.

Use PHP token_get_all for static source inspection, never include or execute inspected files. Inventory candidate web bootstrap scripts, CLI, service/task/event/hook registrations, external/task classes, settings, callback libraries and pluginfile functions. Retain otherwise unclassified root PHP for review. Track scanned and excluded PHP paths; tests/vendor/node_modules/.git excluded, symlinks encountered and oversized/unreadable PHP fail. Non-PHP files, indirect bootstrap, dynamic declarations, other callbacks and actual exposure are not comprehensively assessed. Guard-name signals do not establish execution order, applicability or enforcement. No vulnerability or compliance conclusion.

Isolated static fixture contains 12 expected candidate files, plus non-entry class/version and excluded test. Compare exact path and category inventory with committed expectations, including two actual synthetic Moodle pages. All fixture files outside installed plugin. Add sanitized structured evidence to security artifact and a report row marked Partial even when inventory succeeds. Current pilot assumes a reviewed expected inventory for the synthetic plugin, not arbitrary production repositories. No production changes. CI pending.

Next: authentication, capabilities, context/group boundaries, CSRF/mutations, Moodle APIs, external functions/integrations, assessment-specific security, consolidation/audit. Dynamic verification in 3B.3.
