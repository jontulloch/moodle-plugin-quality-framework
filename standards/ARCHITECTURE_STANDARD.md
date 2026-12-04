# Architecture and assessment integrity

- Use supported Moodle APIs/hooks, native components, language strings and context-aware capabilities. Avoid core patches, fragile selectors and needless dependencies.
- Define data model, upgrade/rollback strategy, backup/restore and uninstall behaviour. Preserve attribution and GPL-compatible licensing.
- For assessment features, identify grades, marking guides/rubrics, submission attempts, deadlines/extensions, feedback release, blind marking, marker allocation and group restrictions. Test preservation of applicable workflows and deny cross-context access.
- Use transactions and appropriate locking for sensitive writes; test failure rollback and concurrent operations. Never silently alter academic scoring or expose identities.
- Review architecture against supported versions and document exceptions.
Evidence: design notes, API references, regression tests and staging results.
