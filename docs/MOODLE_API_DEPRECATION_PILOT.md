# Moodle API deprecation review: first advisory increment

Reviewed 30 December 2026 against the same pinned Moodle 5.2 source revision as [the targeted API review](MOODLE_52_API_SOURCE_REVIEW.md), not the current development branch. Moodle's [deprecation policy](https://moodledev.io/general/development/policies/deprecation) distinguishes initial deprecation, final deprecation and removal. Do not assume a function is already removed, or predict a removal release just from its name.

## Selected source-backed catalogue

All eight declarations are in [public/lib/deprecatedlib.php at 7b9d4dc](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php). The exact attributes and bodies were reviewed.

| Global API | Observed stage | Suggested review |
|---|---|---|
| [get_plugin_types](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L80-L90) | Deprecated | core_component method; review full paths |
| [get_plugin_list](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L113-L122) | Deprecated | core_component method; review empty argument handling |
| [get_plugin_directory](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L152-L160) | Deprecated | core_component method; review empty argument handling |
| [disable_output_buffering](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L281-L284) | Final deprecation | Remove reliance; review buffering requirements |
| [calendar_sub_month](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L578-L586) | Deprecated | Calendar instance previous month; argument order changes |
| [calendar_add_month](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L599-L607) | Deprecated | Calendar instance next month; argument order changes (attribute and body agree despite the inconsistent doc comment) |
| [file_encode_url](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L654-L660) | Deprecated | Core URL factory methods; review file-serving semantics |
| [badges_get_default_issuer](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L695-L701) | Deprecated | No replacement specified; review continued need |

## Scope and interpretation

Uses the existing PHP token reader and fixed synthetic production-file inventory, without loading inspected code. Direct call-shaped references to eight names are reported with relative path, line, qualification, stage and replacement hint. Case-insensitive, explicitly global or unqualified candidates; no namespace/alias resolution, call graph, indirect/dynamic calls, JavaScript, other PHP APIs, actual Moodle version comparison or replacement automation. Comments, literal strings, declarations, member/static calls, and qualified other-namespace names are excluded in the controlled cases. Unqualified names may be locally shadowed; first-class callable references and unusual token contexts may match. Tests and vendor directories follow the existing scope exclusions; no claim of full plugin coverage. Limit 100 files and 16 MB aggregate after inventory; the existing inventory and per-file scanner limit each source to 2 MB. No added packages, upstream downloads or jobs. CI checks tool behaviour, not whether all Moodle APIs are compatible. Candidate references are advisory, including final deprecation; human review and supported-version runtime evidence determine release suitability.

Run `python3 -m unittest discover -s security -p 'test_deprecation_pilot.py'` and `python3 security/deprecation_pilot.py security-results/deprecations.json` in an environment with PHP 8.1+ and Python 3. Inspect the same-run security artifact and consolidated report. Missing or mismatched evidence is Untested; available evidence is Partial even with zero candidates. Existing checks and gates remain unchanged. Local validation: Python compilation of the wrapper, tests and consolidated report succeeded; the two mocked inventory unit tests passed. PHP was not available in the local execution environment, so PHP syntax and the three live-tokenizer unit tests remain for CI. Full consolidated CI execution pending.

## Next work

Expand systematically using reviewed core attributes and upgrade notes, with provenance, class/method and JS resolution, exclusions and version-specific evidence. Review native runtime deprecation diagnostics separately from PHPUnit/framework warnings; do not treat a clean lexical scan as complete compatibility. Then add representative synthetic course sizes to baseline-relative query, memory, latency and task processing tests under unchanged budgets. No production plugin changes, no new container verifier acquisition.

## Catalogue expansion (31 December 2026)

Verified predecessor [run 52821914470](https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/52821914470): all 11 jobs passed, security job ran 337 unit tests successfully and the eight-name scanner completed with zero candidates. This is evidence of the pilot, not complete compatibility.

At the same immutable core revision, inspected every global function declaration in `public/lib/deprecatedlib.php`: 23 declarations and 23 explicit deprecation attributes. All are now included, rather than the earlier selected eight. The catalogue captures the attribute's `since` parameter (not necessarily the first historical deprecation notice), final flag, declaration line, issue identifier, and cautious migration hint. The global file is fully represented at this revision only; other core files, class/method and JS APIs are not covered. The single checked-in [catalogue](../security/deprecation_catalog.json) is shared by the scanner and evidence validator. No network retrieval, dependency installation, changes to execution scope or new CI jobs.

| Global API | Stage at reviewed revision | Attribute since | Moodle issue | Review hint |
|---|---|---|---|---|
| [`get_core_subsystems`](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L49) | deprecated | 4.5 | MDL-82287 | core_component::get_core_subsystems(); review full-path semantics. |
| [`get_plugin_types`](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L81) | deprecated | 4.5 | MDL-82287 | core_component::get_plugin_types(); review full-path semantics. |
| [`get_plugin_list`](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L114) | deprecated | 4.5 | MDL-82287 | core_component::get_plugin_list(); review empty argument handling. |
| [`get_plugin_list_with_class`](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L139) | deprecated | 4.5 | MDL-82287 | core_component::get_plugin_list_with_class(); review class and file arguments. |
| [`get_plugin_directory`](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L153) | deprecated | 4.5 | MDL-82287 | core_component::get_plugin_directory(); review empty argument handling. |
| [`normalize_component`](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L170) | deprecated | 4.5 | MDL-82287 | core_component::normalize_component(). |
| [`get_component_directory`](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L184) | deprecated | 4.5 | MDL-82287 | core_component::get_component_directory(). |
| [`rc4encrypt`](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L198) | deprecated | 4.5 | MDL-81940 | core\encryption::encrypt(); plan migration of existing stored ciphertext; do not assume compatibility. |
| [`rc4decrypt`](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L212) | deprecated | 4.5 | MDL-81940 | core\encryption::decrypt(); review legacy ciphertext migration. |
| [`endecrypt`](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L228) | deprecated | 4.5 | MDL-81940 | core\encryption; review encryption and decryption migration. |
| [`disable_output_buffering`](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L282) | final-deprecated | 4.5 | MDL-80275 | Do not use; review buffering requirements. |
| [`print_grade_menu`](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L302) | deprecated | 4.5 | MDL-82157 | No replacement specified; redesign grade selection and verify grading semantics. |
| [`reset_password_and_mail`](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L349) | deprecated | 4.5 | MDL-64148 | setnew_password_and_mail(); review approved password workflow. |
| [`moodle_process_email`](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L402) | deprecated | 5.0 | MDL-83366 | No replacement specified; review whether the unused legacy email processing is necessary. |
| [`question_make_default_categories`](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L432) | deprecated | 5.0 | MDL-71378 | Do not use; review supported question-bank category APIs and data integrity. |
| [`question_delete_course`](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L487) | deprecated | 5.0 | MDL-71378 | Do not use; review supported question-bank lifecycle APIs. |
| [`question_delete_course_category`](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L507) | deprecated | 5.0 | MDL-71378 | Do not use; review supported question-bank lifecycle APIs. |
| [`check_igbinary322_version`](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L562) | deprecated | 5.0 | MDL-73700 | No replacement specified; obsolete environment check. |
| [`calendar_sub_month`](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L583) | deprecated | 5.0 | MDL-79434 | Calendar instance get_prev_month($year, $month); review argument order. |
| [`calendar_add_month`](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L604) | deprecated | 5.0 | MDL-84657 | Calendar instance get_next_month($year, $month); review argument order. |
| [`imagecopybicubic`](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L637) | deprecated | 5.0 | MDL-84449 | imagecopyresampled(); review image processing behaviour. |
| [`file_encode_url`](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L659) | deprecated | 5.1 | MDL-31071 | Core URL factory methods; review file-serving semantics. |
| [`badges_get_default_issuer`](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L700) | deprecated | 5.2 | MDL-85621 | No replacement specified; review continued need. |

Evidence schema 2 records SHA-256 of the precise catalogue and count; the reporter requires matching same-run evidence and catalogue identity. The Python wrapper rejects metadata inconsistent with the reviewed catalogue. All 23 names are exercised by a synthetic PHP tokenizer control; existing negative controls retain member/declaration exclusions. The selected source revision is unchanged; no predictions of removal versions or automatic replacements. For example, encryption and grading changes require explicit data migration and integrity review, not a mechanical function-name substitution.

Remaining compatibility work: class/method and JavaScript review, namespace and alias resolution, runtime deprecation diagnostics separate from framework warnings, and forward version testing. Continue representative scalability assessment after the compatibility stages. Other checks, production-plugin safeguards and budgets unchanged.

Validation for expansion: Python compilation of the wrapper, tests and report succeeded; four catalogue/inventory unit tests passed locally. PHP is not installed locally, so the four PHP tokenizer controls and full consolidated run await CI. No claim of runtime coverage for this increment.
