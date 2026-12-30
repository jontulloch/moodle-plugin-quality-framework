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
