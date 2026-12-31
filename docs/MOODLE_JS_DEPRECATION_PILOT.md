# Moodle JavaScript deprecation pilot

A source-only advisory assessment of three selected Moodle API changes. No
plugin code is executed and no new tool or remote rule source is introduced.
The existing pinned Semgrep CE installation is reused.

## Catalogue evidence

Pinned Moodle revision: [7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a](https://github.com/moodle/moodle/tree/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a).

- [Upgrade notes, lines 287–292](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/UPGRADING.md#L287-L292):
  removal of `core/modal_registry` and `core/modal_factory` in 5.2 (MDL-79182).
  Manual registration is no longer necessary; review migration to `core/modal`.
- [Checkbox source, lines 155–164](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/amd/src/checkbox-toggleall.js#L155-L164)
  and [upgrade notes, lines 544–555](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/UPGRADING.md#L544-L555):
  deprecated `updateSlavesFromMasterState` method, replacement
  `updateTargetsFromTogglerState` (MDL-79756). The pinned source marks it as
  deprecated since 5.0. Selectors are not covered by this pilot.

## Scope and interpretation

Default and side-effect imports, literal AMD require/define dependency arrays,
and direct member calls with the old checkbox method name are candidates.
The method receiver is not resolved; similarly named local methods may be
flagged. Other import forms, dynamic/aliased references, inline scripts,
TypeScript, minified/generated build output and vendor directories are not
assessed. No assertion of compatibility is made from absence of findings.

The fixed synthetic positive and negative controls are separate from the
normal synthetic plugin. Missing or extra control matches fail the tool;
normal findings are advisory. A normal scope with no eligible JavaScript
files is Untested, even where all controls pass. Exported evidence contains
rule, path, line, provenance and replacement only, not source snippets.
The same-run report marks validated normal evidence Partial, never Pass.
The existing 100-file / 5 MB scope bound applies to the JavaScript pilot
and no new installation or retained artifact is required (the small JSON
is included in the existing security evidence artifact).
