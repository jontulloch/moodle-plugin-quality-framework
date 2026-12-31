# Moodle JavaScript runtime deprecation pilot

Use the existing authenticated Chromium / Boost / Moodle 5.2 / PHP 8.3 /
MariaDB browser run. Three named cases in the normal synthetic suite:

- Real deprecated API `core/checkbox-toggleall.updateSlavesFromMasterState`
  toggles a detached synthetic checkbox and emits exactly one
  Moodle-style console deprecation identifying MDL-79756 and its replacement.
- Supported `updateTargetsFromTogglerState` toggles the same kind of checkbox
  without a Moodle-style console deprecation.
- The unmodified synthetic feedback interaction opens and confirms its
  dialogue and saves a note; warnings from navigation through those verified
  actions are counted. Any warnings in this path are advisory, because core,
  theme or plugin may have emitted them.

Moodle's pinned [deprecation implementation](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/amd/src/deprecated.js)
formats nonfinal deprecations with the `Deprecation: ` prefix and uses
console.error; the [checkbox API](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/amd/src/checkbox-toggleall.js#L149-L189)
delegates to the supported replacement. The detector accepts both warning
and error console event types with that prefix; final thrown errors,
other warning conventions, delayed work beyond the observed actions,
and other browser engines are not covered.

Console text is classified transiently in memory; only two counts per
named test are attached. No raw messages, tokens, traces, screenshots
or videos are added by these tests. The bounded extractor checks the
ordinary single passing execution and exact count attachment for each
test in the correct project; evidence is bound to the same run/attempt,
framework revision, tested Moodle revision, runtime metadata and a digest
of both test and monitor. The small JSON evidence is included in the
existing HTML report artifact, with no additional artifact or dependency.

The consolidated report is Partial even with zero observed warnings;
missing/invalid evidence is Untested. Positive and negative controls
must pass. This is a source-backed pilot, not a complete runtime
compatibility assessment or proof of absence of deprecated usage.
