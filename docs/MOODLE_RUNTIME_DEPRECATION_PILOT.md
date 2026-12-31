# Moodle PHP runtime deprecation pilot

This pilot complements the PHP and JavaScript source reviews. It runs three
named PHPUnit checks in the existing disposable Moodle 5.2 / PHP 8.3 / MariaDB
framework fixture, once per framework CI run. No extra package or runner
is installed. The test source is copied only into the disposable install,
then removed; it is not part of the subject plugin.

- Positive control: call `get_core_subsystems(true)`, verify the single
  deprecation notice identifies the API and MDL-82287, verify its developer
  debugging level and equivalent replacement result.
- Negative control: the supported `core_component::get_core_subsystems()`
  returns a non-empty result and emits no debugging messages.
- Normal synthetic path: the fixture's privacy provider returns its
  expected reason, the corresponding Moodle language string exists and
  resolves, and Moodle records no debugging messages for that path.

Source evidence: pinned Moodle revision
[7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a](https://github.com/moodle/moodle/tree/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a):
[deprecated API](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/deprecatedlib.php#L49-L65),
[deprecation implementation](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/classes/deprecation.php),
[PHPUnit debugging assertions](https://github.com/moodle/moodle/blob/7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a/public/lib/phpunit/classes/advanced_testcase.php).

The existing bounded JUnit extractor is reused, and the report requires
same-run revision, attempt, fixture digest, actual Moodle revision and
runtime metadata, and successful results for all three named cases.
Only statuses and provenance are retained in one small seven-day artifact;
no raw JUnit, stack traces, warning strings, credentials or student data
are added to the evidence. A failed or missing named test cannot prove
the control. Existing test gates and normal suite are unchanged.

A valid result is Partial at the framework level: one normal path is
not whole-plugin compatibility. This is not PHP engine deprecation
coverage, browser JavaScript console capture, an assessment of all
Moodle API paths, scheduled tasks, external plugins or future versions.
Extend the approach to representative tasks and browser warnings later.
