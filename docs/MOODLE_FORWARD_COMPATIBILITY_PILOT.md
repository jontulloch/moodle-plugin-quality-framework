# Moodle forward compatibility preflight

The existing Moodle 5.2 matrix remains mandatory. This advisory source-only
preflight examines the declaration against pinned public Moodle snapshots:
[5.3.2+ stable](https://github.com/moodle/moodle/blob/e1db652ad257c0343e3fbb2c16c70629f91a551c/public/version.php)
and [6.0dev](https://github.com/moodle/moodle/blob/a8cfae9d7aa3eab9c4771e5f667eef0f60c92b2c/public/version.php).
5.3 is the current LTS; 6.0 is a development snapshot, not a released version.
See [official release roadmap](https://moodledev.io/general/releases).

The parser uses the existing PHP tokenizer on literal version.php assignments
only: requires, supported and incompatible. See
[Moodle version metadata](https://moodledev.io/docs/6.0/apis/commonfiles/version.php).
The declared support range is inclusive, a minimum build is compared as an
exact decimal, and an explicit incompatible branch is a separate signal.
Dynamic or ambiguous declarations are not evaluated. A supported range is
not tested compatibility; an out-of-range branch is not proof of malfunction.

Pilot one actual removal: [MDL-89722](https://github.com/moodle/moodle/blob/a8cfae9d7aa3eab9c4771e5f667eef0f60c92b2c/public/lib/UPGRADING.md#L145-L147)
documents removal of the conventional `$CFG->httpswwwroot` property in 6.0.
Review replacement with `$CFG->wwwroot`. Only conventional direct lexical
references are inventoried (receiver identity and reachability not proven).
Aliases, dynamic properties, other removals, JS and excluded tests/vendor
files are not assessed in this increment.

Three synthetic controls cover a real candidate, no candidate in comments,
strings or a different receiver, and rejected dynamic metadata. No new
tool or network fetch is introduced in CI; the small provenance-bound JSON
is included in the existing security artifact. Normal findings are advisory;
a failed control or invalid evidence cannot produce a successful assessment.
The consolidated report is Partial, explicitly marking both targets'
runtime/install/upgrade coverage Untested. No declarations are widened.
Next: an opt-in, bounded isolated smoke install on the newer stable branch
before testing the development branch; review resource cost and keep
results separate from mandatory supported-version checks.
