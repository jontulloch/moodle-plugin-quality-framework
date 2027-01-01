"""Reviewed historical references; deliberately not a current-run evidence reader."""
from html import escape

# Keep this bounded to one reviewed example per capability. Update only after
# inspecting the exact CI run, attempt and selected test outcome.
RUNS = {
    "fresh": ("52994529463", "2026-12-31", "41ab0f02a5dcdf9a898d18b7c0e02e2b68a32766"),
    "core": ("53132183652", "2027-01-01", "82451757ba3980f711d191b3a7be795a8a82b3c0"),
    "plugin": ("53140862308", "2027-01-01", "ac09b6afcc6a7a030f31ec887ad4143537e15a4f"),
}
CORE_52 = "2aca889994f665a889f2264ad4123e257ce08b54"
CORE_53 = "e1db652ad257c0343e3fbb2c16c70629f91a551c"
CORE_60 = "a8cfae9d7aa3eab9c4771e5f667eef0f60c92b2c"
CHECKS = (
    ("Moodle 5.3.2+ fresh installation", "local_qualitytest", (CORE_53,), "fresh",
     "Installed unchanged fixture; selected PHP privacy and language operations verified.",
     "Not an existing-site or plugin upgrade test."),
    ("Moodle 6.0 development fresh installation", "local_qualitytest", (CORE_60,), "fresh",
     "Installed unchanged fixture on the pinned development snapshot; selected PHP operations verified.",
     "Not the final Moodle 6.0 release or a declaration of support."),
    ("Moodle 5.2.6+ to 5.3.2+ core upgrade", "local_qualitytest", (CORE_52, CORE_53), "core",
     "Original synthetic course, file, setting and selected plugin operations preserved.",
     "Not migration of an individual plugin's version or a production dataset."),
    ("Plugin version upgrade on Moodle 5.2.6+", "local_qualityupgrade", (CORE_52,), "plugin",
     "Migrated v2026120400 to v2026120401; retained original records and setting; repeat CLI invocation verified.",
     "Only the selected synthetic migration; not arbitrary upgrade paths."),
    ("Fresh versus upgraded installation on Moodle 5.2.6+", "local_qualityupgrade", (CORE_52,), "plugin",
     "Compared v2 table schema and selected new-record operations across two isolated installations.",
     "Not complete database equality or parity of all plugin behaviour."),
    ("Interrupted plugin upgrade on Moodle 5.2.6+", "local_qualityupgrade", (CORE_52,), "plugin",
     "Recovered from two controlled exceptions before the savepoint; original records and setting preserved.",
     "Not abrupt process termination, database/power failure or rollback."),
)


def render():
    """Render historical context outside assessment rows, counts and gates."""
    rows = []
    for label, component, cores, key, result, limitation in CHECKS:
        run, date, revision = RUNS[key]
        link = f"https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/{run}"
        pins = " to ".join(f"<code>{escape(pin)}</code>" for pin in cores)
        rows.append(
            f"<tr><th scope='row'>{escape(label)}</th><td>Untested</td>"
            f"<td>Selected test passed (historical). {escape(result)} "
            f"<a href='{escape(link)}'>CI run {escape(run)}</a>, attempt 1, {escape(date)} UTC. "
            f"Framework commit <code>{escape(revision)}</code>. "
            f"Fixture <code>{escape(component)}</code>; Moodle revision {pins}.</td>"
            f"<td>{escape(limitation)}</td></tr>"
        )
    return (
        "<section id='historical-compatibility'><h2>Advisory compatibility and upgrade evidence</h2>"
        "<p>These are reviewed historical examples of synthetic framework tests, not results for "
        "the current consolidated run or for an individual plugin. All used PHP 8.3 and MariaDB 11.4. "
        "The standard assessment does not execute these separate advisory workflows. "
        "Current-run status remains Untested for these scenarios; historical results are excluded "
        "from assessment counts and release decisions.</p>"
        "<p>References are maintained by review rather than automatically refreshed. "
        "Logs and artifacts may expire; no archive is searched or downloaded. "
        "Run the relevant advisory workflow again for fresh synthetic evidence. "
        "Test the actual plugin, exact version path, supported environments and representative data "
        "before declaring compatibility or upgrade readiness.</p>"
        "<table><thead><tr><th scope='col'>Scenario</th><th scope='col'>Current run</th>"
        "<th scope='col'>Reviewed historical evidence</th><th scope='col'>Limits</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></section>"
    )
