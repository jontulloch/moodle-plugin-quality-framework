"""Sanitize and compare three records from the fixed synthetic plugin upgrade."""
import json
import os
import re
import sys
from pathlib import Path

SOURCE = "2aca889994f665a889f2264ad4123e257ce08b54"
STAGES = ("ACQUIRE", "DEPENDENCIES", "INSTALL", "BASELINE", "SWITCH", "UPGRADE", "VERIFY", "REPEAT")
CHECKS = ("settingsVerified", "valuesVerified", "schemaVerified", "runtimeVerified")
KEYS = set(CHECKS + ("phase", "branch", "moodleBuild", "moodleRelease", "phpVersion",
                     "databaseVersion", "pluginVersion", "supportedRange", "recordIds",
                     "migrationVerified", "newRecordVerified"))


def valid(record, phase):
    seed = phase == "seed"
    expected = {"alpha", "beta"} if seed else {"alpha", "beta", "gamma"}
    return (isinstance(record, dict) and set(record) == KEYS and record["phase"] == phase
            and record["branch"] == 502 and record["moodleBuild"] == "2026042006.02"
            and record["moodleRelease"] == "5.2.6+ (Build: 20261215)"
            and isinstance(record["phpVersion"], str) and len(record["phpVersion"]) <= 100
            and re.fullmatch(r"8\.3\.\d+(?:[-+][A-Za-z0-9.+~-]+)?", record["phpVersion"])
            and isinstance(record["databaseVersion"], str) and len(record["databaseVersion"]) <= 100
            and re.fullmatch(r"11\.4\.\d+(?:[-+][A-Za-z0-9.+~_-]+)?", record["databaseVersion"])
            and record["pluginVersion"] == ("2026120400" if seed else "2026120401")
            and record["supportedRange"] == [502, 502]
            and isinstance(record["recordIds"], dict) and set(record["recordIds"]) == expected
            and all(type(i) is int and 0 < i < 2**63 for i in record["recordIds"].values())
            and len(set(record["recordIds"].values())) == len(expected)
            and all(record[k] is True for k in CHECKS)
            and record["migrationVerified"] is (not seed) and record["newRecordVerified"] is (not seed))


def evidence(env, before, after, repeat):
    stages = {k: env.get(k) if env.get(k) in ("success", "failure", "skipped", "cancelled")
              else "unknown" for k in STAGES}
    rev, run, attempt = (env.get(k, "") for k in ("GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"))
    provenance = bool(re.fullmatch(r"[a-f0-9]{40}", rev)
                      and re.fullmatch(r"[1-9][0-9]*", run)
                      and re.fullmatch(r"[1-9][0-9]*", attempt)
                      and env.get("SOURCE_REVISION") == env.get("ACTUAL_SOURCE") == SOURCE)
    ready = provenance and all(stages[k] == "success" for k in STAGES[:5]) and valid(before, "seed")
    status, identities, repeated = "Untested", None, None
    if ready:
        if any(stages[k] == "failure" for k in STAGES[5:]):
            status = "Fail"
        elif all(stages[k] == "success" for k in STAGES[5:]) and valid(after, "verify") and valid(repeat, "repeat"):
            identities = all(after["recordIds"][k] == v for k, v in before["recordIds"].items())
            repeated = repeat["recordIds"] == after["recordIds"]
            status = "Pass" if identities and repeated else "Fail"
    runtime = None
    if status == "Pass":
        runtime = {p: {k: rec[k] for k in KEYS - {"recordIds"}}
                   for p, rec in (("before", before), ("after", after), ("repeat", repeat))}
    return {"schemaVersion": 1, "scope": "advisory-synthetic-plugin-upgrade",
            "component": "local_qualityupgrade", "sourceRevision": SOURCE,
            "actualSourceRevision": SOURCE if env.get("ACTUAL_SOURCE") == SOURCE else None,
            "testedRevision": rev if re.fullmatch(r"[a-f0-9]{40}", rev) else "",
            "runId": run if re.fullmatch(r"[1-9][0-9]*", run) else "",
            "runAttempt": attempt if re.fullmatch(r"[1-9][0-9]*", attempt) else "",
            "status": status, "checkpoints": stages, "originalIdentitiesPreserved": identities,
            "repeatIdentitiesPreserved": repeated, "runtime": runtime,
            "overallCompatibility": "Untested", "realPluginUpgrade": "Untested",
            "limitation": "One synthetic schema and data migration on Moodle 5.2; repeated CLI command only, not forced migration replay."}


def read_record(path):
    try:
        if path.is_file() and path.stat().st_size <= 4096:
            return json.loads(path.read_bytes())
    except (OSError, ValueError):
        pass
    return None


def main():
    before, after, repeat, output = map(Path, sys.argv[1:])
    result = evidence(os.environ, read_record(before), read_record(after), read_record(repeat))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    lines = ["### Advisory plugin version upgrade smoke", "",
             "Selected plugin upgrade result: **" + result["status"] + "**.",
             "Real plugin upgrade compatibility remains Untested.", ""]
    lines.extend("- " + key + ": " + value for key, value in result["checkpoints"].items())
    if result["status"] == "Pass":
        lines.append("\nOriginal IDs, values and setting preserved; migration and new record verified; repeated CLI upgrade preserved all three rows.")
    summary = "\n".join(lines) + "\n"
    print(summary)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            stream.write(summary)
    return int(result["status"] != "Pass")


if __name__ == "__main__":
    sys.exit(main())
