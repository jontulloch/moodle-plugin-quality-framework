"""Validate two bounded runtime records and report only sanitized upgrade evidence."""
import json
import os
import re
import sys
from pathlib import Path

SOURCE = "2aca889994f665a889f2264ad4123e257ce08b54"
TARGET = "e1db652ad257c0343e3fbb2c16c70629f91a551c"
STAGES = ("ACQUIRE", "DEPENDENCIES", "INSTALL", "BASELINE", "SWITCH", "UPGRADE", "VERIFY")
VERSIONS = {502: ("2026042006.02", "5.2.6+ (Build: 20261215)"),
            503: ("2026100502.02", "5.3.2+ (Build: 20261215)")}
IDS = ("courseId", "contextId", "fileId")
CHECKS = ("settingVerified", "courseVerified", "fileVerified", "pluginRuntimeVerified")
KEYS = set(IDS + CHECKS + ("branch", "moodleBuild", "moodleRelease", "phpVersion",
                           "databaseVersion", "pluginVersion", "supportedRange"))


def valid(record, branch):
    return (isinstance(record, dict) and set(record) == KEYS
            and record["branch"] == branch
            and (record["moodleBuild"], record["moodleRelease"]) == VERSIONS[branch]
            and isinstance(record["phpVersion"], str) and len(record["phpVersion"]) <= 100
            and re.fullmatch(r"8\.3\.\d+(?:[-+][A-Za-z0-9.+~-]+)?", record["phpVersion"])
            and isinstance(record["databaseVersion"], str) and len(record["databaseVersion"]) <= 100
            and re.fullmatch(r"11\.4\.\d+(?:[-+][A-Za-z0-9.+~_-]+)?", record["databaseVersion"])
            and record["pluginVersion"] == "2026120400" and record["supportedRange"] == [502, 502]
            and all(type(record[k]) is int and 0 < record[k] < 2**63 for k in IDS)
            and all(record[k] is True for k in CHECKS))


def evidence(env, before, after):
    stages = {k: env.get(k) if env.get(k) in ("success", "failure", "skipped", "cancelled")
              else "unknown" for k in STAGES}
    rev, run, attempt = (env.get(k, "") for k in ("GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"))
    provenance = bool(re.fullmatch(r"[a-f0-9]{40}", rev)
                      and re.fullmatch(r"[1-9][0-9]*", run)
                      and re.fullmatch(r"[1-9][0-9]*", attempt)
                      and env.get("SOURCE_REVISION") == env.get("ACTUAL_SOURCE") == SOURCE
                      and env.get("TARGET_REVISION") == env.get("ACTUAL_TARGET") == TARGET)
    ready = (provenance and all(stages[k] == "success" for k in STAGES[:5])
             and valid(before, 502))
    status = "Untested"
    identity = None
    if ready:
        if stages["UPGRADE"] == "failure" or stages["VERIFY"] == "failure":
            status = "Fail"
        elif stages["UPGRADE"] == stages["VERIFY"] == "success" and valid(after, 503):
            identity = all(before[k] == after[k] for k in IDS)
            status = "Pass" if identity else "Fail"
    runtime = None
    if status == "Pass":
        runtime = {phase: {k: record[k] for k in KEYS - set(IDS)}
                   for phase, record in (("before", before), ("after", after))}
    return {"schemaVersion": 1, "scope": "advisory-synthetic-core-upgrade",
            "component": "local_qualitytest", "sourceRevision": SOURCE, "targetRevision": TARGET,
            "actualSourceRevision": SOURCE if env.get("ACTUAL_SOURCE") == SOURCE else None,
            "actualTargetRevision": TARGET if env.get("ACTUAL_TARGET") == TARGET else None,
            "testedRevision": rev if re.fullmatch(r"[a-f0-9]{40}", rev) else "",
            "runId": run if re.fullmatch(r"[1-9][0-9]*", run) else "",
            "runAttempt": attempt if re.fullmatch(r"[1-9][0-9]*", attempt) else "",
            "status": status, "checkpoints": stages, "sameRecordIdentities": identity,
            "runtime": runtime, "overallCompatibility": "Untested", "pluginVersionUpgrade": "Untested",
            "limitation": "One synthetic Moodle core upgrade, unchanged plugin, selected settings/course/file and PHP operations only."}


def read_record(path):
    try:
        if path.is_file() and path.stat().st_size <= 4096:
            return json.loads(path.read_bytes())
    except (OSError, ValueError):
        pass
    return None


def main():
    before, after, output = map(Path, sys.argv[1:])
    result = evidence(os.environ, read_record(before), read_record(after))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    lines = ["### Advisory Moodle 5.2 to 5.3 upgrade smoke", "",
             "Selected upgrade result: **" + result["status"] + "**.",
             "Full compatibility and plugin-version upgrade remain Untested.", ""]
    lines.extend("- " + key + ": " + value for key, value in result["checkpoints"].items())
    if result["status"] == "Pass":
        lines.append("\nOriginal synthetic course, context, file IDs and contents, plugin setting and runtime verified.")
    summary = "\n".join(lines) + "\n"
    print(summary)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            stream.write(summary)
    return int(result["status"] != "Pass")


if __name__ == "__main__":
    sys.exit(main())
