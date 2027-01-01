"""Validate and retain bounded evidence from one advisory Moodle forward installation."""
import json
import os
import re
import sys
from pathlib import Path

TARGETS = {
    "5.3": {"revision": "e1db652ad257c0343e3fbb2c16c70629f91a551c",
            "release": "5.3.2+ (Build: 20261215)", "build": "2026100502.02", "branch": 503},
    "6.0dev": {"revision": "a8cfae9d7aa3eab9c4771e5f667eef0f60c92b2c",
               "release": "6.0dev (Build: 20261215)", "build": "2026121500", "branch": 600},
}
STAGES = {"acquisition": "ACQUIRE", "dependencies": "DEPENDENCIES",
          "coreInstall": "CORE_INSTALL", "pluginInstall": "PLUGIN_INSTALL", "runtimeSmoke": "SMOKE"}
RUNTIME_KEYS = {"phpVersion", "databaseVersion", "moodleRelease", "moodleBuild", "branch",
                "pluginVersion", "supportedRange", "installedVersionVerified",
                "privacyDeclarationVerified", "languageStringVerified"}


def valid_runtime(value, target):
    return (
        target is not None and isinstance(value, dict) and set(value) == RUNTIME_KEYS
        and isinstance(value["phpVersion"], str) and re.fullmatch(r"8\.3\.\d+(?:[-+][A-Za-z0-9.+~-]+)?", value["phpVersion"])
        and isinstance(value["databaseVersion"], str) and len(value["databaseVersion"]) <= 100
        and re.fullmatch(r"11\.4\.\d+(?:[-+][A-Za-z0-9.+~_-]+)?", value["databaseVersion"])
        and value["moodleRelease"] == target["release"]
        and value["moodleBuild"] == target["build"]
        and value["branch"] == target["branch"] and value["pluginVersion"] == "2026120400"
        and value["supportedRange"] == [502, 502]
        and all(value[key] is True for key in ("installedVersionVerified", "privacyDeclarationVerified", "languageStringVerified"))
    )


def evidence(env, runtime):
    checkpoints = {name: (env.get(key) if env.get(key) in ("success", "failure", "skipped", "cancelled")
                          else "unknown") for name, key in STAGES.items()}
    revision, run, attempt = (env.get(key, "") for key in ("GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"))
    label = env.get("SMOKE_TARGET")
    target = TARGETS.get(label)
    expected = target["revision"] if target else None
    provenance_ok = bool(target and re.fullmatch(r"[a-f0-9]{40}", revision)
                         and re.fullmatch(r"[1-9][0-9]*", run)
                         and re.fullmatch(r"[1-9][0-9]*", attempt)
                         and env.get("CORE_REVISION") == expected
                         and env.get("MOODLE_REVISION") == expected)
    prerequisites = provenance_ok and all(checkpoints[k] == "success" for k in ("acquisition", "dependencies", "coreInstall"))
    runtime_ok = bool(valid_runtime(runtime, target))
    if not prerequisites:
        status = "Untested"
    elif checkpoints["pluginInstall"] == "failure" or checkpoints["runtimeSmoke"] == "failure":
        status = "Fail"
    elif checkpoints["pluginInstall"] == checkpoints["runtimeSmoke"] == "success" and runtime_ok:
        status = "Pass"
    else:
        status = "Untested"
    return {"schemaVersion": 1, "scope": "advisory-synthetic-fresh-install", "component": "local_qualitytest",
            "testedRevision": revision if re.fullmatch(r"[a-f0-9]{40}", revision) else "",
            "runId": run if re.fullmatch(r"[1-9][0-9]*", run) else "",
            "runAttempt": attempt if re.fullmatch(r"[1-9][0-9]*", attempt) else "",
            "target": label if target else None, "targetRevision": expected,
            "actualMoodleRevision": expected if expected and env.get("CORE_REVISION") == expected else None,
            "status": status, "checkpoints": checkpoints, "runtime": runtime if status == "Pass" else None,
            "overallCompatibility": "Untested", "upgradeCoverage": "Untested",
            "limitation": "Fresh install and selected PHP privacy/language operations only; no full test suite or support-range change."}


def main():
    source, output = map(Path, sys.argv[1:])
    runtime = None
    try:
        if source.is_file() and source.stat().st_size <= 4096:
            runtime = json.loads(source.read_bytes())
    except (OSError, ValueError):
        pass
    result = evidence(os.environ, runtime)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("Advisory Moodle forward smoke:", result["target"], result["status"])
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            summary.write(f"### Advisory Moodle {result['target'] or 'unknown'} installation smoke\n\n")
            summary.write(f"Selected smoke result: **{result['status']}**. Full compatibility and upgrade remain Untested.\n\n")
            for step, status in result["checkpoints"].items():
                summary.write(f"- {step}: {status}\n")
            if result["runtime"]:
                summary.write(f"\nMoodle {runtime['moodleRelease']}; PHP {runtime['phpVersion']}; MariaDB {runtime['databaseVersion']}.\n")
                summary.write("Declared plugin support remains 5.2 only.\n")
    return int(result["status"] != "Pass")


if __name__ == "__main__":
    sys.exit(main())
