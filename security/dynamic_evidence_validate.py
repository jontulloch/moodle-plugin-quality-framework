"""Validate completeness and provenance of synthetic dynamic evidence."""
import json
import os
import re
import sys
from pathlib import Path

from dynamic_runtime import valid_runtime
from dynamic_browser_probes import PROBES as BROWSER_PROBES
from dynamic_phpunit_probes import PROBES as PHPUNIT_PROBES

STATUSES = ("Pass", "Fail", "Partial", "Untested")
MAX_BYTES = 1_000_000
BASE_KEYS = {"schemaVersion", "component", "scope", "testedRevision", "runId",
             "runAttempt", "environment", "runtime", "results"}


def expected_artifacts(catalog):
    groups = {runner: {} for runner in ("phpunit", "playwright")}
    seen = set()
    for item in catalog["assessments"]:
        key = item["id"]
        if key in seen:
            raise ValueError("Duplicate catalogue assessment")
        seen.add(key)
        groups[item["runner"]][key] = item["limitations"]
    if not all(groups.values()):
        raise ValueError("Empty catalogue group")
    specs = {}
    for php in ("8.3", "8.4"):
        for db in ("mariadb", "pgsql"):
            name = f"dynamic-phpunit-{php}-{db}"
            specs[name] = ("phpunit", php, db, None, groups["phpunit"],
                           f"phpunit-{php}-{db}.json")
    specs["dynamic-browser-normal"] = ("playwright", "8.3", "mariadb", None,
                                       groups["playwright"], "browser.json")
    specs["dynamic-browser-probes"] = ("playwright", "8.3", "mariadb",
                                       "controlled-browser-probes", BROWSER_PROBES, "evidence.json")
    specs["dynamic-phpunit-probes"] = ("phpunit", "8.3", "mariadb",
                                       "controlled-phpunit-probes", PHPUNIT_PROBES, "evidence.json")
    return specs


def validate_record(record, spec, revision, run, attempt):
    runner, php, db, kind, expected, _ = spec
    errors = []
    keys = BASE_KEYS | ({"kind"} if kind else set())
    if not isinstance(record, dict) or set(record) != keys:
        return ["Invalid evidence envelope"]
    if (type(record["schemaVersion"]) is not int or record["schemaVersion"] != 1
            or record["component"] != "local_qualitytest" or record["scope"] != "synthetic-pilot"):
        errors.append("Invalid evidence contract")
    if (record["testedRevision"] != revision or record["runId"] != run
            or type(record["runAttempt"]) is not int or record["runAttempt"] != attempt):
        errors.append("Revision, run or attempt mismatch")
    if kind and record["kind"] != kind:
        errors.append("Incorrect probe evidence kind")
    env = record["environment"]
    if (not isinstance(env, dict) or set(env) != {"runner", "php", "database", "moodleRevision"}
            or (env["runner"], env["php"], env["database"]) != (runner, php, db)
            or not isinstance(env["moodleRevision"], str)
            or not re.fullmatch(r"[a-f0-9]{40}", env["moodleRevision"])):
        errors.append("Invalid execution environment")
    if not valid_runtime(record["runtime"], php, db, runner == "playwright"):
        errors.append("Missing or inconsistent runtime versions")
    rows = record["results"]
    if not isinstance(rows, list):
        return errors + ["Invalid results collection"]
    seen = set()
    for row in rows:
        keyfield = "probeId" if kind else "assessmentId"
        required = ({keyfield, "status", "detected", "restoredControlPassed"} if kind else
                    {keyfield, "status", "observed", "limitations"})
        if not isinstance(row, dict) or set(row) != required:
            errors.append("Malformed result")
            continue
        key = row[keyfield]
        if not isinstance(key, str) or key not in expected or key in seen:
            errors.append("Unknown or duplicate result")
            continue
        seen.add(key)
        status = row["status"]
        if status not in STATUSES:
            errors.append("Invalid result status")
        elif kind:
            detected, restored = row["detected"], row["restoredControlPassed"]
            if (type(detected) is not bool or type(restored) is not bool or (restored and not detected)
                    or status != ("Pass" if restored else "Partial" if detected else "Untested")):
                errors.append("Inconsistent probe checkpoints")
        elif (not isinstance(row["observed"], str) or not 1 <= len(row["observed"]) <= 500
              or row["limitations"] != expected[key]):
            errors.append("Invalid observation or limitations")
        if status != "Pass":
            errors.append("Required result not Pass")
    if seen != set(expected):
        errors.append("Required results missing")
    return sorted(set(errors))


def unique_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("Duplicate JSON key")
        out[key] = value
    return out


def validate(root, catalog, revision, run, attempt, metadata=None, enforce=False):
    if (not re.fullmatch(r"[a-f0-9]{40}", revision) or
            not re.fullmatch(r"[1-9][0-9]*", run) or attempt < 1):
        raise ValueError("Invalid expected provenance")
    if enforce and metadata is None:
        metadata = []
    checks = []
    revisions = {}
    runtimes = {}
    for name, spec in expected_artifacts(catalog).items():
        directory = root / name
        paths = list(directory.rglob("*.json")) if directory.is_dir() else []
        expected_path = directory / spec[-1]
        if len(paths) != 1 or paths[0] != expected_path:
            errors = ["Expected exactly one named evidence file"]
        else:
            try:
                if expected_path.stat().st_size > MAX_BYTES:
                    raise ValueError("Oversized evidence")
                record = json.loads(expected_path.read_bytes(), object_pairs_hook=unique_object)
                errors = validate_record(record, spec, revision, run, attempt)
                if not errors:
                    revisions[name] = record['environment']['moodleRevision']
                    runtimes[name] = record['runtime']
            except (OSError, ValueError, TypeError, RecursionError):
                errors = ["Unreadable or invalid evidence JSON"]
        if metadata is not None:
            matches = [a for a in metadata if isinstance(a, dict) and a.get("name") == name]
            if len(matches) != 1:
                errors.append("Missing or duplicate GitHub artifact metadata")
            else:
                artifact = matches[0]
                origin = artifact.get("workflow_run")
                if (artifact.get("expired") is not False or not isinstance(origin, dict)
                        or str(origin.get("id")) != run):
                    errors.append("Artifact metadata does not confirm current run")
        checks.append({"artifact": name, "status": "Pass" if not errors else "Review required",
                       "issues": errors})
    if len(set(revisions.values())) > 1:
        for check in checks:
            if check["artifact"] in revisions:
                check["issues"].append("Moodle revision differs across required artifacts")
                check["status"] = "Review required"
    for normal, probe in (("dynamic-browser-normal", "dynamic-browser-probes"),
                          ("dynamic-phpunit-8.3-mariadb", "dynamic-phpunit-probes")):
        if normal in runtimes and probe in runtimes and runtimes[normal] != runtimes[probe]:
            for check in checks:
                if check["artifact"] in (normal, probe):
                    check["issues"].append("Normal and probe runtime versions differ")
                    check["status"] = "Review required"
    if len({(r["moodleRelease"], r["moodleBuild"]) for r in runtimes.values()}) > 1:
        for check in checks:
            if check["artifact"] in runtimes:
                check["issues"].append("Moodle release or build differs")
                check["status"] = "Review required"
    return {"schemaVersion": 1, "mode": "mandatory" if enforce else "advisory", "testedRevision": revision,
            "runId": run, "runAttempt": attempt,
            "status": "Pass" if all(c["status"] == "Pass" for c in checks) else "Review required",
            "moodleRevisions": sorted(set(revisions.values())),
            "rerunPolicy": "All required artifacts must be from the current attempt",
            "runtimeVersions": runtimes,
            "artifacts": checks}


def gate_exit_code(result):
    return 0 if result.get("mode") == "mandatory" and result.get("status") == "Pass" else 1


def main():
    root = Path(sys.argv[1])
    enforce = "--enforce" in sys.argv[3:]
    catalog = json.loads(Path("security/dynamic-assessments.json").read_text())
    metadata = []
    try:
        raw = Path(sys.argv[2]).read_bytes()
        if len(raw) > MAX_BYTES:
            raise ValueError("Oversized metadata")
        payload = json.loads(raw, object_pairs_hook=unique_object)
        if isinstance(payload, list) and all(isinstance(page, dict) and isinstance(page.get("artifacts"), list)
                                             for page in payload):
            metadata = [artifact for page in payload for artifact in page["artifacts"]]
    except (OSError, ValueError, TypeError, IndexError):
        pass
    result = validate(root, catalog, os.environ["GITHUB_SHA"], os.environ["GITHUB_RUN_ID"],
                      int(os.environ["GITHUB_RUN_ATTEMPT"]), metadata, enforce=enforce)
    (root / "dynamic-evidence-validation.json").write_text(json.dumps(result, indent=2) + "\n")
    print("Dynamic evidence validation:", result["status"])
    for check in result["artifacts"]:
        print(check["artifact"], check["status"], "; ".join(check["issues"]))
    return gate_exit_code(result) if enforce else 0


if __name__ == "__main__":
    sys.exit(main())
