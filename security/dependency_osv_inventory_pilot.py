"""Opt-in Packagist inventory adapter and normalized evidence.

No package resolution, installation or arbitrary project execution. The live
pilot calls this only with a generated, tracked synthetic checkout inside the
already verified scanner namespace. Generic selection is not a deployment API.
"""
import json
import os
import re
import subprocess
import tempfile
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path, PurePosixPath

from dependency_control_capture import capture, MAX_STDOUT
from dependency_inventory import discover
from dependency_inventory_validate import validate
from dependency_osv_controls import SPECS
from dependency_packages import parse_json

MAX_SELECTED = 25
MAX_ADVISORIES = 100
MAX_ALIASES = 32
PACKAGE = re.compile(r"[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*")
STABLE = re.compile(r"v?[0-9]+(?:\.[0-9]+){1,3}")
ADVISORY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
PUBLIC_SPEC = next(row for row in SPECS if row[0] == "Packagist")
FINDINGS = "Known advisories reported"
NO_FINDINGS = "No known active advisory reported in selected snapshot"
REASONS = ("Declaration only", "Unsupported ecosystem", "Incomplete or ambiguous lock pair",
           "Unsupported exact package/version", "Duplicate package name in lock")


class InventoryPilotError(ValueError):
    """Fixed diagnostic; never include arbitrary input, paths or advisory text."""


def prepare(root, data, identity):
    """Revalidate against tracked checkout, then select conservative exact lock records."""
    blockers, coverage = validate(data, root, identity)
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root,
                                       text=True, timeout=30).strip()
    if blockers or revision != identity["testedRevision"]:
        raise InventoryPilotError("Inventory or checkout identity inconsistent")

    records = {row["path"]: row for row in data["records"]}
    extraction = {row["source"]: row["status"] for row in data["extraction"]}
    owners = Counter(lock for row in records.values() if row["kind"] == "manifest"
                     for lock in row["lockCandidates"])
    eligible_locks = set()
    for path, row in records.items():
        locks = row["lockCandidates"]
        if row["ecosystem"] != "composer" or row["kind"] != "manifest" or len(locks) != 1:
            continue
        lock = locks[0]
        companion = records.get(lock, {})
        if (owners[lock] == 1 and companion.get("kind") == "lock"
                and companion.get("ecosystem") == "composer"
                and PurePosixPath(lock).parent == PurePosixPath(path).parent
                and PurePosixPath(lock).name == "composer.lock"
                and extraction.get(path) == extraction.get(lock) == "Extracted"):
            eligible_locks.add(lock)

    occurrences = Counter((row["source"], row["name"]) for row in data["packages"]
                          if row["ecosystem"] == "composer" and row["evidence"] == "locked")
    selected = Counter()
    skipped = Counter()
    for row in data["packages"]:
        if row["ecosystem"] != "composer":
            skipped["Unsupported ecosystem"] += 1
        elif row["evidence"] != "locked":
            skipped["Declaration only"] += 1
        elif row["source"] not in eligible_locks:
            skipped["Incomplete or ambiguous lock pair"] += 1
        elif (not PACKAGE.fullmatch(row["name"]) or not isinstance(row["resolvedVersion"], str)
              or not STABLE.fullmatch(row["resolvedVersion"])):
            skipped["Unsupported exact package/version"] += 1
        elif occurrences[(row["source"], row["name"])] != 1:
            skipped["Duplicate package name in lock"] += 1
        else:
            selected[(row["name"], row["resolvedVersion"].removeprefix("v"))] += 1

    if len(selected) > MAX_SELECTED:
        raise InventoryPilotError("Selected package version budget exceeded; no partial scan")
    if sum(selected.values()) + sum(skipped.values()) != coverage["packageObservations"]:
        raise InventoryPilotError("Inventory observation accounting inconsistent")
    return {"versions": [{"name": name, "version": ver, "occurrences": count}
                         for (name, ver), count in sorted(selected.items())],
            "coverage": {**coverage, "eligibleLockedObservations": sum(selected.values()),
                         "notDirectlyAssessedPackageObservations": sum(skipped.values()),
                         "notAssessedReferenceObservations": coverage["referenceObservations"],
                         "distinctSelectedVersions": len(selected),
                         "notDirectlyAssessedReasons": dict(sorted(skipped.items()))}}


def scanner_payload(versions):
    """Send only deduplicated ecosystem/name/exact version records to the offline child."""
    if not versions or len(versions) > MAX_SELECTED:
        raise InventoryPilotError("No eligible versions or selected version budget exceeded")
    return {"results": [{"packages": [{"package": {"ecosystem": "Packagist", "name": row["name"],
                                                   "version": row["version"]}}
                                      for row in versions]}]}


def identifier(value):
    return isinstance(value, str) and ADVISORY_ID.fullmatch(value) is not None


def normalize(raw, code, versions):
    """Fail closed on incomplete or surprising output; retain identifiers only."""
    if type(code) is not int or code not in (0, 1) or len(raw) > MAX_STDOUT:
        raise InventoryPilotError("Unsupported inventory scanner response")
    try:
        results = parse_json(raw.decode("utf-8")).get("results")
    except (ValueError, TypeError, RecursionError):
        raise InventoryPilotError("Malformed scanner JSON") from None
    expected = {(r["name"], r["version"]): r["occurrences"] for r in versions}
    if not expected or len(expected) != len(versions) or not isinstance(results, list) or not results:
        raise InventoryPilotError("Missing expected package results")
    seen = {}
    any_findings = False
    for result in results:
        if not isinstance(result, dict) or not isinstance(result.get("packages"), list):
            raise InventoryPilotError("Missing scanner package evidence")
        for row in result["packages"]:
            if not isinstance(row, dict) or not isinstance(row.get("package"), dict):
                raise InventoryPilotError("Malformed scanner package evidence")
            package = row["package"]
            key = (package.get("name"), package.get("version"))
            if (package.get("ecosystem") != "Packagist" or not all(isinstance(x, str) for x in key)
                    or key not in expected or key in seen):
                raise InventoryPilotError("Unexpected or duplicate package result")
            vulns = row.get("vulnerabilities", [])
            if not isinstance(vulns, list) or len(vulns) > MAX_ADVISORIES:
                raise InventoryPilotError("Invalid or oversized advisory collection")
            any_findings = any_findings or bool(vulns)
            active = []
            withdrawn = 0
            ids = set()
            for vuln in vulns:
                if not isinstance(vuln, dict) or not identifier(vuln.get("id")) or vuln["id"] in ids:
                    raise InventoryPilotError("Invalid or duplicate advisory identity")
                ids.add(vuln["id"])
                aliases = vuln.get("aliases", [])
                if (not isinstance(aliases, list) or len(aliases) > MAX_ALIASES
                        or not all(identifier(alias) for alias in aliases)):
                    raise InventoryPilotError("Invalid or oversized advisory aliases")
                withdrawal = vuln.get("withdrawn")
                if withdrawal is not None and not isinstance(withdrawal, str):
                    raise InventoryPilotError("Invalid advisory withdrawal metadata")
                if withdrawal:
                    try:
                        if datetime.fromisoformat(withdrawal).utcoffset() != timedelta(0):
                            raise ValueError()
                    except (ValueError, TypeError, OverflowError):
                        raise InventoryPilotError("Invalid advisory withdrawal timestamp") from None
                    withdrawn += 1
                else:
                    active.append({"id": vuln["id"], "aliases": sorted(set(aliases))})
            seen[key] = {"name": key[0], "version": key[1], "occurrences": expected[key],
                         "assessment": FINDINGS if active else NO_FINDINGS,
                         "advisories": sorted(active, key=lambda item: item["id"]),
                         "withdrawnCount": withdrawn, "severity": "Not evaluated"}
    if set(seen) != set(expected) or code != int(any_findings):
        raise InventoryPilotError("Missing package coverage or inconsistent scanner exit")
    return [seen[key] for key in sorted(seen)]


def run_inventory(binary, db, plan):
    if not plan["versions"]:
        raise InventoryPilotError("No eligible versions; not assessed")
    with tempfile.TemporaryDirectory(prefix="osv-inventory-input-") as directory:
        root = Path(directory)
        source = root / "osv-scanner.json"
        source.write_text(json.dumps(scanner_payload(plan["versions"])), encoding="utf-8")
        config = root / "osv-scanner.toml"
        config.touch()
        raw, _, code, metrics = capture(
            [str(binary), "scan", "source", "--offline", "--local-db-path", str(db),
             "--no-resolve", "--no-call-analysis=all", "--all-packages", "--format=json",
             "--config", str(config), "--lockfile", "osv-scanner:" + str(source)],
            cwd=root, env={"PATH": os.defpath, "HOME": directory,
                           "XDG_CACHE_HOME": str(root / "cache"), "TMPDIR": directory}, timeout=60)
        rows = normalize(raw, code, plan["versions"])
        return {"rows": rows, "exitCode": code, **metrics}


def fixture_files():
    """Fixed artificial Moodle plugin checkout; never install its dependencies."""
    _, name, versions, _ = PUBLIC_SPEC
    files = {}
    for directory, version in zip(("affected", "fixed"), versions):
        files[directory + "/composer.json"] = json.dumps({"name": "example/quality-fixture",
                                                          "require": {name: version}})
        files[directory + "/composer.lock"] = json.dumps({"packages": [{"name": name, "version": version}],
                                                           "packages-dev": []})
    files["unresolved/composer.json"] = json.dumps({"require": {name: "^7.4", "php": ">=8.3"}})
    files["package.json"] = json.dumps({"name": "quality-fixture", "dependencies": {"lodash": "4.17.21"}})
    files["package-lock.json"] = json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "quality-fixture"}, "node_modules/lodash": {"version": "4.17.21"}}})
    files["version.php"] = "<?php\n$plugin->component = 'local_qualityfixture';\n$plugin->requires = 2025100600;\n$plugin->version = 2026121800;\n"
    return files


def fixture_checkout(root):
    """Track only fixed fixture files with an isolated local Git configuration."""
    root.mkdir()
    home = root.parent / "git-home"
    home.mkdir()
    env = {"PATH": os.defpath, "HOME": str(home), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
           "GIT_AUTHOR_NAME": "Quality fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
           "GIT_COMMITTER_NAME": "Quality fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
           "GIT_AUTHOR_DATE": "2026-12-18T00:00:00Z", "GIT_COMMITTER_DATE": "2026-12-18T00:00:00Z"}
    for path, content in fixture_files().items():
        destination = root / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(content, encoding="utf-8")
    def git(*args):
        raw, _, code, _ = capture(["/usr/bin/git", "-c", "core.hooksPath=/dev/null", *args],
                                  cwd=root, env=env, timeout=15, stdout_limit=16384)
        if code:
            raise InventoryPilotError("Synthetic checkout setup failed")
        return raw.decode("utf-8").strip()
    git("init", "--quiet", "--template=", "--initial-branch=main")
    git("add", "--", *fixture_files())
    git("commit", "--quiet", "--no-gpg-sign", "-m", "Fixed synthetic dependency fixture")
    return git("rev-parse", "HEAD")


def target_seen(row):
    targets = PUBLIC_SPEC[3]
    return any(targets.intersection([item["id"], *item["aliases"]]) for item in row["advisories"])


def run_fixture_pilot(binary, db, run_id):
    """Only the fixed checkout above may be supplied to the live pilot."""
    if not isinstance(run_id, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", run_id):
        raise InventoryPilotError("Missing approved pilot run identity")
    with tempfile.TemporaryDirectory(prefix="osv-inventory-pilot-") as directory:
        root = Path(directory) / "fixture"
        revision = fixture_checkout(root)
        identity = {"testedRevision": revision, "runId": run_id, "runAttempt": "1"}
        inventory = discover(root, identity)
        plan = prepare(root, inventory, identity)
        result = run_inventory(binary, db, plan)
        return {"schemaVersion": 1, "fixtureRevision": revision, "inventoryValidated": True,
                "coverage": plan["coverage"], "assessment": "Review required", **result}


def validate_fixture_result(result):
    """Parent accepts only the fixed pilot scope, bounded normalized identifiers and counts."""
    keys = {"schemaVersion", "fixtureRevision", "inventoryValidated", "coverage", "assessment",
            "rows", "exitCode", "elapsedMs", "stdoutBytes", "stderrBytes"}
    if (not isinstance(result, dict) or set(result) != keys or type(result["schemaVersion"]) is not int
            or result["schemaVersion"] != 1 or result["inventoryValidated"] is not True
            or not isinstance(result["fixtureRevision"], str)
            or not re.fullmatch(r"[0-9a-f]{40}", result["fixtureRevision"])
            or result["assessment"] != "Review required"
            or type(result["exitCode"]) is not int or result["exitCode"] not in (0, 1)
            or any(type(result[key]) is not int or result[key] < 0
                   for key in ("elapsedMs", "stdoutBytes", "stderrBytes"))):
        raise InventoryPilotError("Invalid fixture inventory evidence")
    coverage = result["coverage"]
    count_keys = {"fileIndicators", "packageObservations", "referenceObservations",
                  "packageSourcesRequiringReview", "referenceSourcesRequiringReview",
                  "manifestSourcesWithoutUniqueLock", "unresolvedPackageObservations",
                  "eligibleLockedObservations", "notDirectlyAssessedPackageObservations",
                  "notAssessedReferenceObservations", "distinctSelectedVersions"}
    if (not isinstance(coverage, dict) or set(coverage) != count_keys | {"notDirectlyAssessedReasons"}
            or any(type(coverage[k]) is not int or not 0 <= coverage[k] <= 100 for k in count_keys)):
        raise InventoryPilotError("Invalid fixture coverage evidence")
    expected_counts = {"fileIndicators": 8, "packageObservations": 8, "referenceObservations": 1,
                       "packageSourcesRequiringReview": 0, "referenceSourcesRequiringReview": 1,
                       "manifestSourcesWithoutUniqueLock": 1, "unresolvedPackageObservations": 5,
                       "eligibleLockedObservations": 2, "distinctSelectedVersions": 2,
                       "notDirectlyAssessedPackageObservations": 6, "notAssessedReferenceObservations": 1}
    reasons = coverage["notDirectlyAssessedReasons"]
    if (any(coverage[k] != v for k, v in expected_counts.items())
            or reasons != {"Declaration only": 4, "Unsupported ecosystem": 2}
            or coverage["notAssessedReferenceObservations"] != coverage["referenceObservations"]):
        raise InventoryPilotError("Fixture coverage differs from expected fixed scope")
    rows = result["rows"]
    _, name, versions, _ = PUBLIC_SPEC
    if not isinstance(rows, list) or len(rows) != 2:
        raise InventoryPilotError("Incomplete fixture assessment rows")
    targets = {}
    for row, version in zip(rows, sorted(versions)):
        if (not isinstance(row, dict) or set(row) != {"name", "version", "occurrences", "assessment",
                                                     "advisories", "withdrawnCount", "severity"}
                or row["name"] != name or row["version"] != version
                or type(row["occurrences"]) is not int or row["occurrences"] != 1
                or row["severity"] != "Not evaluated" or not isinstance(row["advisories"], list)
                or len(row["advisories"]) > MAX_ADVISORIES
                or type(row["withdrawnCount"]) is not int or not 0 <= row["withdrawnCount"] <= MAX_ADVISORIES
                or row["assessment"] != (FINDINGS if row["advisories"] else NO_FINDINGS)):
            raise InventoryPilotError("Invalid fixed inventory result row")
        for item in row["advisories"]:
            if (not isinstance(item, dict) or set(item) != {"id", "aliases"} or not identifier(item["id"])
                    or not isinstance(item["aliases"], list) or len(item["aliases"]) > MAX_ALIASES
                    or not all(identifier(alias) for alias in item["aliases"])):
                raise InventoryPilotError("Invalid normalized advisory evidence")
        ids = [item["id"] for item in row["advisories"]]
        if ids != sorted(set(ids)):
            raise InventoryPilotError("Duplicate or noncanonical advisory evidence")
        targets[version] = target_seen(row)
    if result["exitCode"] != int(any(row["advisories"] or row["withdrawnCount"] for row in rows)):
        raise InventoryPilotError("Inconsistent normalized scanner exit")
    return targets[versions[0]] and not targets[versions[1]]


def render_summary(evidence):
    """Plain-language Markdown report, separate from the existing project quality gate."""
    lines = ["# Opt-in dependency inventory pilot", "",
             "**Pilot status:** " + evidence["status"],
             "**Overall dependency assurance:** Review required.", "",
             "Synthetic tracked checkout only. Exact Composer lock records assessed against the verified Packagist snapshot.",
             "No package installation or resolution. This does not establish runtime deployment or full dependency coverage.", ""]
    result = evidence.get("inventoryPilot")
    if not result:
        return "\n".join(lines + ["Inventory assessment not verified. Inspect the workflow diagnostic."]) + "\n"
    coverage = result["coverage"]
    lines += ["## Advisory source", "",
              "OSV-Scanner, verified selected Packagist archive. Publication run: "
              + evidence.get("approvedProducerRunId", "Not recorded") + ".",
              "Snapshot publication completed: " + evidence.get("snapshotPublishedAt", "Not recorded") + ".",
              "Coverage is limited to the approved snapshot, not a claim about all current vulnerabilities.", "",
              "## Coverage", "",
              f"- Package observations: {coverage['packageObservations']}",
              f"- Exact locked observations assessed: {coverage['eligibleLockedObservations']}",
              f"- Package observations not directly assessed: {coverage['notDirectlyAssessedPackageObservations']}",
              f"- Additional reference observations not assessed: {coverage['notAssessedReferenceObservations']}",
              f"- Distinct exact versions assessed: {coverage['distinctSelectedVersions']}", "",
              "Declarations, unsupported ecosystems, and unverified references are not clean results.", "",
              "Package observations not directly assessed by reason: " + ", ".join(
                  f"{reason}: {count}" for reason, count in coverage["notDirectlyAssessedReasons"].items()) + ".", "",
              "## Findings by exact version", "",
              "| Package | Locked version | Result | Advisory records |",
              "| --- | --- | --- | ---: |"]
    for row in result["rows"]:
        lines.append(f"| {row['name']} | {row['version']} | {row['assessment']} | {len(row['advisories'])} |")
    lines += ["", "Advisory identifiers and aliases are in the structured JSON. Severity, deployment,",
              "exploitability and remediation have not been evaluated. A version fixed for one advisory",
              "can still have other known vulnerabilities. Missing coverage is not evidence of safety.", ""]
    return "\n".join(lines)
