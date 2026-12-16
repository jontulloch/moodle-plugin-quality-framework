"""Public Composer advisory controls, no installation or project inputs."""
import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from dependency_packages import parse_json

PACKAGE = "guzzlehttp/guzzle"
VERSIONS = ("7.4.4", "7.4.5")
TARGET = "CVE-2022-31090"
MAX_OUTPUT = 1_000_000


class EvidenceError(ValueError):
    """Fixed diagnostic only."""


def evaluate(raw, code, version):
    if version not in VERSIONS or code not in (0, 1) or len(raw) > MAX_OUTPUT:
        raise EvidenceError("Unsupported audit result")
    try:
        data = parse_json(raw.decode("utf-8"))
    except (ValueError, TypeError, RecursionError):
        raise EvidenceError("Malformed Composer audit JSON") from None
    advisories = data.get("advisories")
    if advisories == []:
        advisories = {}
    if not isinstance(advisories, dict) or set(advisories) - {PACKAGE}:
        raise EvidenceError("Unexpected advisory collection")
    # Fail closed on unsupported nonempty policy output or abandonment.
    if data.get("abandoned") not in ({}, []) or any(
            value not in ({}, [], 0, None, False)
            for key, value in data.items() if key not in ("advisories", "abandoned")):
        raise EvidenceError("Unexpected Composer policy evidence")
    rows = advisories.get(PACKAGE, [])
    if not isinstance(rows, list) or (PACKAGE in advisories and not rows):
        raise EvidenceError("Unexpected advisory rows")
    if code != int(bool(rows)):
        raise EvidenceError("Inconsistent Composer audit exit")
    found = False
    for row in rows:
        if not isinstance(row, dict) or row.get("packageName") != PACKAGE:
            raise EvidenceError("Unexpected advisory package")
        if not isinstance(row.get("advisoryId"), str) or not row["advisoryId"]:
            raise EvidenceError("Missing advisory identifier")
        if row.get("cve") == TARGET:
            found = True
    return {"version": version, "targetDetected": found, "otherFindingsPossible": True,
            "status": "Pass" if found == (version == VERSIONS[0]) else "Fail"}


def run_control(composer, version):
    if version not in VERSIONS:
        raise EvidenceError("Unsupported public fixture")
    with tempfile.TemporaryDirectory(prefix="composer-advisory-control-") as directory:
        root = Path(directory)
        work = root / "input"
        work.mkdir(mode=0o700)
        home = root / "home"
        home.mkdir(mode=0o700)
        manifest = {"name": "example/public-advisory-control", "require": {PACKAGE: version}}
        # Minimal metadata only; not a deployable or fully resolved lockfile.
        lock = {"packages": [{"name": PACKAGE, "version": version, "type": "library"}],
                "packages-dev": [], "aliases": [], "minimum-stability": "stable",
                "stability-flags": {}, "prefer-stable": False, "prefer-lowest": False,
                "platform": {}, "platform-dev": {}, "plugin-api-version": "2.6.0"}
        for filename, content in (("composer.json", manifest), ("composer.lock", lock)):
            (work / filename).write_text(json.dumps(content), encoding="utf-8")
        env = {"PATH": str(Path(composer).parent) + ":" + os.defpath,
               "HOME": str(home), "COMPOSER_HOME": str(home / "composer"),
               "COMPOSER_CACHE_DIR": str(root / "cache"), "COMPOSER_NO_INTERACTION": "1",
               "COMPOSER_PROCESS_TIMEOUT": "45"}
        command = [composer, "--no-plugins", "--no-scripts", "--no-interaction",
                   "audit", "--locked", "--format=json"]
        with (root / "response").open("wb") as output:
            run = subprocess.run(command, cwd=work, env=env, stdout=output,
                                 stderr=subprocess.DEVNULL, timeout=60, check=False)
        with (root / "response").open("rb") as output:
            raw = output.read(MAX_OUTPUT + 1)
        if not raw.strip():
            raise EvidenceError("Composer returned no JSON output")
        return evaluate(raw, run.returncode, version)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = {"schemaVersion": 1, "status": "Review required", "target": TARGET,
              "scope": "Fixed public Composer controls only; no project assessment",
              "testedRevision": os.getenv("GITHUB_SHA", ""), "runId": os.getenv("GITHUB_RUN_ID", ""),
              "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", ""), "controls": []}
    try:
        composer = shutil.which("composer")
        if not composer:
            raise EvidenceError("Composer unavailable")
        raw = subprocess.check_output([composer, "--version", "--no-ansi"], timeout=10,
                                      text=True, stderr=subprocess.DEVNULL)
        match = re.match(r"Composer version (\d+\.\d+\.\d+)\b", raw)
        if not match:
            raise EvidenceError("Unexpected Composer version")
        result["composerVersion"] = match[1]
        for version in VERSIONS:
            result["activeControl"] = version
            result["controls"].append(run_control(composer, version))
        result.pop("activeControl", None)
        result["status"] = "Pass" if all(c["status"] == "Pass" for c in result["controls"]) else "Fail"
    except EvidenceError as error:
        result["reason"] = str(error)
    except subprocess.TimeoutExpired:
        result["reason"] = "Composer command timed out"
    except (OSError, ValueError, TypeError, RecursionError, subprocess.SubprocessError):
        result["reason"] = "Composer control unavailable or evidence inconsistent"
    result["completedAt"] = datetime.now(timezone.utc).isoformat()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("Public Composer advisory controls:", result["status"])
    if "reason" in result:
        print("Composer control diagnostic:", result.get("activeControl", "tool setup"), "-", result["reason"])
    return 0 if result["status"] == "Pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
