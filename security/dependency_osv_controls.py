"""Pinned OSV-Scanner online pilot using only fixed public package records."""
import argparse
import hashlib
import json
import os
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from dependency_control_capture import capture, CaptureLimitError, MAX_STDOUT
from dependency_packages import parse_json

RELEASE = "2.7.1"
DIGEST = "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8"
SIZE = 58187936
SPECS = (
    ("npm", "lodash", ("4.17.20", "4.17.21"), {"GHSA-35jh-r3h4-6jhm", "CVE-2021-23337"}),
    ("Packagist", "guzzlehttp/guzzle", ("7.4.4", "7.4.5"), {"CVE-2022-31090"}),
    ("PyPI", "requests", ("2.31.0", "2.32.0"), {"GHSA-9wx4-h78v-vm56", "CVE-2024-35195"}),
)


class EvidenceError(ValueError):
    """Only fixed diagnostic messages."""


def verify_binary(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size != SIZE:
        raise EvidenceError("Unexpected scanner binary size or type")
    with path.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    if digest != DIGEST:
        raise EvidenceError("Scanner digest mismatch")


def fixture(index):
    if type(index) is not int or index not in (0, 1):
        raise EvidenceError("Unsupported public control set")
    return {"results": [{"packages": [
        {"package": {"ecosystem": ecosystem, "name": name, "version": versions[index]}}
        for ecosystem, name, versions, _ in SPECS]}]}


FILE_SOURCES = {"npm": "package-lock.json", "Packagist": "composer.lock", "PyPI": "requirements.txt"}


def evaluate(raw, code, index, source_root=None, *, specs=SPECS):
    if index not in (0, 1) or code not in (0, 1) or len(raw) > MAX_STDOUT:
        raise EvidenceError("Unsupported scanner result")
    try:
        data = parse_json(raw.decode("utf-8"))
    except (ValueError, TypeError, RecursionError):
        raise EvidenceError("Malformed scanner JSON") from None
    results = data.get("results")
    if not isinstance(results, list) or not results:
        raise EvidenceError("Missing scanner results")
    expected = {(e, n, vs[index]): targets for e, n, vs, targets in specs}
    observed = {}
    sources = {}
    any_findings = False
    for result in results:
        if not isinstance(result, dict) or not isinstance(result.get("packages"), list):
            raise EvidenceError("Missing package evidence")
        for row in result["packages"]:
            if not isinstance(row, dict) or not isinstance(row.get("package"), dict):
                raise EvidenceError("Malformed package evidence")
            p = row["package"]
            key = tuple(p.get(k) for k in ("ecosystem", "name", "version"))
            if not all(isinstance(k, str) for k in key) or key not in expected or key in observed:
                raise EvidenceError("Unexpected or duplicate package evidence")
            if source_root is not None:
                source = result.get("source")
                name = FILE_SOURCES[key[0]]
                if not isinstance(source, dict) or source.get("path") not in (name, str(source_root / name)):
                    raise EvidenceError("Unexpected dependency file attribution")
                sources[key] = name
            vulns = row.get("vulnerabilities", [])
            if not isinstance(vulns, list):
                raise EvidenceError("Malformed advisory collection")
            any_findings = any_findings or bool(vulns)
            found = False
            for vuln in vulns:
                if not isinstance(vuln, dict) or not isinstance(vuln.get("id"), str) or not vuln["id"]:
                    raise EvidenceError("Missing advisory identity")
                aliases = vuln.get("aliases", [])
                if not isinstance(aliases, list) or not all(isinstance(a, str) for a in aliases):
                    raise EvidenceError("Malformed advisory aliases")
                if not vuln.get("withdrawn") and expected[key].intersection([vuln["id"], *aliases]):
                    found = True
            observed[key] = found
    if set(observed) != set(expected) or code != int(any_findings):
        raise EvidenceError("Incomplete coverage or inconsistent scanner exit")
    return [{"ecosystem": e, "package": n, "version": v,
             "targetDetected": observed[(e, n, v)], "otherFindingsPossible": True,
             "status": "Pass" if observed[(e, n, v)] == (index == 0) else "Fail",
             **({"sourceFile": sources[(e, n, v)]} if source_root is not None else {})}
            for e, n, v in expected]


def run_set(binary, index):
    with tempfile.TemporaryDirectory(prefix="osv-public-control-") as directory:
        root = Path(directory)
        source = root / "osv-scanner.json"
        source.write_text(json.dumps(fixture(index)), encoding="utf-8")
        config = root / "osv-scanner.toml"
        config.touch()
        env = {"PATH": os.defpath, "HOME": directory, "XDG_CACHE_HOME": str(root / "cache")}
        raw, _, code, metrics = capture(
            [str(binary), "scan", "source", "--no-resolve", "--no-call-analysis=all",
             "--all-packages", "--format=json", "--config", str(config),
             "--lockfile", "osv-scanner:" + str(source)],
            cwd=root, env=env, timeout=60)
        return {"controls": evaluate(raw, code, index), **metrics}


def dependency_files(index):
    """Fixed, minimal parser fixtures, not deployable resolved dependency trees."""
    if type(index) is not int or index not in (0, 1):
        raise EvidenceError("Unsupported public control set")
    npm, composer, python = (spec[2][index] for spec in SPECS)
    manifest = {"name": "public-advisory-control", "version": "1.0.0",
                "private": True, "dependencies": {"lodash": npm}}
    lock = {"name": manifest["name"], "version": manifest["version"], "lockfileVersion": 3,
            "requires": True, "packages": {"": {"name": manifest["name"],
            "version": manifest["version"], "dependencies": manifest["dependencies"]},
            "node_modules/lodash": {"version": npm}}}
    composer_lock = {"packages": [{"name": "guzzlehttp/guzzle", "version": composer,
                                   "type": "library"}], "packages-dev": []}
    return {"package.json": json.dumps(manifest), "package-lock.json": json.dumps(lock),
            "composer.json": json.dumps({"name": "example/public-advisory-control",
                                         "require": {"guzzlehttp/guzzle": composer}}),
            "composer.lock": json.dumps(composer_lock),
            "requirements.txt": "requests==" + python + "\n"}


def run_dependency_files(binary, index):
    with tempfile.TemporaryDirectory(prefix="osv-public-lock-controls-") as directory:
        root = Path(directory)
        for name, content in dependency_files(index).items():
            (root / name).write_text(content, encoding="utf-8")
        config = root / "osv-scanner.toml"
        config.touch()
        env = {"PATH": os.defpath, "HOME": directory, "XDG_CACHE_HOME": str(root / "cache")}
        args = [str(binary), "scan", "source", "--no-resolve", "--no-call-analysis=all",
                "--all-packages", "--format=json", "--config", str(config)]
        for name in ("package-lock.json", "composer.lock", "requirements.txt"):
            args.extend(("--lockfile", str(root / name)))
        raw, _, code, metrics = capture(args, cwd=root, env=env, timeout=60)
        return {"controls": evaluate(raw, code, index, root), **metrics}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--dependency-files", action="store_true")
    args = parser.parse_args()
    evidence = {"schemaVersion": 2 if args.dependency_files else 1, "status": "Review required",
                "scope": ("Fixed public OSV-Scanner dependency file fixtures only; no project assessment"
                          if args.dependency_files else
                          "Fixed public OSV-Scanner custom package records only; no project assessment"),
                "mode": "online", "scannerVersion": RELEASE, "scannerSha256": DIGEST,
                "scannerBytes": SIZE, "digestVerified": False,
                "testedRevision": os.getenv("GITHUB_SHA", ""), "runId": os.getenv("GITHUB_RUN_ID", ""),
                "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", ""), "sets": []}
    try:
        verify_binary(args.binary)
        evidence["digestVerified"] = True
        for index in (0, 1):
            evidence["activeSet"] = index
            runner = run_dependency_files if args.dependency_files else run_set
            evidence["sets"].append(runner(args.binary.resolve(), index))
        evidence.pop("activeSet", None)
        evidence["status"] = "Pass" if all(c["status"] == "Pass" for s in evidence["sets"]
                                           for c in s["controls"]) else "Fail"
    except (EvidenceError, CaptureLimitError) as error:
        evidence["reason"] = str(error)
    except subprocess.TimeoutExpired:
        evidence["reason"] = "Scanner command timed out"
    except (OSError, ValueError, TypeError, RecursionError, subprocess.SubprocessError):
        evidence["reason"] = "Scanner unavailable or evidence inconsistent"
    evidence["completedAt"] = datetime.now(timezone.utc).isoformat()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print("Public OSV-Scanner dependency file controls:" if args.dependency_files else
          "Public OSV-Scanner controls:", evidence["status"])
    if "reason" in evidence:
        print("OSV-Scanner diagnostic:", evidence.get("activeSet", "setup"), "-", evidence["reason"])
    return 0 if evidence["status"] == "Pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
