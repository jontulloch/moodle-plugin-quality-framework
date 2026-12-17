"""OSV-Scanner offline pilot: synthetic advisory ZIPs and fixed package records only."""
import argparse
import json
import os
import subprocess
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from dependency_control_capture import capture, CaptureLimitError, MAX_STDOUT
from dependency_osv_archive import inspect_archive
from dependency_osv_controls import DIGEST, RELEASE, SIZE, verify_binary, EvidenceError
from dependency_packages import parse_json
from dependency_network_isolation import verify_network_isolation, IsolationError

SPECS = (
    ("npm", "pqc-synthetic-offline-control", "PQC-TEST-NPM"),
    ("Packagist", "pqc/synthetic-offline-control", "PQC-TEST-PACKAGIST"),
    ("PyPI", "pqc-synthetic-offline-control", "PQC-TEST-PYPI"),
)
VERSIONS = ("1.0.0", "1.0.1")
FIXTURE_LIMIT = 4096


def fixture(index):
    if type(index) is not int or index not in (0, 1):
        raise EvidenceError("Unsupported synthetic control set")
    return {"results": [{"packages": [
        {"package": {"ecosystem": ecosystem, "name": name, "version": VERSIONS[index]}}
        for ecosystem, name, _ in SPECS]}]}


def create_archives(root):
    """Populate the pinned scanner's local database layout, without any downloads."""
    rows = []
    for ecosystem, name, advisory in SPECS:
        data = {
            "schema_version": "1.6.0", "id": advisory,
            "modified": "2026-01-01T00:00:00Z",
            "summary": "Synthetic test advisory; not a real vulnerability",
            "affected": [{"package": {"ecosystem": ecosystem, "name": name},
                          "versions": [VERSIONS[0]]}],
        }
        path = root / "osv-scalibr" / ecosystem / "all.zip"
        path.parent.mkdir(parents=True)
        with zipfile.ZipFile(path, "w") as archive:
            info = zipfile.ZipInfo(advisory + ".json", date_time=(2026, 1, 1, 0, 0, 0))
            archive.writestr(info, json.dumps(data, sort_keys=True),
                             compress_type=zipfile.ZIP_DEFLATED)
        rows.append({"ecosystem": ecosystem, **inspect_archive(path, FIXTURE_LIMIT)})
    return rows


def evaluate(raw, code, index):
    """Require exact package coverage and only the expected synthetic advisory IDs."""
    if type(index) is not int or index not in (0, 1) or code not in (0, 1) or len(raw) > MAX_STDOUT:
        raise EvidenceError("Unsupported offline scanner result")
    try:
        data = parse_json(raw.decode("utf-8"))
    except (ValueError, TypeError, RecursionError):
        raise EvidenceError("Malformed offline scanner JSON") from None
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list) or not results:
        raise EvidenceError("Missing offline scanner results")
    expected = {(e, n, VERSIONS[index]): advisory for e, n, advisory in SPECS}
    observed = {}
    for result in results:
        if not isinstance(result, dict) or not isinstance(result.get("packages"), list):
            raise EvidenceError("Missing offline package evidence")
        for row in result["packages"]:
            if not isinstance(row, dict) or not isinstance(row.get("package"), dict):
                raise EvidenceError("Malformed offline package evidence")
            package = row["package"]
            key = tuple(package.get(k) for k in ("ecosystem", "name", "version"))
            if not all(isinstance(k, str) for k in key) or key not in expected or key in observed:
                raise EvidenceError("Unexpected or duplicate offline package evidence")
            vulns = row.get("vulnerabilities", [])
            if not isinstance(vulns, list):
                raise EvidenceError("Malformed offline advisory collection")
            ids = []
            for vuln in vulns:
                if (not isinstance(vuln, dict) or vuln.get("id") != expected[key]
                        or vuln.get("withdrawn")):
                    raise EvidenceError("Unexpected offline advisory identity")
                ids.append(vuln["id"])
            if len(ids) > 1:
                raise EvidenceError("Duplicate offline advisory")
            observed[key] = bool(ids)
    if set(observed) != set(expected) or code != int(any(observed.values())):
        raise EvidenceError("Incomplete offline coverage or inconsistent scanner exit")
    return [{"ecosystem": e, "package": n, "version": v, "advisoryId": expected[(e, n, v)],
             "expectedDetected": index == 0, "detected": observed[(e, n, v)],
             "status": "Pass" if observed[(e, n, v)] == (index == 0) else "Fail"}
            for e, n, v in expected]


def run_set(binary, db_root, index):
    with tempfile.TemporaryDirectory(prefix="osv-synthetic-set-") as directory:
        root = Path(directory)
        source = root / "osv-scanner.json"
        source.write_text(json.dumps(fixture(index)), encoding="utf-8")
        config = root / "osv-scanner.toml"
        config.touch()
        env = {"PATH": os.defpath, "HOME": directory, "XDG_CACHE_HOME": str(root / "cache"),
               "TMPDIR": directory}
        raw, _, code, metrics = capture(
            [str(binary), "scan", "source", "--offline", "--local-db-path", str(db_root),
             "--no-resolve", "--no-call-analysis=all", "--all-packages", "--format=json",
             "--config", str(config), "--lockfile", "osv-scanner:" + str(source)],
            cwd=root, env=env, timeout=20)
        return {"set": "affected" if index == 0 else "unaffected",
                "exitCode": code, "controls": evaluate(raw, code, index), **metrics}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--parent-network-namespace", required=True,
                        help="Network namespace identity captured before isolation")
    args = parser.parse_args()
    evidence = {"schemaVersion": 3, "status": "Review required",
                "scope": "Synthetic local advisory matching only; no project assessment",
                "mode": "offline", "syntheticOnly": True, "networkIsolationVerified": False,
                "networkIsolationMode": "linux-network-namespace", "isolationChecks": {},
                "routeVerification": "all-kernel-route-tables",
                "liveDatabaseVerified": False, "scannerVersion": RELEASE, "scannerSha256": DIGEST,
                "scannerBytes": SIZE, "digestVerified": False, "archivesUnchanged": False,
                "testedRevision": os.getenv("GITHUB_SHA", ""), "runId": os.getenv("GITHUB_RUN_ID", ""),
                "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", ""), "archives": [], "sets": []}
    try:
        evidence["isolationPhase"] = "before"
        evidence["isolationChecks"]["before"] = verify_network_isolation(args.parent_network_namespace)
        evidence.pop("isolationPhase")
        verify_binary(args.binary)
        evidence["digestVerified"] = True
        with tempfile.TemporaryDirectory(prefix="osv-synthetic-db-") as directory:
            root = Path(directory)
            evidence["archives"] = create_archives(root)
            for index in (0, 1):
                evidence["activeSet"] = index
                evidence["sets"].append(run_set(args.binary.resolve(), root, index))
            evidence.pop("activeSet", None)
            after = [{"ecosystem": e, **inspect_archive(root / "osv-scalibr" / e / "all.zip", FIXTURE_LIMIT)}
                     for e, _, _ in SPECS]
            if after != evidence["archives"]:
                raise EvidenceError("Synthetic advisory archives changed during scanning")
            evidence["archivesUnchanged"] = True
        evidence["isolationPhase"] = "after"
        evidence["isolationChecks"]["after"] = verify_network_isolation(args.parent_network_namespace)
        evidence.pop("isolationPhase")
        evidence["networkIsolationVerified"] = True
        controls = [c for s in evidence["sets"] for c in s["controls"]]
        evidence["status"] = "Pass" if len(controls) == 6 and all(c["status"] == "Pass" for c in controls) else "Fail"
    except (EvidenceError, CaptureLimitError, IsolationError) as error:
        evidence["reason"] = str(error)
    except subprocess.TimeoutExpired:
        evidence["reason"] = "Offline scanner command timed out"
    except (OSError, ValueError, TypeError, RecursionError, RuntimeError, zipfile.BadZipFile,
            subprocess.SubprocessError):
        evidence["reason"] = "Offline scanner or fixture evidence unavailable or inconsistent"
    evidence["completedAt"] = datetime.now(timezone.utc).isoformat()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print("Synthetic isolated offline OSV-Scanner controls:", evidence["status"])
    print("OS-level network isolation verified:", evidence["networkIsolationVerified"])
    if "reason" in evidence:
        print("Offline scanner diagnostic:", evidence.get("activeSet", evidence.get("isolationPhase", "setup")), "-", evidence["reason"])
    return 0 if evidence["status"] == "Pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
