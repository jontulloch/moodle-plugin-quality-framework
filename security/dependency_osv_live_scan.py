"""Manually approved isolated scan of two fixed public Packagist control records.

No project inventory, package installation, or package resolution. The child
receives a verified plan and archive in a private temporary directory.
"""
import argparse
import json
import os
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from dependency_control_capture import capture
from dependency_network_isolation import verify_network_isolation
from dependency_osv_controls import SPECS, DIGEST, SIZE, RELEASE, evaluate, verify_binary
from dependency_osv_live_smoke import (REQUIRED, MAX_PAYLOAD, EXPECTED_RUN_ENV, approved_plan)
from dependency_osv_metadata import REPOSITORY, REPOSITORY_ID, public_plan
from dependency_osv_manifest_gate import verify_manifest_wrapper
from dependency_osv_manifest_transport import TOKEN_ENV, TOKEN_FORMAT, download_manifest
from dependency_osv_selected_archives import retrieve_selected
from dependency_osv_selected_offline import stage_verified, verify_staged
from dependency_packages import parse_json

WORKFLOW_PATH = ".github/workflows/central-osv-live-scan.yml"
CONFIRM_ENV = "CENTRAL_OSV_SCAN_CONFIRMED"
PUBLIC_SPEC = tuple(spec for spec in SPECS if spec[0] == "Packagist")


class ScanError(ValueError):
    """Fixed diagnostic, never raw subprocess data."""


def clock():
    return datetime.now(timezone.utc)


def approved_run(env):
    expected = {
        "GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_REPOSITORY_ID": str(REPOSITORY_ID), "GITHUB_REF": "refs/heads/main",
        "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_WORKFLOW_REF": REPOSITORY + "/" + WORKFLOW_PATH + "@refs/heads/main",
        CONFIRM_ENV: "true",
    }
    run = env.get(EXPECTED_RUN_ENV, "")
    if (any(env.get(k) != v for k, v in expected.items())
            or not re.fullmatch(r"[0-9a-f]{40}", env.get("GITHUB_SHA", ""))
            or not re.fullmatch(r"[1-9][0-9]{0,19}", env.get("GITHUB_RUN_ID", ""))
            or not re.fullmatch(r"[1-9][0-9]{0,19}", run)):
        raise ScanError("Live scan requires confirmed first-attempt central main dispatch")
    return run


def fixed_inventory(index):
    if type(index) is not int or index not in (0, 1) or len(PUBLIC_SPEC) != 1:
        raise ScanError("Invalid fixed Packagist control")
    return {"results": [{"packages": [
        {"package": {"ecosystem": eco, "name": name, "version": versions[index]}}
        for eco, name, versions, _ in PUBLIC_SPEC]}]}


def run_control(binary, db, index):
    with tempfile.TemporaryDirectory(prefix="osv-live-control-") as directory:
        root = Path(directory)
        source = root / "osv-scanner.json"
        source.write_text(json.dumps(fixed_inventory(index)), encoding="utf-8")
        config = root / "osv-scanner.toml"
        config.touch()
        env = {"PATH": os.defpath, "HOME": directory, "XDG_CACHE_HOME": str(root / "cache"),
               "TMPDIR": directory}
        raw, _, code, metrics = capture(
            [str(binary), "scan", "source", "--offline", "--local-db-path", str(db),
             "--no-resolve", "--no-call-analysis=all", "--all-packages", "--format=json",
             "--config", str(config), "--lockfile", "osv-scanner:" + str(source)],
            cwd=root, env=env, timeout=60)
        control = evaluate(raw, code, index, specs=PUBLIC_SPEC)[0]
        return {"set": "affected" if index == 0 else "fixed-for-target",
                "targetDetected": control["targetDetected"], "status": control["status"],
                "otherFindingsPossible": True, "exitCode": code, **metrics}


def isolated_controls(binary, root, expected_run, parent_namespace):
    """Reverify live provenance and OS isolation before and after every fixed control."""
    verify_network_isolation(parent_namespace)
    plan = approved_plan(parse_json((root / "plan.json").read_text(encoding="utf-8")),
                         expected_run, clock())
    manifest, db = root / "receive" / "received-manifest.zip", root / "db"
    initial = verify_staged(db, manifest, plan, clock(), kind="live")
    verify_binary(binary)
    results = []
    for index in (0, 1):
        verify_network_isolation(parent_namespace)
        if verify_staged(db, manifest, plan, clock(), kind="live") != initial:
            raise ScanError("Live stage changed before scan")
        results.append(run_control(binary, db, index))
        if verify_staged(db, manifest, plan, clock(), kind="live") != initial:
            raise ScanError("Live stage changed during scan")
        verify_network_isolation(parent_namespace)
        verify_binary(binary)
    return {"controls": results, "stage": initial, "networkIsolationVerified": True,
            "scannerDigestVerified": True}


def launch_isolated(binary, root, expected_run):
    """Only trusted system setup utilities run with privilege; Python runs unprivileged."""
    uid, gid = os.getuid(), os.getgid()
    parent = os.readlink("/proc/self/ns/net")
    if min(uid, gid) <= 0 or not re.fullmatch(r"net:\[\d+\]", parent):
        raise ScanError("Invalid unprivileged runner identity")
    command = ["/usr/bin/sudo", "-n", "--", "/usr/bin/unshare", "--net", "--",
               "/usr/bin/setpriv", "--reuid=" + str(uid), "--regid=" + str(gid),
               "--clear-groups", "--inh-caps=-all", "--ambient-caps=-all",
               "--bounding-set=-all", "--no-new-privs", "--", "/usr/bin/env", "-i",
               "PATH=/usr/bin:/bin", "/usr/bin/python3", str(Path(__file__).resolve()),
               str(binary), str(root), "--isolated", expected_run, parent]
    raw, _, code, _ = capture(command, cwd=root, env={"PATH": "/usr/bin:/bin"},
                              timeout=180, stdout_limit=16384)
    if code != 0:
        raise ScanError("Isolated live scanner unavailable or control evidence invalid")
    return parse_json(raw.decode("utf-8"))


def validate_child(result, staged):
    if (result.get("stage") != staged or result.get("networkIsolationVerified") is not True
            or result.get("scannerDigestVerified") is not True):
        raise ScanError("Isolated scan context evidence inconsistent")
    controls = result.get("controls")
    if not isinstance(controls, list) or len(controls) != 2:
        raise ScanError("Incomplete isolated control evidence")
    allowed = {"set", "targetDetected", "status", "otherFindingsPossible",
               "exitCode", "elapsedMs", "stdoutBytes", "stderrBytes"}
    for index, row in enumerate(controls):
        if (not isinstance(row, dict) or set(row) != allowed
                or row["set"] != ("affected" if index == 0 else "fixed-for-target")
                or type(row["targetDetected"]) is not bool
                or row["status"] != ("Pass" if row["targetDetected"] == (index == 0) else "Fail")
                or row["otherFindingsPossible"] is not True
                or (row["targetDetected"] and row["exitCode"] != 1)
                or type(row["exitCode"]) is not int or row["exitCode"] not in (0, 1)
                or any(type(row[k]) is not int or row[k] < 0
                       for k in ("elapsedMs", "stdoutBytes", "stderrBytes"))):
            raise ScanError("Malformed isolated control evidence")
    return controls


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--isolated", nargs=2, metavar=("PRODUCER", "PARENT_NAMESPACE"))
    args = parser.parse_args()
    if args.isolated:
        # Internal invocation only. This branch has no credential or network transfer path.
        try:
            print(json.dumps(isolated_controls(args.binary, args.output, *args.isolated)))
            return 0
        except (OSError, ValueError, TypeError, KeyError, RuntimeError, RecursionError,
                subprocess.SubprocessError):
            return 1
    token = os.environ.pop(TOKEN_ENV, None)
    evidence = {"schemaVersion": 1, "status": "Review required",
                "scope": "Two fixed public Packagist records; live advisory data; no project assessment",
                "syntheticInventoryOnly": True, "requiredEcosystems": list(REQUIRED),
                "maxArtifactPayloadBytes": MAX_PAYLOAD, "scannerVersion": RELEASE,
                "scannerSha256": DIGEST, "scannerBytes": SIZE,
                "approvedDispatchVerified": False, "approvedProducerMatched": False,
                "liveDatabaseVerified": False, "networkIsolationVerified": False,
                "scannerDigestVerified": False, "scannerExecutionVerified": False,
                "temporaryFilesCleaned": False, "controls": [],
                "testedRevision": os.getenv("GITHUB_SHA", ""), "runId": os.getenv("GITHUB_RUN_ID", ""),
                "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", "")}
    try:
        expected_run = approved_run(os.environ)
        evidence["approvedDispatchVerified"] = True
        evidence["approvedProducerRunId"] = expected_run
        if not isinstance(token, str) or not TOKEN_FORMAT.fullmatch(token):
            raise ScanError("Repository Actions read credential missing or invalid")
        verify_binary(args.binary)
        binary = args.binary.resolve()
        plan = approved_plan(public_plan(list(REQUIRED), clock()), expected_run, clock())
        evidence["approvedProducerMatched"] = True
        evidence["producer"] = plan["producer"]
        with tempfile.TemporaryDirectory(prefix="osv-live-packagist-scan-") as directory:
            root = Path(directory)
            receive, db = root / "receive", root / "db"
            receive.mkdir()
            manifest = download_manifest(plan, token, receive, clock())
            verify_manifest_wrapper(manifest, plan, clock())
            retrieved = retrieve_selected(manifest, plan, token, receive, clock=clock)
            del token
            staged = stage_verified(receive, db, manifest, plan, retrieved, clock(), kind="live")
            payload = plan["manifestArtifact"]["sizeBytes"] + retrieved["verifiedArchiveWrapperBytes"]
            if payload != plan["plannedArtifactBytes"]:
                raise ScanError("Verified artifact payload differs from approved plan")
            evidence["verifiedArtifactPayloadBytes"] = payload
            evidence["verifiedInnerArchiveBytes"] = staged["verifiedArchiveBytes"]
            evidence["verifiedArchives"] = staged["verifiedArchives"]
            evidence["manifestArtifactDigest"] = staged["manifestArtifactDigest"]
            evidence["liveDatabaseVerified"] = True
            (root / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
            result = launch_isolated(binary, root, expected_run)
            if verify_staged(db, manifest, plan, clock(), kind="live") != staged:
                raise ScanError("Live stage changed after isolated scan")
            verify_binary(binary)
            evidence["controls"] = validate_child(result, staged)
            evidence["networkIsolationVerified"] = True
            evidence["scannerDigestVerified"] = True
            evidence["scannerExecutionVerified"] = True
        evidence["temporaryFilesCleaned"] = True
        evidence["status"] = "Pass" if all(c["status"] == "Pass" for c in evidence["controls"]) else "Fail"
    except ScanError as error:
        evidence["reason"] = str(error)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, RecursionError,
            subprocess.SubprocessError):
        evidence["reason"] = "Live Packagist transfer, isolation or scan unavailable or inconsistent"
    evidence["completedAt"] = clock().isoformat()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print("Live isolated Packagist controls:", evidence["status"])
    if "reason" in evidence:
        print("Live scan diagnostic:", evidence["reason"])
    return 0 if evidence["status"] == "Pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
