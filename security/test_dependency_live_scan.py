"""Regression tests for the explicitly approved live-data scan (no live transfer)."""
import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import dependency_osv_live_scan as scan
import dependency_osv_inventory_pilot as inventory_pilot_module
from dependency_osv_controls import EvidenceError
from dependency_osv_archive import BASE
from dependency_osv_manifest_gate import fixture_plan, plan_with_fixture_wrapper, write_fixture_wrapper
from dependency_osv_manifest_transport import download_manifest, fixture_http
from dependency_osv_selected_archives import retrieve_selected
from dependency_osv_snapshot import artifact_name
from dependency_osv_metadata import (fixture_metadata, public_approved_plan, get_metadata, PlanError,
                                    WORKFLOW_FILE, ARTIFACT_QUERY, API)
from test_dependency_live_smoke import TOKEN


def dispatch():
    return {
        "GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": scan.REPOSITORY,
        "GITHUB_REPOSITORY_ID": str(scan.REPOSITORY_ID), "GITHUB_REF": "refs/heads/main",
        "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_WORKFLOW_REF": scan.REPOSITORY + "/" + scan.WORKFLOW_PATH + "@refs/heads/main",
        "GITHUB_SHA": "a" * 40, "GITHUB_RUN_ID": "123",
        scan.CONFIRM_ENV: "true", scan.EXPECTED_RUN_ENV: "456",
    }


def scanner_response(index, finding):
    data = scan.fixed_inventory(index)
    row = data["results"][0]["packages"][0]
    row["vulnerabilities"] = [{"id": next(iter(scan.PUBLIC_SPEC[0][3]))}] if finding else []
    return json.dumps(data).encode(), b"", int(finding), {
        "stdoutBytes": 100, "stderrBytes": 0, "elapsedMs": 12}


class TestLiveScan(unittest.TestCase):
    def test_dispatch_rejects_each_changed_field(self):
        self.assertEqual(scan.approved_run(dispatch()), "456")
        for key in dispatch():
            with self.subTest(key=key):
                env = dispatch()
                env[key] = ""
                with self.assertRaises(scan.ScanError):
                    scan.approved_run(env)

    def test_fixed_input_and_offline_command(self):
        for index in (0, 1):
            with self.subTest(index=index), patch.object(scan, "capture",
                    return_value=scanner_response(index, index == 0)) as capture:
                result = scan.run_control(Path("/scanner"), Path("/verified-db"), index)
                self.assertEqual(result["status"], "Pass")
                self.assertEqual(result["targetDetected"], index == 0)
                command = capture.call_args.args[0]
                self.assertIn("--offline", command)
                self.assertIn("--no-resolve", command)
                self.assertIn("--no-call-analysis=all", command)
                self.assertIn("/verified-db", command)
                self.assertNotIn(scan.TOKEN_ENV, capture.call_args.kwargs["env"])
                self.assertEqual(len(scan.fixed_inventory(index)["results"][0]["packages"]), 1)
        with self.assertRaises(scan.ScanError):
            scan.fixed_inventory(2)

    def test_negative_control_reappearance_and_positive_missing(self):
        for index in (0, 1):
            with self.subTest(index=index), patch.object(scan, "capture",
                    return_value=scanner_response(index, index == 1)):
                self.assertEqual(scan.run_control(Path("/scanner"), Path("/db"), index)["status"], "Fail")

    def test_unknown_and_duplicate_package_rejected(self):
        raw, err, code, metrics = scanner_response(0, True)
        for attack in ("unexpected", "duplicate"):
            data = json.loads(raw)
            records = data["results"][0]["packages"]
            if attack == "unexpected":
                records[0]["package"]["name"] = "example/unexpected"
            else:
                records.append(records[0])
            with self.subTest(attack=attack), patch.object(scan, "capture",
                    return_value=(json.dumps(data).encode(), err, code, metrics)):
                with self.assertRaises(EvidenceError):
                    scan.run_control(Path("/scanner"), Path("/db"), 0)

    def test_isolation_and_stage_must_pass_before_scanner(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "plan.json").write_text("{}", encoding="utf-8")
            for gate in ("verify_network_isolation", "approved_plan", "verify_staged", "verify_binary"):
                with self.subTest(gate=gate), patch.object(scan, "verify_network_isolation"), \
                        patch.object(scan, "approved_plan"), patch.object(scan, "verify_staged"), \
                        patch.object(scan, "verify_binary"), patch.object(scan, "run_control") as runner:
                    getattr(scan, gate).side_effect = ValueError("Test refusal")
                    with self.assertRaises(ValueError):
                        scan.isolated_controls(Path("/scanner"), root, "456", "net:[123]")
                    runner.assert_not_called()

    def test_changed_stage_discards_result_and_prevents_second_scan(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "plan.json").write_text("{}", encoding="utf-8")
            with patch.object(scan, "verify_network_isolation"), patch.object(scan, "approved_plan"), \
                    patch.object(scan, "verify_binary"), patch.object(scan, "run_control") as runner, \
                    patch.object(scan, "verify_staged", side_effect=[{"stage": 1}, {"stage": 1}, {"stage": 2}]):
                with self.assertRaises(scan.ScanError):
                    scan.isolated_controls(Path("/scanner"), root, "456", "net:[123]")
                runner.assert_called_once()

    def test_child_launch_uses_clean_environment_and_unprivileged_identity(self):
        with patch.object(scan.os, "getuid", return_value=1001), \
                patch.object(scan.os, "getgid", return_value=1001), \
                patch.object(scan.os, "readlink", return_value="net:[123]"), \
                patch.object(scan, "capture", return_value=(b"{}", b"", 0, {})) as capture:
            self.assertEqual(scan.launch_isolated(Path("/scanner"), Path("/private"), "456"), {})
            command = capture.call_args.args[0]
            self.assertIn("--net", command)
            self.assertIn("--reuid=1001", command)
            self.assertIn("--clear-groups", command)
            self.assertIn("--bounding-set=-all", command)
            self.assertIn("--no-new-privs", command)
            self.assertIn("-i", command)
            self.assertEqual(capture.call_args.kwargs["env"], {"PATH": "/usr/bin:/bin"})

    def test_incomplete_child_evidence_rejected(self):
        for result in ({}, {"stage": {}, "networkIsolationVerified": True, "scannerDigestVerified": True,
                            "controls": []}):
            with self.assertRaises(scan.ScanError):
                scan.validate_child(result, {})

    def test_valid_child_evidence_and_tampering(self):
        controls = []
        for index in (0, 1):
            with patch.object(scan, "capture", return_value=scanner_response(index, index == 0)):
                controls.append(scan.run_control(Path("/scanner"), Path("/db"), index))
        result = {"stage": {"stageVerified": True}, "networkIsolationVerified": True,
                  "scannerDigestVerified": True, "controls": controls}
        self.assertEqual(scan.validate_child(result, result["stage"]), controls)
        controls[0]["targetDetected"] = False
        with self.assertRaises(scan.ScanError):
            scan.validate_child(result, result["stage"])


    def test_main_refuses_unapproved_dispatch_before_transfer_or_scanner(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "evidence.json"
            with patch.dict(os.environ, dict(dispatch(), GITHUB_REF="refs/heads/feature",
                                              **{scan.TOKEN_ENV: TOKEN}), clear=True), \
                    patch("sys.argv", ["scan", "/scanner", str(output)]), \
                    patch.object(scan, "public_approved_plan") as resolve, \
                    patch.object(scan, "launch_isolated") as launch:
                self.assertEqual(scan.main(), 1)
                resolve.assert_not_called()
                launch.assert_not_called()
                self.assertNotIn(scan.TOKEN_ENV, os.environ)
            self.assertFalse(json.loads(output.read_text())["scannerExecutionVerified"])

    def test_mock_live_transfer_stage_controls_and_cleanup(self):
        self._mock_live_transfer_stage_controls_and_cleanup(False)

    def test_mock_live_transfer_and_tracked_inventory_pilot(self):
        self._mock_live_transfer_stage_controls_and_cleanup(True)

    def _mock_live_transfer_stage_controls_and_cleanup(self, inventory_pilot):
        # Live-shaped synthetic archive and HTTP responses only. No network, actual scanner or token.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            now = datetime.now(timezone.utc)
            wrapper, plan, manifest = fixture_plan(root, now, list(scan.REQUIRED))
            manifest["kind"] = "live"
            for row in manifest["archives"]:
                row["source"] = BASE + row["ecosystem"] + "/all.zip"
                row["artifactName"] = artifact_name(row["ecosystem"], "live")
            write_fixture_wrapper(wrapper, [("snapshot.json", json.dumps(manifest).encode())])
            plan = plan_with_fixture_wrapper(plan, wrapper)
            selected = (root / "wrapper-Packagist.zip").read_bytes()
            queue = []
            for ref, raw, stream in ((plan["manifestArtifact"], wrapper.read_bytes(), False),
                                     (plan["selectedArchives"][0], selected, True)):
                url = "https://fixturestorage.blob.core.windows.net/manifest.zip?fixture=" + str(ref["artifactId"])
                queue.extend([(False, fixture_http(302, extra=[(b"Location", url.encode())])),
                              (stream, fixture_http(200, raw))])
            def fake_transport(args, **kwargs):
                stream, raw = queue.pop(0)
                if stream:
                    kwargs["stdout_sink"](raw)
                    return b"", b"", 0, {}
                return raw, b"", 0, {}
            private_paths = []
            real_capture = inventory_pilot_module.capture
            def fake_inventory_capture(command, **kwargs):
                if command[0] == "/usr/bin/git":
                    return real_capture(command, **kwargs)
                affected = json.loads(scanner_response(0, True)[0])["results"][0]["packages"]
                fixed = json.loads(scanner_response(1, False)[0])["results"][0]["packages"]
                return json.dumps({"results": [{"packages": affected + fixed}]}).encode(), b"", 1, {
                    "stdoutBytes": 200, "stderrBytes": 0, "elapsedMs": 12}
            def fake_isolated(binary, private, expected_run, **kwargs):
                private_paths.append(private)
                self.assertNotIn(scan.TOKEN_ENV, os.environ)
                with patch.object(scan, "verify_network_isolation"), \
                        patch.object(scan, "capture", side_effect=[scanner_response(0, True),
                                                                  scanner_response(1, False)]), \
                        patch.object(inventory_pilot_module, "capture", side_effect=fake_inventory_capture):
                    return scan.isolated_controls(binary, private, expected_run, "net:[123]", **kwargs)
            output = root / "scan.json"
            env = dict(dispatch(), **{scan.EXPECTED_RUN_ENV: "101", scan.TOKEN_ENV: TOKEN})
            argv = ["scan", "/scanner", str(output)]
            if inventory_pilot:
                env["GITHUB_WORKFLOW_REF"] = scan.REPOSITORY + "/" + scan.INVENTORY_WORKFLOW_PATH + "@refs/heads/main"
                env[scan.INVENTORY_CONFIRM_ENV] = "true"
                argv.append("--inventory-pilot")
            with patch.dict(os.environ, env, clear=True), patch("sys.argv", argv), \
                    patch.object(scan, "public_approved_plan", return_value=plan), patch.object(scan, "verify_binary"), \
                    patch.object(scan, "download_manifest", side_effect=lambda *a, **k:
                                 download_manifest(*a, **k, capture_fn=fake_transport)), \
                    patch.object(scan, "retrieve_selected", side_effect=lambda *a, **k:
                                 retrieve_selected(*a, **k, capture_fn=fake_transport)), \
                    patch.object(scan, "launch_isolated", side_effect=fake_isolated):
                self.assertEqual(scan.main(), 0)
            self.assertFalse(queue)
            self.assertEqual(len(private_paths), 1)
            self.assertFalse(private_paths[0].exists())
            evidence = json.loads(output.read_text())
            self.assertEqual(evidence["status"], "Pass")
            self.assertTrue(evidence["scannerExecutionVerified"])
            self.assertTrue(evidence["networkIsolationVerified"])
            self.assertTrue(evidence["temporaryFilesCleaned"])
            self.assertEqual(evidence["verifiedArtifactPayloadBytes"], plan["plannedArtifactBytes"])
            self.assertNotIn(TOKEN, output.read_text())
            if inventory_pilot:
                self.assertTrue(evidence["inventoryPilotControlsPassed"])
                self.assertEqual(evidence["inventoryPilot"]["coverage"]["eligibleLockedObservations"], 2)
                self.assertIn("Overall dependency assurance", (root / "inventory-summary.md").read_text())
            else:
                self.assertNotIn("inventoryPilot", evidence)
                self.assertFalse((root / "inventory-summary.md").exists())

    def test_exact_approved_metadata_never_searches_or_substitutes(self):
        now = datetime(2026, 12, 18, 12, tzinfo=timezone.utc)
        workflow, runs, artifacts = fixture_metadata(now)
        complete = next(row for row in runs["workflow_runs"] if row["id"] == 101)
        with patch("dependency_osv_metadata.get_metadata",
                   side_effect=[workflow, complete, artifacts[101]]) as get:
            plan = public_approved_plan(["Packagist"], "101", now)
            self.assertEqual(plan["producer"]["runId"], "101")
            self.assertEqual([call.args[0] for call in get.call_args_list],
                             ["/actions/workflows/" + WORKFLOW_FILE, "/actions/runs/101",
                              "/actions/runs/101/artifacts" + ARTIFACT_QUERY])
        for invalid in (dict(complete, id=999), dict(complete, run_attempt=2),
                        dict(complete, workflow_id=123), dict(complete, head_branch="feature"),
                        dict(complete, created_at="2026-11-01T00:00:00+00:00")):
            with self.subTest(invalid=invalid), patch("dependency_osv_metadata.get_metadata",
                    side_effect=[workflow, invalid]) as get, self.assertRaises(PlanError):
                public_approved_plan(["Packagist"], "101", now)
            self.assertEqual(get.call_count, 2)
        with patch("dependency_osv_metadata.get_metadata") as get, self.assertRaises(PlanError):
            public_approved_plan(["Packagist"], "../101", now)
        get.assert_not_called()

    def test_public_metadata_failure_reports_only_safe_status(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch("dependency_osv_metadata.capture", return_value=(b"private body\n403", b"private error", 22, {})) as get:
            with self.assertRaisesRegex(PlanError, r"^Public GitHub metadata request failed \(HTTP 403\)$"):
                get_metadata("/actions/runs/101", Path(directory))
            self.assertEqual(get.call_args.args[0][-1], API + "/actions/runs/101")
            self.assertNotIn("Authorization", repr(get.call_args))
            self.assertNotIn("--location", get.call_args.args[0])
            get.reset_mock()
            with self.assertRaises(PlanError):
                get_metadata("/actions/runs/101?unexpected", Path(directory))
            get.assert_not_called()

    def test_main_reports_metadata_failure_without_transfer_or_scan(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "evidence.json"
            with patch.dict(os.environ, dict(dispatch(), **{scan.TOKEN_ENV: TOKEN}), clear=True), \
                    patch("sys.argv", ["scan", "/scanner", str(output)]), patch.object(scan, "verify_binary"), \
                    patch.object(scan, "public_approved_plan", side_effect=PlanError("Public GitHub metadata request failed (HTTP 403)")), \
                    patch.object(scan, "download_manifest") as download, patch.object(scan, "launch_isolated") as launch:
                self.assertEqual(scan.main(), 1)
                download.assert_not_called()
                launch.assert_not_called()
            evidence = json.loads(output.read_text())
            self.assertTrue(evidence["initialScannerDigestVerified"])
            self.assertEqual(evidence["activeStage"], "approved-producer-metadata")
            self.assertEqual(evidence["reason"], "Public GitHub metadata request failed (HTTP 403)")
            self.assertFalse(evidence["approvedProducerMatched"])
            self.assertFalse(evidence["scannerExecutionVerified"])

    def test_child_diagnostic_only_accepts_enumerated_failure_stage(self):
        payloads = ((b'{"childFailureStage":"initial-isolation"}', "Isolated scanner stopped at initial-isolation"),
                    (b'{"childFailureStage":"private output"}', "Isolated scanner setup or execution unavailable"),
                    (b'{"childFailureStage":"scan-control","extra":"private"}', "Isolated scanner setup or execution unavailable"))
        for payload, message in payloads:
            with patch.object(scan.os, "getuid", return_value=1001), \
                    patch.object(scan.os, "getgid", return_value=1001), \
                    patch.object(scan.os, "readlink", return_value="net:[123]"), \
                    patch.object(scan, "capture", return_value=(payload, b"private stderr", 1, {})):
                with self.assertRaisesRegex(scan.ScanError, "^" + message + "$"):
                    scan.launch_isolated(Path("/scanner"), Path("/private"), "456")

if __name__ == "__main__":
    unittest.main()
