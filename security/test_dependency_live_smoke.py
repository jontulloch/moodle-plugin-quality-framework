"""Offline regression tests for the manually dispatched live Packagist smoke gate."""
import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from dependency_osv_archive import BASE
from dependency_osv_live_smoke import (CONFIRM_ENV, EXPECTED_RUN_ENV, MAX_PAYLOAD, WORKFLOW_PATH, REQUIRED,
                                       SmokeError, approved_run, approved_plan, main)
from dependency_osv_manifest_gate import (fixture_plan, plan_with_fixture_wrapper, write_fixture_wrapper)
from dependency_osv_manifest_transport import TOKEN_ENV, TOKEN_FORMAT, download_manifest, fixture_http
from dependency_osv_metadata import REPOSITORY, REPOSITORY_ID, PlanError
from dependency_osv_selected_archives import retrieve_selected
from dependency_osv_snapshot import artifact_name

TOKEN = "synthetic_only_not_a_real_credential"
# Shape/length only; deliberately invented and never a signed credential.
STATELESS_TOKEN = "ghs_" + "12345_" + "a" * 40 + "." + "b" * 150 + "." + "c" * 330


def context(run="101"):
    return {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": REPOSITORY,
            "GITHUB_REPOSITORY_ID": str(REPOSITORY_ID), "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_WORKFLOW_REF": REPOSITORY + "/" + WORKFLOW_PATH + "@refs/heads/main",
            "GITHUB_SHA": "e" * 40, "GITHUB_RUN_ID": "9999",
            CONFIRM_ENV: "true", EXPECTED_RUN_ENV: run, TOKEN_ENV: TOKEN}


class LiveSmokeTest(unittest.TestCase):
    def test_token_input_safety_accepts_bounded_new_installation_format(self):
        self.assertGreater(len(STATELESS_TOKEN), 512)
        for value in (TOKEN, STATELESS_TOKEN):
            with self.subTest(kind="synthetic credential"):
                self.assertIsNotNone(TOKEN_FORMAT.fullmatch(value))
        for value in (
            "", "not-a-token", "a" * 513, "ghp_" + STATELESS_TOKEN[4:],
            STATELESS_TOKEN + ".", STATELESS_TOKEN.replace(".", "..", 1),
            STATELESS_TOKEN + "a" * 2048, STATELESS_TOKEN + " ",
            STATELESS_TOKEN + "\r\nheader = \"example: value\"",
            STATELESS_TOKEN + '"', STATELESS_TOKEN + "\\",
            STATELESS_TOKEN.replace("a", "/", 1), STATELESS_TOKEN + "é",
        ):
            self.assertIsNone(TOKEN_FORMAT.fullmatch(value))

    def test_approved_dispatch_requires_confirmation_main_repository_workflow_and_first_attempt(self):
        self.assertEqual("101", approved_run(context()))
        invalid = {"GITHUB_ACTIONS": "false", "GITHUB_REPOSITORY": "other/repo",
                   "GITHUB_REPOSITORY_ID": "999", "GITHUB_REF": "refs/heads/feature",
                   "GITHUB_EVENT_NAME": "pull_request", "GITHUB_RUN_ATTEMPT": "2",
                   "GITHUB_WORKFLOW_REF": REPOSITORY + "/.github/workflows/other.yml@refs/heads/main",
                   "GITHUB_SHA": "bad", "GITHUB_RUN_ID": "bad",
                   CONFIRM_ENV: "false", EXPECTED_RUN_ENV: "../101"}
        for field, value in invalid.items():
            env = dict(context(), **{field: value})
            with self.subTest(field=field), self.assertRaises(SmokeError):
                approved_run(env)
        for run in ("", "0", "0101", "-1", "1" * 21):
            with self.assertRaises(SmokeError):
                approved_run(context(run))

    def test_plan_pins_explicit_run_and_only_packagist(self):
        now = datetime(2026, 12, 18, 12, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _, plan, _ = fixture_plan(root, now, list(REQUIRED))
            self.assertEqual(plan, approved_plan(plan, "101", now))
            self.assertLessEqual(plan["plannedArtifactBytes"], MAX_PAYLOAD)
            with self.assertRaisesRegex(SmokeError, "differs from explicitly approved run"):
                approved_plan(plan, "999", now)
        for selected in (["npm"], ["Packagist", "PyPI"]):
            with tempfile.TemporaryDirectory() as tmp:
                _, plan, _ = fixture_plan(Path(tmp), now, selected)
                with self.assertRaisesRegex(SmokeError, "selection or transfer budget"):
                    approved_plan(plan, "101", now)

    def test_main_never_requests_metadata_outside_confirmed_context_or_without_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "smoke.json"
            for env in (dict(context(), GITHUB_REF="refs/heads/feature"),
                        {k: v for k, v in context().items() if k != TOKEN_ENV},
                        dict(context(), **{TOKEN_ENV: STATELESS_TOKEN + "\\n"})):
                with patch.dict(os.environ, env, clear=True), patch("sys.argv", ["smoke", str(output)]), \
                        patch("dependency_osv_live_smoke.public_plan") as resolver, \
                        patch("dependency_osv_live_smoke.download_manifest") as download:
                    self.assertEqual(1, main())
                    resolver.assert_not_called()
                    download.assert_not_called()
                    self.assertNotIn(TOKEN_ENV, os.environ)
                evidence = json.loads(output.read_text())
                self.assertEqual("Review required", evidence["status"])
                self.assertFalse(evidence["manifestTransferAttempted"])
                self.assertFalse(evidence["readyForScanning"])
                self.assertNotIn(TOKEN, output.read_text())

    def test_wrong_producer_metadata_and_fixture_manifest_block_live_transfer(self):
        now = datetime.now(timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wrapper, plan, _ = fixture_plan(root, now, list(REQUIRED))
            output = root / "smoke.json"
            argv = ["smoke", str(output)]
            with patch.dict(os.environ, context("999"), clear=True), patch("sys.argv", argv), \
                    patch("dependency_osv_live_smoke.public_plan", return_value=plan), \
                    patch("dependency_osv_live_smoke.download_manifest") as download:
                self.assertEqual(1, main())
                download.assert_not_called()
            evidence = json.loads(output.read_text())
            self.assertFalse(evidence["approvedProducerMatched"])
            self.assertFalse(evidence["manifestTransferAttempted"])
            with patch.dict(os.environ, context(), clear=True), patch("sys.argv", argv), \
                    patch("dependency_osv_live_smoke.public_plan", side_effect=PlanError("No eligible snapshot")), \
                    patch("dependency_osv_live_smoke.download_manifest") as download:
                self.assertEqual(1, main())
                download.assert_not_called()
            with patch.dict(os.environ, context(), clear=True), patch("sys.argv", argv), \
                    patch("dependency_osv_live_smoke.public_plan", return_value=plan), \
                    patch("dependency_osv_live_smoke.download_manifest", return_value=wrapper), \
                    patch("dependency_osv_live_smoke.retrieve_selected") as archives:
                self.assertEqual(1, main())
                archives.assert_not_called()
            evidence = json.loads(output.read_text())
            self.assertTrue(evidence["manifestTransferAttempted"])
            self.assertFalse(evidence["manifestVerified"])
            self.assertFalse(evidence["advisoryArchiveRetrievalStageStarted"])
            self.assertFalse(evidence["liveDatabaseVerified"])

    def test_mock_live_shaped_manifest_and_archive_exercise_full_transfer_staging_and_cleanup(self):
        self._mock_live_transfer(TOKEN)

    def test_mock_live_transfer_with_new_stateless_token_shape(self):
        self._mock_live_transfer(STATELESS_TOKEN)

    def _mock_live_transfer(self, token):
        # All payloads are tiny, local synthetic fixtures. A live-shaped manifest is
        # constructed only inside this test; no actual token, project record or network.
        now = datetime.now(timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wrapper, plan, manifest = fixture_plan(root, now, list(REQUIRED))
            manifest["kind"] = "live"
            for row in manifest["archives"]:
                row["source"] = BASE + row["ecosystem"] + "/all.zip"
                row["artifactName"] = artifact_name(row["ecosystem"], "live")
            write_fixture_wrapper(wrapper, [("snapshot.json", json.dumps(manifest).encode())])
            plan = plan_with_fixture_wrapper(plan, wrapper)
            selected_raw = (root / "wrapper-Packagist.zip").read_bytes()
            queue = []
            for ref, raw, stream in ((plan["manifestArtifact"], wrapper.read_bytes(), False),
                                     (plan["selectedArchives"][0], selected_raw, True)):
                url = "https://fixturestorage.blob.core.windows.net/manifest.zip?fixture=" + str(ref["artifactId"])
                queue.extend([(ref["downloadUrl"], True, False, fixture_http(302, extra=[(b"Location", url.encode())])),
                              (url, False, stream, fixture_http(200, raw))])
            workdirs = []
            calls = []
            def fake(args, **kwargs):
                url, authenticated, stream, raw = queue.pop(0)
                workdirs.append(kwargs["cwd"])
                calls.append(url)
                self.assertIn(('url = "' + url + '"\n').encode(), kwargs["stdin_bytes"])
                self.assertEqual(authenticated, b"Authorization: Bearer " in kwargs["stdin_bytes"])
                self.assertEqual({"PATH", "HOME"}, set(kwargs["env"]))
                self.assertNotIn(token, repr(args))
                self.assertEqual(authenticated, token.encode() in kwargs["stdin_bytes"])
                self.assertNotIn(url, repr(args))
                if stream:
                    for i in range(0, len(raw), 19):
                        kwargs["stdout_sink"](raw[i:i+19])
                    return b"", b"", 0, {}
                return raw, b"", 0, {}
            output = root / "smoke.json"
            def mock_download(*args, **kw):
                return download_manifest(*args, **kw, capture_fn=fake)
            def mock_retrieve(*args, **kw):
                return retrieve_selected(*args, **kw, capture_fn=fake)
            with patch.dict(os.environ, dict(context(), **{TOKEN_ENV: token}), clear=True), patch("sys.argv", ["smoke", str(output)]), \
                    patch("dependency_osv_live_smoke.public_plan", return_value=plan) as resolver, \
                    patch("dependency_osv_live_smoke.download_manifest", side_effect=mock_download), \
                    patch("dependency_osv_live_smoke.retrieve_selected", side_effect=mock_retrieve):
                self.assertEqual(0, main())
                resolver.assert_called_once()
                self.assertEqual(["Packagist"], resolver.call_args.args[0])
                self.assertNotIn(TOKEN_ENV, os.environ)
            self.assertEqual(4, len(calls))
            self.assertFalse(queue)
            self.assertTrue(all(not p.exists() for p in workdirs))
            evidence = json.loads(output.read_text())
            self.assertEqual("Pass", evidence["status"])
            self.assertTrue(evidence["manifestVerified"])
            self.assertTrue(evidence["selectedArchivesVerified"])
            self.assertTrue(evidence["stageVerified"])
            self.assertTrue(evidence["temporaryFilesCleaned"])
            self.assertTrue(evidence["liveDatabaseVerified"])  # mocked test shape only
            self.assertFalse(evidence["scannerExecuted"])
            self.assertFalse(evidence["readyForScanning"])
            self.assertEqual(plan["plannedArtifactBytes"], evidence["verifiedArtifactPayloadBytes"])
            self.assertEqual(["Packagist"], [r["ecosystem"] for r in evidence["verifiedArchives"]])
            self.assertNotIn(token, output.read_text())
            self.assertNotIn("fixturestorage.blob", output.read_text())


if __name__ == "__main__":
    unittest.main()
