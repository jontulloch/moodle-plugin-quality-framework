import json
import unittest
from unittest.mock import patch

from forward_watch import MAX_BYTES, REFS, ROOT, NoRedirect, fetch, monitor
from forward_smoke import TARGETS


class ForwardWatchTests(unittest.TestCase):
    def setUp(self):
        self.pins = {503: "a" * 40, 600: "b" * 40}
        self.registry = {"schemaVersion": 1, "targets": [
            {"branch": k, "revision": v} for k, v in self.pins.items()]}

    def test_unchanged_fixed_refs(self):
        calls = []

        def fake(ref):
            calls.append(ref)
            branch = next(k for k, v in REFS.items() if v == ref)
            return {"name": ref, "commit": {"sha": self.pins[branch]}}

        result = monitor(self.registry, fake)
        self.assertEqual(calls, list(REFS.values()))
        self.assertEqual([r["status"] for r in result["targets"]], ["No change detected"] * 2)
        self.assertFalse(result["automaticAdoption"])

    def test_changed_revision_requires_review(self):
        result = monitor(self.registry, lambda ref: {"name": ref, "commit": {"sha": "c" * 40}})
        self.assertEqual([r["status"] for r in result["targets"]], ["Review required"] * 2)
        self.assertEqual(result["targets"][0]["reviewedRevision"], self.pins[503])

    def test_invalid_or_unavailable_metadata(self):
        def fake(ref):
            if ref == "main":
                raise OSError("do not retain arbitrary error")
            return {"name": ref, "commit": {"sha": "untrusted string"}}

        result = monitor(self.registry, fake)
        self.assertEqual([r["status"] for r in result["targets"]], ["Check failed"] * 2)
        self.assertTrue(all(r["observedRevision"] is None for r in result["targets"]))
        self.assertNotIn("untrusted", str(result))
        self.assertNotIn("arbitrary error", str(result))

    def test_wrong_ref_fails(self):
        result = monitor(self.registry, lambda ref: {"name": "other", "commit": {"sha": "c" * 40}})
        self.assertTrue(all(r["status"] == "Check failed" for r in result["targets"]))

    def test_unknown_or_duplicate_registry_rejected_before_fetch(self):
        with patch("forward_watch.urllib.request.build_opener") as opener:
            for targets in ([{"branch": 999, "revision": "a" * 40}],
                            [self.registry["targets"][0]] * 2,
                            [{"branch": 503, "revision": "invalid"}, self.registry["targets"][1]]):
                with self.assertRaises(ValueError):
                    monitor({"schemaVersion": 1, "targets": targets})
            with self.assertRaises(ValueError):
                fetch("unapproved")
            opener.assert_not_called()

    def test_registry_matches_smoke_pins(self):
        registry = json.loads((ROOT / "security/forward_compatibility_targets.json").read_text())
        observed = {r["branch"]: r["revision"] for r in registry["targets"]}
        expected = {r["branch"]: r["revision"] for r in TARGETS.values()}
        self.assertEqual(observed, expected)

    def test_request_is_fixed_bounded_and_credential_free(self):
        with patch("forward_watch.urllib.request.build_opener") as build:
            response = build.return_value.open.return_value.__enter__.return_value
            response.read.return_value = b'{"name":"main"}'
            self.assertEqual(fetch("main"), {"name": "main"})
            request = build.return_value.open.call_args.args[0]
            self.assertEqual(request.full_url, "https://api.github.com/repos/moodle/moodle/branches/main")
            self.assertIsNone(request.get_header("Authorization"))
            self.assertEqual(build.return_value.open.call_args.kwargs["timeout"], 15)
            response.read.assert_called_once_with(MAX_BYTES + 1)
            self.assertIsInstance(build.call_args.args[0], NoRedirect)
            response.read.return_value = b"x" * (MAX_BYTES + 1)
            with self.assertRaises(ValueError):
                fetch("main")
        with self.assertRaises(ValueError):
            NoRedirect().redirect_request(None, None, None, None, None, None)
