"""Offline regression tests for the fixed public Actions metadata refresh."""
import copy
import json
import unittest
from pathlib import Path
from unittest.mock import patch
import dependency_actions_refresh as refresh


def response(value, extra=b""):
    body = json.dumps(value).encode()
    return b"HTTP/2 200\r\ncontent-type: application/json; charset=utf-8\r\n" + extra + b"\r\n" + body


def advisory(package="actions/download-artifact", expression=">= 4.0.0, < 4.1.3"):
    return {"ghsa_id": refresh.CONTROL_ID, "type": "reviewed", "withdrawn_at": None,
            "severity": "high", "html_url": "https://github.com/advisories/" + refresh.CONTROL_ID,
            "vulnerabilities": [{"package": {"ecosystem": "actions", "name": package},
                                  "vulnerable_version_range": expression}]}


def responses():
    data = {refresh.query_url(*refresh.CONTROL): [advisory()]}
    for (name, pin), release in refresh.RELEASES.items():
        api = refresh.API + "/repos/" + name + "/git/"
        direct = {"type": "commit", "sha": pin, "url": api + "commits/" + pin}
        obj = direct
        if "tagObjectSource" in release:
            obj = {"type": "tag", "sha": refresh.TAG_OBJECT, "url": release["tagObjectSource"]}
            data[release["tagObjectSource"]] = {"tag": release["tag"], "sha": refresh.TAG_OBJECT,
                                               "url": release["tagObjectSource"], "object": direct}
        data[release["identitySource"]] = {"ref": "refs/tags/" + release["tag"],
                                            "url": api + "refs/tags/" + release["tag"], "object": obj}
        data[refresh.query_url(name, release["version"])] = []
    return data


class ActionsRefreshTest(unittest.TestCase):
    def test_only_eight_fixed_queries(self):
        self.assertEqual(len(refresh.allowed_urls()), 8)
        with self.assertRaises(ValueError):
            refresh.query_url("example/private", "1.0.0")
        with patch.object(refresh, "capture", return_value=(response([]), b"", 0, {})) as cap:
            refresh.get(refresh.query_url(*refresh.CONTROL), Path("/tmp"))
            args = cap.call_args.args[0]
            self.assertNotIn("--location", args)
            self.assertNotIn("Authorization", repr(args))
            self.assertEqual(set(cap.call_args.kwargs["env"]), {"PATH", "HOME"})
            self.assertEqual(cap.call_args.kwargs["stdout_limit"], refresh.MAX_BODY)
            with self.assertRaises(ValueError):
                refresh.get("https://example.invalid", Path("/tmp"))
            self.assertEqual(cap.call_count, 1)

    def test_response_fail_closed(self):
        self.assertEqual(refresh.decode_response(response([])), [])
        for raw in (response([], b"link: <https://example.invalid>; rel=next\r\n"),
                    response([], b"content-length: 100\r\n"),
                    response([], b"location: https://example.invalid\r\n"),
                    response([]).replace(b"200", b"302", 1), b"{}",
                    response([]) + b"!", b"x" * (refresh.MAX_BODY+1)):
            with self.assertRaises(ValueError):
                refresh.decode_response(raw)

    def test_ranges_and_control(self):
        self.assertTrue(refresh.range_match("4.1.2", ">= 4.0.0, < 4.1.3"))
        self.assertFalse(refresh.range_match("4.1.3", ">= 4.0.0, < 4.1.3"))
        self.assertTrue(refresh.range_match("1.2.3", "= v1.2.3"))
        for expr in ("*", ">= 4", "4.1.2 || 4.1.3", "4.1.2-beta"):
            with self.assertRaises(ValueError):
                refresh.range_match("4.1.2", expr)
        self.assertEqual(refresh.matching_advisories([advisory()], *refresh.CONTROL)[0]["id"],
                         refresh.CONTROL_ID)

    def test_unrelated_or_inconsistent_results_not_accepted(self):
        for rows in ([advisory("different/action")], [advisory(expression=">= 5.0.0")],
                     [dict(advisory(), withdrawn_at="date")],
                     [dict(advisory(), type="unreviewed")], [advisory(), advisory()],
                     [advisory()] * 100):
            with self.assertRaises(ValueError):
                refresh.matching_advisories(rows, *refresh.CONTROL)

    def test_normal_and_partial_collection(self):
        data = responses()
        result = refresh.collect(data.__getitem__)
        self.assertEqual(len(result), 3)
        self.assertTrue(all(r["identityVerified"] and r["assessment"] == "No match in reviewed query" for r in result))
        mutated = copy.deepcopy(data)
        tag_url = next(r["identitySource"] for r in refresh.RELEASES.values() if "tagObjectSource" in r)
        mutated[tag_url]["object"]["sha"] = "a"*40
        result = refresh.collect(mutated.__getitem__)
        self.assertEqual(sum(r["assessment"] == "Not assessed" for r in result), 1)
        self.assertFalse(next(r for r in result if r["package"] == "shivammathur/setup-php")["identityVerified"])

    def test_positive_control_required_before_other_queries(self):
        with patch.object(refresh, "matching_advisories", return_value=[]):
            with self.assertRaises(ValueError):
                refresh.collect(lambda _: [])
        data = responses()
        data[refresh.query_url(*refresh.CONTROL)] = []
        with self.assertRaises(ValueError):
            refresh.collect(data.__getitem__)

    def test_dispatch_requires_confirmation(self):
        env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": refresh.REPO,
               "GITHUB_REPOSITORY_ID": "1483418602", "GITHUB_REF": "refs/heads/main",
               "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
               "GITHUB_WORKFLOW_REF": refresh.REPO + "/" + refresh.WORKFLOW + "@refs/heads/main",
               "ACTIONS_REFRESH_CONFIRMED": "true", "GITHUB_SHA": "a"*40, "GITHUB_RUN_ID": "123"}
        refresh.approved(env)
        for field in env:
            with self.assertRaises(ValueError):
                refresh.approved(dict(env, **{field: ""}))
        with self.assertRaises(ValueError):
            refresh.approved(dict(env, ACTIONS_REFRESH_SCHEDULE=refresh.SCHEDULE))
        scheduled = dict(env, GITHUB_EVENT_NAME="schedule", ACTIONS_REFRESH_CONFIRMED="false",
                         ACTIONS_REFRESH_SCHEDULE=refresh.SCHEDULE)
        refresh.approved(scheduled)
        for field in scheduled:
            with self.assertRaises(ValueError):
                refresh.approved(dict(scheduled, **{field: ""}))
        for overrides in ({"ACTIONS_REFRESH_SCHEDULE": "0 0 * * *"},
                          {"ACTIONS_REFRESH_CONFIRMED": "true"}, {"GITHUB_EVENT_NAME": "push"},
                          {"GITHUB_RUN_ATTEMPT": "2"}, {"GITHUB_REF": "refs/heads/test"}):
            with self.assertRaises(ValueError):
                refresh.approved(dict(scheduled, **overrides))


if __name__ == "__main__":
    unittest.main()
