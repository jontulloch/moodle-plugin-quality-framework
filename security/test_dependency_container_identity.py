"""Synthetic OCI identity checks, no live registry requests."""
import hashlib
import json
import unittest
from pathlib import Path
from unittest.mock import patch
import dependency_container_identity as pilot


def payload(obj, media):
    body = json.dumps(dict(obj, mediaType=media, schemaVersion=2)).encode()
    digest = "sha256:" + hashlib.sha256(body).hexdigest()
    return {"content-type": media, "docker-content-digest": digest}, body, digest


def manifest():
    media = "application/vnd.oci.image.manifest.v1+json"
    return payload({"config": {"digest": "sha256:" + "a"*64, "size": 64},
                    "layers": [{"digest": "sha256:" + "b"*64, "size": 100}]}, media)


class ContainerIdentityTest(unittest.TestCase):
    def test_digest_exact_bytes(self):
        headers, body, digest = manifest()
        _, obj = pilot.manifest_from_response(headers, body, digest)
        self.assertEqual(pilot.manifest_evidence(obj)["layerCount"], 1)
        for head, raw in ((headers, body + b" "), (dict(headers, **{"docker-content-digest": "sha256:"+"0"*64}), body)):
            with self.assertRaises(ValueError):
                pilot.manifest_from_response(head, raw, digest)

    def test_platform_only_unique_descriptor(self):
        headers, body, digest = manifest()
        row = {"digest": digest, "size": len(body), "mediaType": headers["content-type"],
               "platform": {"os": "linux", "architecture": "amd64"}}
        self.assertEqual(pilot.amd64_child({"manifests": [row]}), (digest, len(body), headers["content-type"]))
        for rows in ([row, row], [], [dict(row, platform={"os": "linux", "architecture": "arm64"})],
                     [dict(row, digest="https://example.invalid")]):
            with self.assertRaises(ValueError):
                pilot.amd64_child({"manifests": rows})

    def test_token_response_no_ambiguous_or_injection(self):
        headers = {"content-type": "application/json"}
        self.assertEqual(pilot.token_from_response(headers, b'{"token":"abc.def"}'), "abc.def")
        for data in (b'{"token":"bad\\nheader"}', b'{"token":"a","access_token":"b"}',
                     b'{"token":"a","token":"b"}'):
            with self.assertRaises(ValueError):
                pilot.token_from_response(headers, data)

    def test_no_arbitrary_repository_or_digest(self):
        name, _, digest = pilot.IMAGES[0]
        transport = pilot.Transport(Path("/tmp"))
        with patch.object(pilot, "capture") as cap:
            for repo, pin in (("private/example", None), (name, "sha256:"+"a"*64), (name, "latest")):
                with self.assertRaises(ValueError):
                    transport.request(repo, pin, "token" if pin else None)
            cap.assert_not_called()

    def test_token_stdin_and_bounded_capture(self):
        name, _, digest = pilot.IMAGES[0]
        transport = pilot.Transport(Path("/tmp"))
        raw = b"HTTP/2 200\r\ncontent-type: application/json\r\n\r\n{}"
        with patch.object(pilot, "capture", return_value=(raw, b"", 0, {})) as cap:
            transport.request(name, digest, "anonymous.token")
            args = cap.call_args.args[0]
            self.assertNotIn("anonymous.token", repr(args))
            self.assertNotIn("--location", args)
            self.assertEqual(cap.call_args.kwargs["stdin_bytes"], b"Authorization: Bearer anonymous.token\n")
            self.assertEqual(cap.call_args.kwargs["stdout_limit"], pilot.MAX_RESPONSE)
            self.assertNotIn("anonymous.token", repr(transport.transfers))
            with self.assertRaises(ValueError):
                transport.request(name, digest, "anonymous.token")

    def test_full_registry_identity_with_synthetic_index(self):
        h_child, b_child, d_child = manifest()
        h_idx, b_idx, d_idx = payload({"manifests": [{"digest": d_child, "size": len(b_child),
                "mediaType": h_child["content-type"], "platform": {"os": "linux", "architecture": "amd64"}}]},
                "application/vnd.oci.image.index.v1+json")
        row = ("library/example", "1", d_idx)
        fake = type("Fixture", (), {"children": {}, "request": lambda _, name, digest=None, token=None:
                    ({"content-type": "application/json"}, b'{"token":"abc"}') if digest is None else
                    (h_idx, b_idx) if digest == d_idx else (h_child, b_child)})()
        with patch.object(pilot, "IMAGES", (row,)):
            result = pilot.resolve(fake, *row)
            self.assertEqual(result["identityStatus"], "Registry metadata verified")
            self.assertEqual(result["platformManifestDigest"], d_child)
            self.assertEqual(result["vulnerabilityAssessment"], "Not assessed")
            self.assertEqual(result["declaredLayerBytes"], 100)
        # Even valid single-manifest bytes do not establish platform identity.
        single = ("library/example", "1", d_child)
        with patch.object(pilot, "IMAGES", (single,)):
            result = pilot.resolve(fake, *single)
            self.assertEqual(result["identityStatus"], "Not assessed")
            self.assertTrue(result["pullDigestVerified"])

    def test_invalid_http_denied(self):
        for raw in (b"HTTP/2 302\r\nlocation: https://example.invalid\r\n\r\n{}",
                    b"HTTP/2 200\r\ncontent-length: 10\r\n\r\n{}",
                    b"HTTP/2 200\r\nlocation: https://example.invalid\r\n\r\n{}"):
            with self.assertRaises(ValueError):
                pilot.parse_http(raw)

    def test_dispatch_refused_without_explicit_confirmation(self):
        with self.assertRaises(ValueError):
            pilot.approved({})


if __name__ == "__main__":
    unittest.main()
