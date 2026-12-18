"""Bounded authenticated transport for the selected central manifest only."""
import argparse
import json
import os
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from dependency_control_capture import capture, CaptureLimitError
from dependency_osv_archive import ECOSYSTEMS
from dependency_osv_metadata import API, PlanError, public_plan
from dependency_osv_manifest_gate import (MAX_WRAPPER_BYTES, GateError, ManifestError,
                                          validate_plan, verify_manifest_wrapper, fixture_plan)

TOKEN_ENV = "CENTRAL_OSV_ACTIONS_TOKEN"
MAX_HEADERS = 32_768
MAX_REDIRECT_BODY = 8_192
MAX_SIGNED_URL = 8_192
# The GitHub runner documentation lists Azure Blob Storage for artifact transfers.
# Do not broaden this allowlist without observing and reviewing actual hosted redirects.
STORAGE_HOST = re.compile(r"[a-z0-9]{3,24}\.blob\.core\.windows\.net")
# GitHub completed its stateless installation-token rollout on 2026-10-02.
# Keep the existing opaque-token boundary and accept only the new ghs_-prefixed
# three-segment form, with bounded safe ASCII. GitHub, not this syntax check,
# authenticates the credential; never decode, log or forward it to storage.
TOKEN_FORMAT = re.compile(
    r"(?:[A-Za-z0-9_-]{20,512}|"
    r"(?=ghs_[A-Za-z0-9._-]{36,2044}\Z)"
    r"ghs_[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)"
)


class TransportError(ValueError):
    """Fixed diagnostic; never include tokens, headers, URLs or raw response data."""


def signed_storage_url(value):
    """Accept a single opaque HTTPS storage URL; do not follow arbitrary redirects."""
    if (not isinstance(value, str) or not 0 < len(value) <= MAX_SIGNED_URL
            or not re.fullmatch(r'[\x21-\x7e]+', value)
            or any(c in value for c in ('"', "\\", "#"))):
        raise TransportError("Manifest redirect destination not permitted")
    try:
        parts = urlsplit(value)
    except ValueError:
        raise TransportError("Manifest redirect destination not permitted") from None
    if (parts.scheme != "https" or not STORAGE_HOST.fullmatch(parts.netloc)
            or not parts.path.startswith("/") or parts.path == "/" or not parts.query):
        raise TransportError("Manifest redirect destination not permitted")
    return value


def response(raw, expected_status, max_body):
    """Parse one HTTP/1.1 response; curl has already decoded transfer framing."""
    headers, sep, body = raw.partition(b"\r\n\r\n")
    if not sep or len(headers) > MAX_HEADERS or len(body) > max_body:
        raise TransportError("Manifest HTTP response outside bounds")
    return response_headers(headers, expected_status, len(body)), body


def response_headers(headers, expected_status, body_length):
    """Check header framing before accepting a bounded body of the specified length."""
    if len(headers) > MAX_HEADERS:
        raise TransportError("Manifest HTTP response outside bounds")
    lines = headers.split(b"\r\n")
    match = re.fullmatch(rb"HTTP/1\.[01] ([0-9]{3})(?: [\x20-\x7e]*)?", lines[0])
    if not match or int(match.group(1)) != expected_status:
        raise TransportError("Manifest HTTP response status unexpected")
    fields = {}
    for line in lines[1:]:
        name, colon, value = line.partition(b":")
        if (not colon or not re.fullmatch(rb"[!#$%&'*+\-.^_\x60|~0-9A-Za-z]+", name)
                or not re.fullmatch(rb"[\x09\x20-\x7e]*", value)):
            raise TransportError("Manifest HTTP response headers invalid")
        fields.setdefault(name.decode("ascii").lower(), []).append(value.decode("ascii").strip())
    for name in ("content-length", "content-encoding", "content-range", "location", "transfer-encoding"):
        if len(fields.get(name, [])) > 1:
            raise TransportError("Manifest HTTP response headers ambiguous")
    if "content-range" in fields or fields.get("content-encoding", ["identity"])[0].lower() != "identity":
        raise TransportError("Manifest HTTP response encoding unexpected")
    length = fields.get("content-length", [None])[0]
    if length is not None and (not re.fullmatch(r"[0-9]{1,9}", length) or int(length) != body_length
                               or "transfer-encoding" in fields):
        raise TransportError("Manifest HTTP response length inconsistent")
    if fields.get("transfer-encoding", ["chunked"])[0].lower() != "chunked":
        raise TransportError("Manifest HTTP response encoding unexpected")
    return fields


def curl_args(max_body, seconds):
    """Shared non-redirecting transport flags: disable URL globbing as well."""
    return ["curl", "--disable", "--config", "-", "--silent", "--http1.1", "--globoff",
            "--proto", "=https", "--noproxy", "*", "--connect-timeout", "5",
            "--max-time", str(seconds), "--max-filesize", str(max_body), "--include",
            "--header", "Accept-Encoding: identity",
            "--user-agent", "moodle-plugin-quality-framework-manifest-transport"]


def request(url, root, max_body, expected_status, token=None, *, capture_fn=capture):
    """Two explicit requests, configured via bounded stdin rather than secret argv/env."""
    if (type(max_body) is not int or not 0 < max_body <= MAX_WRAPPER_BYTES
            or expected_status != (302 if token is not None else 200)):
        raise TransportError("Manifest request outside transport policy")
    if token is not None:
        if not isinstance(token, str) or not TOKEN_FORMAT.fullmatch(token):
            raise TransportError("Dedicated Actions read credential missing or invalid")
        if not re.fullmatch(re.escape(API) + r"/actions/artifacts/[1-9][0-9]{0,19}/zip", url):
            raise TransportError("Authenticated manifest endpoint not permitted")
        config = ('url = "' + url + '"\nheader = "Authorization: Bearer ' + token
                  + '"\nheader = "Accept: application/vnd.github+json"\n'
                  + 'header = "X-GitHub-Api-Version: 2026-03-10"\n')
    else:
        config = 'url = "' + signed_storage_url(url) + '"\n'
    # Curl reads restricted config from stdin. No inherited proxy, token, curlrc,
    # redirect-following option or URL/authentication material on its command line.
    args = curl_args(max_body, 12)
    try:
        raw, _, code, _ = capture_fn(args, cwd=root, env={"PATH": os.defpath, "HOME": str(root)},
                                     timeout=15, stdin_bytes=config.encode("ascii"),
                                     stdout_limit=MAX_HEADERS + 4 + max_body)
    except (OSError, subprocess.SubprocessError, CaptureLimitError):
        raise TransportError("Manifest HTTP transfer failed or exceeded bounds") from None
    if code != 0:
        raise TransportError("Manifest HTTP transfer failed or exceeded bounds")
    return response(raw, expected_status, max_body)


def download_manifest(plan, token, root, now, *, capture_fn=capture):
    """Retrieve only the selected manifest; no selected advisory archive is requested."""
    validate_plan(plan, now)
    if not isinstance(token, str) or not TOKEN_FORMAT.fullmatch(token):
        raise TransportError("Dedicated Actions read credential missing or invalid")
    ref = plan["manifestArtifact"]
    headers, _ = request(ref["downloadUrl"], root, MAX_REDIRECT_BODY, 302, token, capture_fn=capture_fn)
    location = headers.get("location", [])
    if len(location) != 1:
        raise TransportError("Manifest redirect missing or ambiguous")
    url = signed_storage_url(location[0])
    # Explicit second request: no token passed, no further redirects accepted.
    headers, raw = request(url, root, ref["sizeBytes"], 200, capture_fn=capture_fn)
    if "location" in headers or len(raw) != ref["sizeBytes"]:
        raise TransportError("Manifest artifact response size or routing inconsistent")
    path = root / "received-manifest.zip"
    with path.open("xb") as handle:
        handle.write(raw)
    return path


def fixture_http(status, body=b"", *, extra=()):
    """Tiny synthetic HTTP response, never a network request."""
    return (b"HTTP/1.1 " + str(status).encode() + b" Fixture\r\nContent-Length: "
            + str(len(body)).encode() + b"\r\n" + b"".join(k + b": " + v + b"\r\n" for k, v in extra)
            + b"\r\n" + body)


def fixture_pilot(now):
    """Exercise the production transport path with in-memory HTTP fixtures."""
    with tempfile.TemporaryDirectory(prefix="osv-manifest-transport-fixture-") as directory:
        root = Path(directory)
        wrapper, plan, _ = fixture_plan(root, now, ["Packagist"])
        raw = wrapper.read_bytes()
        token = "synthetic_only_not_a_real_credential"
        url = b"https://fixturestorage.blob.core.windows.net/artifacts/manifest.zip?fixture=synthetic"
        redirect = fixture_http(302, extra=[(b"Location", url)])
        success = fixture_http(200, raw)
        controls = []

        def run(case, replies, diagnostic=None):
            calls = []
            remaining = list(replies)
            def fake(args, **kwargs):
                if not remaining:
                    raise TransportError("Unexpected synthetic transport request")
                calls.append(kwargs["stdin_bytes"])
                # Verify no secrets in command line or process environment.
                if (token in " ".join(args) or url.decode() in " ".join(args)
                        or set(kwargs["env"]) != {"PATH", "HOME"} or "--location" in args):
                    raise TransportError("Synthetic transport credential boundary failed")
                return remaining.pop(0), b"", 0, {}
            with tempfile.TemporaryDirectory(dir=root) as work:
                try:
                    path = download_manifest(plan, token, Path(work), now, capture_fn=fake)
                    result = verify_manifest_wrapper(path, plan, now, kind="fixture")
                except (TransportError, GateError, ManifestError, PlanError) as error:
                    if diagnostic is None or str(error) != diagnostic:
                        raise TransportError("Synthetic transport unexpected rejection") from None
                    result = None
                if ((diagnostic is not None and result is not None) or remaining or not calls
                        or ("Authorization: Bearer " + token).encode() not in calls[0]
                        or (len(calls) == 2 and (b"Authorization" in calls[1] or token.encode() in calls[1]))):
                    raise TransportError("Synthetic transport control failed")
                if diagnostic is not None:
                    controls.append({"case": case, "status": "Pass", "assessment": "Review required",
                                     "simulatedRequests": len(calls)})
                return result

        result = run("validTwoRequestTransfer", [redirect, success])
        run("unexpectedRedirectHost", [fixture_http(302, extra=[(b"Location", b"https://example.invalid/a?x=1")])],
            "Manifest redirect destination not permitted")
        run("redirectChain", [redirect, redirect], "Manifest HTTP response status unexpected")
        run("shortBody", [redirect, fixture_http(200, raw[:-1])],
            "Manifest artifact response size or routing inconsistent")
        changed = bytes([raw[0] ^ 1]) + raw[1:]
        run("digestMismatch", [redirect, fixture_http(200, changed)], "Manifest artifact digest mismatch")
        return result, controls, len(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--mode", choices=("fixture", "retrieve"), default="fixture")
    parser.add_argument("--ecosystem", action="append", choices=ECOSYSTEMS)
    args = parser.parse_args()
    if args.mode == "retrieve" and not args.ecosystem:
        parser.error("retrieve requires explicit ecosystem selection")
    # Dedicated credential is never inherited by subprocesses or included in evidence.
    token = os.environ.pop(TOKEN_ENV, None) if args.mode == "retrieve" else None
    evidence = {"schemaVersion": 1, "status": "Review required", "syntheticOnly": args.mode == "fixture",
                "scope": "Central manifest transport and verification only; no advisory archive retrieval",
                "manifestTransferAttempted": False, "manifestVerified": False,
                "archiveRetrievalPermitted": False, "advisoryArchiveRetrievalAttempted": False,
                "readyForScanning": False, "testedRevision": os.getenv("GITHUB_SHA", ""),
                "runId": os.getenv("GITHUB_RUN_ID", ""), "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", "")}
    try:
        now = datetime.now(timezone.utc)
        if args.mode == "fixture":
            result, controls, size = fixture_pilot(now)
            evidence["negativeControls"] = controls
            evidence["simulatedManifestBytes"] = size
        else:
            if not isinstance(token, str) or not TOKEN_FORMAT.fullmatch(token):
                raise TransportError("Dedicated Actions read credential missing or invalid")
            plan = public_plan(args.ecosystem, now)
            with tempfile.TemporaryDirectory(prefix="osv-manifest-transport-") as directory:
                evidence["manifestTransferAttempted"] = True
                path = download_manifest(plan, token, Path(directory), datetime.now(timezone.utc))
                result = verify_manifest_wrapper(path, plan, datetime.now(timezone.utc))
                evidence["verifiedManifestWrapperBytes"] = path.stat().st_size
        evidence.update(result)
        evidence["status"] = "Pass"
    except (TransportError, GateError, ManifestError, PlanError) as error:
        evidence["reason"] = str(error)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, RecursionError, subprocess.SubprocessError):
        evidence["reason"] = "Central manifest transport unavailable or inconsistent"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print("Central OSV manifest transport:", evidence["status"])
    if "reason" in evidence:
        print("Manifest transport diagnostic:", evidence["reason"])
    return 0 if evidence["status"] == "Pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
