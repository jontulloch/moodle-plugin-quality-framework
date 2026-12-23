"""Read-only runner candidate inventory. Never imports or runs verifier packages."""
import argparse
import importlib.metadata
import json
import os
import re
import shutil
import sys
from pathlib import Path

REPO = "jontulloch/moodle-plugin-quality-framework"
WORKFLOW = ".github/workflows/container-verifier-inventory.yml"
PY_NAMES = ("sigstore", "cryptography", "id", "pydantic", "pydantic-core", "pyjwt", "rich",
            "rfc8785", "rfc3161-client", "sigstore-models", "sigstore-rekor-types",
            "tuf", "urllib3", "securesystemslib", "platformdirs", "cffi")
JS_NAMES = ("sigstore", "@sigstore/verify", "@sigstore/bundle", "@sigstore/core",
            "@sigstore/tuf", "@sigstore/protobuf-specs")
MAX_MANIFEST = 65536


def clean_version(value):
    if isinstance(value, str) and re.fullmatch(r"[0-9][0-9A-Za-z.+-]{0,63}", value):
        return value
    return None


def approved(env):
    expected = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": REPO,
                "GITHUB_REPOSITORY_ID": "1483418602", "GITHUB_REF": "refs/heads/main",
                "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_WORKFLOW_REF": REPO + "/" + WORKFLOW + "@refs/heads/main",
                "VERIFIER_INVENTORY_CONFIRMED": "true"}
    if any(env.get(k) != v for k, v in expected.items()):
        raise ValueError("Unapproved inventory dispatch")


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate metadata key")
        result[key] = value
    return result


def read_version(root, relative, expected_name):
    """Read only fixed JSON manifest paths, never JS entry points."""
    try:
        path = (root / relative).resolve(strict=True)
        if not path.is_relative_to(root) or not path.is_file():
            return None
        with path.open("rb") as stream:
            data = stream.read(MAX_MANIFEST + 1)
        if len(data) > MAX_MANIFEST:
            return None
        obj = json.loads(data, object_pairs_hook=unique)
        if isinstance(obj, dict) and obj.get("name") == expected_name:
            return clean_version(obj.get("version"))
    except (OSError, ValueError, RecursionError, RuntimeError):
        pass
    return None


def npm_inventory(executable):
    result = {"npm": None, "bundled": dict.fromkeys(JS_NAMES)}
    if not executable:
        return result
    try:
        cli = Path(executable).resolve(strict=True)
        if cli.name != "npm-cli.js" or cli.parent.name != "bin" or not cli.is_file():
            return result
        root = cli.parent.parent
        result["npm"] = read_version(root, "package.json", "npm")
        if result["npm"] is not None:
            for name in JS_NAMES:
                result["bundled"][name] = read_version(root, "node_modules/" + name + "/package.json", name)
    except (OSError, RuntimeError):
        pass
    return result


def python_inventory():
    result = {}
    for name in PY_NAMES:
        try:
            result[name] = clean_version(importlib.metadata.version(name))
        except (importlib.metadata.PackageNotFoundError, OSError, ValueError, RecursionError):
            result[name] = None
    return result


def collect():
    return {"python": ".".join(map(str, sys.version_info[:3])),
            "pythonPackages": python_inventory(), "npm": npm_inventory(shutil.which("npm")),
            "nodeOnPath": shutil.which("node") is not None,
            "cosignOnPath": shutil.which("cosign") is not None,
            "status": "Review required", "verifierTrusted": False,
            "publisherSignatureVerified": False, "downloadAuthorized": False,
            "scannerExecuted": False, "vulnerabilityAssessment": "Not assessed"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    approved(os.environ)
    report = collect()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
