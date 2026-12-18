"""Offline preparation boundary for future synthetic native audit controls.

No scanner execution, external requests, or approval of real project inputs.
Only in-memory, deliberately small synthetic fixtures are supported here.
"""
import json
import re
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import contextmanager
from dependency_packages import parse_json, extract

MAX_FIXTURE_BYTES = 65536
MAX_FIXTURE_PACKAGES = 20
SYNTHETIC_NAMES = {"npm": {"example", "child"}, "composer": {"example/library", "example/child"}}
PIN = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
FILES = {"npm": ("package.json", "package-lock.json"),
         "composer": ("composer.json", "composer.lock")}


def checked_json(raw):
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_FIXTURE_BYTES:
        raise ValueError("Fixture exceeds input budget")
    return parse_json(raw)


def require_names(values, ecosystem):
    if not isinstance(values, dict):
        raise ValueError("Invalid fixture declarations")
    for name, version in values.items():
        if name not in SYNTHETIC_NAMES[ecosystem] or not isinstance(version, str) or not PIN.fullmatch(version):
            raise ValueError("Fixture package or version not allowed")


def prepare(ecosystem, manifest_text, lock_text):
    """Rebuild minimal fixture files from allowlisted fields; do not copy input config."""
    if ecosystem not in FILES:
        raise ValueError("Unsupported fixture ecosystem")
    manifest = checked_json(manifest_text)
    lock = checked_json(lock_text)
    fields = ("dependencies", "devDependencies") if ecosystem == "npm" else ("require", "require-dev")
    if set(manifest) - set(fields):
        raise ValueError("Unsupported manifest fields")
    for values in manifest.values():
        require_names(values, ecosystem)
    if ecosystem == "npm":
        if set(lock) != {"lockfileVersion", "packages"} or type(lock["lockfileVersion"]) is not int or lock["lockfileVersion"] != 3:
            raise ValueError("Unsupported npm fixture lock")
        packages = lock["packages"]
        if not isinstance(packages, dict) or "" not in packages or packages[""] != manifest:
            raise ValueError("Missing or inconsistent root declarations")
        if len(packages) > MAX_FIXTURE_PACKAGES + 1:
            raise ValueError("Fixture package budget exceeded")
        versions = {}
        for location, item in packages.items():
            if location == "":
                continue
            if not isinstance(item, dict) or set(item) - {"version", "dev"} or "version" not in item:
                raise ValueError("Unsupported npm package fields")
            name = location.removeprefix("node_modules/")
            if location != "node_modules/" + name or name not in SYNTHETIC_NAMES[ecosystem]:
                raise ValueError("Unsupported npm fixture location")
            require_names({name: item["version"]}, ecosystem)
            if "dev" in item and type(item["dev"]) is not bool:
                raise ValueError("Invalid development flag")
            versions[name] = item["version"]
    else:
        if set(lock) != {"packages", "packages-dev"}:
            raise ValueError("Unsupported Composer fixture lock")
        versions = {}
        for field in ("packages", "packages-dev"):
            if not isinstance(lock[field], list) or len(lock[field]) > MAX_FIXTURE_PACKAGES:
                raise ValueError("Invalid Composer fixture collection")
            for item in lock[field]:
                if not isinstance(item, dict) or set(item) != {"name", "version"}:
                    raise ValueError("Unsupported Composer package fields")
                name = item["name"]
                if not isinstance(name, str) or name in versions:
                    raise ValueError("Duplicate or invalid Composer package")
                require_names({name: item["version"]}, ecosystem)
                versions[name] = item["version"]
    if len(versions) > MAX_FIXTURE_PACKAGES:
        raise ValueError("Fixture package budget exceeded")
    for field in fields:
        for name, pin in manifest.get(field, {}).items():
            if versions.get(name) != pin:
                raise ValueError("Fixture declaration and lock disagree")
    # Check compatibility with inventory extraction without claiming lock validity.
    for filename, data in zip(FILES[ecosystem], (manifest, lock)):
        _, issues = extract(filename, ecosystem, json.dumps(data))
        if issues:
            raise ValueError("Fixture extraction incomplete")
    return {name: json.dumps(data, sort_keys=True) + "\n"
            for name, data in zip(FILES[ecosystem], (manifest, lock))}


@contextmanager
def staged_fixture(ecosystem, manifest_text, lock_text):
    """Create disposable files only; no command runner or network interface."""
    prepared = prepare(ecosystem, manifest_text, lock_text)
    with TemporaryDirectory(prefix="dependency-audit-fixture-") as temporary:
        root = Path(temporary)
        work = root / "input"
        work.mkdir(mode=0o700)
        for name, text in prepared.items():
            (work / name).write_text(text, encoding="utf-8")
        yield work
