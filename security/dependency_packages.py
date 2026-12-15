"""Read supported dependency declarations and lock records without execution."""
import json
import re
from pathlib import PurePosixPath

MAX_PACKAGES = 10000
NAME = re.compile(r"@?[A-Za-z0-9][A-Za-z0-9_.-]*(?:/[A-Za-z0-9][A-Za-z0-9_.-]*)?")
VERSION = re.compile(r"[A-Za-z0-9*^~<>=!.,|+_ -]{1,160}")
EXACT = re.compile(r"v?\d[A-Za-z0-9.+_-]{0,159}")


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def parse_json(text):
    result = json.loads(text, object_pairs_hook=unique)
    if not isinstance(result, dict):
        raise ValueError("Expected JSON object")
    return result


def extract(source, ecosystem, text):
    """Return separate declaration/lock observations; never infer installation."""
    rows = []
    issues = set()
    base = PurePosixPath(source).name

    def add(name, version, purpose, evidence, location=None):
        if (not isinstance(name, str) or len(name) > 200 or not NAME.fullmatch(name)
                or not isinstance(version, str) or not VERSION.fullmatch(version)
                or (evidence == "locked" and not EXACT.fullmatch(version))):
            issues.add("Unsupported package name or version expression")
            return
        if len(rows) >= MAX_PACKAGES:
            raise ValueError("Package record limit exceeded")
        rows.append({"ecosystem": ecosystem, "name": name, "source": source,
                     "purpose": purpose, "evidence": evidence,
                     "declaredVersion": version if evidence == "declared" else None,
                     "resolvedVersion": version if evidence == "locked" else None,
                     "location": location})

    if base in ("package.json", "composer.json"):
        data = parse_json(text)
        fields = (("dependencies", "runtime"), ("devDependencies", "development"),
                  ("optionalDependencies", "optional"), ("peerDependencies", "peer")) if ecosystem == "npm" else (
                  ("require", "runtime"), ("require-dev", "development"), ("suggest", "optional"))
        for field, purpose in fields:
            values = data.get(field, {})
            if not isinstance(values, dict):
                issues.add("Invalid declaration collection")
                continue
            for name, version in values.items():
                actual_purpose = purpose
                if ecosystem == "composer" and "/" not in name:
                    actual_purpose = "platform or virtual"
                add(name, version, actual_purpose, "declared")
        if ecosystem == "npm" and data.get("workspaces"):
            issues.add("Workspace relationships not yet resolved")
    elif base == "composer.lock":
        data = parse_json(text)
        for field, purpose in (("packages", "runtime"), ("packages-dev", "development")):
            values = data.get(field)
            if not isinstance(values, list):
                issues.add("Missing or invalid Composer lock collection")
                continue
            for item in values:
                if not isinstance(item, dict):
                    issues.add("Invalid lock entry")
                    continue
                add(item.get("name"), item.get("version"), purpose, "locked")
    elif base in ("package-lock.json", "npm-shrinkwrap.json"):
        data = parse_json(text)
        if data.get("lockfileVersion") not in (2, 3) or not isinstance(data.get("packages"), dict):
            return [], ["Unsupported npm lock format"]
        for location, item in data["packages"].items():
            if location == "":
                continue
            parts = PurePosixPath(location).parts
            if (not isinstance(item, dict) or item.get("link") or not parts
                    or location.startswith("/") or ".." in parts or "node_modules" not in parts):
                issues.add("Unsupported workspace, link or lock entry")
                continue
            name = item.get("name", location.rsplit("node_modules/", 1)[-1])
            if len(location) > 500 or not re.fullmatch(r"[A-Za-z0-9@_./-]+", location):
                issues.add("Unsupported package location")
                continue
            purpose = "development" if item.get("dev") is True else "optional" if item.get("optional") is True else "runtime or shared"
            add(name, item.get("version"), purpose, "locked", location)
    elif base == "requirements.txt":
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            match = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9_.-]*)\s*((?:===|==|~=|!=|>=|<=|>|<)[A-Za-z0-9.*+_,<>=!~ -]+)", line)
            if not match:
                issues.add("Unsupported Python requirement syntax")
                continue
            add(match[1], match[2].strip(), "unspecified", "declared")
    else:
        issues.add("Package extraction not supported for this format")
    return rows, sorted(issues)


def collect_packages(root, records, max_bytes):
    packages = []
    coverage = []
    for record in records:
        if record["kind"] not in ("manifest", "lock"):
            continue
        source = record["path"]
        issues = []
        rows = []
        if record["note"] != "Discovery only; content and dependency versions not yet validated":
            issues = ["Unsafe or oversized source"]
        else:
            try:
                with (root / source).open("rb") as handle:
                    raw = handle.read(max_bytes + 1)
                if len(raw) > max_bytes:
                    raise ValueError("File exceeds limit")
                rows, issues = extract(source, record["ecosystem"], raw.decode("utf-8"))
            except (OSError, ValueError, TypeError, RecursionError):
                issues = ["Unreadable, malformed or oversized dependency file"]
        if len(packages) + len(rows) > MAX_PACKAGES:
            raise ValueError("Total package record limit exceeded")
        packages.extend(rows)
        coverage.append({"source": source, "status": "Review required" if issues else "Extracted",
                         "records": len(rows), "issues": issues})
    return packages, coverage
