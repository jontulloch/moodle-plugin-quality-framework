"""Bounded inventory of tracked dependency files, not a vulnerability scan."""
import argparse
import json
import os
import subprocess
from pathlib import Path, PurePosixPath
from dependency_packages import collect_packages
from dependency_references import collect_references
from dependency_classification import classify_observations

MAX_FILES = 1000
MAX_BYTES = 2_000_000
MANIFESTS = {
    "composer.json": ("composer", ("composer.lock",)),
    "package.json": ("npm", ("package-lock.json", "npm-shrinkwrap.json")),
    "requirements.txt": ("python", ()),
    "pyproject.toml": ("python", ("poetry.lock", "uv.lock", "pdm.lock")),
    "Pipfile": ("python", ("Pipfile.lock",)),
}
LOCKS = {lock: ecosystem for ecosystem, locks in MANIFESTS.values() for lock in locks}
OTHER = {"yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb",
         "setup.py", "setup.cfg", "Gemfile", "go.mod", "Cargo.toml"}
VENDOR = {"vendor", "node_modules", "thirdparty", "third-party", "third_party"}


def tracked(root):
    raw = subprocess.check_output(["git", "ls-files", "-z", "--cached"], cwd=root, timeout=30)
    return sorted(set(os.fsdecode(p) for p in raw.split(b"\0") if p))


def classify(root, paths):
    known = set(paths)
    records = []
    for name in sorted(known):
        path = PurePosixPath(name)
        base = path.name
        if base in MANIFESTS:
            ecosystem, locks = MANIFESTS[base]
            companions = [str(path.parent / lock) for lock in locks if str(path.parent / lock) in known]
            kind = "manifest"
            status = "Lock present" if len(companions) == 1 else "Review required"
        elif base in LOCKS:
            ecosystem, kind, companions, status = LOCKS[base], "lock", [], "Discovered"
        elif base in OTHER or (base.startswith("requirements") and base.endswith(".txt")):
            ecosystem, kind, companions, status = "unknown", "unsupported dependency indicator", [], "Review required"
        elif base == "version.php":
            ecosystem, kind, companions, status = "moodle", "version metadata candidate", [], "Review required"
        elif base == "thirdpartylibs.xml" or any(part.lower() in VENDOR for part in path.parts[:-1]):
            ecosystem, kind, companions, status = "unknown", "bundled dependency indicator", [], "Review required"
        elif (path.suffix == ".js" and len(path.parts) >= 3
              and any(path.parts[i:i+2] == ("amd", "src") for i in range(len(path.parts) - 2))):
            ecosystem, kind, companions, status = "moodle", "javascript module candidate", [], "Review required"
        elif len(path.parts) == 3 and path.parts[:2] == (".github", "workflows") and path.suffix in (".yml", ".yaml"):
            ecosystem, kind, companions, status = "ci", "workflow candidate", [], "Review required"
        else:
            continue
        if len(records) >= MAX_FILES:
            raise ValueError("Dependency discovery record limit exceeded")
        # Reject symlinks, including symlinked parent directories, and unsafe paths.
        candidate = root / name
        safe = (not path.is_absolute() and ".." not in path.parts and
                candidate.resolve().is_relative_to(root.resolve()) and
                not any((root / Path(*path.parts[:i])).is_symlink() for i in range(1, len(path.parts) + 1)))
        if not safe or not candidate.is_file():
            status = "Review required"
            note = "Not a safe regular checkout file"
        elif candidate.stat().st_size > MAX_BYTES:
            status = "Review required"
            note = "File exceeds parsing budget"
        else:
            note = "Discovery only; content and dependency versions not yet validated"
        records.append({"path": name, "ecosystem": ecosystem, "kind": kind,
                        "lockCandidates": companions, "status": status, "note": note})
    return records


def discover(root, identity):
    """Shared inventory generation for CI and isolated synthetic checkout tests."""
    result = {"schemaVersion": 4, "scope": "tracked checkout discovery and supported package extraction",
              **identity,
              "status": "Review required", "records": [], "packages": [], "extraction": [], "references": [], "referenceExtraction": [], "classificationSummary": {}}
    try:
        result["records"] = classify(root.resolve(), tracked(root))
        result["status"] = "Discovery complete"
        result["packages"], result["extraction"] = collect_packages(root.resolve(), result["records"], MAX_BYTES)
        result["references"], result["referenceExtraction"] = collect_references(root.resolve(), result["records"], MAX_BYTES)
        result["classificationSummary"] = classify_observations(result["records"], result["packages"], result["extraction"], result["references"])
    except (OSError, ValueError, subprocess.SubprocessError):
        result["status"] = "Review required"
        result["reason"] = "Discovery failed or exceeded limits"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    identity = {"testedRevision": os.getenv("GITHUB_SHA", ""),
                "runId": os.getenv("GITHUB_RUN_ID", ""),
                "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", "")}
    result = discover(args.root, identity)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("Dependency discovery:", result["status"], "-", len(result["records"]), "file indicators")
    print("Package extraction:", len(result["packages"]), "observations;",
          sum(item["status"] == "Review required" for item in result["extraction"]), "sources require review")
    print("Reference extraction:", len(result["references"]), "candidate observations;",
          len(result["referenceExtraction"]), "sources require review")
    print("Classification:", json.dumps(result["classificationSummary"].get("relationshipCounts", {}), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
