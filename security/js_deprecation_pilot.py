"""Advisory JavaScript compatibility inventory; never execute the subject code."""
import hashlib
import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path
from pilot_shared import ROOT

RULES = ROOT / "security/js_deprecation_rules.json"
REVISION = "7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a"
VERSION = "1.188.0"
SCOPE = "fixtures/local_qualitytest"
CONTROL = "security/fixtures/js-deprecation"
EXPECTED = Counter({
    ("moodle-js-removed-modal-registry", 1): 1,
    ("moodle-js-removed-modal-factory", 2): 1,
    ("moodle-js-removed-modal-registry", 3): 1,
    ("moodle-js-removed-modal-factory", 4): 1,
    ("moodle-js-removed-modal-registry", 5): 1,
    ("moodle-js-removed-modal-factory", 6): 1,
    ("moodle-js-deprecated-checkbox-method", 7): 1,
})

def inventory(scope):
    base = ROOT / scope
    if not base.is_dir() or base.is_symlink():
        raise ValueError("Invalid scope")
    paths = []
    for p in base.rglob("*"):
        if p.is_symlink():
            raise ValueError("Symlink in scope")
        if p.is_file() and p.suffix == ".js":
            parts = p.relative_to(base).parts
            if any(x in ("build", "vendor", "node_modules", "thirdparty") for x in parts) or p.name.endswith(".min.js"):
                continue
            paths.append(p)
    if len(paths) > 100 or sum(p.stat().st_size for p in paths) > 5000000:
        raise ValueError("Scope exceeds budget")
    return sorted(p.relative_to(ROOT).as_posix() for p in paths)

def validate(data, paths, rules):
    if data.get("errors") != [] or not isinstance(data.get("results"), list):
        raise ValueError("Invalid scanner result")
    scanned = data.get("paths", {}).get("scanned")
    if not isinstance(scanned, list) or sorted(scanned) != sorted(paths):
        raise ValueError("Invalid scanner coverage")
    findings = []
    for item in data["results"]:
        rule, path, line = item["check_id"], item["path"], item["start"]["line"]
        if rule not in rules or path not in paths or type(line) is not int or line < 1:
            raise ValueError("Invalid finding")
        findings.append({"rule": rule, "path": path, "line": line, **rules[rule]})
    return sorted(findings, key=lambda f: (f["path"], f["line"], f["rule"]))

def scan(paths, rules):
    if not paths:
        return []
    proc = subprocess.run(["semgrep", "scan", "--config", str(RULES), "--json", "--strict",
        "--metrics=off", "--disable-version-check", "--no-git-ignore", "--no-rewrite-rule-ids",
        "--disable-nosem", *paths], cwd=ROOT, capture_output=True, text=True, timeout=120)
    if proc.returncode:
        raise ValueError("Scanner execution failed")
    return validate(json.loads(proc.stdout), paths, rules)

def controls_ok(findings):
    return (all(f["path"] == CONTROL + "/positive.js" for f in findings)
            and Counter((f["rule"], f["line"]) for f in findings) == EXPECTED)

def main():
    out = Path(sys.argv[1])
    out.parent.mkdir(parents=True, exist_ok=True)
    result = {"schemaVersion": 1, "status": "Fail", "scope": SCOPE,
        "testedRevision": os.getenv("GITHUB_SHA", ""),
        "runId": os.getenv("GITHUB_RUN_ID", ""), "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT", ""),
        "sourceRevision": REVISION, "tool": "Semgrep CE", "toolVersion": VERSION,
        "limitation": "Selected syntactic references only; no receiver resolution, runtime compatibility, dynamic references, inline scripts, or generated code assessment."}
    stage = "rules"
    try:
        raw = RULES.read_bytes()
        rows = json.loads(raw)["rules"]
        rules = {r["id"]: r["metadata"] for r in rows}
        if len(rows) != len(rules) or set(rules) != {rule for rule, line in EXPECTED}:
            raise ValueError("Invalid rule inventory")
        result.update(ruleDigest=hashlib.sha256(raw).hexdigest(), ruleCount=len(rules))
        stage = "version"
        if subprocess.check_output(["semgrep", "--version"], text=True, timeout=60).strip() != VERSION:
            raise ValueError("Unexpected scanner version")
        stage = "controls"
        paths = inventory(CONTROL)
        if paths != [CONTROL + "/negative.js", CONTROL + "/positive.js"]:
            raise ValueError("Invalid control inventory")
        controls = scan(paths, rules)
        result["controlFindings"] = controls
        if not controls_ok(controls):
            raise ValueError("Control mismatch")
        result["controlsPassed"] = True
        stage = "normal"
        paths = inventory(SCOPE)
        result["scannedJs"] = paths
        result["findings"] = scan(paths, rules)
        result["status"] = "Pass" if paths else "Untested"
    except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.SubprocessError) as exc:
        result.update(error=type(exc).__name__, stage=stage)
    out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": result["status"], "controlsPassed": result.get("controlsPassed", False),
                      "controlFindings": len(result.get("controlFindings", [])),
                      "scannedJs": len(result.get("scannedJs", [])),
                      "candidates": len(result.get("findings", [])), "stage": result.get("stage")}))
    return int(result["status"] == "Fail")

if __name__ == "__main__":
    sys.exit(main())
