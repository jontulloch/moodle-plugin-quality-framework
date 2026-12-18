"""Conservative reference inventory: metadata candidates, never executed."""
import re
import xml.etree.ElementTree as ET
from pathlib import PurePosixPath
from dependency_reference_candidates import (PACKAGE_NPM, PACKAGE_COMPOSER, MOODLE_MODULE, OTHER_MODULE,
                                             version_candidate, conditional_image, workflow_commands,
                                             command_reference, javascript_references)

MAX_REFERENCES = 10000
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_. /@-]{0,199}")
LOCAL_WORKFLOW = re.compile(r"\.github/workflows/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,170}\.ya?ml")
SAFE_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,159}")
ACTION = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@([A-Za-z0-9_./-]+)")
IMAGE = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*(?::[A-Za-z0-9_.-]+|@sha256:[a-f0-9]{64})?")


def extract_references(source, text):
    rows = []
    issues = set()
    base = PurePosixPath(source).name

    def add(kind, name, version, purpose, pin="not verified"):
        name_pattern = {"local-workflow": LOCAL_WORKFLOW, "ci-npm-package": PACKAGE_NPM,
                        "ci-composer-package": PACKAGE_COMPOSER, "moodle-js-module": MOODLE_MODULE,
                        "javascript-module": OTHER_MODULE}.get(kind, SAFE_NAME)
        valid_version = (version is None or (version_candidate(version) if kind in
                         ("ci-npm-package", "ci-composer-package") else SAFE_VERSION.fullmatch(version)))
        if len(name) > 200 or not name_pattern.fullmatch(name) or not valid_version:
            issues.add("Unsupported reference name or version")
            return
        if len(rows) >= MAX_REFERENCES:
            raise ValueError("Reference record limit exceeded")
        rows.append({"source": source, "kind": kind, "name": name,
                     "declaredVersion": version, "resolvedVersion": None,
                     "purpose": purpose, "pin": pin})

    if base == "version.php":
        # These are literal line-oriented candidates, not a PHP parser.
        issues.add("Moodle metadata requires semantic review")
        requires = re.findall(r"(?m)^\s*\$plugin->requires\s*=\s*(\d{10}(?:\.\d+)?)\s*;", text)
        if len(requires) == 1:
            add("moodle-core", "moodle", requires[0], "minimum core build")
        else:
            issues.add("Missing or ambiguous minimum Moodle build")
        supported = re.findall(r"(?m)^\s*\$plugin->supported\s*=\s*(?:\[\s*(\d{3,4})\s*,\s*(\d{3,4})\s*\]|array\s*\(\s*(\d{3,4})\s*,\s*(\d{3,4})\s*\))\s*;", text)
        supported_assignments = re.findall(r"(?m)^\s*\$plugin->supported\b", text)
        if len(supported) == len(supported_assignments) == 1:
            low, high = supported[0][:2] if supported[0][0] else supported[0][2:]
            if int(low) <= int(high):
                add("moodle-compatibility", "moodle", low + "-" + high, "declared supported release range")
            else:
                issues.add("Invalid supported Moodle release range")
        elif supported_assignments:
            issues.add("Unsupported or ambiguous Moodle compatibility declaration")
        blocks = re.findall(r"(?ms)^\s*\$plugin->dependencies\s*=\s*(?:array\s*\((.*?)\)|\[(.*?)\])\s*;", text)
        assignments = re.findall(r"(?m)^\s*\$plugin->dependencies\b", text)
        if len(blocks) == 1 and len(assignments) == 1:
            body = blocks[0][0] or blocks[0][1]
            for entry in body.split(","):
                if not entry.strip():
                    continue
                match = re.fullmatch(r"""\s*(['"])([a-z][a-z0-9]*_[a-z][a-z0-9_]*)\1\s*=>\s*(\d{10}(?:\.\d+)?|ANY_VERSION)\s*""", entry)
                if match:
                    add("moodle-plugin", match[2], None if match[3] == "ANY_VERSION" else match[3],
                        "minimum plugin build")
                else:
                    issues.add("Unsupported Moodle dependency expression")
        elif assignments or "$plugin->dependencies" in text:
            issues.add("Unsupported or ambiguous Moodle dependency declaration")
    elif base == "thirdpartylibs.xml":
        if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", text, re.I):
            return [], ["DTD or entity declaration not supported"]
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            return [], ["Malformed bundled library metadata"]
        if root.tag != "libraries":
            return [], ["Unsupported bundled library metadata root"]
        issues.add("Bundled library metadata not independently verified")
        for library in root:
            if library.tag != "library":
                issues.add("Unsupported bundled library element")
                continue
            names, versions = library.findall("name"), library.findall("version")
            if len(names) != 1 or len(versions) > 1:
                issues.add("Missing or ambiguous bundled library metadata")
                continue
            name = (names[0].text or "").strip()
            version = (versions[0].text or "").strip() if versions else ""
            if not version:
                issues.add("Bundled library version unknown")
            add("bundled-library", name, version or None, "bundled metadata")
    elif base.endswith(".js"):
        candidates, js_issues = javascript_references(text)
        for candidate in candidates:
            add(*candidate)
        issues.update(js_issues)
    elif base.endswith((".yaml", ".yml")):
        issues.add("Workflow candidates only; YAML structure and shell commands not fully assessed")
        for command in workflow_commands(text):
            candidates, review = command_reference(command)
            for candidate in candidates:
                add(*candidate)
            if review:
                issues.add("Unsupported or dynamic CI dependency command")
        for line in text.splitlines():
            match = re.fullmatch(r"\s*(?:-\s*)?(uses|image):\s*([^#]+?)(?:\s+#.*)?", line)
            if not match:
                continue
            key, value = match[1], match[2].strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            if key == "uses":
                action = ACTION.fullmatch(value)
                if action:
                    name, ref = value.rsplit("@", 1)
                    # Slash-containing branch refs are not emitted in this format.
                    if SAFE_VERSION.fullmatch(ref):
                        add("github-action", name, ref, "CI infrastructure",
                            "commit-shaped reference" if re.fullmatch(r"[a-fA-F0-9]{40}", ref) else "mutable or unknown")
                    else:
                        issues.add("Unsupported action reference")
                elif value.startswith("./") and LOCAL_WORKFLOW.fullmatch(value[2:]):
                    add("local-workflow", value[2:], None, "CI infrastructure", "local checkout")
                else:
                    issues.add("Unsupported action reference")
            else:
                conditional = conditional_image(value)
                image = conditional if conditional is not None else value
                if not IMAGE.fullmatch(image):
                    issues.add("Unsupported or dynamic container reference")
                    continue
                purpose = "Conditional CI infrastructure" if conditional is not None else "CI infrastructure"
                if conditional is not None:
                    issues.add("Conditional container reference not evaluated")
                if "@sha256:" in image:
                    name, digest = image.split("@sha256:", 1)
                    add("container-image", name, digest, purpose, "digest-shaped reference")
                else:
                    name, sep, tag = image.partition(":")
                    add("container-image", name, tag if sep else None, purpose, "mutable or unknown")
    else:
        issues.add("Reference extraction not supported for this format")
    return rows, sorted(issues)


def collect_references(root, records, max_bytes):
    references = []
    coverage = []
    for record in records:
        if record["kind"] not in ("version metadata candidate", "workflow candidate",
                                  "bundled dependency indicator", "unsupported dependency indicator", "javascript module candidate"):
            continue
        source = record["path"]
        rows = []
        if record["note"] != "Discovery only; content and dependency versions not yet validated":
            issues = ["Unsafe or oversized source"]
        elif record["kind"] == "unsupported dependency indicator" or (
                record["kind"] == "bundled dependency indicator" and PurePosixPath(source).name != "thirdpartylibs.xml"):
            issues = ["Indicator requires manual identification"]
        else:
            try:
                with (root / source).open("rb") as handle:
                    raw = handle.read(max_bytes + 1)
                if len(raw) > max_bytes:
                    raise ValueError("File exceeds limit")
                rows, issues = extract_references(source, raw.decode("utf-8"))
            except (OSError, ValueError, TypeError, RecursionError):
                issues = ["Unreadable, malformed or oversized reference source"]
        if len(references) + len(rows) > MAX_REFERENCES:
            raise ValueError("Total reference record limit exceeded")
        references.extend(rows)
        coverage.append({"source": source, "status": "Review required", "records": len(rows), "issues": issues})
    return references, coverage
