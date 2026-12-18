"""Bounded literal reference discovery; not a JavaScript, YAML or shell interpreter."""
import re
import shlex

PACKAGE_NPM = re.compile(r"(?:@[a-z0-9][a-z0-9_.-]*/)?[a-z0-9][a-z0-9_.-]*")
PACKAGE_COMPOSER = re.compile(r"[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*")
EXACT = re.compile(r"v?\d+(?:\.\d+){1,3}(?:-[A-Za-z0-9.-]+)?")
CONSTRAINT = re.compile(r"[\^~]?v?\d+(?:\.\d+){0,3}(?:-[A-Za-z0-9.-]+)?")
MOODLE_MODULE = re.compile(r"(?:core|[a-z][a-z0-9]*_[a-z][a-z0-9_]*)/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")
OTHER_MODULE = re.compile(r"(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_.-]+)*")
CONDITIONAL_IMAGE = re.compile(
    r"\$\{\{\s*matrix\.[A-Za-z_][A-Za-z0-9_]*\s*==\s*'[A-Za-z0-9_.-]+'\s*&&\s*'([^']+)'\s*\|\|\s*''\s*\}\}")
NPM_FLAGS = {"--no-save", "--package-lock=false", "--ignore-scripts", "--no-audit", "--no-fund",
             "--save-exact", "--omit=dev", "--no-package-lock"}
COMPOSER_FLAGS = {"-n", "--no-interaction", "--no-dev", "--prefer-dist", "--no-progress",
                  "--no-scripts", "--no-plugins"}
LOCAL_PATH = re.compile(r"(?:\$RUNNER_TEMP/|\./)?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")


def version_candidate(value):
    return (isinstance(value, str) and len(value) <= 160 and CONSTRAINT.fullmatch(value) is not None)


def package_pin(value):
    if value is None:
        return "version not declared"
    return "exact declared version" if EXACT.fullmatch(value) else "version constraint"


def conditional_image(value):
    """Recognize a single conditional literal, without evaluating its condition."""
    match = CONDITIONAL_IMAGE.fullmatch(value)
    return match[1] if match else None


def workflow_commands(text):
    """Only inline run values or indented run blocks with simple literal command lines."""
    block_indent = None
    for line in text.splitlines():
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()
        if block_indent is not None and indent > block_indent:
            if not stripped.startswith("#"):
                yield stripped
            continue
        block_indent = None
        run = re.fullmatch(r"(?:-\s*)?run:\s*(.*)", stripped)
        if not run:
            continue
        value = run[1]
        if value in ("|", "|-", "|+", ">", ">-", ">+"):
            # Folded YAML changes shell semantics; do not invent individual commands.
            if value.startswith("|"):
                block_indent = indent
        elif value and not value.startswith(("#", "'", '"', "$")):
            yield value


def command_reference(command):
    """Return (rows, review-needed) for recognized direct install declarations.

    No shell expansion, environment evaluation or installation. Limit to known
    options and literal package/version tokens. Paths/options are never retained.
    """
    if not re.match(r"^(?:npm\s+(?:install|i|ci)\b|composer\s+(?:create-project|require|install)\b)", command):
        return [], False
    if len(command) > 4096 or any(c in command for c in (";", "&&", "||", "|", ">", "<", "\u0060", "$(", "\x00", "\\")):
        return [], True
    try:
        tokens = shlex.split(command, comments=True, posix=True)
    except ValueError:
        return [], True
    if len(tokens) < 3:
        return [], True
    tool, action = tokens[:2]
    args = tokens[2:]
    positional = []
    i = 0
    while i < len(args):
        token = args[i]
        if tool == "npm" and token == "--prefix":
            i += 1
            if i >= len(args) or not LOCAL_PATH.fullmatch(args[i]) or ".." in args[i].split("/"):
                return [], True
        elif token in (NPM_FLAGS if tool == "npm" else COMPOSER_FLAGS):
            pass
        elif token.startswith("-") or "$" in token:
            return [], True
        else:
            positional.append(token)
        i += 1
    if tool == "npm" and action in ("install", "i") and positional:
        rows = []
        for token in positional:
            name, sep, version = token.rpartition("@")
            if not sep or not name:  # unversioned package (including a scoped name)
                name, version = token, None
            if not PACKAGE_NPM.fullmatch(name) or (version is not None and not version_candidate(version)):
                return [], True
            rows.append(("ci-npm-package", name, version, "CI package declaration", package_pin(version)))
        return rows, False
    if tool == "composer" and action == "create-project" and 1 <= len(positional) <= 3:
        name = positional[0]
        version = positional[2] if len(positional) == 3 else None
        if (not PACKAGE_COMPOSER.fullmatch(name)
                or (len(positional) >= 2 and (not LOCAL_PATH.fullmatch(positional[1])
                                              or ".." in positional[1].split("/")))
                or (version is not None and not version_candidate(version))):
            return [], True
        return [("ci-composer-package", name, version, "CI package declaration", package_pin(version))], False
    return [], True


def javascript_references(text):
    """Recognize simple static ES imports and re-exports in tracked AMD source.

    This is a line-oriented candidate heuristic; comments, multiline syntax,
    AMD arrays, dynamic imports and complete JavaScript semantics are not parsed.
    """
    rows = []
    issues = {"JavaScript module candidates only; source semantics and versions not verified"}
    block_comment = False
    for raw in text.splitlines():
        line = raw.strip()
        if block_comment:
            if "*/" in line:
                block_comment = False
                if line.split("*/", 1)[1].strip():
                    issues.add("Unsupported comment or multiline module syntax")
            continue
        if line.startswith("/*"):
            block_comment = "*/" not in line[2:]
            continue
        if line.startswith("//") or not line:
            continue
        if re.search(r"\b(?:import|require|define)\s*\(", line):
            issues.add("Dynamic or AMD array module references require review")
            continue
        if not re.match(r"^(?:import|export)\b", line):
            continue
        # Limit bindings to ordinary identifier lists, namespace or default
        # imports; no expression execution or URL/relative-path guessing.
        match = re.fullmatch(r"(?:import\s+(?:[A-Za-z0-9_$*,{}\s]+?\s+from\s+)?|export\s+[A-Za-z0-9_$*,{}\s]+?\s+from\s+)(['\"])([^'\"]+)\1\s*;?\s*(?://.*)?", line)
        if not match:
            if line.startswith("import") or re.search(r"\bfrom\b", line):
                issues.add("Unsupported or multiline module declaration")
            continue
        name = match[2]
        if len(name) > 200 or any(part in (".", "..") for part in name.split("/")):
            issues.add("Unsupported module reference")
            continue
        if MOODLE_MODULE.fullmatch(name):
            rows.append(("moodle-js-module", name, None, "Moodle JavaScript import", "version not declared"))
        elif OTHER_MODULE.fullmatch(name):
            rows.append(("javascript-module", name, None, "JavaScript module import", "version not declared"))
        else:
            issues.add("Local or unsupported module reference requires review")
    return rows, sorted(issues)
