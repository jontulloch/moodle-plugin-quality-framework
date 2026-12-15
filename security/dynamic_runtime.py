"""Collect bounded runtime versions for the disposable Moodle CI jobs."""
import json
import os
import re
import subprocess
import sys
from pathlib import Path


def command(args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, text=True, timeout=30).strip()


def moodle_version(root):
    """Read literal core release/build assignments without executing PHP."""
    source = root / "public/version.php"
    if not source.is_file():
        source = root / "version.php"
    if source.stat().st_size > 65536:
        raise ValueError("Oversized Moodle version source")
    text = source.read_text(encoding="utf-8")
    release = re.findall(r"(?m)^\s*\$release\s*=\s*(['\"])([^'\"]+)\1\s*;", text)
    build = re.findall(r"(?m)^\s*\$version\s*=\s*(\d{10}(?:\.\d+)?)\s*;", text)
    if len(release) != 1 or len(build) != 1:
        raise ValueError("Missing or ambiguous Moodle release/build")
    return {"release": release[0][1], "build": build[0]}


def collect(root, database, browser=False):
    # Read only version information; never export Moodle configuration or credentials.
    php = command(["php", "-r", "echo PHP_VERSION;"])
    moodle = moodle_version(root)
    if database == "pgsql":
        server = command(["php", "-r",
            '$c=pg_connect("host=127.0.0.1 port=5432 dbname=postgres user=postgres"); echo pg_parameter_status($c,"server_version");'])
    elif database == "mariadb":
        server = command(["php", "-r",
            '$c=new mysqli("127.0.0.1","root",getenv("DYNAMIC_DB_PASSWORD") ?: ""); echo $c->server_info;'])
    else:
        raise ValueError("Unknown database")
    result = {"phpVersion": php, "databaseVersion": server, "moodleRelease": moodle["release"],
              "moodleBuild": moodle["build"]}
    if browser:
        result["playwrightVersion"] = command(["node", "-p", "require('@playwright/test/package.json').version"], cwd="ux")
        result["chromiumVersion"] = command(["node", "-e",
            "const {chromium}=require('@playwright/test'); (async()=>{const b=await chromium.launch();try{console.log(b.version())}finally{await b.close()}})().catch(()=>process.exit(1));"], cwd="ux")
    return result


def load_runtime():
    path = Path(os.environ["RUNNER_TEMP"]) / "dynamic-runtime.json"
    try:
        if path.stat().st_size <= 4096:
            return json.loads(path.read_text())
    except (OSError, ValueError):
        pass
    return None


def valid_runtime(value, php, db, browser):
    keys = {"phpVersion", "databaseVersion", "moodleRelease", "moodleBuild"}
    if browser:
        keys |= {"playwrightVersion", "chromiumVersion"}
    if not isinstance(value, dict) or set(value) != keys:
        return False
    if not all(isinstance(v, str) and 0 < len(v) <= 160 and v.isprintable() for v in value.values()):
        return False
    if not re.fullmatch(re.escape(php) + r"\.\d+(?:[-+][A-Za-z0-9.+~-]+)?", value["phpVersion"]):
        return False
    if db == "mariadb":
        if not re.match(r"^(?:5\.5\.5-)?10\.11\.\d+.*MariaDB", value["databaseVersion"], re.I):
            return False
    elif db == "pgsql":
        if not re.match(r"^16\.\d+(?:\s|$)", value["databaseVersion"]):
            return False
    else:
        return False
    if not re.match(r"^5\.2(?:[.+\s]|$)", value["moodleRelease"]):
        return False
    if not re.fullmatch(r"\d{10}(?:\.\d+)?", value["moodleBuild"]):
        return False
    if browser and not (re.fullmatch(r"\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?", value["playwrightVersion"])
                        and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", value["chromiumVersion"])):
        return False
    return True


if __name__ == "__main__":
    root, db, runner = sys.argv[1:]
    path = Path(os.environ["RUNNER_TEMP"]) / "dynamic-runtime.json"
    path.unlink(missing_ok=True)
    try:
        value = collect(Path(root), db, runner == "playwright")
        path.write_text(json.dumps(value) + "\n")
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        print("Runtime evidence unavailable (" + type(exc).__name__ + "); advisory validation will require review")
