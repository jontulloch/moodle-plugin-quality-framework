"""Mutate only the installed disposable loopback session fixture."""
import sys
from pathlib import Path

source, target, mode = sys.argv[1:]
target = Path(target)
if target.as_posix() != "moodle/public/local/qualitytest/session.php":
    raise SystemExit("Unexpected target")
text = Path(source).read_text()
if "http://127.0.0.1:8766" not in text:
    raise SystemExit("Missing loopback restriction")
guard = "    require_sesskey();\n"
write = "    set_user_preference('qualitytest_session_probe', $value);\n"
method = "if ($_SERVER['REQUEST_METHOD'] === 'POST') {"
def replace_once(old, new):
    global text
    if text.count(old) != 1:
        raise SystemExit("Unexpected fixture structure")
    text = text.replace(old, new, 1)
if mode == "missing-key":
    replace_once(guard, "")
elif mode == "wrong-method":
    replace_once(method, "if (optional_param('value', '', PARAM_ALPHANUMEXT) !== '') {")
elif mode == "late-key":
    replace_once(guard, "")
    replace_once(write, write + guard)
else:
    raise SystemExit("Unknown mutation")
target.write_text(text)
