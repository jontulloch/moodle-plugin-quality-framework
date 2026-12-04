"""Build a portable HTML summary from local Playwright JSON reports."""
import html
import json
import os
from pathlib import Path

root = Path(__file__).resolve().parent / "results"
root.mkdir(exist_ok=True)
esc = lambda value: html.escape(str(value), quote=True)
sections = []
for filename, title, link in [
    ("results.json", "Standalone browser pilot", "standalone-report/index.html"),
    ("moodle.json", "Installed Moodle browser pilot", "moodle-report/index.html"),
]:
    path = root / filename
    if not path.exists():
        sections.append(f"<h2>{esc(title)}</h2><p>Untested: no report in this artifact.</p>")
        continue
    data = json.loads(path.read_text())
    stats = data.get("stats", {})
    rows = []
    def walk(suite, prefix=""):
        for spec in suite.get("specs", []):
            for case in spec.get("tests", []):
                attempts = case.get("results", [])
                last = attempts[-1] if attempts else {}
                rows.append((prefix + spec.get("title", ""), case.get("status", "unknown"), last.get("duration", 0)))
        for sub in suite.get("suites", []):
            walk(sub, prefix)
    for suite in data.get("suites", []):
        walk(suite)
    counts = ", ".join(f"{k}: {stats.get(k, 'unknown')}" for k in ("expected", "unexpected", "flaky", "skipped"))
    table = "".join(f"<tr><td>{esc(n)}</td><td>{esc(s)}</td><td>{esc(d)} ms</td></tr>" for n,s,d in rows)
    detail = f'<p><a href="{link}">Open detailed Playwright report and attachments</a></p>' if (root / link).exists() else ""
    sections.append(f"<h2>{esc(title)}</h2><p>{esc(counts)}</p>{detail}<table><thead><tr><th scope='col'>Test</th><th scope='col'>Outcome</th><th scope='col'>Duration</th></tr></thead><tbody>{table}</tbody></table>")
sha = esc(os.getenv("GITHUB_SHA", "local"))
run = esc(os.getenv("GITHUB_RUN_ID", "local"))
body = f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>UX quality report</title><style>body{{font:1rem/1.6 system-ui,sans-serif;max-width:72rem;margin:auto;padding:1.5rem;color:#20242b;background:white}}table{{border-collapse:collapse;width:100%}}th,td{{padding:.6rem;border:1px solid #aaa;text-align:left;overflow-wrap:anywhere}}th{{background:#eef2f7}}code{{overflow-wrap:anywhere}}a{{color:#124b95}}</style><main><h1>UX quality report</h1><p>Commit <code>{sha}</code> · Run {run}</p><p>Automated pilot evidence only. Expected failures in negative probes are intentional. A successful scan is not WCAG certification.</p>{''.join(sections)}<h2>Outstanding evidence</h2><p>Technical CI consolidation, human usability, cognitive load, screen reader testing, visual baseline approval and field performance are not assessed by this report.</p></main></html>"""
(root / "quality-report.html").write_text(body, encoding="utf-8")
