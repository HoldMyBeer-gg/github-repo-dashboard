#!/usr/bin/env python3
"""repo-dash: one local page with security alerts, issues, PRs and CI for every public, non-fork repo.

Uses the `gh` CLI for auth, so nothing but GitHub's API sees the data.
Run:  python3 repo_dash.py --owner your-org [--no-open]
"""
import argparse
import html
import json
import os
import subprocess
import sys
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

SEVERITIES = ("critical", "high", "medium", "low")
HERE = os.path.dirname(os.path.abspath(__file__))


# ---------- pure helpers (tested) ----------

def severity_counts(alerts):
    """Open code scanning alerts by severity. Non-security rules (no security level) count as low."""
    out = {s: 0 for s in SEVERITIES}
    for a in alerts:
        level = (a.get("rule") or {}).get("security_severity_level")
        out[level if level in out else "low"] += 1
    return out


def split_issues(items):
    """GitHub's issues endpoint also returns PRs. Returns (issues, prs)."""
    prs = sum(1 for i in items if "pull_request" in i)
    return len(items) - prs, prs


def ci_status(runs_payload):
    runs = runs_payload.get("workflow_runs") or []
    if not runs:
        return "none"
    r = runs[0]
    if r.get("status") != "completed":
        return "running"
    return "passing" if r.get("conclusion") in ("success", "skipped", "neutral") else "failing"


def _badness(row):
    code = row["code"] or {s: 0 for s in SEVERITIES}
    return (code["critical"], code["high"], row["secrets"] or 0, row["dependabot"] or 0,
            code["medium"], row["ci"] == "failing", code["low"])


def sort_rows(rows):
    return sorted(rows, key=lambda r: tuple(-int(v) for v in _badness(r)) + (r["name"].lower(),))


def _cell(value, href, cls=""):
    if value is None:
        return '<td class="na">n/a</td>'
    shown = html.escape(str(value))
    quiet = " zero" if value == 0 else ""
    return f'<td class="{cls}{quiet}"><a href="{html.escape(href)}">{shown}</a></td>'


def render(rows, owner, generated):
    rows = sort_rows(rows)
    total = {s: sum((r["code"] or {}).get(s, 0) for r in rows) for s in SEVERITIES}
    total_dep = sum(r["dependabot"] or 0 for r in rows)
    total_sec = sum(r["secrets"] or 0 for r in rows)
    total_prs = sum(r["prs"] for r in rows)
    failing = sum(r["ci"] == "failing" for r in rows)
    body = []
    for r in rows:
        u = r["url"]
        code = r["code"]
        cells = [f'<td class="name"><a href="{html.escape(u)}">{html.escape(r["name"])}</a></td>']
        for s in SEVERITIES:
            cells.append(_cell(None if code is None else code[s], f"{u}/security/code-scanning", s))
        cells.append(_cell(r["dependabot"], f"{u}/security/dependabot", "dep"))
        cells.append(_cell(r["secrets"], f"{u}/security/secret-scanning", "sec"))
        cells.append(_cell(r["issues"], f"{u}/issues", "plain"))
        cells.append(_cell(r["prs"], f"{u}/pulls", "plain"))
        cells.append(f'<td><a class="ci {r["ci"]}" href="{html.escape(u)}/actions">{r["ci"]}</a></td>')
        cells.append(f'<td class="date">{html.escape((r["pushed"] or "")[:10])}</td>')
        body.append("<tr>" + "".join(cells) + "</tr>")
    stat = lambda n, label, cls: f'<div class="stat {cls}"><b>{n}</b><span>{label}</span></div>'
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Repo Dash</title>
<style>
:root {{ --bg:#f7f7f5; --fg:#1d1d1f; --muted:#8a8a8e; --line:#e3e3e0; --card:#fff;
  --crit:#c4161c; --high:#e8590c; --med:#c99400; --low:#5c7cfa; --ok:#2b8a3e; }}
@media (prefers-color-scheme: dark) {{ :root {{ --bg:#141416; --fg:#ececee; --muted:#7d7d84; --line:#2a2a2e;
  --card:#1c1c1f; --crit:#ff6b6b; --high:#ff922b; --med:#fcc419; --low:#91a7ff; --ok:#69db7c; }} }}
* {{ box-sizing:border-box }}
body {{ margin:0; padding:24px 16px; background:var(--bg); color:var(--fg);
  font:14px/1.4 -apple-system, "Inter", system-ui, sans-serif; }}
header {{ max-width:1100px; margin:0 auto 18px; display:flex; flex-wrap:wrap; align-items:baseline; gap:12px }}
h1 {{ margin:0; font-size:20px }} .when {{ color:var(--muted) }}
.stats {{ max-width:1100px; margin:0 auto 18px; display:flex; flex-wrap:wrap; gap:10px }}
.stat {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:10px 14px; min-width:110px }}
.stat b {{ display:block; font-size:22px }} .stat span {{ color:var(--muted); font-size:12px }}
.stat.critical b {{ color:var(--crit) }} .stat.high b {{ color:var(--high) }} .stat.failing b {{ color:var(--crit) }}
.wrap {{ max-width:1100px; margin:0 auto; overflow-x:auto; background:var(--card); border:1px solid var(--line); border-radius:10px }}
table {{ border-collapse:collapse; width:100%; min-width:760px }}
th, td {{ padding:8px 10px; border-bottom:1px solid var(--line); text-align:right; white-space:nowrap }}
th {{ font-size:11px; text-transform:uppercase; letter-spacing:.04em; color:var(--muted); font-weight:600 }}
th:first-child, td.name {{ text-align:left }}
tr:last-child td {{ border-bottom:0 }}
a {{ color:inherit; text-decoration:none }} a:hover {{ text-decoration:underline }}
td.name a {{ font-weight:600 }}
td.critical a {{ color:var(--crit); font-weight:700 }} td.high a {{ color:var(--high); font-weight:700 }}
td.medium a {{ color:var(--med) }} td.low a {{ color:var(--low) }}
td.dep a, td.sec a {{ color:var(--high); font-weight:700 }}
td.zero a {{ color:var(--muted); font-weight:400 }} td.na {{ color:var(--muted) }}
.ci {{ font-size:12px; padding:2px 8px; border-radius:99px; border:1px solid var(--line) }}
.ci.passing {{ color:var(--ok) }} .ci.failing {{ color:var(--crit); border-color:var(--crit) }}
.ci.running {{ color:var(--med) }} .ci.none {{ color:var(--muted) }}
td.date {{ color:var(--muted) }}
</style></head><body>
<header><h1>{html.escape(owner)}</h1><span class="when">{len(rows)} public repos, generated {html.escape(generated)}</span></header>
<div class="stats">
{stat(total["critical"], "critical code alerts", "critical")}
{stat(total["high"], "high code alerts", "high")}
{stat(total["medium"] + total["low"], "medium + low", "")}
{stat(total_dep, "dependabot alerts", "high" if total_dep else "")}
{stat(total_sec, "leaked secrets", "critical" if total_sec else "")}
{stat(total_prs, "open PRs", "")}
{stat(failing, "CI failing on main", "failing" if failing else "")}
</div>
<div class="wrap"><table>
<thead><tr><th>Repo</th><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Dependabot</th><th>Secrets</th>
<th>Issues</th><th>PRs</th><th>CI</th><th>Pushed</th></tr></thead>
<tbody>
{chr(10).join(body)}
</tbody></table></div>
</body></html>
"""


# ---------- GitHub I/O ----------

def gh(path, paginate=False):
    """GET an API path through `gh`. Returns parsed JSON, or None when the feature is off or has no data."""
    cmd = ["gh", "api", "-H", "Accept: application/vnd.github+json", path]
    if paginate:
        cmd[2:2] = ["--paginate", "--slurp"]
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        return None
    data = json.loads(p.stdout or "null")
    if paginate and isinstance(data, list):
        flat = []
        for page in data:
            flat.extend(page if isinstance(page, list) else [page])
        return flat
    return data


def collect(owner, repo):
    name, base = repo["name"], f"repos/{owner}/{repo['name']}"
    code = gh(f"{base}/code-scanning/alerts?state=open&per_page=100", paginate=True)
    dep = gh(f"{base}/dependabot/alerts?state=open&per_page=100", paginate=True)
    sec = gh(f"{base}/secret-scanning/alerts?state=open&per_page=100", paginate=True)
    items = gh(f"{base}/issues?state=open&per_page=100", paginate=True) or []
    runs = gh(f"{base}/actions/runs?branch={repo['default_branch']}&per_page=1") or {}
    issues, prs = split_issues(items)
    return {
        "name": name, "url": repo["html_url"],
        "code": None if code is None else severity_counts(code),
        "dependabot": None if dep is None else len(dep),
        "secrets": None if sec is None else len(sec),
        "issues": issues, "prs": prs, "ci": ci_status(runs), "pushed": repo.get("pushed_at"),
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--owner", required=True, help="GitHub org or user, e.g. your-org")
    ap.add_argument("--out", default=os.path.join(HERE, "dist", "index.html"))
    ap.add_argument("--no-open", action="store_true")
    a = ap.parse_args(argv)
    repos = gh(f"orgs/{a.owner}/repos?type=public&per_page=100", paginate=True)
    if repos is None:
        repos = gh(f"users/{a.owner}/repos?type=owner&per_page=100", paginate=True) or []
    repos = [r for r in repos if not r.get("fork") and not r.get("archived") and not r.get("private")]
    with ThreadPoolExecutor(8) as pool:
        rows = list(pool.map(lambda r: collect(a.owner, r), repos))
    stamp = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M")
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w") as f:
        f.write(render(rows, a.owner, stamp))
    print(f"{len(rows)} repos -> {a.out}")
    if not a.no_open:
        webbrowser.open("file://" + os.path.abspath(a.out))


if __name__ == "__main__":
    sys.exit(main())
