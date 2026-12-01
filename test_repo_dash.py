"""Tests for the pure parts of repo-dash: summarising API payloads and rendering the page."""
import repo_dash as rd


def test_code_scanning_counts_by_severity():
    alerts = [
        {"rule": {"security_severity_level": "critical", "severity": "error"}},
        {"rule": {"security_severity_level": "critical", "severity": "error"}},
        {"rule": {"security_severity_level": None, "severity": "warning"}},
        {"rule": {"security_severity_level": "medium", "severity": "warning"}},
    ]
    assert rd.severity_counts(alerts) == {"critical": 2, "high": 0, "medium": 1, "low": 1}


def test_issues_and_prs_are_split():
    items = [{"number": 1}, {"number": 2, "pull_request": {}}, {"number": 3}]
    assert rd.split_issues(items) == (2, 1)


def _rollup(state):
    rollup = None if state is None else {"state": state}
    return {"data": {"repository": {"defaultBranchRef": {"target": {"statusCheckRollup": rollup}}}}}


def test_ci_status_follows_githubs_own_rollup():
    # The same state that draws the check or cross next to the latest commit on the repo page.
    assert rd.ci_status(_rollup("SUCCESS")) == "passing"
    assert rd.ci_status(_rollup("FAILURE")) == "failing"
    assert rd.ci_status(_rollup("ERROR")) == "failing"
    assert rd.ci_status(_rollup("PENDING")) == "running"
    assert rd.ci_status(_rollup("EXPECTED")) == "running"
    assert rd.ci_status(_rollup(None)) == "none"


def test_ci_status_is_none_when_data_is_missing():
    assert rd.ci_status(None) == "none"
    assert rd.ci_status({"data": {"repository": {"defaultBranchRef": None}}}) == "none"


def test_ci_rollup_queries_the_default_branch(monkeypatch):
    import subprocess
    seen = {}
    def fake_run(cmd, **k):
        seen["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, 0, stdout=__import__("json").dumps(_rollup("SUCCESS")), stderr="")
    monkeypatch.setattr(rd.subprocess, "run", fake_run)
    assert rd.ci_status(rd.ci_rollup("o", "guzzle")) == "passing"
    assert seen["cmd"][:3] == ["gh", "api", "graphql"]
    assert "owner=o" in seen["cmd"] and "name=guzzle" in seen["cmd"]


def _row(name, **kw):
    base = {"name": name, "url": f"https://github.com/o/{name}", "code": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "dependabot": 0, "secrets": 0, "issues": 0, "prs": 0, "ci": "passing", "pushed": "2026-11-18T00:00:00Z"}
    base.update(kw)
    return base


def test_rows_sort_worst_first():
    rows = [_row("calm"), _row("burning", code={"critical": 3, "high": 0, "medium": 0, "low": 0}),
            _row("warm", code={"critical": 0, "high": 2, "medium": 0, "low": 0})]
    assert [r["name"] for r in rd.sort_rows(rows)] == ["burning", "warm", "calm"]


def test_render_links_every_count_to_its_github_page():
    html = rd.render([_row("guzzle", code={"critical": 2, "high": 1, "medium": 0, "low": 0}, prs=4)], "o", "now")
    assert 'href="https://github.com/o/guzzle/security/code-scanning"' in html
    assert 'href="https://github.com/o/guzzle/pulls"' in html
    assert "guzzle" in html and ">2<" in html


def test_render_shows_unavailable_data_plainly():
    html = rd.render([_row("site", code="off", dependabot="denied")], "o", "now")
    assert "n/a" in html


def test_render_escapes_names():
    html = rd.render([_row("<script>")], "o", "now")
    assert "<script>" not in html.replace("<script>", "", 0) or "&lt;script&gt;" in html
    assert "&lt;script&gt;" in html


def test_owner_has_no_baked_in_default():
    import pytest
    with pytest.raises(SystemExit):
        rd.main(["--no-open"])


def test_main_writes_utf8_and_opens_a_proper_file_uri(tmp_path, monkeypatch):
    import builtins
    from pathlib import Path
    monkeypatch.setattr(rd, "gh", lambda *a, **k: [])
    monkeypatch.setattr(rd, "render", lambda rows, owner, stamp: "<p>caf\u00e9 \U0001f980</p>")
    encodings = []
    def spy_open(file, mode="r", *a, **k):
        if "w" in mode:
            encodings.append(k.get("encoding"))
        return builtins.open(file, mode, *a, **k)
    monkeypatch.setattr(rd, "open", spy_open, raising=False)
    opened = []
    monkeypatch.setattr(rd.webbrowser, "open", opened.append)
    out = tmp_path / "my dash" / "index.html"
    rd.main(["--owner", "o", "--out", str(out)])
    assert encodings == ["utf-8"]
    assert out.read_text(encoding="utf-8") == "<p>caf\u00e9 \U0001f980</p>"
    assert opened == [out.resolve().as_uri()]


def test_gh_output_is_decoded_as_utf8(monkeypatch):
    import subprocess
    seen = {}
    def fake_run(cmd, **k):
        seen.update(k)
        return subprocess.CompletedProcess(cmd, 0, stdout='{"ok": true}', stderr="")
    monkeypatch.setattr(rd.subprocess, "run", fake_run)
    assert rd.gh("x") == {"ok": True}
    assert seen.get("encoding") == "utf-8"


def test_totals_flag_repos_that_could_not_be_scanned():
    # A gap in API access must not read as a clean zero in the summary.
    rows = [_row("calm"), _row("dark", code="denied", dependabot="off", secrets="error")]
    html = rd.render(rows, "o", "now")
    assert html.count("1 repo n/a") == 5  # critical, high, medium+low, dependabot, secrets


def test_totals_stay_quiet_when_every_repo_was_scanned():
    assert "n/a" not in rd.render([_row("calm")], "o", "now")


def _fake_gh(monkeypatch, rc, stdout):
    import subprocess
    monkeypatch.setattr(rd.subprocess, "run",
                        lambda cmd, **k: subprocess.CompletedProcess(cmd, rc, stdout=stdout, stderr=""))


def _err(status, message):
    import json
    return json.dumps([{"message": message, "status": status}])  # gh --paginate --slurp wraps errors in a list


def test_alerts_returns_the_list_when_readable(monkeypatch):
    _fake_gh(monkeypatch, 0, '[[{"n": 1}], [{"n": 2}]]')
    assert rd.alerts("x") == [{"n": 1}, {"n": 2}]


def test_alerts_tells_a_disabled_scanner_from_a_permission_gap(monkeypatch):
    # Real bodies from GitHub: the status code alone can't tell these apart (both 403).
    cases = {
        ("403", "Dependabot alerts are disabled for this repository."): "off",
        ("403", "Code scanning is not enabled for this repository. Please enable code scanning in the repository settings."): "off",
        ("404", "Secret scanning is disabled on this repository."): "off",
        ("404", "no analysis found"): "off",
        ("403", "You are not authorized to read code scanning alerts."): "denied",
        ("403", "You are not authorized to perform this operation."): "denied",
        ("404", "Not Found"): "denied",
        ("403", "API rate limit exceeded for user ID 1."): "error",
        ("502", "Server Error"): "error",
    }
    for (status, message), want in cases.items():
        _fake_gh(monkeypatch, 1, _err(status, message))
        assert rd.alerts("x") == want, message


def test_alerts_is_an_error_when_gh_says_nothing_useful(monkeypatch):
    _fake_gh(monkeypatch, 1, "")
    assert rd.alerts("x") == "error"
    _fake_gh(monkeypatch, 1, "not json")
    assert rd.alerts("x") == "error"


def test_render_names_why_a_cell_is_unavailable():
    html = rd.render([_row("site", code="off", dependabot="denied", secrets="error")], "o", "now")
    assert '<td class="na off" title="scanner not enabled">off</td>' in html
    assert '<td class="na denied" title="token cannot read this">no access</td>' in html
    assert '<td class="na error" title="request failed, rerun">error</td>' in html


def test_unscannable_repos_rank_above_clean_ones():
    rows = [_row("clean"), _row("blind", code="denied", dependabot="denied", secrets="denied"),
            _row("lowish", code={"critical": 0, "high": 0, "medium": 0, "low": 1})]
    assert [r["name"] for r in rd.sort_rows(rows)] == ["lowish", "blind", "clean"]


def test_forks_never_reach_the_page(monkeypatch, tmp_path):
    # The maintainer's rule: forked repos are someone else's code and must never be listed.
    listed = [
        {"name": "mine", "fork": False, "archived": False, "private": False, "html_url": "u"},
        {"name": "ARTEX", "fork": True, "archived": False, "private": False, "html_url": "u"},
    ]
    monkeypatch.setattr(rd, "gh", lambda path, **k: listed if path.startswith(("orgs/", "users/")) else None)
    monkeypatch.setattr(rd, "collect", lambda owner, repo: _row(repo["name"]))
    seen = []
    monkeypatch.setattr(rd, "render", lambda rows, owner, stamp: seen.extend(r["name"] for r in rows) or "")
    rd.main(["--owner", "o", "--out", str(tmp_path / "i.html"), "--no-open"])
    assert seen == ["mine"]
