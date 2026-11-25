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


def test_ci_status_from_latest_run():
    assert rd.ci_status({"workflow_runs": [{"status": "completed", "conclusion": "success"}]}) == "passing"
    assert rd.ci_status({"workflow_runs": [{"status": "completed", "conclusion": "failure"}]}) == "failing"
    assert rd.ci_status({"workflow_runs": [{"status": "in_progress", "conclusion": None}]}) == "running"
    assert rd.ci_status({"workflow_runs": []}) == "none"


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
    html = rd.render([_row("site", code=None, dependabot=None)], "o", "now")
    assert "n/a" in html


def test_render_escapes_names():
    html = rd.render([_row("<script>")], "o", "now")
    assert "<script>" not in html.replace("<script>", "", 0) or "&lt;script&gt;" in html
    assert "&lt;script&gt;" in html


def test_owner_has_no_baked_in_default():
    import pytest
    with pytest.raises(SystemExit):
        rd.main(["--no-open"])
