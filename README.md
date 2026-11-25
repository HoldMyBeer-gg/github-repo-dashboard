# github-repo-dashboard

## What

One local HTML page showing, for every public, non-fork, non-archived repo of a GitHub org or user:

- open code scanning alerts by severity (critical, high, medium, low)
- open Dependabot and secret scanning alerts
- open issues and PRs
- CI status of the latest run on the default branch
- last push date

Rows sort worst first. Every count links to its page on GitHub. Light and dark mode follow the system.

## Why

GitHub runs code scanning, Dependabot and secret scanning on public repos for free, but each repo shows its own alerts on its own page. The org-wide view, Security overview, is documented for organizations on the paid Team and Enterprise plans. If you're on the free plan with a dozen repos, you end up clicking through every one of them to see what's on fire.

This script pulls the same data through the GitHub API and puts it on one page. No paid plan, no hosted service, no dependencies beyond Python and the GitHub CLI.

## Requirements

- Python 3.8+, standard library only
- [GitHub CLI](https://cli.github.com/) logged in (`gh auth login`). Security alerts need a token that can read them for that owner; where they are off or unreadable the cell shows n/a.

## Usage

    python3 repo_dash.py --owner your-org

Writes `dist/index.html` and opens it. Options:

- `--out PATH` write the page somewhere else
- `--no-open` don't open a browser

Data goes only between `gh` and the GitHub API.

## Tests

    python3 -m pytest
