# Shipshape

[![CI](https://github.com/Magellan-Security/shipshape/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Magellan-Security/shipshape/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange)](Cargo.toml)
[![Read-only: never writes to GitHub](https://img.shields.io/badge/GitHub%20access-read--only-2f4be0)](#how-it-is-built)

A read-only security audit of a GitHub organization. One command, one binary, one
self-contained HTML report that opens in your browser.

**[See a live report](https://magellan-security.github.io/shipshape/demo/)** for a fictional
organization, in your browser: no install, no token.

## Quick start

To see a report first, with [Docker](https://docs.docker.com/get-started/get-docker/) and no
Rust, token or sign-in:

```
docker build -t shipshape https://github.com/Magellan-Security/shipshape.git
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/out" shipshape demo --no-pdf
```

Then open `shipshape-reports/acme_fictional-*/report.html` in the current folder: the report for a
fictional organization. [Install](#install) also covers Homebrew and scanning from the
container.

To install Shipshape natively and scan your own organization, you need
[Rust](https://rustup.rs) 1.88 or newer, a C compiler, and the [GitHub CLI](https://cli.github.com)
to sign in (or [a token](#authentication)). To scan from the container instead, see
[Docker](#docker-no-rust-needed).

```
cargo install --locked --git https://github.com/Magellan-Security/shipshape
shipshape demo           # a fictional organization, no sign-in needed
gh auth login            # skip if `gh auth status` shows you signed in
shipshape scan your-org  # your organization's login, as in github.com/your-org
```

If `cargo` or `shipshape` is not found, open a new terminal or run
`export PATH="$HOME/.cargo/bin:$PATH"`.

The report opens in your browser and is saved in `shipshape-reports/` in the current folder. It
lists your organization's weak points, so do not commit it. The default `gh auth login` is enough
to start, and the report is most complete for an organization owner. Whatever could not be read is
listed under Coverage with how to include it.

[![The Shipshape report for a fictional organization](docs/report.png)](https://magellan-security.github.io/shipshape/demo/)

Shipshape reads your organization's settings, people, repositories, workflows, apps, keys and
webhooks through the GitHub API, runs 66 checks, and tells you what to fix first and how. It
never writes to GitHub.

It is built by [Magellan Security](https://www.magellansec.com) for the teams we work with:
startups whose GitHub organization grew faster than anyone had time to configure it.

## What it checks

| Area | Examples |
|---|---|
| Identity & access | Two-factor requirement and stragglers, base permission, owner count, non-owners with organization-wide admin through organization roles, outside collaborators with admin, stale invitations |
| Organization settings | Who can create public repositories, change visibility, delete or fork; security defaults for new repositories |
| Branch protection | Unprotected default branches, missing reviews, force pushes (and who is exempt from the block), admin bypass (classic rules and ruleset bypass lists), code owner review not required (classic protection and rulesets together) |
| Code security | Open secret, Dependabot and code scanning alerts, with leaked secrets ranked by what GitHub reports (still active, publicly leaked, pushed past push protection, found in several repositories); scanners that are switched off; push protection and who can bypass it; bypassed secrets closed as test values or false positives; security policy; no automated dependency updates (Dependabot or Renovate) |
| Actions & CI/CD | Permissive organization-wide Actions defaults, `pull_request_target` checkouts, artifacts from another run unpacked where privileged steps run, script injection, unpinned third-party actions (a workflow dependency lockfile counts as a pin for the workflows it covers), action versions a published GitHub advisory lists as affected (commit pins included), actions from archived repositories, writable default tokens, self-hosted runners on public repositories, runner groups that let public repositories use organization runners, secrets or write tokens sent to fork pull requests, workflows from first-time contributors running without approval, old secrets, unprotected production environments |
| Apps, keys & webhooks | Apps with administrative write access, write deploy keys, unused keys, webhooks without TLS verification or a secret |
| Repository hygiene | Dormant repositories, public repositories to confirm |

Every check has its own section in [docs/checks.md](docs/checks.md): why it matters, how to fix
it, what it needs on GitHub's plans where that applies, and references. Each finding in the
report and each row of the job summary links to that section, so the link can go straight into a
ticket or a pull request. Run `shipshape checks` for the list in the terminal.

## Seen in the wild

In several recent supply-chain compromises, a workflow pattern that Shipshape checks for played
a part. When one of these checks fails, the report says so on the finding and lists the incident in
the Overview, with its sources; `findings.json` lists the incident ids on each failing finding.
This is context for why a finding matters, not a claim that Shipshape would have changed the
outcome.

| Incident | Date | Related checks | What Shipshape looks at |
|---|---|---|---|
| Ultralytics | 2024-12 | ACT-002 | Pull request text such as a branch name expanded into a workflow script |
| tj-actions/changed-files | 2025-03 | ACT-004, ACT-001 | Third-party actions used by a tag or branch instead of a commit SHA; privileged workflows that check out pull request code |
| Nx (s1ngularity) | 2025-08 | ACT-002, ACT-005 | Pull request text such as a title expanded into a workflow script; a default workflow token that can write |
| PostHog (Shai-Hulud 2.0) | 2025-11 | ACT-001 | `pull_request_target` workflows that check out and run pull request code |

Shipshape reads the workflow files on each repository's default branch only, and not the actions
they call, so an injection inside a called action does not show. The Nx workflow had already been
removed from the default branch, though the project believes it still ran from an older one.
Summaries, caveats and sources are in [docs/incidents.md](docs/incidents.md).

## Install

Nothing is published yet: there is no container image, Homebrew bottle or crates.io release.
Each way below builds Shipshape from this Git repository. Docker and Cargo build the latest
commit on `main` or a commit you choose; the Homebrew formula builds the latest commit on
`main` only (`--HEAD`).

### Docker (no Rust needed)

```
docker build -t shipshape https://github.com/Magellan-Security/shipshape.git
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/out" shipshape demo --no-pdf
```

- The image is about 60 MB: the binary on a distroless base, with no shell, running as a
  non-root user.
- Shipshape writes to `/out` in the container, so mount a host folder there. The path it prints
  starts with `/out`, which above is the current folder.
- Keep `--user "$(id -u):$(id -g)"` on every run, so the reports belong to you. On Linux the
  image's own user (uid 65532) cannot write into your folder, and Shipshape makes reports
  readable by their owner only. In Windows PowerShell, where `$(id -u)` does not work, leave
  `--user` out.
- To build a fixed commit, add `?ref=` and the full 40-character SHA (a short SHA does not work):
  `docker build -t shipshape "https://github.com/Magellan-Security/shipshape.git?ref=SHA"`.
  Build again to update.

To scan an organization, pass the token in from your shell:

```
export SHIPSHAPE_TOKEN="$(gh auth token)"   # or a token you made, see Authentication
docker run --rm --user "$(id -u):$(id -g)" -e SHIPSHAPE_TOKEN -v "$PWD:/out" shipshape scan your-org --no-pdf
```

`-e SHIPSHAPE_TOKEN` with no value copies the variable from your shell, so the token is not
part of the command or your shell history. Do not put a token in the image or a build argument.
The container has no GitHub CLI and no browser: it cannot sign in for you, open the report or
make `report.pdf`, so `--no-pdf` skips that step.

### Homebrew (builds from source)

This repository is its own tap. The formula builds the latest commit on `main` and installs
Rust as a build dependency. It needs a recent Homebrew, so run `brew update` first:

```
brew tap magellan-security/shipshape https://github.com/Magellan-Security/shipshape
brew install --HEAD magellan-security/shipshape/shipshape
```

Use the full name `magellan-security/shipshape/shipshape` as above. To update, run
`brew upgrade --fetch-HEAD magellan-security/shipshape/shipshape`.

### Cargo

With [Rust](https://rustup.rs) 1.88 or newer and a C compiler:

```
cargo install --locked --git https://github.com/Magellan-Security/shipshape
```

That builds the latest commit on `main`; add `--rev` with a full commit SHA to build that commit
instead. Run it again to update. Or build from a clone:

```
git clone https://github.com/Magellan-Security/shipshape
cd shipshape
cargo install --locked --path .
```

## Use

```
shipshape scan your-org                 # audit, write the report, open it
shipshape scan your-org --no-open       # just write the files
shipshape scan your-org --no-pdf        # skip report.pdf
shipshape scan your-org --repo api      # one repository (repeatable)
shipshape scan your-org --fail-on high  # exit 2 if a high or critical check fails (for CI)
shipshape scan your-org --fail-on-unknown  # exit 3 if anything could not be assessed or confirmed
shipshape scan your-org --baseline last/findings.json --fail-on-new high  # exit 2 only for what is new or worse
shipshape scan your-org --accept shipshape-accept.json --fail-on high  # risks you accepted do not trip the gate
shipshape scan your-org --summary-md "$GITHUB_STEP_SUMMARY"  # job summary in GitHub Actions
shipshape scan your-org --sarif shipshape.sarif  # SARIF for GitHub code scanning
shipshape demo                          # see the report for a fictional organization
shipshape token your-org                # a link that prefills a read-only token (offline)
```

Each run writes a directory under `shipshape-reports/`, named after the organization and the
time the data was collected (`--out DIR` picks another):

- `report.html`: the report. One file, nothing loaded from the network.
- `report.pdf`: the same report laid out for A4 pages, with every failing check expanded and
  page numbers. The report's **Save as PDF** button downloads it. Shipshape makes it with a
  Chrome, Chromium, Edge or Brave already on the machine (offline, in a throwaway profile; set
  `SHIPSHAPE_BROWSER` to the browser program, or on macOS its `.app`, to choose one). If that
  path is not a file, Shipshape says so and looks in the usual places. Without a browser, the
  button opens the print dialog instead, which prints the whole report the same way: filters
  set on screen are cleared for the printout and put back afterwards.
- `findings.json`: the same results for scripts and trend tracking. Its `format` field (now
  `1`) changes when the layout does. `gaps` lists what could not be read (the Coverage
  section), and `hidden_repositories` is set when the token could not see every private
  repository (`count` is null when GitHub did not say how many) or, with `"verified": false`,
  when Shipshape could not confirm that it saw them all. `attack_paths` has the
  [attack paths](#attack-paths). With `--baseline` it also has
  a `baseline` section listing what is new, worse, fixed and could not be confirmed, and with
  `--accept` an `acceptance` section listing what the accept file covers, what expired and any
  warnings. An item of a workflow check also lists every place it was found, as `hits`
  (`path`, `line`, `what`, and a fixed `key` where `what` also describes the surroundings), and
  so does an item the comparison could not confirm. A later `--baseline` counts those
  unconfirmed items as still failing until a run can see them.
- `findings.csv`: one row per failing item for spreadsheets and trackers; cells that a
  spreadsheet would run as a formula are prefixed with `'`. With `--accept`, the `accepted`
  column is `yes` or `expired`, and the reason and date come from the matching entry, expired
  or not.
- `snapshot.json` (with `--save-snapshot`): the raw data the checks ran on. Re-run the checks
  on it later with `shipshape report snapshot.json`, without calling GitHub. That writes to a
  new `<org>-<collected>-report-<now>` directory (with `-2`, `-3`, ... added if a run in the
  same second took that name), so the scan's own files and earlier reports stay as they were.
  Data that a snapshot from an older Shipshape lacks is listed under Coverage, and the checks
  that need it are marked not assessed.

The report describes your organization's weak points. A new directory is created owner-only
(`0700`) and the files are written `0600`; an existing `--out` directory keeps its own mode.
Treat the files like any other security assessment.

Exit codes: `0` success, `1` an error (no token, unknown organization, unreadable file, a
`--baseline` for another organization), `2` a check at or above `--fail-on` failed or something
at or above `--fail-on-new` is new or worse, `3` `--fail-on-unknown` and something was not
assessed: a check, part of a check, or private repositories the token could not see or may not have seen (with both,
`2` wins; the line printed with it says which), `64` a usage error such as a mistyped flag, a `--baseline` file
that cannot be read or is not a Shipshape findings.json, or an `--accept` file that is not valid. When the `CI`
environment variable is `true`, the report is not opened in a browser.

With `--repo`, the other repositories are listed but not inspected, and the report says the
score covers only the named ones.

### Comparing with an earlier run

`--baseline` takes the `findings.json` of an earlier run on the same organization, and the report,
the terminal summary and the new `findings.json` say what changed. An affected repository, person
or setting is **new** when it fails now and did not fail in the baseline (a check that could not be
assessed then counts as not seen), and **worse** when its severity rose or it has more open alerts.
It is **fixed** when it no longer fails, and **could not be confirmed** when this run could not tell:
the check or repository was not assessed this time, the repository is missing and this run cannot
tell that it saw every repository (GitHub did not give the organization's private repository count,
or the token listed fewer), or the check is gone. A check added in a newer
Shipshape counts as new until you take a new baseline. `--fail-on-new` gates on new and worse only.

Each webhook is its own item, named with GitHub's hook id (`organization webhook 7`,
`web-app webhook 21`). A `findings.json` written before webhooks were named this way lists them by
place only, so the first comparison after upgrading shows each failing webhook once as new and once
as fixed, which can trip `--fail-on-new`; take a new baseline once you have checked them.

### Accepting a known risk

Some findings are decisions: a repository that is public by design, a contractor setup you have
reviewed. `--accept` takes a JSON file naming them, each with a reason and, ideally, an end date:

```json
{
  "accepted": [
    {"check": "HYG-002", "repo": "web-app", "reason": "Public by design: this is the product's open-source front end.", "expires": "2027-06-30", "by": "robin_fictional"},
    {"check": "ORG-004", "reason": "Contractors work from forks; reviewed in November.", "expires": "2027-01-31"},
    {"check": "IAM-009", "item": "former-intern@example.com", "reason": "Invitation kept until the intern's start date is confirmed."}
  ]
}
```

```
shipshape scan your-org --accept shipshape-accept.json --fail-on high
```

`check` and `reason` are required; `repo`, `item` (the name in the Affected list), `expires`
(`YYYY-MM-DD`) and `by` are optional. An entry covers every failing item of its check that matches
its `repo` and `item` (case-insensitive), and an organization-wide setting only when it names
neither. A blank or `null` `repo` or `item` is an error rather than a wider entry, and so is a
`null` `expires`: leave the field out to cover every failing item of the check, or to accept
with no end date. Each field can appear only once. Accepted risks stay in the report and the
score, marked accepted with their reason; they are left out of `--fail-on` and `--fail-on-new`,
except that an accepted item that got worse since the baseline (more open alerts, a higher
severity) still trips `--fail-on-new`: the entry covered what was reviewed, not what came after.
An entry past its `expires` date counts again, and nothing that could not be assessed can be
accepted. Entries that match nothing are listed as warnings in the terminal summary and in
`findings.json`. Webhook entries written for the older names (`"item": "organization webhook"`,
or the repository name as `item`) match nothing after upgrading; use the new name, for example
`"item": "web-app webhook 21"`.

### In GitHub Actions

Shipshape is also a GitHub Action. It builds Shipshape at the commit you pin, scans with a
token that only the scan step sees, writes the job summary and uploads the report. With the
default `baseline: last-passing` it compares each run with the last run of the same workflow
that passed, so `fail-on-new` fails only on what is new or worse. There is no state to manage
and Code Scanning is not required. A full weekly workflow is in
[`examples/workflows/shipshape-weekly.yml`](examples/workflows/shipshape-weekly.yml).

```yaml
permissions:
  contents: read
  actions: read # to find the last passing run and download its baseline

steps:
  - uses: Magellan-Security/shipshape@FULL_COMMIT_SHA
    with:
      organization: your-org
      token: ${{ secrets.SHIPSHAPE_TOKEN }}
      fail-on-new: high
```

- **Pin a commit.** Shipshape has no tags or releases yet, so replace `FULL_COMMIT_SHA` with a
  40-character commit SHA, for example the current one on `main`:
  `gh api repos/Magellan-Security/shipshape/commits/main --jq .sha`. A pinned commit does not
  change under you. Dependabot cannot suggest a newer one until there are tags, so update the
  SHA by hand for now.
- **The token** is a separate secret (see [Authentication](#authentication)). The workflow's own
  `GITHUB_TOKEN` cannot read an organization, so the action never uses it for the scan; it uses
  `github-token` (by default the workflow's token) only to check whether the repository is
  public and to find and download the baseline.
- **Use a private repository.** Anyone who can read a workflow run can read its job summary and
  artifacts, and `findings.json` names repositories and what fails in them. In a public
  repository the action uploads nothing, writes no job summary, prints no terminal summary
  and keeps no baseline, unless you set `allow-public: true`. A `baseline` you give as a path
  is still used.
- **Use a dedicated repository.** Run the action in a private repository kept for it, whose
  default branch runs no code you do not trust: no workflows from other projects, no build of
  pull request code once it is merged. The action caches its build of Shipshape under a key
  anyone can work out from Shipshape's public source, and later runs start the cached binary
  with the scan token without checking it. Any workflow on the default branch can write to that
  repository's Actions cache, so one that runs untrusted code could replace the binary and get
  the token. `cache: false` builds Shipshape on every run instead (a few minutes longer), so
  nothing from the cache is trusted.
- **The baseline.** A finding at or above `fail-on-new` that is new or worse fails the run, and
  a failed run is never a baseline, so the same finding fails the next run too:
  - A **new** item keeps failing until it is fixed or listed in an `accept` file. An item
    accepted while it was new is in the next baseline, so it does not fail as new when the
    acceptance expires.
  - A **worse** item (more open alerts, a higher severity) keeps failing until it is back at
    its level in the baseline. An `accept` entry does not stop it: the entry covers what was
    reviewed, and the change since then was not.
  - To start again from where things are now, run the workflow once with `baseline: none`. That
    run is not compared, so it passes unless `fail-on` trips, and it becomes the next baseline.
    The example workflow has a `reset-baseline` option for this when you run it by hand.

  If no baseline can be used (the first run, an expired artifact, a file for another
  organization, from a newer Shipshape or one Shipshape cannot read), the log says
  `no baseline: <reason>`, the run is not compared and `fail-on-new` is not applied; if that
  run passes, it becomes the next baseline. `fail-on` applies to everything, with or without a
  baseline.
- **One artifact name per organization.** An artifact name can be uploaded only once in a
  workflow run, and the baseline is found by name. If a matrix or several steps scan more than
  one organization, give each its own `artifact-name`.
- **Keep artifacts longer than the schedule.** The baseline is an artifact of the last passing
  run, kept `retention-days` (30 by default). Keep it longer than the time between runs.
- **Scheduled workflows stop.** In a public repository, GitHub disables scheduled workflows after
  60 days without activity in the repository.
- **Build time.** The first run builds Shipshape, which takes a few minutes on GitHub's hosted
  runners. Later runs restore the build from the Actions cache, which GitHub clears after 7 days
  without use (unless `cache` is `false`). The build runs in the action's own directory, so a
  `rust-toolchain.toml` in your checkout does not choose the Rust it builds with. Hosted Linux and macOS runners have Rust; a self-hosted runner needs Rust, `jq`,
  `unzip` and the GitHub CLI.
- **github.com only.** The action does not take an API URL, so it cannot scan GitHub
  Enterprise Server. Run the `shipshape` command with `--api-url` there instead.

| Input | Default | What it does |
| --- | --- | --- |
| `organization` | | Organization login to scan. Required unless `demo` is true. |
| `token` | | Token that can read the organization, e.g. `secrets.SHIPSHAPE_TOKEN`. Required unless `demo` is true. |
| `fail-on` | | Fail if any check at this severity or above fails. |
| `fail-on-new` | | Fail if something at this severity or above is new or worse than in the baseline. |
| `fail-on-unknown` | `false` | Fail if anything could not be assessed. |
| `accept` | | Path to an accept file. |
| `repo` | | Only these repositories, separated by spaces or commas. |
| `baseline` | `last-passing` | `last-passing`, a path to a `findings.json`, or `none`. |
| `artifact-name` | `shipshape-report` | Report artifact name; the baseline is uploaded as `<name>-baseline`. |
| `retention-days` | `30` | How long to keep both artifacts. |
| `allow-public` | `false` | In a public repository, upload and summarise anyway. |
| `summary` | `true` | Write the job summary. |
| `sarif` | `false` | Also write a SARIF file for [GitHub code scanning](#github-code-scanning); the action never uploads it. |
| `demo` | `false` | Use the fictional demo organization; needs no token. |
| `cache` | `true` | Restore the build from the Actions cache and save it there. `false` builds every run and trusts nothing from the cache. |
| `github-token` | `github.token` | Used only to check visibility and to find and download the baseline. |

| Output | What it holds |
| --- | --- |
| `score`, `grade`, `assessed-percent` | The score out of 100, the grade (A to F) and the share of checks assessed. |
| `new`, `worse`, `fixed` | Counts since the baseline; empty when there was no baseline. |
| `exit-code`, `exit-reason` | Shipshape's exit status and `ok`, `error`, `fail-on`, `fail-on-unknown` or `usage`. |
| `baseline-status` | `none`, `used` or `skipped:<reason>`. |
| `report-dir` | The directory with `report.html`, `findings.json` and `findings.csv` (and `shipshape.sarif` with `sarif: true`). |
| `sarif-file` | The path of the SARIF file; empty when `sarif` is false or no file was written. |

The action fails the step with Shipshape's exit status after the summary and uploads.

Outside the action, `--summary-md FILE` appends a short Markdown summary to `FILE`: the score,
what changed since `--baseline`, how many risks are accepted, failing checks by severity and the
first 15 failing checks with how many items each affects, each linked to its section in
`docs/checks.md`. It is only written when you ask for it. Shipshape leaves out the names of
repositories and people, but the score and failing checks are there.

### GitHub code scanning

`--sarif FILE` also writes the results as [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html),
the format GitHub code scanning and other code analysis tools read. It works with `scan`, `report`
and `demo` (`shipshape demo --sarif demo.sarif` shows the file for the fictional organization).
Each check is a rule. Each failing item is a result, and a workflow check has one result for each
place it found in a workflow file. Critical and high checks are errors, medium ones warnings, and
low and info ones notes; each check's `security-severity` puts it in the matching code scanning
band (9.5, 8.0, 5.5 and 2.0; none for info).

Upload the file to a **private repository that only the people who handle these findings can
access**:

- Anyone with write access to the repository can see its code scanning alerts, and these alerts
  describe the whole organization's weak points.
- Code scanning on a private repository needs GitHub Code Security, a paid product. It is free on
  public repositories, but there the workflow logs, artifacts and alerts shown on pull requests
  are public (the list of alerts still needs write access).

With `sarif: true`, the action writes the file and gives its path as the `sarif-file` output.
Neither Shipshape nor the action uploads it: you add GitHub's upload step to your workflow, and
the job that runs it needs `security-events: write` in your repository. Give that permission to
that job only. The permissions set on a job are all its token gets, so list the others too:

```yaml
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      actions: read           # the baseline; also needed by the upload in a private repository
      security-events: write  # the upload step below, to this repository's code scanning
    steps:
      - uses: Magellan-Security/shipshape@FULL_COMMIT_SHA
        id: shipshape
        with:
          organization: your-org
          token: ${{ secrets.SHIPSHAPE_TOKEN }}
          fail-on-new: high
          sarif: true
      - uses: github/codeql-action/upload-sarif@819595899d1cfe1cc8699600736abce75d59edb3 # v4.39.6
        # always(): a failing gate fails the Shipshape step, which would skip the upload.
        if: always() && steps.shipshape.outputs.sarif-file != ''
        with:
          sarif_file: ${{ steps.shipshape.outputs.sarif-file }}
```

In a public repository the action writes no SARIF file unless `allow-public` is true, so the
output is empty and the upload is skipped. `allow-public` also uploads the report artifact and
writes the job summary, which anyone can read there, so code scanning from a public repository
makes those public too; a private repository avoids that. When the action finds a baseline, it
passes it to Shipshape, which then keeps the results it could not confirm in the file. With
`baseline: last-passing` that baseline is the last passing run, not the previous run, so a
result that only a failed run had, or one from before a `baseline: none` run, is not kept and
can close as fixed when the next run cannot read its data. The same file is also in the report
artifact. Read how the results appear, below, before the first upload: every
result points at the workflow file that runs the action, and GitHub ignores the suppressions on
accepted risks, so dismiss those alerts in GitHub as well.

Outside the action, `shipshape scan your-org --sarif shipshape.sarif` writes the file, and the
same upload step sends it. Shipshape stops with a usage error, and writes no SARIF, when a
`--baseline` file does not exist, so leave `--baseline` out of the first run, or add it only
when the file is there.

How the results appear:

- **Every result points at one file.** One upload goes to one repository, and GitHub places each
  result in a file of that repository, so every result points at the same anchor file in the
  repository that uploads: the workflow that runs Shipshape (read from `GITHUB_WORKFLOW_REF`),
  the path given with `--sarif-anchor PATH`, or `.github/workflows/shipshape.yml`. Shipshape
  cannot check that the file exists there. Where a finding really is, such as
  `web-app/.github/workflows/ci.yml:12`, is in the alert's message, and in the result's
  `shipshape/repo`, `shipshape/path` and `shipshape/line` properties for other tools.
- **Each organization needs its own category**, or uploads to the same repository replace each
  other's alerts. Shipshape sets it to `shipshape/<org>/` (`automationDetails.id`, which takes
  precedence over the upload action's `category` input), so keep one organization per file.
- **Accepted risks stay in the file.** An item covered by `--accept` carries a SARIF suppression
  (status `accepted`, with your reason). GitHub code scanning ignores suppressions, so dismiss
  these alerts in GitHub as well. They are never left out: a result missing from an upload closes
  its alert as fixed.
- **Unknown is not fixed.** A check that could not be fully assessed is a note under the rule
  `SHIP-COVERAGE`, which closes once the data can be read; the Coverage gaps are also listed in
  the run's `toolExecutionNotifications`, which GitHub ignores. When data cannot be read, findings
  in it are missing and their alerts would close as fixed. With `--baseline`, Shipshape keeps
  those results in the file, marked "not confirmed this run". This holds run after run when each
  run's `findings.json` is the next run's baseline: what a run could not confirm counts as failing
  in the next comparison. Without `--baseline`, Shipshape prints a warning.
- **Alerts are matched across runs** by a fingerprint of the check, repository and item (for a
  workflow, the file and what was found there, not the line number), so editing a file does not
  reopen them.
- **Limits:** GitHub shows the 5,000 most severe results of a run, and rejects a run with more
  than 25,000 results or a file over 10 MB gzip-compressed. Shipshape warns when a file may run
  into these.

### Authentication

Shipshape looks for a token in `SHIPSHAPE_TOKEN`, `GH_TOKEN`, then `GITHUB_TOKEN`, and
otherwise asks the GitHub CLI (`gh auth token`). Tokens are never accepted on the command line.

| Token | What you get |
|---|---|
| Classic token with `repo` and `read:org`, run by an organization owner | Almost everything |
| Add `admin:org` | Organization-level Actions policy, secrets, runners, runner groups and fork pull request defaults, the bypass lists of organization rulesets, and who holds each organization role |
| Add `admin:org_hook` | Organization webhooks |

The `admin:` scopes are optional. They would also let a token change settings, which Shipshape
never does; for a token that cannot, use a fine-grained one. A link that prefills a classic token
with `repo` and `read:org` only:
[new classic token](https://github.com/settings/tokens/new?scopes=repo,read:org&description=shipshape) (not documented by GitHub; it may change).

A fine-grained token (with the organization as resource owner) or a GitHub App works too. Give it
access to all repositories and these read-only permissions, named as on GitHub's settings page.

The quickest way to make one is `shipshape token your-org`: it prints a link to GitHub's token
page with the organization, a 7-day expiry and these permissions filled in, and the steps,
without contacting GitHub. The same link without the organization:

**[Create a read-only fine-grained token with exactly these permissions](https://github.com/settings/personal-access-tokens/new?name=shipshape-read-only&description=Read-only%20audit%20by%20Shipshape.%20Choose%20All%20repositories%20below.&expires_in=7&members=read&organization_administration=read&organization_custom_org_roles=read&organization_hooks=read&organization_secrets=read&organization_self_hosted_runners=read&metadata=read&contents=read&administration=read&secrets=read&repository_hooks=read&actions=read&vulnerability_alerts=read&secret_scanning_alerts=read&security_events=read)**
(github.com). The link opens GitHub's token page with the name, a 7-day expiry and the read
permissions below filled in; Shipshape never sees the token. On that page:

1. Pick the organization as **Resource owner**.
2. Under **Repository access**, choose **All repositories** (or the repositories to audit). The
   link cannot choose them, and private repositories the token is not given are left out of
   the scan.
3. Generate the token and put it in `SHIPSHAPE_TOKEN`, for example with
   `read -rs SHIPSHAPE_TOKEN && export SHIPSHAPE_TOKEN` so it stays out of your shell history.

A token reads only what the account that creates it can read, so organization settings, secrets
and webhooks need an organization owner to create it. By default an organization owner must
approve each fine-grained token, and until then it reads only public resources, so a member's
scan would show little; a token created by an owner is approved straight away. Owners can also
cap how long tokens may live or block personal access tokens altogether.

| Permission | What it reads |
|---|---|
| Members (organization): read | Owners, members and their two-factor status, outside collaborators, invitations, who holds each organization role |
| Administration (organization): read | Installed GitHub Apps, organization Actions policy and its list of allowed actions, workflow token and fork pull request defaults, code security configuration defaults |
| Custom organization roles (organization): read | The list of organization roles |
| Webhooks (organization): read | Organization webhooks |
| Secrets (organization): read | Organization Actions secret names |
| Self-hosted runners (organization): read | Organization self-hosted runners and runner groups |
| Metadata (repository): read | Repository settings, rulesets, collaborators, private vulnerability reporting |
| Contents (repository): read | Workflow files and their dependency lockfile, CODEOWNERS, SECURITY.md, Dependabot and Renovate configuration |
| Administration (repository): read | Branch protection and who is exempt from its force-push block, deploy keys, Dependabot alert and code scanning setup, Actions policy and its list of allowed actions, workflow token and fork pull request settings, self-hosted runners |
| Secrets (repository): read | Repository Actions secret names |
| Webhooks (repository): read | Repository webhooks |
| Actions (repository): read | Deployment environments |
| Dependabot alerts (repository): read | Open Dependabot alerts |
| Secret scanning alerts (repository): read | Open secret scanning alerts, and closed ones from a push protection bypass |
| Code scanning alerts (repository): read | Open code scanning alerts |

The Actions supply-chain checks read public data that needs no scope or permission: GitHub's
advisory database for actions, whether each action's repository is archived, and, for an action
with an advisory that a workflow pins to a commit, its release tags.

GitHub's documentation lists no fine-grained permission for the paid-feature billing figures,
so those may show as not read. A workflow's own `GITHUB_TOKEN` only reaches its repository and
cannot be given organization permissions: in GitHub Actions, put a dedicated token in
`SHIPSHAPE_TOKEN`. Pass a GitHub App's token there too (for example one from
`actions/create-github-app-token`): in a workflow, Shipshape takes an App token found in
`GH_TOKEN` or `GITHUB_TOKEN` to be the workflow's own and hedges its advice.

When something was refused, the terminal summary and `--summary-md` name the scopes to add
(`gh auth refresh -s ...`) or the permissions to give, and the report's Coverage section does
the same for each area. On github.com, the Coverage section also links to the prefilled page for
a new read-only fine-grained token (a link cannot add permissions to the one in use); it fills the
refused areas when an organization owner creates it.

It is best run by an organization owner. A member sees less, and Shipshape will say so: anything it
could not read is listed under **Coverage** in the report and the affected checks are marked
"could not be assessed". Private repositories the token cannot see are not listed at all, so
they cannot be marked on a check: when Shipshape can tell they are missing (a classic token
without `repo`, or fewer private repositories than the organization has), the report, the terminal
summary and `--summary-md` say so, and `--fail-on-unknown` exits `3`. The same happens when it cannot
tell: GitHub does not give every token the organization's private repository count, and without
it Shipshape cannot confirm that it saw every repository, even in an organization that has no private
ones. Two kinds of run do not need the count: one limited with `--repo`, and one by an organization
owner with a classic token that has `repo` and `read:org`. Shipshape never reports a pass for something it
could not see.

For GitHub Enterprise Server, pass `--api-url https://HOST/api/v3`. For any host other than
github.com, `GH_TOKEN` and `GITHUB_TOKEN` are ignored so a github.com token is not sent to it;
use `SHIPSHAPE_TOKEN`, `GH_ENTERPRISE_TOKEN`, `GITHUB_ENTERPRISE_TOKEN` or
`gh auth login --hostname HOST`.

### Plans and paid features

Some fixes depend on what the organization pays for. Shipshape reads the organization's plan
and, from the billing API, whether GitHub Secret Protection and GitHub Code Security are in
use. A failing check whose fix needs more than the organization has is tagged, for example
"Needs GitHub Enterprise Cloud" or "Needs GitHub Code Security (paid, not active here)", with
what can be done on the current plan. The plan and product use are also listed under Coverage.

## The report

- **Overview**: a score, failing checks by severity, what to fix first, and each area at a glance.
- **Attack paths**: routes that several findings make together, and the fixes that close them
  ([more below](#attack-paths)).
- **Findings**: every check with why it matters, exactly what is affected, how to fix it and a
  reference. Filter by severity, area or repository, or search.
- **Repositories, People, Apps, keys & webhooks**: the inventory behind the findings.
- **Actions inventory**: every action the workflows use across the organization, with how many
  repositories and workflows use it, how many uses are pinned to a commit, whether its
  repository is archived, and the published advisories that name it (affected range, first
  patched version, link).
- **Coverage**: who the scan ran as, what was refused and how to include it next time, and what
  Shipshape does not look at.

It follows your light or dark preference, saves as a paginated PDF, and reads the same with
JavaScript disabled (the script only adds filtering and sorting).

### Attack paths

A low finding can be the link that holds a serious route together. Shipshape looks for four known
ones: a stranger's pull request reaching private repositories through a shared runner, a stranger's
comment or pull request changing a default branch, an account that can change code and has no
second factor, and read access being enough to get a private repository's secrets. Each path names
the repository, job, runner group or person behind every step and what it assumes. A fix is credited
only when it closes every way through a step, including ways Shipshape could not settle; a route
that rests on something unsettled is listed as not fully assessed rather than dropped.

The rules are fixed and run on the data already read: no AI, no network, and no effect on the
findings, the score, exit codes, SARIF or baselines. A path is not proof, and finding none does not
mean there is none. The rules are in [docs/attack-paths.md](docs/attack-paths.md).

### The score

Each check carries a weight by severity (critical 10, high 6, medium 3, low 1, info 0). A
passing check earns its weight; a failing one earns the share of what it looked at that passed.
Open-alert checks (SEC-001 to SEC-003) earn nothing while any alert is open.
The score is earned over possible, as a percentage. A score of 100 means no weighted check
(critical to low) is failing; any one that fails caps the score at 99. Checks that could not be
assessed are left out, and if less than half of the checks (by weight) could be assessed there is
no score at all. Use it to track one organization over time. It is not a certification.

## How it is built

- **Read-only by construction.** The client sends `GET` requests and GraphQL queries. It
  refuses mutations and has no code path that writes.
- **Your data stays with you.** Shipshape talks to the GitHub API and nothing else. There is
  no telemetry.
- **It does not collect what it does not need.** Secret values are never requested (GitHub
  does not expose them, and alert details are fetched with `hide_secret`). Webhook URLs are
  reduced to scheme and host before they are stored, because paths and query strings carry
  tokens.
- **The report treats GitHub data as hostile.** Repository names, descriptions and alert
  titles are escaped; links are only made for `https://` URLs; the page ships a
  Content-Security-Policy that allows only its own inline style and script, by hash. In the
  SARIF file, GitHub text has its control characters removed and its square brackets replaced,
  so it cannot add links to an alert, and every alert title starts with the check's own title.
- **Few dependencies.** `ureq`, `serde`, `serde_json`, `clap`, `sha2`, `base64`, `anyhow`.

## What it does not do

- OAuth app policy, SAML single sign-on and enterprise-level settings. Shipshape does not
  read them.
- Personal access tokens and SSH keys that members hold.
- The audit log, so no dormant-member or anomaly detection.
- Scanning your code. Shipshape reports whether GitHub's scanners are on and what they found.
- Full workflow analysis. Workflow files are read line by line, not parsed as YAML. It catches
  the common dangerous patterns; pair it with a dedicated workflow linter such as
  [zizmor](https://github.com/zizmorcore/zizmor) for depth.
- Ruleset bypass lists are read where GitHub shows them (to repository admins for repository
  rulesets and to organization owners for organization rulesets). Elsewhere the
  administrator-bypass check is marked not assessed for that repository, unless another rule on
  the branch already shows a bypass. Bypass by enterprise owners is not considered.
- Organizations with thousands of repositories will hit the API rate limit (about 16 requests
  per repository, plus one for each ruleset that protects a default branch). Use `--repo` to
  scope a run.

## Development

```
cargo test                      # unit tests, including the demo organization
cargo clippy --all-targets -- -D warnings
cargo run -- demo               # render the report without touching GitHub
cargo run -- checks --markdown > docs/checks.md
cargo run -- checks --incidents --markdown > docs/incidents.md
```

Checks live in `src/checks/`. A check is a pure function of a snapshot (`src/model.rs`); it
never calls the network, so every check can be tested against a fixture. The fictional
organization in `src/demo.rs` fails nearly every check and is the main test fixture: a new
check should fail there. [CONTRIBUTING.md](CONTRIBUTING.md) has the rules a change has to keep.

## Security

To report a vulnerability in Shipshape, see [SECURITY.md](SECURITY.md). Please do not open a
public issue, and never attach a report from a real organization.

## License

Apache-2.0. See [LICENSE](LICENSE).
