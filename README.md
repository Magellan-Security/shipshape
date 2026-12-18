# Shipshape

[![CI](https://github.com/Magellan-Security/shipshape/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Magellan-Security/shipshape/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange)](Cargo.toml)
[![Read-only: never writes to GitHub](https://img.shields.io/badge/GitHub%20access-read--only-2f4be0)](#how-it-is-built)

**A read-only security audit of your GitHub organization: one command, one self-contained HTML
report that says what to fix first and how.**

**[Open the live demo report](https://magellan-security.github.io/shipshape/demo/)** for a
fictional organization, in your browser: no install, no token.

## Quick start

You need [Rust](https://rustup.rs) 1.88 or newer, a C compiler, and the
[GitHub CLI](https://cli.github.com) to sign in (or [a token](#authentication)).

```
cargo install --locked --git https://github.com/Magellan-Security/shipshape
shipshape demo           # a fictional organization, no sign-in needed
gh auth login            # skip if `gh auth status` shows you signed in
shipshape scan your-org  # your organization's login, as in github.com/your-org
```

If `cargo` or `shipshape` is not found, open a new terminal or run
`export PATH="$HOME/.cargo/bin:$PATH"`. No Rust? Build and run it with
[Docker](#docker-no-rust-needed), or install the [Homebrew formula](#homebrew-builds-from-source),
which brings its own.

The report opens in your browser and is saved in `shipshape-reports/` in the current folder. It
lists your organization's weak points, so do not commit it. The default `gh auth login` is enough
to start, and the report is most complete for an organization owner. Whatever could not be read is
listed under Coverage with how to include it.

<a href="https://magellan-security.github.io/shipshape/demo/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/report-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/report.png">
    <img alt="The Shipshape report for a fictional organization: the score, the checks to fix first, Seen in the wild and attack paths" src="docs/report.png">
  </picture>
</a>

## What you get

Shipshape reads your organization's settings, people, repositories, workflows, apps, keys and
webhooks through the GitHub API, runs 71 checks, and tells you what to fix first and how. It
never writes to GitHub.

- **71 checks in seven areas**, from two-factor and branch protection to workflow injection and
  self-hosted runners ([what it checks](#what-it-checks)). Every finding says what is wrong, why
  it matters, exactly what is affected and how to fix it.
- **Attack paths**: where separate findings add up to one route an attacker could take, such as
  a stranger's pull request reaching private repositories through a shared runner, with the fixes
  that close each route ([more](#attack-paths)).
- **Seen in the wild**: a failing check whose pattern played a part in a public supply-chain
  incident is marked, with the incident and its sources ([the incidents](#seen-in-the-wild)).
- **SARIF for GitHub code scanning**: `--sarif` writes a file that GitHub code scanning shows as
  alerts, matched from one run to the next ([details](#github-code-scanning)).
- **A GitHub Action** that scans from a workflow, for example weekly, writes a job summary, and
  can fail only on what is new or worse than the last passing run ([details](#in-github-actions)).
- **Docker and Homebrew**, both built from this repository, as well as Cargo ([install](#install)).
- **A check catalogue**: every check has a section in [docs/checks.md](docs/checks.md) with why it
  matters, how to fix it, plan requirements and references, and each finding links to it.
- **Token links**: `shipshape token your-org` prints a link to GitHub's token page with
  read-only permissions filled in, and the report's Coverage section says which permission would
  fill each gap ([authentication](#authentication)).
- **For CI and tracking**: `findings.json` and `findings.csv`, gates on severity, comparison with
  an earlier run, and accepted risks with a reason and an end date ([use](#use)).
- **Your data stays with you.** Shipshape talks to the GitHub API and nothing else: no telemetry,
  no sign-up, and the report loads nothing from the network ([how it is built](#how-it-is-built)).

It is built by [Magellan Security](https://www.magellansec.com) for the teams we work with:
startups whose GitHub organization grew faster than anyone had time to configure it.

## What it checks

| Area | Examples |
|---|---|
| Identity & access | Two-factor requirement and stragglers, base permission, owner count, non-owners with organization-wide admin through organization roles, outside collaborators with admin, stale invitations, members without a linked single sign-on identity, owners with no recorded action in the audit log (GitHub Enterprise Cloud), and with SAML single sign-on, authorized tokens with no expiry date or not accessed recently |
| Organization settings | Who can create public repositories, change visibility, delete or fork; security defaults for new repositories; security-relevant changes in the last 30 days to confirm, from the audit log (GitHub Enterprise Cloud) |
| Branch protection | Unprotected default branches, missing reviews, force pushes (and who is exempt from the block), admin bypass (classic rules and ruleset bypass lists, including organization and enterprise owners), code owner review not required (classic protection and rulesets together) |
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
export SHIPSHAPE_TOKEN="$(gh auth token --hostname github.com)"   # or a token you made, see Authentication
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
  `1`) changes when the layout does. `version` is Shipshape's version and `commit` the Git
  commit it was built from (`-dirty` when the source had uncommitted changes), or null for a
  build without a Git checkout, such as the Docker image or the GitHub Action. `gaps` lists
  what could not be read (the Coverage section), and `hidden_repositories` is set when the
  token could not see every private repository (`count` is null when GitHub did not say how
  many) or, with `"verified": false`, when Shipshape could not confirm that it saw them all.
  Each finding's `partly_assessed` is `true` when part of what the check looks at could not be
  read; a `pass` with it set found nothing in what was read and is not a clean result.
  `attack_paths` has the [attack paths](#attack-paths). With `--baseline` it also has a
  `baseline` section listing what is new, worse, fixed and not re-checked (`unconfirmed`), and with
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
It is **fixed** when it no longer fails, and **not re-checked** when this run could not tell: the
check, or that repository for this check, could not be read this time (even if the check passes on
the rest), part of the check could not be read, the repository is missing and this run cannot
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

The action builds Shipshape at the commit you pin, scans with a token that only the scan step
sees, writes the job summary and uploads the report. By default it compares each run with the
last run of the same workflow that passed, so `fail-on-new` fails only on what is new or worse.
Before you use it:

- **Pin a commit.** Shipshape has no tags or releases yet, so replace `FULL_COMMIT_SHA` with a
  40-character commit SHA, for example the current one on `main`:
  `gh api repos/Magellan-Security/shipshape/commits/main --jq .sha`.
- **Use a dedicated token** in a secret (see [Authentication](#authentication)). The workflow's
  own `GITHUB_TOKEN` cannot read an organization.
- **Use a private repository kept for it.** Anyone who can read a workflow run can read its job
  summary and artifacts, which name repositories and what fails in them; in a public repository
  the action uploads nothing unless you set `allow-public: true`. Later runs also start the
  build of Shipshape that an earlier run left in the Actions cache, so the default branch of that
  repository should run no code you do not trust (or set `cache: false`).

Inputs, outputs, how the baseline works and the limits are in
[docs/github-action.md](docs/github-action.md). A full weekly workflow is in
[`examples/workflows/shipshape-weekly.yml`](examples/workflows/shipshape-weekly.yml).

### GitHub code scanning

`--sarif FILE`, or `sarif: true` in the action, writes the results as
[SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) for GitHub code
scanning. Each check is a rule and each failing item a result, matched across runs so that editing
a workflow file does not reopen its alerts. Neither Shipshape nor the action uploads the file: you
add GitHub's `upload-sarif` step.

Upload it to a private repository that only the people who handle these findings can access: the
alerts describe the whole organization's weak points. Code scanning on a private repository needs
GitHub Code Security, a paid product. Every result points at one file in the repository that
uploads, and GitHub ignores the suppressions on accepted risks, so read
[how the results appear](docs/github-action.md#github-code-scanning) before the first upload.

### Authentication

Shipshape looks for a token in `SHIPSHAPE_TOKEN`, `GH_TOKEN`, then `GITHUB_TOKEN`, and
otherwise asks the GitHub CLI for its token for the host being scanned
(`gh auth token --hostname github.com`). Without one, it says which of these it tried and what
to do next. Tokens are never accepted on the command line.

| Token | What you get |
|---|---|
| Classic token with `repo` and `read:org`, run by an organization owner | Almost everything |
| Add `admin:org` | Organization-level Actions policy, secrets, runners, runner groups and fork pull request defaults, the bypass lists of organization rulesets, and who holds each organization role |
| Add `admin:org_hook` | Organization webhooks |
| Add `read:audit_log` (GitHub Enterprise Cloud) | Security-relevant changes from the audit log (ORG-007) and owners with no recorded action (IAM-012). This scope only reads |

The `admin:` scopes are optional. They would also let a token change settings, which Shipshape
never does; for a token that cannot, use a fine-grained one. On Enterprise Cloud with SAML single
sign-on, `read:org` and an organization owner are enough to read the tokens and SSH keys members
have authorized and which members have a linked SAML identity; `admin:org` is not needed for
them. A link that prefills a classic token with `repo` and `read:org` only:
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
| Members (organization): read | Owners, members and their two-factor status, outside collaborators, invitations, who holds each organization role, single sign-on identities members have linked |
| Administration (organization): read | Installed GitHub Apps, organization Actions policy and its list of allowed actions, workflow token and fork pull request defaults, code security configuration defaults, and on GitHub Enterprise Cloud the audit log and, with SAML single sign-on, the tokens and SSH keys members have authorized |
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
advisory database for actions, whether each action's repository is archived, and the release
tags of an action with an advisory that a workflow pins to a commit or uses by a short tag such
as `@v1` that may point at an affected release (at most 100 actions in a scan).

Single sign-on identities are shown to organization owners: GitHub documents `read:org` for a
classic token and Members read for a GitHub App, and does not say whether a fine-grained token
is shown them. IAM-011 compares them with the full member list, which GitHub returns, concealed
members included, only to a member of the organization, so run it as an owner: a GitHub App's
token is not a member, and the check then says it could not be assessed. They are not asked for
on Free and Team, which cannot have SAML. Whether the organization's IP allow list is on, and whether it belongs to an
enterprise account, are read for the Coverage section only; GitHub does not document who can
read them, and no check depends on them.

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
`gh auth login --hostname HOST`. Shipshape expands YAML anchors and aliases, which GitHub
documents for github.com and GitHub Enterprise Cloud; on a server that does not accept them, it
may list findings in a workflow the server would not run.

### Plans and paid features

Some fixes depend on what the organization pays for. Shipshape reads the organization's plan
and, from the billing API, whether GitHub Secret Protection and GitHub Code Security are in
use. A failing check whose fix needs more than the organization has is tagged, for example
"Needs GitHub Enterprise Cloud" or "Needs GitHub Code Security (paid, not active here)", with
what can be done on the current plan. The plan and product use are also listed under Coverage.

SAML single sign-on, the list of tokens and SSH keys members have authorized for it, and the
audit log API exist only on GitHub Enterprise Cloud. On Free and Team the five checks that read
them (IAM-011, IAM-013, IAM-014, ORG-007 and IAM-012) are all marked not applicable, tagged
"Needs GitHub Enterprise Cloud", with what can be done on that plan, and Shipshape asks GitHub
for none of that data. Not applicable is not a pass: it means GitHub has nothing to show on that
plan. IAM-008 is different: it reads a setting that every plan has, so on Free and Team it fails,
tagged, when repository administrators can invite outside collaborators.

GitHub offers the audit log API only on GitHub Enterprise Cloud (and Enterprise Server), and
only to organization owners. On Free and Team, ORG-007 and IAM-012 are marked not applicable
with that reason, tagged "Needs GitHub Enterprise Cloud", and no audit log request is sent; an
owner can still review the audit log in the web interface. On Enterprise Cloud it is read with
at most one request per kind of change (25) and one per owner (at most 25). A first request
GitHub refuses (401, 403, 404 or the rate limit) stops the rest; a server or network error
leaves out only that request. GitHub's reference says a classic token needs `admin:org` to see
an organization's full details, and a GitHub App the Organization plan permission to see its
plan, so a narrower token may not be shown the plan. Shipshape then sends one audit log
request, and if GitHub refuses it both checks are unknown, with the reason under Coverage.
IAM-012 looks up at most 25 owners; the rest are counted as not assessed. If an owner it looked
up has no recorded action, it fails, marked partly assessed. If it finds none, it passes, marked
partly assessed, with fewer than 50 owners; with 50 or more, at least as many are left unread as
were looked up, and it is marked unknown. Either way, review the owners it did not look up by hand.

## The report

- **Overview**: a score, failing checks by severity, what to fix first, and each area at a glance.
- **Attack paths**: routes that several findings make together, and the fixes that close them
  ([more below](#attack-paths)).
- **Findings**: every check with why it matters, exactly what is affected, how to fix it and a
  reference. Filter by severity, area or repository, or search. A check that found nothing but
  could not read all of what it looks at is listed as partly assessed, never as clear.
- **Repositories, People, Apps, keys & webhooks**: the inventory behind the findings.
- **Actions inventory**: every action the workflows use across the organization, with how many
  repositories and workflows use it, how many uses are pinned to a commit, whether its
  repository is archived, and the published advisories that name it (affected range, first
  patched version, link).
- **Coverage**: who the scan ran as, what was refused and how to include it next time, whether
  the organization has its own single sign-on identity provider and IP allow list, and what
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
check earns its weight times the share of what it looks at that was read and passed: a passing
check read in full earns all of it, and what could not be read earns nothing, so a failing
repository that becomes unreadable does not raise the score, and repositories the token cannot
see lower it. Open-alert checks (SEC-001 to SEC-003) earn nothing while any alert is open.
The score is earned over possible, as a percentage. A score of 100 means no weighted check
(critical to low) is failing or only partly assessed; any one that is caps the score at 99.
Checks that could not be assessed (nothing read, or half or more of what they look at unread) are
left out: the share of checks assessed (`assessed_percent`) drops instead of the score. So when
more data goes missing and a partly assessed check crosses that line, it leaves the score and the
score can rise; the report lists the check under "Could not be assessed", never as fixed. If less
than half of the checks (by weight) could be assessed there is no score at all. Use it to track
one organization over time. It is not a certification.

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
- **Few dependencies.** `ureq`, `serde`, `serde_json`, `clap`, `sha2`, `base64`, `anyhow`,
  `saphyr-parser`.

## What it does not do

- OAuth app access restrictions. GitHub's API does not show this setting. On GitHub Enterprise
  Cloud the audit log records when it changes, but only within its retention period; ORG-007
  lists the restrictions turned off in the last 30 days. Check Organization settings →
  Third-party Access → OAuth app policy by hand. New organizations have it on by default.
- Whether SAML single sign-on is required. GitHub's API shows whether the organization has its
  own identity provider and which members have linked to it, not the requirement itself.
  Shipshape lists members without a linked identity (IAM-011). SAML set on an enterprise account
  and Enterprise Managed Users are not visible to an organization's token.
- Enterprise policies. GitHub shows enterprise settings only to enterprise owners. Where an
  enterprise setting appears in the organization's own data (inherited runner groups, enterprise
  organization roles, enterprise rulesets), Shipshape reads it there. An enterprise IP allow
  list or an identity provider's allow list is not visible.
- Personal access tokens and SSH keys, except in organizations that use SAML single sign-on:
  there GitHub lists the ones members have authorized for the organization, and Shipshape
  checks them for no expiry date and no recent recorded access. Outside collaborators' tokens
  are never listed. Elsewhere GitHub offers no such list to an organization-level token:
  fine-grained tokens can be listed only by a GitHub App, and the full inventory is an
  enterprise-owner export. Token policies (restricting classic tokens, approving fine-grained
  ones, maximum lifetimes) and SSH certificate authorities have no API to read.
- The audit log beyond a fixed list of security-relevant changes and owner activity (GitHub
  Enterprise Cloud only). Shipshape does not look for unusual activity, and it cannot list
  dormant members: GitHub's dormant-user report is an enterprise report with no organization API. Secret
  scanning changes made through code security configurations are not interpreted.
- The contents of your code. Shipshape reads settings and workflow files; it does not scan source
  for secrets or vulnerabilities. It reports whether GitHub's scanners are on and what they have
  found.
- Full workflow analysis. Workflow files are parsed as YAML (aliases expanded, flow style and
  quoting resolved) and searched for known patterns. Shipshape does not run them or evaluate
  expressions, and does not read reusable workflows or composite actions in other repositories.
  A file its parser rejects is read line by line instead, and a file over its size, depth or
  alias limits, or a JSON-style file it cannot parse, is not assessed; each is listed under
  Coverage. A dedicated workflow linter such as [zizmor](https://github.com/zizmorcore/zizmor)
  goes deeper.
- Actions policies for events. Since 2 December 2026 GitHub blocks `pull_request_target` in
  public repositories unless an Actions policy allows it. Shipshape does not read those
  policies, so ACT-001 still lists such a workflow (and says GitHub blocks it by default), and
  an attack path that rests on it is listed as not fully assessed.
- Some ruleset bypass lists. GitHub returns a ruleset's bypass list only to people who can edit
  that ruleset (for example repository admins for a repository ruleset, organization owners for
  an organization ruleset and enterprise owners for an enterprise ruleset), and only when the
  token allows it: a classic token needs `admin:org` for an organization ruleset. Where a list is
  hidden, the administrator-bypass check is marked not assessed for that repository, unless
  another rule on the branch already shows a bypass. GitHub does say whether the account running
  the scan can bypass each ruleset, and the report repeats that answer where it is plain (an
  organization owner who cannot, or an account that can at any time). It is never counted as a
  pass: it describes one account, not the list. Bypasses that already happened (Rule Insights)
  are not read.
- Organizations with thousands of repositories will hit the API rate limit (about 16 requests
  per repository, plus one for each ruleset that protects a default branch, and up to 50 audit
  log requests on Enterprise Cloud, an endpoint GitHub also limits to 1,750 an hour). Use
  `--repo` to scope a run.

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
