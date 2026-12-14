# Changelog

All notable changes to Shipshape are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and Shipshape uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Shipshape has not had a release yet. This section describes what is on `main` today
(`Cargo.toml` version `0.1.0`).

### Added

- `shipshape scan <org>`: a read-only audit of a GitHub organization through the GitHub API
  (`GET` requests and GraphQL queries only), with 66 checks in seven areas:
  - Identity & access: two-factor requirement and members without it, base permission, owner
    count, outside collaborators with admin, stale invitations, people and teams who are admins
    of every repository or CI/CD admins through organization roles.
  - Organization settings: who can create public repositories, change visibility, delete,
    transfer or fork; security defaults for new repositories; public Pages.
  - Branch protection: unprotected default branches, reviews, force pushes, administrator
    bypass (classic rules and ruleset bypass lists), status checks, stale approvals, code owners.
  - Code security: open secret scanning, Dependabot and code scanning alerts; scanners and push
    protection switched off; security policy and private vulnerability reporting on public
    repositories; no automated dependency updates (Dependabot or Renovate).
  - Actions & CI/CD: `pull_request_target` checkouts of untrusted code, script injection,
    unpinned third-party actions, writable default tokens, `write-all`, self-hosted runners on
    public repositories, organization runner groups that public repositories can use, lists of
    allowed actions that contain `*`, permissive organization Actions defaults, secrets or write tokens sent
    to fork pull requests, first-time contributor approval, old secrets, unprotected production
    environments.
  - Apps, keys & webhooks: apps with administrative or code write access, write deploy keys,
    unused keys, webhooks without TLS verification or a secret.
  - Repository hygiene: dormant repositories, public repositories to confirm.
- A self-contained HTML report (`report.html`) with an overview and score, findings with why
  each matters and how to fix it, inventories of repositories, people, apps, keys and webhooks,
  and a Coverage section listing what could not be read and why, naming the classic scope or
  fine-grained permission to add (also in the terminal summary and the job summary). It follows the light or dark
  preference, works without JavaScript, and loads nothing from the network.
- Attack paths: four fixed rules that join findings into routes an attacker could take (a shared
  self-hosted runner, a stranger's comment changing a default branch, an account without a second
  factor, a fork of a private repository getting its secrets). The report lists them after the
  overview with the fixes that close them, `findings.json` has them under `attack_paths`, and the
  terminal counts them. A fix is credited only when nothing goes round it, and a route that rests
  on something unsettled is listed as not fully assessed. Paths change no finding, score, exit
  code, SARIF file or baseline. See `docs/attack-paths.md`.
- `report.pdf`, made offline with a Chrome, Chromium, Edge or Brave already on the machine
  (`SHIPSHAPE_BROWSER` to choose one, `--no-pdf` to skip it).
- `findings.json` (with a `format` field) and `findings.csv` for scripts, spreadsheets and
  trackers.
- `--save-snapshot` and `shipshape report snapshot.json` to re-run the checks on saved data
  without calling GitHub.
- CI gates: `--fail-on <severity>` (exit 2) and `--fail-on-unknown` (exit 3); usage errors exit
  64.
- `--baseline` and `--fail-on-new`: compare with an earlier `findings.json` and report what is
  new, worse, fixed or could not be confirmed.
- `--accept`: a file of accepted risks, each with a reason and an optional expiry date.
- `--summary-md`: a Markdown job summary for GitHub Actions, without names of repositories or
  people.
- Plan awareness: findings whose fix needs a plan or paid product the organization does not
  have are tagged, for example "Needs GitHub Enterprise Cloud".
- `--repo` to scope a run, `--api-url` for GitHub Enterprise Server, and `shipshape demo` to see
  the report for a fictional organization.
- `shipshape checks` (and `--markdown`, which generates `docs/checks.md`).
- A live demo report on GitHub Pages, rebuilt from `main` by `.github/workflows/pages.yml`
  (landing page in `site/`). The demo organization, its people and the publishers of its
  third-party actions use logins GitHub cannot issue; GitHub's own `actions/*` appear as in any
  workflow. Its links go to the reserved `github.example` host, GitHub's documentation and
  advisory database, this repository and the sources of the public incidents it cites, and a
  test fails on any other link.
- Running without a Rust toolchain: a `Dockerfile` (distroless, non-root) and a HEAD-only
  Homebrew formula in `Formula/`, both building from this repository. Nothing is published.
- `docs/checks.md` is a check catalogue: one section per check with why it matters, how to fix
  it, the plan it needs and references, under an anchor that never changes. Each finding in the
  report and each row of the job summary links its check ID to that section.
- ACT-019: privileged workflows (`pull_request_target`, `workflow_run`, `issue_comment`) that
  download another run's artifacts into the workspace and then run something there, including
  `actions/download-artifact` 4.0.0 to 4.1.2 and `dawidd6/action-download-artifact` versions
  that search forks' runs.
- Actions supply chain: ACT-017 lists workflows that use an action version a published GitHub
  advisory names as affected (matched as GitHub does, including actions pinned to a commit
  through the release tag on that commit), and ACT-018 lists actions whose repository is
  archived. The report gains an Actions inventory: each action, where it is used, how it is
  pinned, whether it is archived and the advisories that name it.
- Leaked secrets ranked by urgency: SEC-001 orders repositories by what GitHub reports about
  their open secret alerts (active, publicly leaked, pushed past push protection, found in
  several repositories) and shows it as tags. SEC-012 lists push protection that anyone with
  write access can bypass, and SEC-013 lists secrets pushed past push protection and closed as
  test values or false positives.
- "Seen in the wild": failing checks whose pattern played a part in a public supply-chain
  incident (Ultralytics, tj-actions/changed-files, Nx, PostHog) say so in the report, with
  sources, and `findings.json` lists the incident ids. `shipshape checks --incidents
  --markdown` generates `docs/incidents.md`.
- `--sarif FILE` (and `--sarif-anchor PATH`): the findings as SARIF 2.1.0 for GitHub code
  scanning or another SARIF reader, from `scan`, `report` and `demo`. Checks that could not be
  fully assessed appear as notes under the rule `SHIP-COVERAGE`, accepted risks carry a
  suppression, and with `--baseline` items that could not be confirmed keep their results. In
  `findings.json`, an item of a workflow check lists every place it was found as `hits`, and
  what a run could not confirm counts as failing when its file is the next `--baseline`.
- A composite GitHub Action (`action.yml`): builds Shipshape at the pinned commit, scans with a
  token only the scan step sees, and with `baseline: last-passing` fails only on what is new or
  worse than in the last passing run. Uploads nothing in a public repository unless
  `allow-public` is set. Example in `examples/workflows/shipshape-weekly.yml`.
- The action's `sarif` input writes a SARIF file and gives its path as the `sarif-file` output,
  for a `github/codeql-action/upload-sarif` step in the workflow. The action uploads nothing
  itself, and in a public repository writes no SARIF file unless `allow-public` is set.
- Prefilled read-only token links: `shipshape token <org>` (offline) prints GitHub's link for a
  new fine-grained token with every read permission Shipshape uses and a 7-day expiry, the
  README links the same template, and the report's Coverage section links one when something
  could not be read for lack of a read permission. Only read permissions from a fixed list
  reach a link. Shipshape never sees or stores the token.
- Report layout on phones and in the PDF: on a narrow screen each Actions inventory row stacks
  with its column names instead of scrolling sideways, and in `report.pdf` the "Seen in the
  wild" panel breaks between incidents instead of moving whole to the next page.
- BP-004 also fails when force pushes are blocked but someone is exempt: the people, teams
  and apps a classic branch protection rule lets force push (read over GraphQL, kind and name
  only), or teams, apps and deploy keys a blocking ruleset lets bypass it at any time. Role-wide
  bypass stays with BP-005. A list that could not be read leaves the repository unknown, with
  a Coverage row.

### Fixed

- ACT-019 also lists a `gh run download` into the workspace followed by a command in the same
  step that can run a file (not `cd`, `echo` or another `gh run` command), and a
  `dawidd6/action-download-artifact` whose `allow_forks` is an expression or a block scalar (not
  worked out, so listed rather than passed). The action reads `allow_forks` only when it
  searches for a run, so with an explicit `run_id` the fork reasons are wider than what it does.
  The advisory and action-repository lookups behind ACT-017, ACT-018 and the Actions inventory
  are indexed by name instead of scanned per use, and a scan looks up at most 1000 action
  repositories and the release tags of at most 100 pinned actions, listing the rest under
  Coverage.
- Workflow files whose top-level keys are indented (`---`, then `  on:` and `  jobs:`), which
  GitHub runs, are read like any other. Before, ACT-001 passed a `pull_request_target`
  workflow of that shape that checks out the pull request, ACT-009 said it had no
  `permissions:`, and attack paths could not place its jobs.
- Workflow reading: `uses: >-` with the reference on the next line is read; GitHub's `$/path`
  self-repository actions count as a step that runs an action for ACT-019 (ACT-004, ACT-017 and
  ACT-018 do not list them); the literal labels beside an expression in `runs-on:` count, so
  `[self-hosted, "job-${{ github.run_id }}"]` is a self-hosted runner for attack paths; and a
  `- cron:` written level with `schedule:` is no longer taken for an event.
- ACT-002 also treats a workflow run's head commit author and committer names and emails, and
  the head repository's description (of a workflow run or a pull request), as text an outside
  contributor controls. ACT-019 no longer counts shell keywords and builtins (`done`, `fi`,
  `break`, `sleep`, `test`, `[`) or `$(( ))` arithmetic as running something after a
  `gh run download`; a command after `then` or `do` still counts.
- SARIF size: repeats of one hit on one line are one result with a count, an item lists at most
  50 places plus one result that counts the rest, and a run stops at GitHub's limit of 25,000
  results, keeping the most severe. What was left out is counted in the run's properties, in a
  notification and in a terminal warning; `findings.json` still lists everything.
- `--accept` looks each entry up in an index of the finding's items instead of comparing it
  with every item, so thousands of entries on a large organization no longer slow a run.

### Security

- Report files are written owner-only (`0700` directory, `0600` files).
- `findings.csv` replaces control and bidirectional characters from GitHub data (a workflow
  file name, an alert title, a branch name) with U+FFFD, keeping line breaks, so showing the
  file in a terminal cannot run escape sequences such as a clipboard write or hidden text. A
  formula behind leading spaces is neutralised too.
- Everything from GitHub is escaped in the report, and the page carries a strict
  Content-Security-Policy. Spreadsheet formulas in `findings.csv` are neutralised.
- Tokens are never taken on the command line, and `GH_TOKEN`/`GITHUB_TOKEN` are only sent to
  github.com.
- Secret values are never requested, and webhook URLs are reduced to scheme and host.

[Unreleased]: https://github.com/Magellan-Security/shipshape/commits/main
