# Changelog

All notable changes to ShipShape are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and ShipShape uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

ShipShape has not had a release yet. This section describes what is on `main` today
(`Cargo.toml` version `0.1.0`).

### Added

- `shipshape scan <org>`: a read-only audit of a GitHub organization through the GitHub API
  (`GET` requests and GraphQL queries only), with 71 checks in seven areas:
  - Identity & access: two-factor requirement and members without it, base permission, owner
    count, outside collaborators with admin, stale invitations, people and teams who are admins
    of every repository or CI/CD admins through organization roles, members without a linked
    single sign-on identity, and, in organizations that use SAML single sign-on, authorized
    tokens with no expiry date and authorized tokens and SSH keys not accessed recently.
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
  test fails on any other link. The landing page and the demo carry Open Graph and X card tags
  with a 1200x630 image of the demo report, so shared links show a preview; the published demo
  is titled as a sample report for a fictional organization.
- README and landing page: a "What you get" list (checks, attack paths, Seen in the wild,
  SARIF, the GitHub Action, Docker and Homebrew, the check catalogue, token links), the quick
  start near the top, and a new demo screenshot that shows attack paths, with a dark variant
  for GitHub's dark theme. The action and code scanning details moved to
  `docs/github-action.md`, and CI now checks the action pins there too. A test keeps every
  check and area count in the README and the landing page in step with the registry.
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
- A composite GitHub Action (`action.yml`): builds ShipShape at the pinned commit, scans with a
  token only the scan step sees, and with `baseline: last-passing` fails only on what is new or
  worse than in the last passing run. Uploads nothing in a public repository unless
  `allow-public` is set. Example in `examples/workflows/shipshape-weekly.yml`.
- The action's `sarif` input writes a SARIF file and gives its path as the `sarif-file` output,
  for a `github/codeql-action/upload-sarif` step in the workflow. The action uploads nothing
  itself, and in a public repository writes no SARIF file unless `allow-public` is set.
- Prefilled read-only token links: `shipshape token <org>` (offline) prints GitHub's link for a
  new fine-grained token with every read permission ShipShape uses and a 7-day expiry, the
  README links the same template, and the report's Coverage section links one when something
  could not be read for lack of a read permission. Only read permissions from a fixed list
  reach a link. ShipShape never sees or stores the token.
- Report layout on phones and in the PDF: on a narrow screen each Actions inventory row stacks
  with its column names instead of scrolling sideways, and in `report.pdf` the "Seen in the
  wild" panel breaks between incidents instead of moving whole to the next page.
- BP-004 also fails when force pushes are blocked but someone is exempt: the people, teams
  and apps a classic branch protection rule lets force push (read over GraphQL, kind and name
  only), or teams, apps and deploy keys a blocking ruleset lets bypass it at any time. Role-wide
  bypass stays with BP-005. A list that could not be read leaves the repository unknown, with
  a Coverage row.
- Workflow dependency lockfiles (`.github/workflows/actions.lock`, written by `gh actions-lock`)
  are read from the files query ShipShape already makes, keeping only each onboarded workflow's
  action references and the commits they are locked to. ACT-004 no longer lists a third-party
  action that the lockfile locks for its workflow (container images and reusable workflow calls
  are not locked and stay listed), and ACT-001 judges a locked `actions/checkout` by its locked
  commit instead of assuming the worst (but not in a workflow left out of the lockfile that an
  onboarded workflow calls). A lockfile that cannot be read, or that a snapshot from
  an older ShipShape does not hold, counts as unknown, not as a pin, and is listed under
  Coverage. The demo's `api` repository has one.
- ACT-017 resolves a moving short tag such as `@v1` or `@v1.2` when an advisory covers only
  later releases in its series (`>= 1.1.0`, `= 1.4.0`); before, such a use was cleared. Only for
  such uses, ShipShape reads the action's tags (`GET /repos/{owner}/{repo}/tags`, the read it
  already makes for commit pins) and judges the highest full release in the series (`v1.4.2`)
  that points at the same commit as the short tag. The item names that release and the day the
  tags were read, and the snapshot records both; Dependabot reads `@v1` as 1.0.0, so these items
  are not marked as raised by it. If the tags could not be read, the action has no tag of that
  name (it may be a branch), or no full release shares the tag's commit, the use stays "could
  not be assessed" with a Coverage row that says which. Tags are read for at most 100 actions in
  a scan (pins and short tags together), and Coverage says when the limit was reached.
- `shipshape --version` names the Git commit ShipShape was built from, as in
  `shipshape 0.1.0 (abc123def456)`, with `-dirty` when the source had uncommitted changes, and
  `findings.json` has it as `commit`. Only a build inside ShipShape's own Git checkout has one
  (`cargo install --git`, the Homebrew formula, a clone); the Docker image, the GitHub Action and
  a build without `git` print plain `shipshape 0.1.0` and write `"commit": null`. The bug report
  form and `SECURITY.md` ask for the whole `--version` line.
- IAM-011 lists owners and members without a linked identity on the organization's own SAML
  identity provider (github.com, read over GraphQL with the `read:org` scope or Members read
  that scans already have; only logins are kept, nothing about the provider or the identities).
  GitHub's API does not show whether single sign-on is required, so the check says what the list
  most likely means, and notes when the organization belongs to an enterprise account, whose
  SAML would override it. It is not applicable on Free and Team (tagged "Needs GitHub Enterprise
  Cloud"), on GHE.com and on GitHub Enterprise Server, and could not be assessed when no organization-level provider is shown on
  Enterprise Cloud. Coverage gains single sign-on, IP allow list and enterprise account lines.
  "Not covered by ShipShape" now says why the OAuth app policy, the single sign-on requirement
  and enterprise policies are not read. A 403 from the IP allow list no longer suggests adding
  permissions, and only GitHub's SAML enforcement message gets the single sign-on advice, ahead of
  any other advice for the area.
- ORG-007 (Info): security-relevant changes in the last 30 days to confirm, read from the
  organization's audit log on GitHub Enterprise Cloud: the two-factor requirement, single sign-on
  or the IP allow list turned off, repositories made public or transferred out, branch protection
  or rulesets deleted, secret scanning or push protection turned off, new owners, deploy keys,
  webhooks, GitHub Apps and OAuth apps, and Actions policy changes. One `GET /orgs/{org}/audit-log`
  per kind of change (at most 25), only as an owner, and none on Free and Team, where the check
  is not applicable and tagged "Needs GitHub Enterprise Cloud". Only the action, who, the day and
  the target are kept. A classic token needs `read:audit_log`; the fine-grained template already
  has Administration (organization): read. IAM-012 (Info), from the same API: owners with no
  recorded action in the audit log for 90 days, one lookup of one event per owner (at most 25),
  worded as a list to confirm: it is not GitHub's dormant-user report, which has no organization
  API.
- IAM-013 and IAM-014: in organizations that use SAML single sign-on (GitHub Enterprise Cloud),
  ShipShape reads the personal access tokens and SSH keys members have authorized for the
  organization (`GET /orgs/{org}/credential-authorizations`, organization owners, `read:org` or
  Administration (organization): read), and uses the linked SAML identities IAM-011 reads to
  say which members the list cannot cover. IAM-013 lists tokens with no expiry date; IAM-014
  lists tokens and keys GitHub last recorded as accessed more than 180 days ago, or with no
  access recorded 90 days after they were authorized. Only ids, logins, scopes, dates and SSH
  fingerprints are kept, never a token's last characters, note or a key's title. On Free and
  Team, and on GitHub Enterprise Server, nothing is asked for and both checks are not
  applicable; on Free and Team they are tagged "Needs GitHub Enterprise Cloud", as IAM-011,
  ORG-007 and IAM-012 are, and the plan decides for all five in one place. A pass is marked partly assessed when some members have no linked identity, since
  GitHub does not list their tokens.
  When GitHub lists nothing and the organization's own identity provider could not be
  confirmed (for example, SAML set at enterprise level), both checks are not assessed. Both
  checks are new, so a `--baseline` from before them counts their failures as new.
- Workflow files are parsed as YAML (with `saphyr-parser`) before they are read, so flow
  collections over several lines, quoted and folded scripts, explicit keys, comments in odd places
  and YAML anchors and aliases no longer hide a pattern, and a JSON-style workflow is read
  instead of leaving the repository's workflows unassessed. Line numbers are still the file's
  own; what an alias brings in is reported at the alias, and an aliased step in the same job is
  listed once, where it is written, when it is listed there (one in another job is that job's
  own). A file the parser does not accept, or with a script or multi-line value holding a control
  or invisible character such as U+2028, is read line by line as before, and a file over its
  size, depth or alias limits, or JSON it does not accept, is
  not assessed; Coverage lists each. Comparing with a `--baseline` from before this change can
  show findings that aliases used to hide as new (for example an aliased list of steps that hands
  secrets to another job), and some `file:line` details can move.

### Changed

- The name is now written "ShipShape" (it was "Shipshape") in the report, the terminal
  output, messages and the documentation. The command (`shipshape`), the repository, the
  `SHIPSHAPE_*` variables, the `tool` field of `findings.json` and the SARIF tool name are
  unchanged, so scripts, baselines and code scanning alerts keep working.
- BP-005 counts enterprise owners: a ruleset whose bypass list lets enterprise owners through at
  any time (Always or Exempt) now fails it, as organization owners and repository admins already
  did. Before, such a ruleset passed BP-005 and BP-004 named enterprise owners as an exemption;
  BP-004 now leaves them to BP-005, and names enterprise roles and users on a bypass list by ID.
  A `--baseline` comparison can show these as new BP-005 items.
- Where GitHub hides a ruleset's bypass list, BP-005's note repeats what GitHub said about the
  account that ran the scan (`current_user_can_bypass`, which arrives with the ruleset ShipShape
  already reads): that an organization owner cannot bypass it, or that the account can bypass it
  at any time. With `admin:org` and an enterprise ruleset, the note adds that organization
  owners are not on its list. None of this makes a repository pass; it stays not assessed. The
  snapshot keeps the answer (`viewer_bypass`) and which repository it was asked through
  (`read_here`); older snapshots load without them. The Coverage row for a hidden organization
  ruleset list names the token's part (a classic or OAuth token needs `admin:org`), and when the
  scan ran as an organization owner it says the token, not the account, hid the list.
- Advice that suggests an `admin:` scope (in Coverage, the terminal summary, the job summary
  and `--help`) now says it would also let the token make changes, which ShipShape never does.

### Fixed

- A check that passes on only part of what it looks at is no longer shown as clear. Before, when
  the only failing repository could not be read on a later scan (its deploy keys or
  collaborators, say), INT-003, INT-004, IAM-007 and other per-repository checks went from failing
  to "Checked and clear" and the score rose. Now the report lists such a check under "Partly
  assessed, nothing found", the area tiles and the overview count it
  apart, `findings.json` gives every finding a `partly_assessed` field, and the score gives no
  credit for what could not be read, so a failing repository that becomes unreadable no longer
  raises it. A failing or partly assessed weighted check caps the score at 99. With `--baseline`,
  an earlier failure in a repository the check could not read this time is listed as "not
  re-checked" (the label for what was called "could not be confirmed"; the `unconfirmed` key is
  unchanged), never as fixed. The terminal summary, job summary and SARIF already counted these
  checks as partly assessed and keep doing so.

  Scores fall when the token cannot see some repositories or cannot read part of them, because
  every per-repository check now earns nothing for those: on the demo organization, hiding one
  private repository takes the score from 38 to between 26 and 32. Compare scores from before
  and after this change with that in mind. One case is not changed: when so much goes unread
  that a check has half or more of what it looks at unread, or nothing read, it is "Could not be
  assessed" and left out of the score, as before, so the score can still rise. The report lists
  such a check under "Could not be assessed", and `--baseline` lists its earlier failures as not
  re-checked, never as fixed.
- ACT-019 also lists a `gh run download` into the workspace followed by a command in the same
  step that can run a file (not `cd`, `echo` or another `gh run` command), and a
  `dawidd6/action-download-artifact` whose `allow_forks` is an expression or a block scalar (not
  worked out, so listed rather than passed). The action reads `allow_forks` only when it
  searches for a run, so with an explicit `run_id` the fork reasons are wider than what it does.
  The advisory and action-repository lookups behind ACT-017, ACT-018 and the Actions inventory
  are indexed by name instead of scanned per use, and a scan looks up at most 1000 action
  repositories and the release tags of at most 100 actions (commit pins and short tags
  together), listing the rest under Coverage.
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
- Repositories the token could not see are no longer a pass. When the organization's count
  says private or internal repositories are missing, or a classic token without `repo` may
  have missed some, every per-repository check that covers them and the alert and webhook
  checks (SEC-001, SEC-002, SEC-003, SEC-013, INT-005, INT-006) count them as not assessed
  and say so. A pass on a small visible part becomes "could not be assessed", and a check with
  nothing visible to look at is no longer "does not apply". ACT-014 counts hidden ones when
  some private repositories are visible.
- ACT-016: a runner group inherited from the enterprise that public repositories may use is
  "could not be assessed" instead of a pass or "does not apply", as its runners are not in the
  organization's list. The fix text says that limiting a group to selected workflows needs
  GitHub Enterprise Cloud.
- ORG-005: GitHub no longer returns the older per-feature switches for new repositories. With
  the default security configurations read and none applying, the check fails as it should
  instead of saying only owners can read the setting.
- SEC-012 is tagged with what delegated bypass needs (GitHub Team or Enterprise Cloud with
  GitHub Secret Protection), on public repositories of a Free organization too; SEC-012 and
  SEC-013 say so in their fix text.
- ACT-004 says on a repository with a workflow dependency lockfile that actions locked there
  run the locked commit, and its fix mentions `gh actions-lock`.
- A collaborator without a role (IAM-007), a repository without a readable push or creation
  date (HYG-001), code scanning alerts without a severity (SEC-003) and a webhook URL without a
  scheme (INT-005) are counted as not assessed instead of passing or being left out.
- Branch, deploy key, environment, secret and action names with a backtick can no longer end a
  code span in a finding's detail. ACT-001 dates the `actions/checkout` refusal to June 2026
  (v7, backported to v2 to v6 in July 2026).
- Attack paths when private repositories are hidden from the token: PATH-001 and PATH-004 are
  listed as not fully assessed instead of disappearing, and an outside collaborator without a
  second factor whose only access is hidden keeps a "not settled" PATH-003 route.
- Attack paths in large organizations: PATH-001 shares the lists its routes have in common
  instead of copying them (3000 repositories and 60 runner groups went from 10.8 GB to about
  300 MB), the paths are worked out once per run instead of up to four times, routes that are
  not settled and differ only in where they start share one reason, and a repository's
  organization secrets are one link. A backtick in a name no longer breaks the formatting of a
  path.
- `report.pdf` shows at most 50 affected rows per finding ("And N more: see findings.csv") and
  leaves out the search text, so a large organization prints within the time limit; when the
  browser times out, ShipShape says so and suggests `--no-pdf`.
- First run: `scan` and `report` check that the report directory and the `--sarif` and
  `--summary-md` files can be written before anything runs, so a scan no longer reads an
  organization for minutes and then fails to write (`--baseline` and `--accept` were already
  read up front). A `--sarif` or `--summary-md` file inside the `--out` directory that the run
  creates still works, and report files left in `--out` by an earlier run must be replaceable.
  Without a token, `scan` says which variables are unset or set but empty, whether the GitHub
  CLI is missing or installed without a token for the host (with the first line gh printed),
  and the next step for that case (in GitHub Actions, the step's `env:`). The GitHub CLI is
  always asked for the token of the host being scanned: for github.com it was asked without
  `--hostname`, so it answered for `GH_HOST` or its only signed-in host, which could be a
  GitHub Enterprise Server. IAM-001 and IAM-002 no longer say one password is enough: GitHub
  may ask an account without a second factor for an emailed code on a new device, so the text
  names the password and the email inbox.
- Exit status 2 prints which threshold tripped and how many checks or findings tripped it, also
  with `--quiet`.
- The demo report's Coverage no longer suggests changing a token for the fictional organization.
- When `--sarif` cannot be written, the report's path is still printed: the SARIF file and the
  job summary are written after it.
- CLI: `--workers` outside 1 to 16 is a usage error instead of being changed silently, `--out`
  naming a file says it is not a directory, and the help for `checks --markdown` and for `--out`
  on `scan` and `demo` says what they do.
- Collection: a list whose next-page link repeats a page, or an empty page that links on, is
  recorded under Coverage instead of being followed for ever, and lists stop at a page cap; a
  default branch with more than 1000 rules is unknown, not read from a cut-off list; next-page
  links are found in every `Link` header form; a GraphQL rate limit sent as a 200 holds back
  the remaining queries; Coverage rows for a 200 that did not answer the question, or an answer
  over 10 MB, say why. A personal account is named as one instead of "organization not found",
  and an `--api-url` that answers with a web page says to use `https://HOST/api/v3` for GitHub
  Enterprise Server. The stated minimum Rust version is 1.88, which the locked dependencies
  need; CI builds with it. The action's `last-passing` baseline only comes from runs on a commit
  of the default branch, not from a tag with the same name.

### Security

- Control characters and bidirectional overrides or isolates from GitHub become U+FFFD in the
  report, so a name cannot reorder the sentence around it. Text for the terminal, SARIF and the
  job summary also leaves out zero-width characters, the byte order mark and Unicode line
  separators.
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
- The API client follows no redirects: a redirect, which would have been fetched without the
  token or from another host, is recorded under Coverage. The action builds ShipShape from its
  own directory, so a `rust-toolchain.toml` in the scanned checkout cannot choose the `cargo`
  that builds the binary given the token. A `cache` input (on by default) can turn off the
  build cache, and the README says to run the action in a dedicated private repository whose
  default branch runs no untrusted code.

[Unreleased]: https://github.com/Magellan-Security/shipshape/commits/main
