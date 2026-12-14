# Shipshape in GitHub Actions

This page has the details of running Shipshape in a workflow: the action in `action.yml`
([below](#the-action)) and the SARIF file for [GitHub code scanning](#github-code-scanning). The
token and the permissions it needs are under [Authentication](../README.md#authentication) in the
README.

## The action

Shipshape is a GitHub Action as well as a command. It builds Shipshape at the commit you pin,
scans with a token that only the scan step sees, writes the job summary and uploads the report.
With the default `baseline: last-passing` it compares each run with the last run of the same workflow
that passed, so `fail-on-new` fails only on what is new or worse. There is no state to manage
and Code Scanning is not required. A full weekly workflow is in
[`examples/workflows/shipshape-weekly.yml`](../examples/workflows/shipshape-weekly.yml).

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
- **The token** is a separate secret (see [Authentication](../README.md#authentication)). The workflow's own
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
[`docs/checks.md`](checks.md). It is only written when you ask for it. Shipshape leaves out the names of
repositories and people, but the score and failing checks are there.

## GitHub code scanning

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
