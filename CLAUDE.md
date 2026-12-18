# Shipshape

A read-only GitHub organization audit tool in Rust. `shipshape scan <org>` collects through the
GitHub API, runs the checks and writes a self-contained HTML report that opens in the browser.
`README.md` has the design and `CONTRIBUTING.md` how to propose a change. The report is the
product: it should be clean, modern and readable by someone who is not a security specialist.

## Rules

- **Read-only against GitHub, always.** The client sends GET requests and GraphQL queries only.
  Do not add a code path that writes to an organization.
- **Do not scan an organization unless you were asked to.** `shipshape scan` uses any GitHub login
  it finds on the machine. To try a change, use the tests and `cargo run -- demo --no-open`.
- **No real organization data in the repository.** Never commit `shipshape-reports/`, snapshots or
  screenshots of a real scan. Screenshots, fixtures and examples use the fictional organization in
  `src/demo.rs` only. The demo is published, so it names no real account: logins end in
  `_fictional` and links go to `https://github.example`; build new demo URLs from `hub`.
- **Data from GitHub is hostile input.** Everything rendered into the report goes through
  `esc`/`rich`/`link` in `src/report.rs`. Keep the Content-Security-Policy strict: no inline
  `style=` attributes, no external resources, no `eval`.
- **Never store what is not needed:** no secret values, no webhook paths or query strings.
- **Unknown is not a pass.** If data could not be read, the check is `Unknown` and the gap is
  listed under Coverage. Do not default missing data to a passing value.
- **Honest copy.** Check text says what is wrong, why it matters and how to fix it, in plain
  words. No fear-mongering, no "100% secure". The company name is "Magellan Security".
- **Keep dependencies few.** Adding a crate needs a reason written in the pull request.
- **Changes go through a pull request.** Before opening one, run the gate in
  `CONTRIBUTING.md` ("Build and test"), the same one CI runs: fmt, clippy with `--locked` and
  `-D warnings`, tests, the `docs/checks.md` and `docs/incidents.md` diffs, the demo and
  `site/build.sh`. Regenerate `docs/checks.md` if a check changed.

## Layout

```
src/main.rs        CLI: scan, report, demo, checks, token
build.rs           the Git commit for --version and findings.json (none without .git or git)
src/github.rs      read-only API client (ureq)
src/collect.rs     organization -> Snapshot; records what it could not read as gaps
src/model.rs       the Snapshot types
src/yaml.rs        workflow files parsed as YAML (saphyr-parser) and written out in one plain form
src/workflows.rs   workflow file analysis: a line reader over that form, or over the file itself
src/lockfile.rs    workflow dependency lockfiles (.github/workflows/actions.lock) for ACT-004 and ACT-001
src/actions_supply.rs  advisory version matching and the Actions inventory (ACT-017, ACT-018)
src/checks/        the checks (pure functions of a Snapshot) and the score
src/paths.rs       attack paths: fixed rules over a Snapshot and its Audit (docs/attack-paths.md)
src/report.rs      HTML rendering; assets/report.css and assets/report.js are inlined
src/pdf.rs         report.pdf via an installed Chromium-family browser (headless, offline)
src/demo.rs        fictional organization: demo command and main test fixture
src/baseline.rs    --baseline / --fail-on-new: compare with an earlier findings.json
src/accept.rs      --accept: accepted risks with a reason and an expiry
src/advice.rs      which scope or fine-grained permission to add for a Coverage gap; prefilled read-only token links
src/export.rs      CI outputs: --summary-md job summary and findings.csv
src/sarif.rs       --sarif: SARIF 2.1.0 for GitHub code scanning
src/dates.rs       day-precision date handling ("how old is this")
src/incidents.rs   "Seen in the wild": public incidents mapped to the checks they relate to
tests/cli.rs       end-to-end tests of the built binary
docs/checks.md     generated: `cargo run -- checks --markdown`
docs/incidents.md  generated: `cargo run -- checks --incidents --markdown`
docs/attack-paths.md  the attack path rules; a test checks it names every rule
docs/github-action.md  the GitHub Action and code scanning in detail (README has the short form)
docs/report.png    README screenshot of the demo, light, 1360 px wide (report-dark.png: dark)
Dockerfile         container build from source (distroless, non-root); smoke-tested in CI
Formula/           HEAD-only Homebrew formula; the repository is its own tap
site/              the GitHub Pages landing page; site/build.sh adds the demo report (pages.yml)
                   with link-preview tags (demo-head.html) and image (preview.png)
action.yml         composite GitHub Action; no `${{ }}` inside `run:` blocks (CI checks)
examples/workflows/  copy-ready workflows that use the action
```
