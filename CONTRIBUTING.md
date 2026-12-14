# Contributing to Shipshape

Thank you for helping. Bug reports, false positives, new checks and fixes are all welcome.

For a security problem in Shipshape itself, do not open an issue: see [SECURITY.md](SECURITY.md).

Everyone taking part in the project is expected to follow the
[Code of Conduct](CODE_OF_CONDUCT.md) (Contributor Covenant 2.1). Report unacceptable behaviour to
Magellan Security at info@magellansec.com.

## Never share real organization data

A Shipshape report, `findings.json`, `findings.csv` or `snapshot.json` describes an
organization's weak points. Do not attach one to an issue or pull request, and do not commit
one, a screenshot of one, or a fixture made from one. Show a problem with `shipshape demo`, a
redacted snippet (a few lines of a workflow file, the value of one setting) or a hand-made
snapshot. Fixtures, examples and screenshots use the fictional organization in `src/demo.rs`.

## Build and test

Shipshape needs Rust 1.88 or newer (the `rust-version` in `Cargo.toml`; CI builds with that
version too). Before you open a pull request, run the same gate as CI:

```
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo run -q --locked -- checks --markdown | diff - docs/checks.md
cargo run -q --locked -- checks --incidents --markdown | diff - docs/incidents.md
cargo run -q --locked -- demo --no-open --quiet --no-pdf --out /tmp/shipshape-demo
sh site/build.sh target/debug/shipshape /tmp/shipshape-site
```

The last command refuses an output directory that already exists, so remove
`/tmp/shipshape-site` (or pick a new one) before you run it again.

`cargo run -- demo` renders the report for the fictional organization without calling GitHub,
which is the quickest way to see a change to the report. When you work on Shipshape, test
against the demo and unit tests, or against an organization you own.

The same demo report is published at <https://magellan-security.github.io/shipshape/demo/>.
`.github/workflows/pages.yml` renders it from `main` after every change to `src/`, `assets/`
or `site/`, so the rendered report is not committed. `site/` holds the landing page, and
`sh site/build.sh target/debug/shipshape /tmp/site` builds the whole site locally (CI runs it
too). Link previews (Open Graph and X card tags) are in `site/index.html` and, for the demo,
in `site/demo-head.html`, which `build.sh` puts in place of the report's `<title>` line, so a
report for a real organization carries none. Their image, `site/preview.png`, is the top
1200x630 of the demo report in light mode. If the overview changes, retake it from the demo
rendered above, with Chrome or Chromium (`chrome` stands for its binary):

```
chrome --headless=new --hide-scrollbars --force-device-scale-factor=1 --window-size=1200,630 \
  --blink-settings=preferredColorScheme=1 --screenshot="$PWD/site/preview.png" \
  file:///tmp/shipshape-demo/report.html
```

The demo is public. The organization, its people and the publishers of its third-party
actions use logins GitHub cannot issue; GitHub's own actions (`actions/*`) appear as in any
workflow. Its links go to the reserved `github.example` host, GitHub's documentation and
advisory database, this repository and the sources of the public incidents, never to a project
or account page on github.com; a test fails on any link outside that allow-list.

If you add a check or change a check's title, severity, area, or text, regenerate the check
catalogue and commit it with your change (CI fails if it is out of date):

```
cargo run -- checks --markdown > docs/checks.md
```

If you add a check, also update every "N checks" count in `README.md` and `site/index.html`
(the landing page's description, lead and list); if you add an area, update "seven areas" in both.
A test compares them with the registry. Update the count in the `[Unreleased]` section of
`CHANGELOG.md` too; the test does not read it.

If you change `action.yml`, keep inputs out of `run:` blocks: map each one through `env:` and
quote it in the shell (`"$INPUT_ORG"`). An expression inside `run:` is pasted into the script
before the shell runs it, so a value with shell syntax in it would run as code: the same script
injection that ACT-002 looks for in workflows. The `action` job in CI checks this and runs the
action on the demo organization; it never scans a real one.

## Adding a check

Checks live in `src/checks/`. A check is a pure function of a snapshot (`src/model.rs`): it never
calls the network. A new check needs:

- a failing case in the fictional organization in `src/demo.rs`, so the demo report shows it;
- tests for when it fails, when it passes and when the data could not be read;
- if it needs data Shipshape does not collect yet, the collection in `src/collect.rs`, with a
  default so that snapshots written by an older Shipshape still load (they report the new data
  as missing under Coverage rather than as a pass);
- text that says what is wrong, why it matters and how to fix it, and an `https://` reference,
  preferably GitHub's documentation;
- a new ID in the `ABC-123` form. Reports and job summaries link to `docs/checks.md#<id>`, so an
  ID is never renamed or reused. To remove a check, add a stub to `RETIRED` in
  `src/checks/mod.rs` so old links still land.

## Adding an incident

The report's "Seen in the wild" entries come from the table in `src/incidents.rs`. An incident
there needs:

- a primary source: the project's own post-mortem or issue, the package registry, the security
  advisory, or a security vendor's analysis, with an `https://` link. The published demo shows
  the sources and links to no project or account page on github.com, so a source there must be
  an advisory in GitHub's database (`https://github.com/advisories/GHSA-...`); a test checks it;
- a summary and caveats that say only what the sources say, checked against them;
- a mapping only to checks whose pattern played a part, worded as "the entry point used", "the
  same pattern as" or "a setting that played a part", never as something Shipshape would have
  stopped;
- no personal names of researchers, attackers or maintainers.

Then regenerate the incident list and add the incident to the table in `README.md`:

```
cargo run -- checks --incidents --markdown > docs/incidents.md
```

## The rules

These hold for every change. A pull request that breaks one will not be merged as it is.

- **Read-only.** Shipshape sends `GET` requests and GraphQL queries, nothing else. Do not add a
  code path that writes to GitHub, even an optional one.
- **Unknown is not a pass.** If data could not be read, the check is "could not be assessed" and
  the gap is listed under Coverage. Never let missing data count as a passing value.
- **GitHub data is hostile input.** Everything that goes into the report passes through the
  escaping helpers in `src/report.rs` (`esc`, `rich`, `link`). Keep the Content-Security-Policy
  strict: no inline `style=` attributes, no external resources (fonts, scripts, images), no
  `eval`.
- **Keep only what is needed.** No secret values, no webhook paths or query strings, nothing a
  check does not use.
- **Few dependencies.** A new crate needs a reason in the pull request description. Most changes
  need none.
- **Honest copy.** Plain words. Say what is wrong, why it matters and how to fix it. No
  fear-mongering, and nothing like "100% secure".

## Pull requests

Keep a pull request to one change, explain what it does and why, and say how you tested it. A
change to the report is easier to review with a screenshot of the demo report.

The [pull request template](.github/pull_request_template.md) lists what to confirm before you
open one: the gate above, `docs/checks.md` and `docs/incidents.md` regenerated if a check or
incident changed, nothing from a real organization, and a reason for any new crate.

## Licence

Shipshape is licensed under [Apache-2.0](LICENSE). Unless you say otherwise, anything you
contribute is licensed under the same terms (section 5 of the licence).
