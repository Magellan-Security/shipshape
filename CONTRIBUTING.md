# Contributing to Shipshape

Thank you for helping. Bug reports, false positives, new checks and fixes are all welcome.

For a security problem in Shipshape itself, do not open an issue: see [SECURITY.md](SECURITY.md).

## Never share real organization data

A Shipshape report, `findings.json`, `findings.csv` or `snapshot.json` describes an
organization's weak points. Do not attach one to an issue or pull request, and do not commit
one, a screenshot of one, or a fixture made from one. Show a problem with `shipshape demo`, a
redacted snippet (a few lines of a workflow file, the value of one setting) or a hand-made
snapshot. Fixtures, examples and screenshots use the fictional organization in `src/demo.rs`.

## Build and test

Shipshape needs Rust 1.85 or newer (the `rust-version` in `Cargo.toml`). Before you open a pull
request, run the same gate as CI:

```
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

`cargo run -- demo` renders the report for the fictional organization without calling GitHub,
which is the quickest way to see a change to the report. When you work on Shipshape, test
against the demo and unit tests, or against an organization you own.

If you add a check or change a check's title, severity, area, or text, regenerate the check list
and commit it with your change (CI fails if it is out of date):

```
cargo run -- checks --markdown > docs/checks.md
```

If you add a check, also update the "runs N checks" count in `README.md` (a test compares it).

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
  preferably GitHub's documentation.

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

## Licence

Shipshape is licensed under [Apache-2.0](LICENSE). Unless you say otherwise, anything you
contribute is licensed under the same terms (section 5 of the licence).
