## What this changes

<!-- One change per pull request: what it does and why. -->

## How it was checked

<!-- The gate from CONTRIBUTING.md ("Build and test"), plus anything else you tried.
A change to the report is easier to review with a screenshot of the demo report. -->

- [ ] `cargo fmt --check`
- [ ] `cargo clippy --all-targets --locked -- -D warnings`
- [ ] `cargo test --locked`
- [ ] `docs/checks.md` and `docs/incidents.md` match `cargo run -- checks --markdown` and
      `cargo run -- checks --incidents --markdown` (regenerated if a check or incident changed)
- [ ] the demo report and `sh site/build.sh` build

## Before you open it

- [ ] Nothing from a real organization: no report, `findings.json`, `findings.csv`,
      `snapshot.json`, screenshot or fixture made from one. Use `shipshape demo` or a
      hand-made snapshot.
- [ ] No new crate, or the reason for it is written above.
