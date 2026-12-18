//! Shipshape: a read-only security audit of a GitHub organization.

#![recursion_limit = "512"]

mod accept;
mod actions_supply;
mod advice;
mod baseline;
mod checks;
mod collect;
mod dates;
mod demo;
mod export;
mod github;
mod incidents;
mod lockfile;
mod model;
mod paths;
mod pdf;
mod report;
mod sarif;
mod workflows;
mod yaml;

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};

use checks::{Audit, Severity, Status};
use model::Snapshot;

/// The findings.json format this version writes, and the newest `--baseline` reads.
/// Files from 0.1.0 have no `format` field and count as 0.
const FINDINGS_FORMAT: u32 = 1;

/// The Git commit this binary was built from, set by `build.rs`: twelve hex digits, with
/// `-dirty` when the source had uncommitted changes. None when the build had no Git checkout
/// (a Docker build, a crate tarball, the GitHub Action) or no `git`.
const COMMIT: Option<&str> = match option_env!("SHIPSHAPE_BUILD_COMMIT") {
    Some(c) if !c.is_empty() => Some(c),
    _ => None,
};

/// `--version` without the name: `0.1.0 (abc123def456)`, or `0.1.0` when the commit is unknown.
fn version_text(version: &str, commit: Option<&str>) -> String {
    match commit {
        Some(c) => format!("{version} ({c})"),
        None => version.to_string(),
    }
}

fn long_version() -> &'static str {
    static TEXT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    TEXT.get_or_init(|| version_text(env!("CARGO_PKG_VERSION"), COMMIT))
}

/// Whether a character from a file or from GitHub is safe to print on a terminal:
/// no control characters, no bidirectional overrides or isolates that would make the
/// line read differently from what it says, no invisible zero-width characters that
/// make two names look the same, and no Unicode line or paragraph separators.
pub(crate) fn terminal_safe(c: &char) -> bool {
    !c.is_control()
        && !matches!(
            c,
            '\u{200B}'..='\u{200F}'
                | '\u{061C}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// Text for one terminal line: characters that are not [`terminal_safe`] are dropped.
pub(crate) fn terminal_line(s: &str) -> String {
    s.chars().filter(terminal_safe).collect()
}

/// Text that may span lines, such as an error chain that quotes a file: line breaks
/// stay, and every other character that is not [`terminal_safe`] becomes U+FFFD, so
/// the reader can see that something was there.
pub(crate) fn terminal_text(s: &str) -> String {
    s.chars().map(|c| if c == '\n' || terminal_safe(&c) { c } else { '\u{FFFD}' }).collect()
}

/// The line `main` prints for an error. serde quotes the offending value from a
/// snapshot, so the chain goes through [`terminal_text`] first. Continuation lines
/// are indented, so a quoted value with a line break cannot pass for a second
/// `shipshape:` line.
fn error_line(err: &anyhow::Error) -> String {
    format!("shipshape: {}", terminal_text(&format!("{err:#}")).replace('\n', "\n  "))
}

#[derive(Parser)]
#[command(name = "shipshape", version = long_version(), about = "A read-only security audit of a GitHub organization, with a self-contained HTML report.")]
#[command(
    after_help = "Authentication: set SHIPSHAPE_TOKEN, GH_TOKEN or GITHUB_TOKEN, or sign in with the GitHub CLI (`gh auth login`).\n\
With --api-url for GitHub Enterprise Server: SHIPSHAPE_TOKEN, GH_ENTERPRISE_TOKEN or GITHUB_ENTERPRISE_TOKEN, or `gh auth login --hostname HOST`; GH_TOKEN and GITHUB_TOKEN are only sent to github.com.\n\
A classic token with `repo` and `read:org` covers most checks; add `admin:org` and `admin:org_hook` for organization-level Actions settings, secrets and webhooks (they would also let the token make changes, which Shipshape never does).\n\
`shipshape token ORG` prints a link that prefills a read-only fine-grained token on github.com.\n\
Shipshape only reads. It never changes anything in the organization."
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Audit an organization and open the HTML report
    Scan {
        /// Organization login, e.g. `acme`
        org: String,
        #[command(flatten)]
        out: OutputArgs,
        /// Only inspect this repository (repeatable)
        #[arg(long = "repo", value_name = "NAME")]
        repos: Vec<String>,
        /// Inspect archived repositories too
        #[arg(long)]
        include_archived: bool,
        /// Also write snapshot.json, the raw data the checks ran on
        #[arg(long)]
        save_snapshot: bool,
        /// Parallel API workers (1-16)
        #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u8).range(1..=16))]
        workers: u8,
        /// REST API root; for GitHub Enterprise Server use https://HOST/api/v3 and set SHIPSHAPE_TOKEN, GH_ENTERPRISE_TOKEN or GITHUB_ENTERPRISE_TOKEN, or run `gh auth login --hostname HOST` (GH_TOKEN and GITHUB_TOKEN are only sent to github.com)
        #[arg(long, default_value = "https://api.github.com", value_name = "URL")]
        api_url: String,
    },
    /// Re-run the checks on a saved snapshot, without calling GitHub
    #[command(mut_arg("out", |a| a.help(REPORT_OUT_HELP)))]
    Report {
        /// A snapshot.json written by `scan --save-snapshot`
        snapshot: PathBuf,
        #[command(flatten)]
        out: OutputArgs,
    },
    /// Render the report for a built-in fictional organization
    Demo {
        #[command(flatten)]
        out: OutputArgs,
    },
    /// List every check
    Checks {
        /// Print the Markdown check catalogue instead (docs/checks.md): a summary table, then a section per check
        #[arg(long)]
        markdown: bool,
        /// List the public incidents mapped to checks instead, as Markdown (docs/incidents.md)
        #[arg(long)]
        incidents: bool,
    },
    /// Print a link that prefills a read-only fine-grained token for an organization on github.com (offline; Shipshape never sees the token)
    Token {
        /// Organization login, e.g. `acme`
        org: String,
    },
}

/// `--out` on `report`, which never writes into the scan's own directory by default.
const REPORT_OUT_HELP: &str = "Directory to write the report into [default: shipshape-reports/<org>-<collected>-report-<now>, and -2, -3, ... if that is taken, so it never replaces earlier files]";

#[derive(clap::Args)]
struct OutputArgs {
    /// Directory to write the report into [default: shipshape-reports/<org>-<collected>]
    #[arg(long, short, value_name = "DIR")]
    out: Option<PathBuf>,
    /// Do not open the report in a browser (the default when the CI environment variable is true)
    #[arg(long)]
    no_open: bool,
    /// Do not also write report.pdf (it needs Chrome, Chromium, Edge or Brave installed)
    #[arg(long)]
    no_pdf: bool,
    /// Exit with status 2 if any check at this severity or above fails
    #[arg(long, value_name = "SEVERITY", value_parser = parse_severity)]
    fail_on: Option<Severity>,
    /// Exit with status 3 if any check could not be assessed in full, or private repositories were hidden from the token, or Shipshape cannot confirm that it saw every repository (so a token that reads nothing cannot pass a CI gate)
    #[arg(long)]
    fail_on_unknown: bool,
    /// Compare with a findings.json from an earlier run on the same organization; the report says what is new and what was fixed
    #[arg(long, value_name = "FILE", value_parser = parse_baseline)]
    baseline: Option<baseline::Prior>,
    /// With --baseline: exit with status 2 if something at this severity or above is new or got worse since the baseline
    #[arg(long, value_name = "SEVERITY", value_parser = parse_severity, requires = "baseline")]
    fail_on_new: Option<Severity>,
    /// Accept known risks listed in this JSON file: they stay in the report, marked accepted, and do not trip --fail-on or --fail-on-new
    #[arg(long, value_name = "FILE", value_parser = parse_accept)]
    accept: Option<accept::AcceptFile>,
    /// Append a Markdown summary (score, changes since --baseline, failing checks) to this file, e.g. "$GITHUB_STEP_SUMMARY". Names of repositories and people are left out
    #[arg(long, value_name = "FILE")]
    summary_md: Option<PathBuf>,
    /// Write the results as SARIF 2.1.0 to this file, for GitHub code scanning (github/codeql-action/upload-sarif) or another SARIF reader
    #[arg(long, value_name = "FILE")]
    sarif: Option<PathBuf>,
    /// With --sarif: the file in the uploading repository that every result points at [default: the running workflow, from $GITHUB_WORKFLOW_REF, else .github/workflows/shipshape.yml]
    #[arg(long, value_name = "PATH", value_parser = sarif::parse_anchor, requires = "sarif")]
    sarif_anchor: Option<String>,
    /// Print less
    #[arg(long, short)]
    quiet: bool,
}

fn parse_severity(s: &str) -> Result<Severity, String> {
    Severity::parse(s).ok_or_else(|| "expected one of: critical, high, medium, low, info".to_string())
}

/// Read the baseline while the arguments are parsed, so a wrong path is a usage
/// error (64) before a scan spends any API calls.
fn parse_baseline(path: &str) -> Result<baseline::Prior, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("could not read {path}: {e}"))?;
    baseline::parse(&text, path)
}

/// Read the accept file while the arguments are parsed, like `--baseline`.
fn parse_accept(path: &str) -> Result<accept::AcceptFile, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    accept::parse(&text, path)
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(parse_exit(&e));
        }
    };
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("{}", error_line(&err));
            ExitCode::FAILURE
        }
    }
}

/// A usage error exits 64 (EX_USAGE), so a CI job can tell it from a `--fail-on` trip (2).
/// `--help` and `--version` print to stdout and exit 0.
fn parse_exit(e: &clap::Error) -> u8 {
    if e.use_stderr() {
        64
    } else {
        0
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Cmd::Scan { org, out, repos, include_archived, save_snapshot, workers, api_url } => {
            // Before collection, which can take minutes and thousands of API calls.
            check_outputs(&out, save_snapshot)?;
            let (token, source) = github::discover_token(&api_url).map_err(|e| anyhow::anyhow!(e.message(&org)))?;
            let gh = github::GitHub::new(token, &api_url)?.token_source(source).quiet(out.quiet);
            if !out.quiet {
                eprintln!("Shipshape {} · reading {org} (read-only)", env!("CARGO_PKG_VERSION"));
            }
            let opts = collect::Options { only: repos, include_archived, workers: usize::from(workers), quiet: out.quiet };
            let mut snap = collect::collect(&gh, &org, &opts)?;
            checks::add_derived_gaps(&mut snap);
            finish(&snap, &out, Some(gh.calls()), save_snapshot, None)
        }
        Cmd::Report { snapshot, out } => {
            check_outputs(&out, false)?;
            let text = std::fs::read_to_string(&snapshot).with_context(|| format!("could not read {}", snapshot.display()))?;
            let mut snap = load_snapshot(&text, &snapshot)?;
            checks::add_derived_gaps(&mut snap);
            finish(&snap, &out, None, false, Some(dates::now_secs()))
        }
        Cmd::Demo { out } => {
            let mut snap = demo::snapshot();
            checks::add_derived_gaps(&mut snap);
            finish(&snap, &out, None, false, None)
        }
        Cmd::Checks { markdown, incidents } => {
            let text = if incidents { incidents::markdown() } else { list_checks(markdown) };
            ignore_broken_pipe(print_stdout(&text)).context("could not write the list of checks")?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Token { org } => token(&org),
    }
}

/// `shipshape token ORG`: offline, with no token lookup and no request to GitHub.
fn token(org: &str) -> Result<ExitCode> {
    let (text, warning) = advice::token_guide(org);
    if let Some(warning) = warning {
        eprintln!("{warning}");
    }
    ignore_broken_pipe(print_stdout(&text)).context("could not write the token link")?;
    Ok(ExitCode::SUCCESS)
}

/// Parse and check a snapshot written by `scan --save-snapshot`, and drop the gaps an
/// older version recorded for areas this version no longer reads.
fn load_snapshot(text: &str, path: &Path) -> Result<Snapshot> {
    let mut snap: Snapshot = serde_json::from_str(text).with_context(|| format!("{} is not a Shipshape snapshot", path.display()))?;
    if snap.schema == 0 {
        bail!("{} is not a Shipshape snapshot (use the snapshot.json written by `scan --save-snapshot`)", path.display());
    }
    if snap.schema != model::SCHEMA {
        bail!("{} uses snapshot schema {}, this version reads schema {}", path.display(), snap.schema, model::SCHEMA);
    }
    // Every age in the report is measured from this date.
    if dates::parse_days(&snap.collected_at).is_none() {
        bail!("{} has no readable `collected_at` date, so ages cannot be worked out", path.display());
    }
    collect::drop_retired_gaps(&mut snap);
    Ok(snap)
}

/// Run the checks, write the files, print the summary.
/// `rendered_at` is set for `report`, which re-runs the checks on a saved snapshot.
fn finish(snap: &Snapshot, out: &OutputArgs, api_calls: Option<usize>, save_snapshot: bool, rendered_at: Option<i64>) -> Result<ExitCode> {
    let audit = checks::run(snap);
    let org = snap.org.get("login").and_then(|v| v.as_str()).unwrap_or("organization");
    if let Some(prior) = &out.baseline {
        if !prior.organization.eq_ignore_ascii_case(org) {
            let clean = terminal_line;
            bail!("{} is a baseline for `{}`, not `{}`", clean(&prior.source), clean(&prior.organization), clean(org));
        }
    }
    let delta = out.baseline.as_ref().map(|prior| baseline::compare(prior, &audit, snap));
    let hidden = checks::hidden_repos(snap);
    // Once per run: the report, the PDF, findings.json and the terminal all show the same paths.
    let paths = paths::find(snap, &audit);
    // Only the demo has neither an API call count nor a render time.
    let demo = api_calls.is_none() && rendered_at.is_none();
    // The wall clock, not `collected_at`: an expiry is a calendar date.
    let acceptance = out.accept.as_ref().map(|file| accept::apply(&audit, file, dates::now_secs() / 86_400));
    let dir = match (&out.out, rendered_at) {
        (Some(d), _) => {
            create_private_dir(d)?;
            d.clone()
        }
        // Two `report` runs in the same second must not share (and overwrite) one directory.
        (None, Some(_)) => create_fresh_dir(&default_dir(org, &snap.collected_at, rendered_at))?,
        (None, None) => {
            let d = default_dir(org, &snap.collected_at, None);
            create_private_dir(&d)?;
            d
        }
    };

    // The PDF comes first, so the HTML report knows whether it can link to one.
    let pdf_name = if out.no_pdf {
        None
    } else {
        let meta = report::Meta {
            api_calls,
            for_pdf: true,
            delta: delta.as_ref(),
            acceptance: acceptance.as_ref(),
            paths: Some(&paths),
            demo,
            ..Default::default()
        };
        write_pdf(snap, &audit, &meta, &dir, out.quiet)
    };
    if pdf_name.is_none() {
        // Do not leave a PDF from an earlier run beside a newer report.
        let _ = std::fs::remove_file(dir.join("report.pdf"));
    }
    let html_path = dir.join("report.html");
    let meta = report::Meta {
        api_calls,
        pdf: pdf_name,
        csv: Some("findings.csv".into()),
        delta: delta.as_ref(),
        acceptance: acceptance.as_ref(),
        paths: Some(&paths),
        demo,
        ..Default::default()
    };
    write_private(&html_path, report::render(snap, &audit, &meta).as_bytes())?;
    let findings = findings_value(snap, &audit, &paths, delta.as_ref(), acceptance.as_ref());
    write_private(&dir.join("findings.json"), serde_json::to_string_pretty(&findings)?.as_bytes())?;
    // Always: it is small, and the same data as findings.json, laid out for spreadsheets.
    write_private(&dir.join("findings.csv"), export::findings_csv(&audit, delta.as_ref(), acceptance.as_ref()).as_bytes())?;
    if save_snapshot {
        write_private(&dir.join("snapshot.json"), serde_json::to_string_pretty(snap)?.as_bytes())?;
    }

    if !out.quiet {
        eprintln!();
        let mut lines = summary(snap, &audit, &paths, org, delta.as_ref(), acceptance.as_ref());
        // The demo's advice, the last line, would have someone widen their real login to
        // read more of an organization that does not exist.
        if demo && advice::summary_line(snap).is_some() {
            lines.pop();
        }
        for line in lines {
            eprintln!("{line}");
        }
        eprintln!();
    }
    let shown = html_path.canonicalize().unwrap_or(html_path.clone());
    // The files are written: a reader that has gone away (`| head`, `| true`) or any other
    // failure to print the path must not replace the exit code the gate below works out.
    let _ = print_stdout(&format!("{}\n", shown.display()));
    if should_open(out.no_open, std::env::var("CI").ok().as_deref()) {
        open_in_browser(&shown);
    }
    // After the report's path, so a SARIF file that cannot be written does not hide where the
    // report is.
    if let Some(path) = &out.sarif {
        let workflow_ref = std::env::var("GITHUB_WORKFLOW_REF").ok();
        let anchor = out.sarif_anchor.clone().unwrap_or_else(|| sarif::default_anchor(workflow_ref.as_deref()));
        let input = sarif::Input { snap, audit: &audit, anchor: &anchor, delta: delta.as_ref(), acceptance: acceptance.as_ref() };
        let log = sarif::render(&input);
        let text = serde_json::to_string(&log)?;
        write_private(path, text.as_bytes())?;
        // Also with --quiet: each one changes what code scanning shows.
        for warning in sarif::warnings(&input, &log, text.len()) {
            eprintln!("shipshape: --sarif: {warning}");
        }
    }
    // Opt-in only: a job summary is readable by anyone who can see the run.
    if let Some(path) = &out.summary_md {
        append_private(path, &export::summary_markdown(snap, &audit, delta.as_ref(), acceptance.as_ref()))?;
    }

    let gate =
        Gate { fail_on: out.fail_on, fail_on_new: out.fail_on_new, fail_on_unknown: out.fail_on_unknown, acceptance: acceptance.as_ref() };
    let code = exit_status(&audit, &gate, delta.as_ref(), hidden);
    // Say why, also with --quiet: otherwise a failed CI step has no visible cause.
    if code == 2 {
        for line in gate_lines(&audit, &gate, delta.as_ref()) {
            eprintln!("{line}");
        }
    }
    if code == 3 {
        eprintln!(
            "shipshape: exit status 3 (--fail-on-unknown): {}. See Coverage in the report.",
            unknown_reasons(&audit, hidden).join("; ")
        );
    }
    Ok(ExitCode::from(code))
}

/// `shipshape-reports/<org>-<collected>` for a scan or the demo. A `report` run also
/// passes the time it ran (`rendered_at`), so the default never lands on the scan's own
/// directory: that would replace its findings and drop its report.pdf and API-call count.
fn default_dir(org: &str, collected_at: &str, rendered_at: Option<i64>) -> PathBuf {
    let stamp = |ts: &str| {
        let digits: String = ts.chars().filter(|c| c.is_ascii_digit()).collect();
        format!("{}-{}", digits.get(..8).unwrap_or("0"), digits.get(8..14).unwrap_or("0"))
    };
    let safe: String = org.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect();
    let mut name = format!("{safe}-{}", stamp(collected_at));
    if let Some(secs) = rendered_at {
        name.push_str(&format!("-report-{}", stamp(&dates::iso(secs))));
    }
    PathBuf::from(REPORTS_DIR).join(name)
}

/// Where reports go without `--out`.
const REPORTS_DIR: &str = "shipshape-reports";

/// Check that every file a run writes can be written, before a scan spends minutes reading
/// the organization only to fail at the end. `--baseline` and `--accept` are already read
/// while the arguments are parsed. Nothing is left behind: missing directories are made later.
fn check_outputs(out: &OutputArgs, save_snapshot: bool) -> Result<()> {
    let dir = out.out.clone().unwrap_or_else(|| PathBuf::from(REPORTS_DIR));
    can_create_in(&dir).with_context(|| format!("cannot write the report to {}", dir.display()))?;
    // Files from an earlier run into the same --out directory are replaced.
    if let Some(dir) = out.out.as_deref().filter(|d| d.is_dir()) {
        let snapshot = save_snapshot.then_some("snapshot.json");
        for name in ["report.html", "findings.json", "findings.csv"].into_iter().chain(snapshot) {
            let path = dir.join(name);
            if path.symlink_metadata().is_ok() {
                can_write_file(&path, WriteMode::Replace, dir).with_context(|| format!("cannot write the report: {}", path.display()))?;
            }
        }
    }
    for (flag, path, how) in [("--sarif", &out.sarif, WriteMode::Replace), ("--summary-md", &out.summary_md, WriteMode::Append)] {
        if let Some(path) = path {
            can_write_file(path, how, &dir).with_context(|| format!("{flag} {}", path.display()))?;
        }
    }
    Ok(())
}

/// How a run writes a file, so the check asks for what the write will need.
#[derive(Clone, Copy)]
enum WriteMode {
    /// [`write_private`]: truncated, and its mode set to 0600, which only its owner can do.
    Replace,
    /// [`append_private`]: added to, its mode kept.
    Append,
}

/// Whether files can be created in `dir`, or in the nearest part of it that exists (the
/// rest is created with the report).
fn can_create_in(dir: &Path) -> Result<()> {
    let mut at = dir;
    while at.symlink_metadata().is_err() {
        match at.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => at = parent,
            _ => {
                at = Path::new(".");
                break;
            }
        }
    }
    if at.is_file() {
        bail!("{} is a file, not a directory", at.display());
    }
    if !at.is_dir() {
        bail!("{} is not a directory", at.display());
    }
    try_create(at)
}

/// Whether `dir` is the report directory or a directory above it, which the run creates
/// before it writes `--sarif` or `--summary-md`. Compared by path, without the file system.
fn made_with_report(dir: &Path, report_dir: &Path) -> bool {
    let plain = |p: &Path| -> Option<PathBuf> {
        let abs = std::path::absolute(p).ok()?;
        Some(abs.components().filter(|c| !matches!(c, std::path::Component::CurDir)).collect())
    };
    matches!((plain(dir), plain(report_dir)), (Some(dir), Some(report)) if report.starts_with(&dir))
}

/// Whether `path` can be written: an existing file is opened for writing without changing
/// it; otherwise its directory must exist, or be one the run creates for the report
/// (`report_dir` or above it), and take new files. No other directory is created for it.
fn can_write_file(path: &Path, how: WriteMode, report_dir: &Path) -> Result<()> {
    if path.is_dir() {
        bail!("is a directory, not a file");
    }
    if path.exists() {
        let file = std::fs::OpenOptions::new().write(true).open(path).context("cannot write to it")?;
        // Sets the mode it already has: nothing changes, but it fails the way the write's
        // chmod to 0600 would on a file that belongs to another user.
        #[cfg(unix)]
        {
            if matches!(how, WriteMode::Replace) {
                let mode = file.metadata().context("cannot read its permissions")?.permissions();
                file.set_permissions(mode).context("cannot make it private (mode 0600): only its owner can")?;
            }
        }
        #[cfg(not(unix))]
        let _ = (file, how);
        return Ok(());
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    if !parent.is_dir() {
        if made_with_report(parent, report_dir) {
            return can_create_in(parent);
        }
        bail!("{} is not an existing directory", parent.display());
    }
    try_create(parent)
}

/// Create and remove an empty file in `dir`: the one test of write access that holds for
/// permissions, read-only file systems and access lists alike.
fn try_create(dir: &Path) -> Result<()> {
    let probe = dir.join(format!(".shipshape-write-check-{}", std::process::id()));
    match std::fs::OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            Ok(())
        }
        // Someone made a file there, so files can be made there.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e).with_context(|| format!("cannot create files in {}", dir.display())),
    }
}

/// [`findings_value`], working out the attack paths.
#[cfg(test)]
fn findings_json(
    snap: &Snapshot,
    audit: &Audit,
    delta: Option<&baseline::Delta>,
    acceptance: Option<&accept::Acceptance>,
) -> serde_json::Value {
    findings_value(snap, audit, &paths::find(snap, audit), delta, acceptance)
}

/// findings.json: the results for scripts and trend tracking.
fn findings_value(
    snap: &Snapshot,
    audit: &Audit,
    paths: &paths::Paths,
    delta: Option<&baseline::Delta>,
    acceptance: Option<&accept::Acceptance>,
) -> serde_json::Value {
    let org = snap.org.get("login").and_then(|v| v.as_str()).unwrap_or("organization");
    serde_json::json!({
        "tool": "shipshape",
        "format": FINDINGS_FORMAT,
        "version": env!("CARGO_PKG_VERSION"),
        "commit": COMMIT,
        "organization": org,
        "collected_at": snap.collected_at,
        "plan": snap.org.get("plan"),
        "secret_protection": snap.secret_protection,
        "code_security": snap.code_security,
        "score": audit.score,
        "assessed_percent": audit.assessed_percent,
        "grade": audit.grade.map(|g| g.to_string()),
        "hidden_repositories": checks::hidden_repos(snap).map(|h| match h {
            checks::Hidden::Count(n) => serde_json::json!({"count": n}),
            checks::Hidden::Unknown => serde_json::json!({"count": null}),
            checks::Hidden::Unverified => serde_json::json!({"count": null, "verified": false}),
        }),
        "gaps": snap.gaps,
        "findings": audit.findings.iter().map(|f| {
            let mut v = serde_json::json!(f);
            v["incidents"] = serde_json::json!(incidents::ids(f));
            // A pass here is not "clear": part of what the check looks at was not read.
            v["partly_assessed"] = serde_json::json!(f.partly_assessed());
            v
        }).collect::<Vec<_>>(),
        "attack_paths": paths,
        "baseline": delta,
        "acceptance": acceptance.map(accept::Acceptance::to_json),
    })
}

/// The CI thresholds a run is held to.
struct Gate<'a> {
    fail_on: Option<Severity>,
    fail_on_new: Option<Severity>,
    fail_on_unknown: bool,
    /// Accepted items are left out of `fail_on` and `fail_on_new`, never out of `fail_on_unknown`.
    acceptance: Option<&'a accept::Acceptance>,
}

/// The exit status for a finished run: 2 when a check at or above `fail_on` failed, or
/// something at or above `fail_on_new` is new or worse since the baseline; else 3 when
/// `fail_on_unknown` is set and something was not assessed (a check, or repositories the
/// token could not see or may not have seen); else 0. Items in the accept file count for neither threshold
/// that ends in 2, except an item that got worse since the baseline.
fn exit_status(audit: &Audit, gate: &Gate, delta: Option<&baseline::Delta>, hidden: Option<checks::Hidden>) -> u8 {
    let worst = match gate.acceptance {
        None => audit.worst(),
        Some(a) => audit.failed().filter(|f| !a.fully_accepted(f)).map(|f| f.severity).min(),
    };
    if gate.fail_on.is_some_and(|threshold| worst.is_some_and(|w| w <= threshold)) || fail_on_new_count(gate, delta) > 0 {
        return 2;
    }
    // A check that passed on a partial read counts too: part of it was not assessed.
    // So do repositories the token could not see: every check missed them.
    if gate.fail_on_unknown && !unknown_reasons(audit, hidden).is_empty() {
        return 3;
    }
    0
}

/// How many failing checks at or above `--fail-on` are not accepted in full. 0 without it.
fn fail_on_count(audit: &Audit, gate: &Gate) -> usize {
    let Some(threshold) = gate.fail_on else { return 0 };
    audit.failed().filter(|f| f.severity <= threshold && !gate.acceptance.is_some_and(|a| a.fully_accepted(f))).count()
}

/// How many things at or above `--fail-on-new` are new (and not accepted) or worse since the
/// baseline. 0 without it. What could not be confirmed this time never counts: that is
/// --fail-on-unknown's job.
fn fail_on_new_count(gate: &Gate, delta: Option<&baseline::Delta>) -> usize {
    let (Some(threshold), Some(delta)) = (gate.fail_on_new, delta) else { return 0 };
    let accepted = |c: &baseline::Change| gate.acceptance.is_some_and(|a| a.is_accepted(&c.id, &c.repo, &c.name));
    // An accept entry covers what was reviewed. Worse since the baseline (more open
    // alerts, a higher severity) is something the entry did not review, so it counts.
    delta.new.iter().filter(|c| c.severity <= threshold && !accepted(c)).count()
        + delta.worse.iter().filter(|c| c.severity <= threshold).count()
}

/// The lines printed with exit status 2, one per threshold that tripped.
fn gate_lines(audit: &Audit, gate: &Gate, delta: Option<&baseline::Delta>) -> Vec<String> {
    let mut out = Vec::new();
    if let (Some(s), n @ 1..) = (gate.fail_on, fail_on_count(audit, gate)) {
        let what = checks::plural(n, "failing check", "failing checks");
        out.push(format!("shipshape: exit status 2 (--fail-on {}): {what} at {} or above.", s.key(), s.key()));
    }
    if let (Some(s), n @ 1..) = (gate.fail_on_new, fail_on_new_count(gate, delta)) {
        let what = checks::plural(n, "finding", "findings");
        out.push(format!(
            "shipshape: exit status 2 (--fail-on-new {}): {what} at {} or above new or worse since the baseline.",
            s.key(),
            s.key()
        ));
    }
    out
}

/// `exit_status` for a run whose token saw every repository.
#[cfg(test)]
fn exit_code(audit: &Audit, gate: &Gate, delta: Option<&baseline::Delta>) -> u8 {
    exit_status(audit, gate, delta, None)
}

/// What this run could not assess, one short clause each, for the exit status 3 line.
/// Empty when everything was assessed.
fn unknown_reasons(audit: &Audit, hidden: Option<checks::Hidden>) -> Vec<String> {
    let mut out = Vec::new();
    let checks = |n: usize| if n == 1 { "1 check was".to_string() } else { format!("{n} checks were") };
    let unknown = audit.count(Status::Unknown);
    if unknown > 0 {
        out.push(format!("{} not assessed", checks(unknown)));
    }
    let partly = audit.partly_assessed();
    if partly > 0 {
        out.push(format!("{} only partly assessed", checks(partly)));
    }
    match hidden {
        Some(checks::Hidden::Count(1)) => out.push("1 private or internal repository was not visible to this token".into()),
        Some(checks::Hidden::Count(n)) => out.push(format!("{n} private or internal repositories were not visible to this token")),
        Some(checks::Hidden::Unknown) => out.push("private or internal repositories may not have been visible to this token".into()),
        Some(checks::Hidden::Unverified) => out.push(
            "the organization's private repository count was not available, so the list of repositories could not be confirmed".into(),
        ),
        None => {}
    }
    out
}

/// Open the report unless told not to, or when running in CI (`CI=true` or `CI=1`).
fn should_open(no_open: bool, ci: Option<&str>) -> bool {
    !no_open && !matches!(ci.map(|v| v.to_ascii_lowercase()), Some(v) if v == "true" || v == "1")
}

/// One line about the attack paths. Finding none is never put as being safe.
fn path_line(p: &paths::Paths) -> String {
    let unsure = match p.not_assessed.len() {
        0 => String::new(),
        n => format!("; {n} could not be assessed in full"),
    };
    match p.found.len() {
        0 => format!("Attack paths: none of the {} known patterns found{unsure}. That does not mean there is none.", p.rules),
        n => format!("Attack paths: {n} of {} known patterns found{unsure} (see the report).", p.rules),
    }
}

/// [`summary`], working out the attack paths.
#[cfg(test)]
fn summary_lines(
    snap: &Snapshot,
    audit: &Audit,
    org: &str,
    delta: Option<&baseline::Delta>,
    acceptance: Option<&accept::Acceptance>,
) -> Vec<String> {
    summary(snap, audit, &paths::find(snap, audit), org, delta, acceptance)
}

/// The terminal summary, one line each, without the blank lines around it.
fn summary(
    snap: &Snapshot,
    audit: &Audit,
    paths: &paths::Paths,
    org: &str,
    delta: Option<&baseline::Delta>,
    acceptance: Option<&accept::Acceptance>,
) -> Vec<String> {
    let mut lines = Vec::new();
    macro_rules! say {
        ($($arg:tt)*) => { lines.push(format!($($arg)*)) };
    }
    let inspected = snap.repos.iter().filter(|r| r.active()).count();
    // The name can come from a snapshot file: keep control characters off the terminal.
    let org = terminal_line(org);
    let repos = if inspected == 1 { "repository" } else { "repositories" };
    let hidden = checks::hidden_repos(snap);
    let unseen = match hidden {
        Some(checks::Hidden::Count(n)) => format!(", {n} hidden from this token"),
        Some(checks::Hidden::Unknown) => "; private ones may be hidden from this token".to_string(),
        Some(checks::Hidden::Unverified) => "; could not confirm that the list is complete".to_string(),
        None => String::new(),
    };
    match (audit.score, audit.grade) {
        (Some(score), Some(grade)) => say!("  {org}: score {score}/100, grade {grade}  ({inspected} {repos} inspected{unseen})"),
        _ => say!(
            "  {org}: not scored, because only {}% of the checks could be assessed with this token  ({inspected} {repos} inspected{unseen})",
            audit.assessed_percent
        ),
    }
    let counts: Vec<String> = Severity::ALL
        .into_iter()
        .filter_map(|s| {
            let n = audit.failed_at(s);
            (n > 0).then(|| format!("{n} {}", s.key()))
        })
        .collect();
    if counts.is_empty() {
        say!("  No failing checks.");
    } else {
        say!("  Failing checks: {}", counts.join(", "));
    }
    // Same order as the report's Fix first, which leaves out what is accepted in full.
    let mut top: Vec<&checks::Finding> =
        audit.failed().filter(|f| f.severity <= Severity::High && !acceptance.is_some_and(|a| a.fully_accepted(f))).collect();
    top.sort_by_key(|f| report::priority(f));
    for f in top.iter().take(8) {
        say!("    {:8} {:8} {}", f.severity.key(), f.id, f.title.replace('`', ""));
    }
    if top.len() > 8 {
        say!("    … and {} more critical or high (see the report)", top.len() - 8);
    }
    say!("  {}", path_line(paths));
    // After the top list, so its lines are not read as part of it.
    if let Some(d) = delta {
        let since = terminal_line(d.since.get(..10).unwrap_or(&d.since));
        let since = if since.is_empty() { String::new() } else { format!(" ({since})") };
        say!(
            "  Since the baseline{since}: {} new, {} worse, {} fixed, {} not re-checked.",
            d.new.len(),
            d.worse.len(),
            d.fixed.len(),
            d.unconfirmed.len()
        );
        let changed = d.new_or_worse();
        // Names can come from GitHub: keep control characters off the terminal.
        let clean = |s: &str| s.chars().filter(|c| terminal_safe(c) && *c != '`').collect::<String>();
        for (what, c) in changed.iter().take(8) {
            let name = if c.name.is_empty() { String::new() } else { format!(" ({})", clean(&c.name)) };
            say!("    {what:8} {:8} {:8} {}{name}", c.severity.key(), clean(&c.id), clean(&c.title));
        }
        if changed.len() > 8 {
            say!("    … and {} more (see the report)", changed.len() - 8);
        }
    }
    if let Some(a) = acceptance {
        say!("  Accepted risks: {}", export::accepted_risks(a));
        // Warnings quote the accept file: keep control characters off the terminal.
        for w in &a.warnings {
            say!("  warning: {}", terminal_line(w));
        }
    }
    let unknown = audit.count(Status::Unknown);
    if unknown > 0 {
        say!("  {unknown} {} could not be assessed (see Coverage in the report).", if unknown == 1 { "check" } else { "checks" });
    }
    let partly = audit.partly_assessed();
    if partly > 0 {
        say!("  {partly} {} only partly assessed (see Coverage in the report).", if partly == 1 { "check was" } else { "checks were" });
    }
    if let Some(h) = hidden {
        say!("  {} See Coverage in the report.", h.sentence());
    }
    // The scopes or permissions to add, so the next scan reads what this one could not.
    if let Some(fix) = advice::summary_line(snap) {
        say!("  {}", terminal_line(&fix.replace('`', "")));
    }
    lines
}

/// The `checks` listing, as plain text or as the Markdown catalogue in docs/checks.md:
/// a summary table, then one section per check with a stable anchor (`checks::anchor`),
/// which reports and job summaries link to through `checks::doc_url`.
fn list_checks(markdown: bool) -> String {
    use std::fmt::Write as _;
    let all = checks::all();
    let mut s = String::new();
    if markdown {
        let cell = |t: &str| t.replace('|', "\\|");
        let _ = write!(
            s,
            "# Checks\n\n\
             Generated by `shipshape checks --markdown`; do not edit by hand. Shipshape runs {} checks. \
             Each one has a section below, and its link (`docs/checks.md#<id in lower case>`) stays the same when its title changes.\n\n\
             | ID | Severity | Area | Check |\n|---|---|---|---|\n",
            all.len()
        );
        for c in &all {
            let _ = writeln!(
                s,
                "| [{}](#{}) | {} | {} | {} |",
                c.id,
                checks::anchor(c.id),
                c.severity.label(),
                c.category.label(),
                cell(c.title)
            );
        }
        for cat in checks::Category::ALL {
            let _ = write!(s, "\n## {}\n", cat.label());
            for c in all.iter().filter(|c| c.category == cat) {
                // The anchor is an HTML name, not a heading slug, so it never depends on the title.
                let _ = write!(
                    s,
                    "\n### <a name=\"{}\"></a>{} · {}\n\n{} · {}\n\n**Why it matters.** {}\n\n**How to fix it.** {}\n\n",
                    checks::anchor(c.id),
                    c.id,
                    c.title,
                    c.severity.label(),
                    cat.label(),
                    c.why,
                    c.fix
                );
                if let Some(needs) = checks::plan_requirement(c.id) {
                    let _ = write!(s, "**Plan.** {needs}. See [Plans and paid features](../README.md#plans-and-paid-features).\n\n");
                }
                if !c.refs.is_empty() {
                    s.push_str("**References**\n\n");
                    for r in c.refs {
                        let _ = writeln!(s, "- <{r}>");
                    }
                    s.push('\n');
                }
                s.push_str(
                    "**Coverage.** If GitHub refuses the data this check reads, the check is not assessed (`unknown` in findings.json) \
                     rather than passed, and the gap is listed under Coverage in the report. \
                     See [Authentication](../README.md#authentication) for the scopes and permissions.\n",
                );
            }
        }
        s.push_str("\n## Retired checks\n\nA removed check keeps a short entry here, so links to it from older reports still land. IDs are never reused.\n");
        if checks::RETIRED.is_empty() {
            s.push_str("\nNone yet.\n");
        }
        for (id, note) in checks::RETIRED {
            let _ = write!(s, "\n### <a name=\"{}\"></a>{id}\n\nRetired. {note}\n", checks::anchor(id));
        }
    } else {
        for c in &all {
            let _ = writeln!(s, "{:8} {:9} {:24} {}", c.id, c.severity.key(), c.category.label(), c.title.replace('`', ""));
        }
        let _ = writeln!(s, "\n{} checks", all.len());
    }
    s
}

/// Write to stdout without `println!`, which panics (exit 101) when the reader has gone
/// away, as in `shipshape checks | head -1` or `shipshape scan ... | true`.
fn print_stdout(text: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.flush()
}

/// A reader that stopped reading is not a failure: it got what it wanted.
fn ignore_broken_pipe(result: std::io::Result<()>) -> std::io::Result<()> {
    match result {
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        other => other,
    }
}

/// Write `report.pdf` into `dir` with an installed browser. Returns its file name.
fn write_pdf(snap: &Snapshot, audit: &Audit, meta: &report::Meta, dir: &Path, quiet: bool) -> Option<String> {
    let found = pdf::find_browser();
    if let (Some(bad), false) = (&found.bad_override, quiet) {
        let bad = terminal_line(&bad.display().to_string());
        eprintln!("  SHIPSHAPE_BROWSER is set to {bad}, which is not a file; looking for an installed browser instead.");
    }
    let Some(browser) = found.browser else {
        if !quiet {
            eprintln!("  {}", no_browser_message(found.bad_override.is_some()));
        }
        return None;
    };
    let dir = dir.canonicalize().ok()?;
    let source = dir.join(".report-print.html");
    write_private(&source, report::render(snap, audit, meta).as_bytes()).ok()?;
    let target = dir.join("report.pdf");
    let printed = pdf::print(&browser, &source, &target, &dir.join(".browser-profile"));
    let _ = std::fs::remove_file(&source);
    if printed.is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600));
        }
        Some("report.pdf".to_string())
    } else {
        if !quiet {
            eprintln!("  {}", pdf_failure_message(printed));
        }
        None
    }
}

/// Said when the browser did not produce report.pdf.
fn pdf_failure_message(printed: Result<(), pdf::Failure>) -> String {
    match printed {
        Err(pdf::Failure::TimedOut) => format!(
            "The browser took more than {} seconds to print report.pdf, so it was stopped; the HTML report is unaffected. For a large organization, pass --no-pdf.",
            pdf::TIMEOUT.as_secs()
        ),
        _ => "The browser could not produce report.pdf; the HTML report is unaffected.".to_string(),
    }
}

/// Said when no browser was found for report.pdf. It only suggests SHIPSHAPE_BROWSER to
/// someone who has not already set it.
fn no_browser_message(override_was_set: bool) -> &'static str {
    if override_was_set {
        "No Chrome, Chromium, Edge or Brave found either, so no report.pdf was written (point SHIPSHAPE_BROWSER at the browser program itself)."
    } else {
        "No Chrome, Chromium, Edge or Brave found, so no report.pdf was written (set SHIPSHAPE_BROWSER to point at one)."
    }
}

/// Reports describe an organization's weak points, so keep them owner-only.
fn create_private_dir(dir: &Path) -> Result<()> {
    if dir.is_dir() {
        // An existing directory keeps its permissions; it is not ours to change.
        return Ok(());
    }
    if dir.exists() {
        bail!("{} is a file, not a directory", terminal_line(&dir.display().to_string()));
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir).with_context(|| format!("could not create {}", dir.display()))
}

/// Create `base`, or `base-2`, `base-3`, ... when it is already there. Each attempt creates
/// only the last part of the path, so a directory another run made first is never reused.
fn create_fresh_dir(base: &Path) -> Result<PathBuf> {
    if let Some(parent) = base.parent().filter(|p| !p.as_os_str().is_empty()) {
        create_private_dir(parent)?;
    }
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    for n in 1..=100 {
        let candidate = if n == 1 { base.to_path_buf() } else { PathBuf::from(format!("{}-{n}", base.display())) };
        match builder.create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| format!("could not create {}", candidate.display())),
        }
    }
    bail!("could not find an unused directory name next to {}; pass --out", base.display())
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).with_context(|| format!("could not write {}", path.display()))?;
    // The mode above only applies to a new file; tighten one that was already there.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Do not put a report into a file that stays readable by others.
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("could not make {} private (mode 0600)", path.display()))?;
    }
    file.write_all(bytes).with_context(|| format!("could not write {}", path.display()))
}

/// Append to a file that may belong to someone else, such as the runner's
/// `$GITHUB_STEP_SUMMARY`: a new file is owner-only, an existing one keeps its mode.
fn append_private(path: &Path, text: &str) -> Result<()> {
    use std::io::Write as _;
    let failed = || format!("could not append to {}", path.display());
    let mut options = std::fs::OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).with_context(failed)?;
    // Keep several steps' summaries apart.
    let gap = if file.metadata().with_context(failed)?.len() > 0 { "\n" } else { "" };
    file.write_all(format!("{gap}{text}").as_bytes()).with_context(failed)
}

fn open_in_browser(path: &Path) {
    let mut cmd = if cfg!(target_os = "macos") {
        Command::new("open")
    } else if cfg!(target_os = "windows") {
        let mut c = Command::new("cmd");
        c.args(["/C", "start", ""]);
        c
    } else {
        Command::new("xdg-open")
    };
    let _ = cmd.arg(path).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The gate without --fail-on-new.
    fn gate(fail_on: Option<Severity>, fail_on_unknown: bool) -> Gate<'static> {
        Gate { fail_on, fail_on_new: None, fail_on_unknown, acceptance: None }
    }

    fn parse_code(args: &[&str]) -> u8 {
        match Cli::try_parse_from(args) {
            Ok(_) => panic!("{args:?} parsed"),
            Err(e) => parse_exit(&e),
        }
    }

    #[test]
    fn the_catalogue_has_one_stable_anchor_per_check() {
        let md = list_checks(true);
        let anchors: Vec<&str> = md.split("<a name=\"").skip(1).filter_map(|rest| rest.split_once('"').map(|(a, _)| a)).collect();
        let all = checks::all();
        assert_eq!(anchors.len(), all.len() + checks::RETIRED.len());
        let unique: std::collections::HashSet<&str> = anchors.iter().copied().collect();
        assert_eq!(unique.len(), anchors.len(), "duplicate anchor");
        for c in &all {
            let a = c.id.to_ascii_lowercase();
            assert_eq!(md.matches(&format!("<a name=\"{a}\"></a>{} · ", c.id)).count(), 1, "{}", c.id);
            assert!(md.contains(&format!("| [{}](#{a}) |", c.id)), "{} not linked from the table", c.id);
            assert!(md.contains(&format!("**Why it matters.** {}\n", c.why)), "{}", c.id);
        }
        // The table comes first, the sections follow in category order, retired checks last.
        let at = |needle: &str| md.find(needle).unwrap_or_else(|| panic!("{needle} missing"));
        let headings: Vec<usize> = checks::Category::ALL.iter().map(|c| at(&format!("\n## {}\n", c.label()))).collect();
        assert!(at("| ID | Severity |") < headings[0] && headings.windows(2).all(|w| w[0] < w[1]));
        assert!(headings[headings.len() - 1] < at("\n## Retired checks\n"));
        // One Coverage line per check; a plan line only where the plan table has the check.
        assert_eq!(md.matches("**Coverage.** ").count(), all.len());
        assert_eq!(md.matches("**Plan.** ").count(), all.iter().filter(|c| checks::plan_requirement(c.id).is_some()).count());
        assert!(md.contains("**Plan.** Needs GitHub Enterprise Cloud. "));
        // A check without references gets no empty References heading.
        assert_eq!(md.matches("**References**").count(), all.iter().filter(|c| !c.refs.is_empty()).count());
    }

    #[test]
    fn the_plain_check_list_is_unchanged() {
        let plain = list_checks(false);
        let all = checks::all();
        let lines: Vec<&str> = plain.lines().collect();
        assert_eq!(lines.len(), all.len() + 2);
        for (line, c) in lines.iter().zip(&all) {
            assert_eq!(*line, format!("{:8} {:9} {:24} {}", c.id, c.severity.key(), c.category.label(), c.title.replace('`', "")));
        }
        assert_eq!(lines[all.len() + 1], format!("{} checks", all.len()));
        assert!(!plain.contains("<a ") && !plain.contains("]("));
    }

    #[test]
    fn usage_errors_exit_64() {
        assert_eq!(parse_code(&["shipshape", "demo", "--bogus"]), 64);
        assert_eq!(parse_code(&["shipshape", "demo", "--fail-on", "bogus"]), 64);
        assert_eq!(parse_code(&["shipshape"]), 64);
        assert_eq!(parse_code(&["shipshape", "--help"]), 0);
        assert_eq!(parse_code(&["shipshape", "--version"]), 0);
        assert!(Cli::try_parse_from(["shipshape", "demo", "--fail-on", "high"]).is_ok());
        // --fail-on-new means nothing without a baseline to compare with.
        assert_eq!(parse_code(&["shipshape", "demo", "--fail-on-new", "high"]), 64);
        // A baseline that cannot be read fails while parsing, before any scan.
        assert_eq!(parse_code(&["shipshape", "demo", "--baseline", "/nonexistent/shipshape/findings.json"]), 64);
        // So does an accept file.
        assert_eq!(parse_code(&["shipshape", "demo", "--accept", "/nonexistent/shipshape/accept.json"]), 64);
    }

    fn change(id: &str, severity: Severity) -> baseline::Change {
        baseline::Change {
            id: id.into(),
            title: String::new(),
            severity,
            repo: String::new(),
            name: String::new(),
            url: String::new(),
            detail: String::new(),
            reason: String::new(),
            hits: Vec::new(),
        }
    }

    #[test]
    fn fail_on_new_trips_only_for_new_or_worse() {
        let audit = clean_audit();
        let high = Gate { fail_on: None, fail_on_new: Some(Severity::High), fail_on_unknown: false, acceptance: None };
        let new_high = baseline::Delta { new: vec![change("BP-001", Severity::High)], ..Default::default() };
        assert_eq!(exit_code(&audit, &high, Some(&new_high)), 2);
        let worse_critical = baseline::Delta { worse: vec![change("SEC-002", Severity::Critical)], ..Default::default() };
        assert_eq!(exit_code(&audit, &high, Some(&worse_critical)), 2);
        let new_low = baseline::Delta { new: vec![change("BP-001", Severity::Low)], ..Default::default() };
        assert_eq!(exit_code(&audit, &high, Some(&new_low)), 0);
        assert_eq!(exit_code(&audit, &gate(None, false), Some(&new_high)), 0);
        // Fixed and unconfirmed items never trip it.
        let gone = baseline::Delta {
            fixed: vec![change("BP-001", Severity::Critical)],
            unconfirmed: vec![change("BP-002", Severity::Critical)],
            ..Default::default()
        };
        assert_eq!(exit_code(&audit, &high, Some(&gone)), 0);
    }

    #[test]
    fn an_accepted_item_that_got_worse_still_trips_fail_on_new() {
        // SEC-001 items are per repository, so one entry covers every later alert there.
        let audit = checks::run(&demo::snapshot());
        let file = accept::parse(r#"{"accepted": [{"check": "SEC-001", "repo": "web-app", "reason": "Test key, revoked"}]}"#, "t").unwrap();
        let acceptance = accept::apply(&audit, &file, 0);
        assert!(acceptance.is_accepted("SEC-001", "web-app", "web-app"));
        let gate = Gate { fail_on: None, fail_on_new: Some(Severity::Critical), fail_on_unknown: false, acceptance: Some(&acceptance) };
        let item = || baseline::Change { repo: "web-app".into(), name: "web-app".into(), ..change("SEC-001", Severity::Critical) };
        let new = baseline::Delta { new: vec![item()], ..Default::default() };
        assert_eq!(exit_code(&clean_audit(), &gate, Some(&new)), 0, "an accepted new item does not trip it");
        let worse = baseline::Delta { worse: vec![item()], ..Default::default() };
        assert_eq!(exit_code(&clean_audit(), &gate, Some(&worse)), 2, "more open alerts than when it was accepted");
    }

    #[test]
    fn attack_paths_are_added_and_change_nothing_else() {
        let snap = demo::snapshot();
        let audit = checks::run(&snap);
        let mut json = findings_json(&snap, &audit, None, None);
        let paths = json.as_object_mut().unwrap().remove("attack_paths").expect("attack_paths");
        assert_eq!(paths["found"][0]["id"], "PATH-001");
        assert_eq!(paths["found"][0]["steps"][0]["links"][0]["check"], "ACT-015");
        assert!(paths["note"].as_str().unwrap().contains("does not mean there is none"));
        // A findings.json without the key, and one with it, are both a baseline that matches.
        let file = |v: &serde_json::Value| baseline::parse(&v.to_string(), "findings.json").expect("a baseline");
        assert!(baseline::compare(&file(&json), &audit, &snap).is_empty());
        json["attack_paths"] = paths;
        assert!(baseline::compare(&file(&json), &audit, &snap).is_empty());
        // The terminal gives one line, and none found is never put as safe.
        let lines = summary_lines(&snap, &audit, "acme_fictional", None, None);
        assert_eq!(
            lines.iter().filter(|l| l.contains("Attack paths: 2 of 4 known patterns found; 1 could not be assessed in full")).count(),
            1
        );
        let mut p = paths::find(&snap, &audit);
        p.found.clear();
        assert!(path_line(&p).contains("That does not mean there is none."));
    }

    #[test]
    fn a_pass_on_part_of_a_check_is_marked_and_not_re_checked_items_are_counted() {
        let demo = demo::snapshot();
        let snap = checks::failing_repo_unread_demo();
        let audit = checks::run(&snap);
        let prior = serde_json::to_string(&findings_json(&demo, &checks::run(&demo), None, None)).unwrap();
        let delta = baseline::compare(&baseline::parse(&prior, "f").unwrap(), &audit, &snap);
        let json = findings_json(&snap, &audit, Some(&delta), None);
        let finding = |id: &str| json["findings"].as_array().unwrap().iter().find(|f| f["id"] == id).unwrap().clone();
        let int003 = finding("INT-003");
        assert_eq!((int003["status"].as_str(), int003["partly_assessed"].as_bool()), (Some("pass"), Some(true)));
        assert_eq!(finding("IAM-001")["partly_assessed"], false);
        assert_eq!(json["baseline"]["unconfirmed"].as_array().unwrap().len(), 3);
        let lines = summary_lines(&snap, &audit, "acme_fictional", Some(&delta), None);
        assert!(lines.iter().any(|l| l.ends_with(": 0 new, 0 worse, 0 fixed, 3 not re-checked.")), "{lines:?}");
        let partly = audit.partly_assessed();
        assert!(lines.contains(&format!("  {partly} checks were only partly assessed (see Coverage in the report).")), "{lines:?}");
        let md = export::summary_markdown(&snap, &audit, Some(&delta), None);
        assert!(md.contains(":** 0 new, 0 worse, 0 fixed, 3 not re-checked.\n"), "{md}");
        assert!(md.contains(&format!("\n{partly} checks were only partly assessed")), "{md}");
    }

    #[test]
    fn findings_json_has_a_format_and_a_baseline_slot() {
        let snap = demo::snapshot();
        let audit = checks::run(&snap);
        let plain = findings_json(&snap, &audit, None, None);
        assert_eq!(plain["format"], 1);
        assert_eq!(plain["tool"], "shipshape");
        assert_eq!(plain["version"], env!("CARGO_PKG_VERSION"));
        // The build's commit, or null: never an empty string.
        match COMMIT {
            Some(c) => assert_eq!(plain["commit"], c),
            None => assert!(plain["commit"].is_null()),
        }
        assert_eq!(plain["organization"], "acme_fictional");
        assert!(plain["baseline"].is_null());
        assert_eq!(plain["findings"].as_array().unwrap().len(), audit.findings.len());
        let delta =
            baseline::Delta { since: "2026-10-01T00:00:00Z".into(), new: vec![change("BP-001", Severity::High)], ..Default::default() };
        let compared = findings_json(&snap, &audit, Some(&delta), None);
        assert_eq!(compared["baseline"]["since"], "2026-10-01T00:00:00Z");
        assert_eq!(compared["baseline"]["new"][0]["severity"], "high");
    }

    #[test]
    fn the_version_names_the_commit_when_there_is_one() {
        assert_eq!(version_text("0.1.0", Some("abc123def456")), "0.1.0 (abc123def456)");
        assert_eq!(version_text("0.1.0", Some("abc123def456-dirty")), "0.1.0 (abc123def456-dirty)");
        assert_eq!(version_text("0.1.0", None), "0.1.0");
        // build.rs sets the variable to twelve or more hex digits, maybe with -dirty, or leaves it empty.
        if let Some(c) = COMMIT {
            let hash = c.strip_suffix("-dirty").unwrap_or(c);
            assert!(hash.len() >= 12 && hash.bytes().all(|b| b.is_ascii_hexdigit()), "{c}");
        }
        assert_eq!(long_version(), version_text(env!("CARGO_PKG_VERSION"), COMMIT));
        let err = Cli::try_parse_from(["shipshape", "--version"]).err().expect("--version stops parsing");
        assert_eq!(err.to_string(), format!("shipshape {}\n", long_version()));
    }

    #[test]
    fn exit_codes_on_the_demo() {
        let audit = checks::run(&demo::snapshot());
        assert!(audit.findings.iter().any(|f| f.id == "ACT-010" && f.status == Status::Unknown));
        assert_eq!(exit_code(&audit, &gate(Some(Severity::Critical), false), None), 2);
        assert_eq!(exit_code(&audit, &gate(None, true), None), 3);
        assert_eq!(exit_code(&audit, &gate(Some(Severity::Critical), true), None), 2);
        assert_eq!(exit_code(&audit, &gate(None, false), None), 0);
    }

    /// The demo audit with every finding passing in full.
    fn clean_audit() -> Audit {
        let mut audit = checks::run(&demo::snapshot());
        for f in &mut audit.findings {
            f.status = Status::Pass;
            f.unknown = 0;
        }
        audit
    }

    #[test]
    fn exit_codes_follow_the_threshold() {
        let mut audit = clean_audit();
        assert_eq!(exit_code(&audit, &gate(Some(Severity::Info), true), None), 0);

        audit.findings[0].status = Status::Fail;
        audit.findings[0].severity = Severity::Low;
        assert_eq!(exit_code(&audit, &gate(Some(Severity::High), false), None), 0);
        assert_eq!(exit_code(&audit, &gate(Some(Severity::Low), false), None), 2);

        let mut audit = clean_audit();
        audit.findings[0].status = Status::Fail;
        audit.findings[0].severity = Severity::Info;
        assert_eq!(exit_code(&audit, &gate(Some(Severity::Info), false), None), 2);
    }

    #[test]
    fn a_partial_pass_counts_as_unknown() {
        let mut audit = clean_audit();
        audit.findings[0].unknown = 1;
        assert_eq!(exit_code(&audit, &gate(None, true), None), 3);
        assert_eq!(exit_code(&audit, &gate(None, false), None), 0);
        assert_eq!(exit_code(&audit, &gate(Some(Severity::Info), true), None), 3);
    }

    #[test]
    fn an_empty_snapshot_is_not_a_pass_for_unknown() {
        let audit = checks::run(&Snapshot::default());
        let expected = if audit.findings.iter().any(|f| f.status == Status::Unknown || f.unknown > 0) { 3 } else { 0 };
        assert_eq!(exit_code(&audit, &gate(None, true), None), expected);
        assert_eq!(exit_code(&audit, &gate(None, false), None), 0);
    }

    /// A run with nothing unassessed in any check, so only hidden repositories can trip 3.
    fn without_check_gaps(mut snap: Snapshot) -> (Snapshot, Audit) {
        snap.gaps.retain(|g| g.area == "Private repositories");
        snap.org_secrets = Some(vec![]);
        let mut audit = checks::run(&snap);
        for f in &mut audit.findings {
            if f.status == Status::Unknown {
                f.status = Status::Pass;
            }
            f.unknown = 0;
        }
        (snap, audit)
    }

    #[test]
    fn r16_hidden_private_repositories_trip_fail_on_unknown() {
        for classic in [false, true] {
            let (snap, audit) = without_check_gaps(checks::hidden_private_demo(classic));
            let hidden = checks::hidden_repos(&snap);
            assert!(hidden.is_some(), "classic={classic}");
            assert_eq!(exit_status(&audit, &gate(None, true), None, hidden), 3, "classic={classic}");
            assert_eq!(exit_status(&audit, &gate(None, false), None, hidden), 0);
            // A failing check still wins.
            assert_eq!(exit_status(&checks::run(&snap), &gate(Some(Severity::Critical), true), None, hidden), 2);
        }
        // The partial case: 5 private repositories listed out of 20.
        let mut partial = demo::snapshot();
        partial.viewer.scopes = None;
        partial.org["total_private_repos"] = serde_json::json!(20);
        checks::add_derived_gaps(&mut partial);
        let (partial, audit) = without_check_gaps(partial);
        assert_eq!(checks::hidden_repos(&partial), Some(checks::Hidden::Count(15)));
        assert_eq!(exit_status(&audit, &gate(None, true), None, checks::hidden_repos(&partial)), 3);
        // Everything visible: nothing to trip on.
        let mut full = demo::snapshot();
        full.org["total_private_repos"] = serde_json::json!(5);
        let (full, audit) = without_check_gaps(full);
        assert_eq!(checks::hidden_repos(&full), None);
        assert_eq!(exit_status(&audit, &gate(None, true), None, None), 0);
        // findings.json says so.
        let snap = checks::hidden_private_demo(false);
        let json = findings_json(&snap, &checks::run(&snap), None, None);
        assert_eq!(json["hidden_repositories"]["count"], 5);
        assert!(json["gaps"].as_array().unwrap().iter().any(|g| g["area"] == "Private repositories"));
        let classic = checks::hidden_private_demo(true);
        let json = findings_json(&classic, &checks::run(&classic), None, None);
        assert!(json["hidden_repositories"].is_object() && json["hidden_repositories"]["count"].is_null());
        let json = findings_json(&full, &checks::run(&full), None, None);
        assert!(json["hidden_repositories"].is_null());
    }

    #[test]
    fn an_unverified_repository_list_trips_fail_on_unknown() {
        // A member's fine-grained token that reads every area but is not given the count.
        let mut snap = demo::snapshot();
        snap.viewer.role = Some("member".into());
        snap.viewer.scopes = None;
        snap.org["total_private_repos"] = serde_json::Value::Null;
        checks::add_derived_gaps(&mut snap);
        let status = |snap: &Snapshot, fail_on_unknown: bool| {
            let (snap, audit) = without_check_gaps(snap.clone());
            exit_status(&audit, &gate(None, fail_on_unknown), None, checks::hidden_repos(&snap))
        };
        assert_eq!(status(&snap, true), 3);
        assert_eq!(status(&snap, false), 0);
        assert_eq!(
            unknown_reasons(&without_check_gaps(snap.clone()).1, checks::hidden_repos(&snap)),
            ["the organization's private repository count was not available, so the list of repositories could not be confirmed"]
        );
        // A failing check still wins.
        assert_eq!(exit_status(&checks::run(&snap), &gate(Some(Severity::Critical), true), None, checks::hidden_repos(&snap)), 2);

        let audit = checks::run(&snap);
        let json = findings_json(&snap, &audit, None, None);
        assert_eq!(json["hidden_repositories"], serde_json::json!({"count": null, "verified": false}));
        assert!(json["gaps"].as_array().unwrap().iter().any(|g| g["area"] == "Private repositories" && g["status"] == 0));
        // The other states keep their shape.
        for (other, want) in [
            (checks::hidden_private_demo(false), serde_json::json!({"count": 5})),
            (checks::hidden_private_demo(true), serde_json::json!({"count": null})),
            (demo::snapshot(), serde_json::Value::Null),
        ] {
            assert_eq!(findings_json(&other, &checks::run(&other), None, None)["hidden_repositories"], want);
        }

        let lines = summary_lines(&snap, &audit, "acme_fictional", None, None);
        assert!(lines[0].ends_with(" inspected; could not confirm that the list is complete)"), "{}", lines[0]);
        assert!(lines.contains(&"  The organization's private repository count was not available, so Shipshape cannot confirm that it saw every repository. See Coverage in the report.".to_string()), "{lines:?}");
        assert!(!lines.iter().any(|l| l.contains("hidden") || l.contains("visible to this token")), "{lines:?}");

        // --repo, the count, or an owner's classic token with `repo`: nothing to confirm.
        let strip = |f: &dyn Fn(&mut Snapshot)| {
            let mut s = snap.clone();
            s.gaps.retain(|g| g.area != "Private repositories");
            f(&mut s);
            checks::add_derived_gaps(&mut s);
            status(&s, true)
        };
        assert_eq!(strip(&|s| s.scoped_to = vec!["api".into()]), 0);
        assert_eq!(strip(&|s| s.org["total_private_repos"] = serde_json::json!(5)), 0);
        assert_eq!(
            strip(&|s| {
                s.viewer.role = Some("admin".into());
                s.viewer.scopes = Some("read:org, repo".into());
            }),
            0
        );

        // A snapshot written before the count was kept: not confirmed either.
        let mut old = serde_json::to_value(demo::snapshot()).unwrap();
        old["viewer"] = serde_json::json!({"login": "robin_fictional"});
        assert!(old["org"].get("total_private_repos").is_none());
        let mut old = load_snapshot(&old.to_string(), Path::new("snapshot.json")).unwrap();
        checks::add_derived_gaps(&mut old);
        assert_eq!(status(&old, true), 3);
    }

    #[test]
    fn r19_terminal_summary_names_the_hidden_repositories() {
        let snap = checks::hidden_private_demo(false);
        let lines = summary_lines(&snap, &checks::run(&snap), "acme_fictional", None, None);
        assert!(lines[0].ends_with("(1 repository inspected, 5 hidden from this token)"), "{}", lines[0]);
        assert!(
            lines.contains(&"  5 private or internal repositories were not visible to this token, so they are missing from these results. See Coverage in the report.".to_string()),
            "{lines:?}"
        );
        let classic = checks::hidden_private_demo(true);
        let lines = summary_lines(&classic, &checks::run(&classic), "acme_fictional", None, None);
        assert!(lines[0].ends_with("(1 repository inspected; private ones may be hidden from this token)"), "{}", lines[0]);
        assert!(
            lines.iter().any(|l| l.starts_with("  Private or internal repositories may not have been visible to this token")),
            "{lines:?}"
        );
        let demo = demo::snapshot();
        let lines = summary_lines(&demo, &checks::run(&demo), "acme_fictional", None, None);
        assert!(lines[0].ends_with(" inspected)"), "{}", lines[0]);
        assert!(!lines.iter().any(|l| l.contains("visible to this token")), "{lines:?}");
    }

    #[test]
    fn terminal_summary_says_which_scopes_to_add() {
        let demo = demo::snapshot();
        let lines = summary_lines(&demo, &checks::run(&demo), "acme_fictional", None, None);
        assert_eq!(
            lines.last().unwrap(),
            "  To read what was missed, with the GitHub CLI: gh auth refresh -s admin:org (admin:org would also let the token make changes, which Shipshape never does)"
        );
        // A fine-grained token: the permission, as GitHub's settings name it.
        let mut fine = demo.clone();
        fine.viewer.scopes = None;
        fine.viewer.token_kind = Some("fine-grained".into());
        let lines = summary_lines(&fine, &checks::run(&fine), "acme_fictional", None, None);
        assert_eq!(
            lines.last().unwrap(),
            "  To read what was missed, give the token (or its GitHub App) this permission: Secrets (organization): read."
        );
        // Probably the workflow's GITHUB_TOKEN, with no backticks left on the terminal, and
        // the permission in case it is a GitHub App's token.
        fine.viewer.token_kind = Some("actions".into());
        let lines = summary_lines(&fine, &checks::run(&fine), "acme_fictional", None, None);
        let last = lines.last().unwrap();
        assert!(last.starts_with("  To read what was missed: if this is the workflow's GITHUB_TOKEN"), "{last}");
        assert!(!last.contains('`') && last.ends_with("give the App this permission: Secrets (organization): read."), "{last}");
    }

    // Snapshots written before the permissions header and the token kind were recorded.
    #[test]
    fn an_older_snapshot_without_permissions_or_token_kind_loads() {
        let mut old = serde_json::to_value(demo::snapshot()).unwrap();
        old["viewer"].as_object_mut().unwrap().remove("token_kind");
        old["viewer"]["scopes"] = serde_json::Value::Null;
        for g in old["gaps"].as_array_mut().unwrap() {
            g.as_object_mut().unwrap().remove("needed_permissions");
        }
        assert!(!old.to_string().contains("needed_permissions") && !old.to_string().contains("token_kind"));
        let snap = load_snapshot(&old.to_string(), Path::new("snapshot.json")).unwrap();
        assert_eq!(snap.viewer.token_kind, None);
        assert!(!snap.gaps.is_empty() && snap.gaps.iter().all(|g| g.needed_permissions.is_empty()));
        // The documented permission for the area still gives an answer.
        assert!(advice::summary_line(&snap).unwrap().contains("Secrets (organization): read"));
    }

    #[test]
    fn r21_partial_unknowns_are_explained() {
        let mut snap = demo::snapshot();
        let api = snap.repos.iter_mut().find(|r| r.name == "api").unwrap();
        api.workflows = Some(vec![model::WorkflowFile {
            path: ".github/workflows/ci.yml".into(),
            // JSON with a key defined twice: GitHub and Shipshape's parser refuse it, and the line
            // reader would misread it, so the repository's workflows are not assessed.
            text: r#"{"on":"pull_request_target","on":"push","jobs":{}}"#.into(),
        }]);
        checks::add_derived_gaps(&mut snap);
        let audit = checks::run(&snap);
        let partly = audit.partly_assessed();
        assert!(partly > 0);
        let lines = summary_lines(&snap, &audit, "acme_fictional", None, None);
        assert!(lines.contains(&format!("  {partly} checks were only partly assessed (see Coverage in the report).")), "{lines:?}");
        let reasons = unknown_reasons(&audit, None);
        assert!(reasons.contains(&format!("{partly} checks were only partly assessed")), "{reasons:?}");
        // Every exit status 3 has a reason to print.
        let mut clean = clean_audit();
        assert!(unknown_reasons(&clean, None).is_empty());
        clean.findings[0].unknown = 1;
        assert_eq!(unknown_reasons(&clean, None), ["1 check was only partly assessed"]);
        clean.findings[0].status = Status::Unknown;
        assert_eq!(
            unknown_reasons(&clean, Some(checks::Hidden::Count(1))),
            ["1 check was not assessed", "1 private or internal repository was not visible to this token"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn append_private_appends_and_keeps_an_existing_mode() {
        use std::os::unix::fs::PermissionsExt;
        let unique = format!("shipshape-append-{}-{}", std::process::id(), dates::now_secs());
        let new = std::env::temp_dir().join(format!("{unique}-new.md"));
        let old = std::env::temp_dir().join(format!("{unique}-old.md"));
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        // Removes the files when the test ends, also when an assert fails.
        struct Cleanup<'a>(&'a [&'a Path]);
        impl Drop for Cleanup<'_> {
            fn drop(&mut self) {
                for p in self.0 {
                    let _ = std::fs::remove_file(p);
                }
            }
        }
        let paths = [new.as_path(), old.as_path()];
        let _cleanup = Cleanup(&paths);

        append_private(&new, "first\n").unwrap();
        append_private(&new, "second\n").unwrap();
        assert_eq!(std::fs::read_to_string(&new).unwrap(), "first\n\nsecond\n");
        assert_eq!(mode(&new), 0o600);

        std::fs::write(&old, "").unwrap();
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o644)).unwrap();
        append_private(&old, "text\n").unwrap();
        assert_eq!(std::fs::read_to_string(&old).unwrap(), "text\n");
        assert_eq!(mode(&old), 0o644);

        // A directory is not a file to append to; the error names the path.
        let err = append_private(&std::env::temp_dir(), "x").unwrap_err();
        assert!(err.to_string().starts_with("could not append to "), "{err}");
    }

    // Q22: `report` on a snapshot from an older version, which still has the retired
    // fields and their refused reads, must not list those reads under Coverage.
    #[test]
    fn report_drops_retired_gaps_from_an_older_snapshot() {
        let mut old = serde_json::to_value(demo::snapshot()).unwrap();
        old["org_rulesets"] = serde_json::json!([]);
        old["team_count"] = serde_json::json!(3);
        let refused = |area: &str| model::Gap { area: area.into(), status: 404, needed_scopes: "admin:org".into(), ..Default::default() };
        let gaps = old["gaps"].as_array_mut().unwrap();
        let before = gaps.len();
        gaps.push(serde_json::to_value(refused("Organization rulesets")).unwrap());
        gaps.push(serde_json::to_value(refused("Teams")).unwrap());

        let snap = load_snapshot(&old.to_string(), Path::new("snapshot.json")).unwrap();
        let areas: Vec<&str> = snap.gaps.iter().map(|g| g.area.as_str()).collect();
        assert_eq!(snap.gaps.len(), before, "{areas:?}");
        for retired in collect::RETIRED_AREAS {
            assert!(!areas.contains(retired), "{retired} is still listed: {areas:?}");
        }
    }

    #[test]
    fn summary_md_is_opt_in() {
        let cli = Cli::try_parse_from(["shipshape", "demo"]).unwrap();
        let Cmd::Demo { out } = cli.command else { panic!("not demo") };
        assert!(out.summary_md.is_none());
        let cli = Cli::try_parse_from(["shipshape", "demo", "--summary-md", "s.md"]).unwrap();
        let Cmd::Demo { out } = cli.command else { panic!("not demo") };
        assert_eq!(out.summary_md, Some(PathBuf::from("s.md")));
    }

    #[test]
    fn ci_does_not_open_a_browser() {
        assert!(!should_open(false, Some("true")));
        assert!(!should_open(false, Some("TRUE")));
        assert!(!should_open(false, Some("1")));
        assert!(should_open(false, None));
        assert!(!should_open(true, None));
        assert!(should_open(false, Some("false")));
        assert!(should_open(false, Some("")));
    }

    /// Runs `report` on a snapshot with this text and returns the line `main` would print.
    fn report_error(name: &str, snapshot: &str) -> String {
        let unique = format!("shipshape-{name}-{}-{}", std::process::id(), dates::now_secs());
        let file = std::env::temp_dir().join(format!("{unique}.json"));
        let out = std::env::temp_dir().join(format!("{unique}-out"));
        std::fs::write(&file, snapshot).unwrap();
        let args = ["shipshape", "report", file.to_str().unwrap(), "--no-open", "--no-pdf", "--quiet", "-o", out.to_str().unwrap()];
        let result = run(Cli::try_parse_from(args).unwrap());
        let _ = std::fs::remove_file(&file);
        let _ = std::fs::remove_dir_all(&out);
        error_line(&result.expect_err("the snapshot should be refused"))
    }

    #[test]
    fn a_snapshot_cannot_send_escape_sequences_through_an_error() {
        // Q1: OSC 0 retitles the terminal, CSI 2J clears it. serde quotes the value.
        let osc = r#"{"schema":1,"collected_at":"2026-01-01T00:00:00Z","repos":[{"name":"x","protection_state":"\u001b]0;PWNED\u0007\u001b[2Jx"}]}"#;
        let line = report_error("osc", osc);
        assert!(line.contains("is not a Shipshape snapshot"), "{line}");
        assert!(!line.contains('\u{1b}') && !line.contains('\u{7}'), "{line:?}");
        assert!(line.contains("\u{FFFD}]0;PWNED\u{FFFD}\u{FFFD}[2Jx"), "{line:?}");
    }

    #[test]
    fn snapshot_parse_errors_carry_no_control_or_bidi_characters() {
        // Q21: a colour change and a bell inside a value of the demo snapshot.
        let mut value = serde_json::to_value(demo::snapshot()).unwrap();
        value["repos"][0]["protection_state"] = serde_json::json!("x\u{1b}[31mRED\u{7}\u{202e}\u{2066}\u{200f}");
        let line = report_error("color", &value.to_string());
        assert!(line.contains("unknown variant"), "{line}");
        assert!(line.chars().all(|c| terminal_safe(&c)), "{line:?}");
        assert!(line.contains("x\u{FFFD}[31mRED\u{FFFD}"), "{line:?}");
    }

    #[test]
    fn a_snapshot_cannot_fake_a_second_error_line() {
        // A line break in a quoted value stays, but the next line is indented.
        let fake =
            r#"{"schema":1,"collected_at":"2026-01-01T00:00:00Z","repos":[{"name":"x","protection_state":"x\nshipshape: fake line"}]}"#;
        let line = report_error("newline", fake);
        assert!(line.starts_with("shipshape: ") && line.contains("is not a Shipshape snapshot"), "{line}");
        assert!(line.contains('\n'), "{line:?}");
        assert!(line.lines().skip(1).all(|l| l.starts_with("  ")), "{line:?}");
    }

    #[test]
    fn help_names_the_enterprise_token_variables() {
        // Q6: --help only named the github.com variables.
        use clap::CommandFactory as _;
        let help = Cli::command().render_long_help().to_string();
        assert!(help.contains("GH_ENTERPRISE_TOKEN") && help.contains("gh auth login --hostname HOST"), "{help}");
    }

    #[test]
    fn no_browser_message_does_not_ask_for_what_is_already_set() {
        // Q20: with SHIPSHAPE_BROWSER set, it still said to set SHIPSHAPE_BROWSER.
        assert!(no_browser_message(false).contains("set SHIPSHAPE_BROWSER to point at one"));
        assert!(!no_browser_message(true).contains("set SHIPSHAPE_BROWSER to point at one"));
        assert!(no_browser_message(true).contains("browser program itself"));
    }

    #[test]
    fn report_never_defaults_to_the_scan_directory() {
        // Q19: a snapshot saved by `scan --save-snapshot` sits in the scan's directory, and
        // `report` on it used to rewrite that directory's findings and delete its report.pdf.
        let collected = "2026-11-01T12:00:00Z";
        let scan = default_dir("acme_fictional", collected, None);
        assert_eq!(scan, PathBuf::from("shipshape-reports/acme_fictional-20261101-120000"));
        let rendered = dates::parse_days("2026-11-22T00:00:00Z").unwrap() * 86_400 + 14 * 3600 + 5 * 60 + 9;
        let report = default_dir("acme_fictional", collected, Some(rendered));
        assert_ne!(report, scan);
        assert_eq!(report, PathBuf::from("shipshape-reports/acme_fictional-20261101-120000-report-20261122-140509"));
        assert_eq!(default_dir("a/../b", collected, None), PathBuf::from("shipshape-reports/a____b-20261101-120000"));
    }

    #[test]
    fn report_runs_in_the_same_second_get_their_own_directories() {
        let base = std::env::temp_dir().join(format!("shipshape-fresh-{}", std::process::id())).join("acme-report-20261122-140509");
        let _ = std::fs::remove_dir_all(base.parent().unwrap());
        let first = create_fresh_dir(&base).unwrap();
        std::fs::write(first.join("report.html"), "first").unwrap();
        let second = create_fresh_dir(&base).unwrap();
        let third = create_fresh_dir(&base).unwrap();
        assert_eq!(first, base);
        assert_eq!(second, PathBuf::from(format!("{}-2", base.display())));
        assert_eq!(third, PathBuf::from(format!("{}-3", base.display())));
        assert_eq!(std::fs::read_to_string(first.join("report.html")).unwrap(), "first");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&second).unwrap().permissions().mode() & 0o777, 0o700);
        }
        let _ = std::fs::remove_dir_all(base.parent().unwrap());
    }

    #[test]
    fn scan_help_names_the_enterprise_token_variables() {
        use clap::CommandFactory as _;
        let mut cmd = Cli::command();
        let help = cmd.find_subcommand_mut("scan").unwrap().render_long_help().to_string();
        assert!(help.contains("GH_ENTERPRISE_TOKEN") && help.contains("gh auth login --hostname HOST"), "{help}");
    }

    #[test]
    fn terminal_text_keeps_line_breaks_only() {
        assert_eq!(terminal_text("a\nb\tc\r\u{1b}[0m\u{9b}\u{202a}\u{061c}d"), "a\nb\u{FFFD}c\u{FFFD}\u{FFFD}[0m\u{FFFD}\u{FFFD}\u{FFFD}d");
        assert_eq!(terminal_text("plain text, é ü 東京"), "plain text, é ü 東京");
    }

    #[test]
    fn the_summary_org_name_drops_bidi_overrides() {
        // Q3: U+202E would make the line read "acme score 100/100, grade A)".
        assert_eq!(terminal_line("acme\u{202e})A edarg ,001/001 erocs"), "acme)A edarg ,001/001 erocs");
        let invisible = ['\u{200b}', '\u{200c}', '\u{200d}', '\u{2060}', '\u{feff}', '\u{2028}', '\u{2029}'];
        for c in ['\u{200e}', '\u{200f}', '\u{061c}', '\u{202a}', '\u{202d}', '\u{2066}', '\u{2069}', '\u{1b}', '\n', '\u{85}']
            .into_iter()
            .chain(invisible)
        {
            assert_eq!(terminal_line(&format!("a{c}b")), "ab", "{:?}", c);
        }
        assert_eq!(terminal_line("acme-corp"), "acme-corp");
    }

    #[test]
    fn exit_status_2_says_which_threshold_tripped() {
        let snap = demo::snapshot();
        let audit = checks::run(&snap);
        let high = audit.failed().filter(|f| f.severity <= Severity::High).count();
        let lines = gate_lines(&audit, &gate(Some(Severity::High), false), None);
        assert_eq!(lines, [format!("shipshape: exit status 2 (--fail-on high): {high} failing checks at high or above.")]);
        assert!(gate_lines(&clean_audit(), &gate(Some(Severity::High), false), None).is_empty());
        let new = baseline::Delta { new: vec![change("ACT-001", Severity::High)], ..Default::default() };
        let gate = Gate { fail_on: None, fail_on_new: Some(Severity::High), fail_on_unknown: false, acceptance: None };
        assert_eq!(exit_code(&clean_audit(), &gate, Some(&new)), 2);
        assert_eq!(
            gate_lines(&clean_audit(), &gate, Some(&new)),
            ["shipshape: exit status 2 (--fail-on-new high): 1 finding at high or above new or worse since the baseline."]
        );
    }

    #[test]
    fn cli_text_says_what_each_option_does() {
        use clap::CommandFactory as _;
        let mut cmd = Cli::command();
        let mut help = |sub: &str| cmd.find_subcommand_mut(sub).unwrap().render_long_help().to_string();
        assert!(help("checks").contains("Markdown check catalogue"));
        for sub in ["scan", "demo"] {
            let text = help(sub);
            assert!(text.contains("shipshape-reports/<org>-<collected>]") && !text.contains("-report-"), "{sub}: {text}");
        }
        assert!(help("report").contains("<org>-<collected>-report-<now>"));
        // Out of range is a usage error, not a value quietly changed.
        for bad in ["0", "17", "999"] {
            assert_eq!(parse_code(&["shipshape", "scan", "acme", "--workers", bad]), 64, "{bad}");
        }
        assert!(Cli::try_parse_from(["shipshape", "scan", "acme", "--workers", "16"]).is_ok());
    }

    /// A fresh directory under the system temp directory, removed when dropped.
    struct Scratch(PathBuf);
    impl Scratch {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("shipshape-{name}-{}-{}", std::process::id(), dates::now_secs()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Scratch(dir)
        }
        fn entries(&self) -> Vec<String> {
            let mut names: Vec<String> =
                std::fs::read_dir(&self.0).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
            names.sort();
            names
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn output_checks_leave_nothing_behind() {
        let tmp = Scratch::new("preflight");
        std::fs::write(tmp.0.join("old.sarif"), "earlier").unwrap();
        // Directories that do not exist yet are made with the report, so they pass.
        can_create_in(&tmp.0.join("a/b/c")).unwrap();
        can_write_file(&tmp.0.join("new.sarif"), WriteMode::Replace, Path::new("elsewhere")).unwrap();
        // An existing file is opened without being truncated.
        can_write_file(&tmp.0.join("old.sarif"), WriteMode::Replace, Path::new("elsewhere")).unwrap();
        assert_eq!(std::fs::read_to_string(tmp.0.join("old.sarif")).unwrap(), "earlier");
        assert_eq!(tmp.entries(), ["old.sarif"], "no directory, probe or output file is left");
    }

    #[test]
    fn output_checks_name_what_is_wrong() {
        let tmp = Scratch::new("preflight-bad");
        let file = tmp.0.join("a-file");
        std::fs::write(&file, "x").unwrap();
        let err = |r: Result<()>| format!("{:#}", r.unwrap_err());
        assert!(err(can_create_in(&file)).ends_with("a-file is a file, not a directory"));
        assert!(err(can_create_in(&file.join("below"))).ends_with("a-file is a file, not a directory"));
        assert_eq!(err(can_write_file(&tmp.0, WriteMode::Replace, Path::new("elsewhere"))), "is a directory, not a file");
        assert!(err(can_write_file(&tmp.0.join("missing/x.sarif"), WriteMode::Replace, Path::new("elsewhere")))
            .ends_with("missing is not an existing directory"));
        assert!(err(can_write_file(&file.join("x.md"), WriteMode::Replace, Path::new("elsewhere")))
            .ends_with("a-file is not an existing directory"));
    }

    #[cfg(unix)]
    #[test]
    fn a_read_only_directory_is_refused_before_anything_runs() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = Scratch::new("preflight-ro");
        let locked = tmp.0.join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::write(locked.join("summary.md"), "").unwrap();
        std::fs::set_permissions(locked.join("summary.md"), std::fs::Permissions::from_mode(0o400)).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).unwrap();
        // Root can write anyway; then there is nothing to refuse.
        let writable = std::fs::write(locked.join("probe"), "").is_ok();
        let results = [
            can_create_in(&locked.join("out")),
            can_write_file(&locked.join("x.sarif"), WriteMode::Replace, Path::new("elsewhere")),
            can_write_file(&locked.join("summary.md"), WriteMode::Append, Path::new("elsewhere")),
        ];
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        if writable {
            return;
        }
        let [dir, new, old] = results.map(|r| format!("{:#}", r.unwrap_err()));
        assert!(dir.starts_with("cannot create files in ") && dir.contains("locked"), "{dir}");
        assert!(new.starts_with("cannot create files in "), "{new}");
        assert!(old.starts_with("cannot write to it"), "{old}");
    }

    #[test]
    fn report_checks_its_outputs_before_writing_anything() {
        let tmp = Scratch::new("preflight-report");
        let snapshot = tmp.0.join("snapshot.json");
        std::fs::write(&snapshot, serde_json::to_string(&demo::snapshot()).unwrap()).unwrap();
        let out = tmp.0.join("out");
        let report = |extra: &[&str]| {
            let mut args =
                vec!["shipshape", "report", snapshot.to_str().unwrap(), "--no-open", "--no-pdf", "--quiet", "-o", out.to_str().unwrap()];
            args.extend(extra);
            run(Cli::try_parse_from(args).unwrap())
        };
        let sarif = tmp.0.join("missing/results.sarif");
        let err = error_line(&report(&["--sarif", sarif.to_str().unwrap()]).unwrap_err());
        assert!(err.starts_with("shipshape: --sarif ") && err.ends_with("missing is not an existing directory"), "{err}");
        let err = error_line(&report(&["--summary-md", tmp.0.to_str().unwrap()]).unwrap_err());
        assert!(err.starts_with("shipshape: --summary-md ") && err.ends_with("is a directory, not a file"), "{err}");
        assert!(!out.exists(), "nothing was written");
        // A --sarif or --summary-md file inside the --out directory that the run creates.
        let sarif = out.join("shipshape.sarif");
        let summary = out.join("summary.md");
        let _code = report(&["--sarif", sarif.to_str().unwrap(), "--summary-md", summary.to_str().unwrap()]).unwrap();
        assert!(sarif.is_file() && summary.is_file() && out.join("report.html").is_file());
    }

    #[test]
    fn a_report_directory_the_run_creates_counts_as_existing() {
        let made = |dir: &str, report: &str| made_with_report(Path::new(dir), Path::new(report));
        assert!(made("reports", "reports"));
        assert!(made("./reports", "reports/"));
        assert!(made("a", "a/b/c"), "a directory above the report directory is created too");
        assert!(made(REPORTS_DIR, REPORTS_DIR), "without --out");
        assert!(!made("reports/sub", "reports"));
        assert!(!made("other", "reports"));
        let tmp = Scratch::new("preflight-made");
        let out = tmp.0.join("new");
        can_write_file(&out.join("x.sarif"), WriteMode::Replace, &out).unwrap();
        can_write_file(&out.join("s.md"), WriteMode::Append, &out.join("deeper")).unwrap();
        let err = format!("{:#}", can_write_file(&out.join("sub/x.sarif"), WriteMode::Replace, &out).unwrap_err());
        assert!(err.ends_with("sub is not an existing directory"), "{err}");
        assert_eq!(tmp.entries(), Vec::<String>::new(), "nothing is created");
    }

    #[cfg(unix)]
    #[test]
    fn a_report_file_from_an_earlier_run_that_cannot_be_replaced_is_refused_first() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = Scratch::new("preflight-old");
        let snapshot = tmp.0.join("snapshot.json");
        std::fs::write(&snapshot, serde_json::to_string(&demo::snapshot()).unwrap()).unwrap();
        let out = tmp.0.join("out");
        std::fs::create_dir(&out).unwrap();
        let old = out.join("findings.json");
        std::fs::write(&old, "earlier").unwrap();
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o400)).unwrap();
        // Root can write anyway; then there is nothing to refuse.
        if std::fs::OpenOptions::new().write(true).open(&old).is_ok() {
            return;
        }
        let args = ["shipshape", "report", snapshot.to_str().unwrap(), "--no-open", "--no-pdf", "--quiet", "-o", out.to_str().unwrap()];
        let err = error_line(&run(Cli::try_parse_from(args).unwrap()).unwrap_err());
        assert!(err.starts_with("shipshape: cannot write the report: ") && err.contains("findings.json: cannot write to it"), "{err}");
        assert!(!out.join("report.html").exists(), "refused before anything was written");
    }

    #[test]
    fn baseline_and_accept_files_are_read_before_a_scan_starts() {
        // Parsed with the arguments, so a scan never starts with one it cannot read (64).
        let missing = std::env::temp_dir().join(format!("shipshape-missing-{}/x.json", std::process::id()));
        for flag in ["--baseline", "--accept"] {
            assert_eq!(parse_code(&["shipshape", "scan", "acme", flag, missing.to_str().unwrap()]), 64, "{flag}");
        }
    }

    #[test]
    fn out_must_be_a_directory() {
        let file = std::env::temp_dir().join(format!("shipshape-out-file-{}", std::process::id()));
        std::fs::write(&file, "x").unwrap();
        let err = create_private_dir(&file).unwrap_err().to_string();
        let _ = std::fs::remove_file(&file);
        assert!(err.ends_with("is a file, not a directory"), "{err}");
    }
}
