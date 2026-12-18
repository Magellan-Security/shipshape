//! Outputs for CI beyond the report directory.
//!
//! The Markdown summary is meant for a job summary page, which anyone who can see the
//! workflow run can read. It names checks (our own titles) and counts only: no repository,
//! person, app, alert title or note. Those stay in the report and findings.json.
//!
//! findings.csv is for spreadsheets and trackers: one row per failing item. Its cells come
//! from GitHub, so control and bidirectional characters (which a terminal showing the file
//! would act on) are replaced, and a cell a spreadsheet would run as a formula is neutralised.

use std::fmt::Write as _;

use crate::accept::Acceptance;
use crate::baseline::{Delta, Marks};
use crate::checks::{self, Audit, Finding, Severity, Status};
use crate::model::Snapshot;
use crate::report;

/// Failing checks listed in the summary; the rest are counted.
const SUMMARY_ROWS: usize = 15;

/// "2; 1 expired acceptance counts again.": how many risks are accepted, and how
/// many expired acceptances count again on top of them, worded like the report.
pub fn accepted_risks(a: &Acceptance) -> String {
    match (a.accepted.len(), a.expired.len()) {
        (n, 0) => format!("{n}."),
        (n, 1) => format!("{n}; 1 expired acceptance counts again."),
        (n, m) => format!("{n}; {m} expired acceptances count again."),
    }
}

/// A Markdown job summary: score, changes since the baseline, accepted counts, a
/// severity table and the first failing checks in Fix-first order.
pub fn summary_markdown(snap: &Snapshot, audit: &Audit, delta: Option<&Delta>, acceptance: Option<&Acceptance>) -> String {
    let org = snap.org.get("login").and_then(|v| v.as_str()).unwrap_or("organization");
    let mut m = String::new();
    let _ = writeln!(m, "## Shipshape: {}\n", md_escape(org));

    let collected = match minute(&snap.collected_at) {
        Some(t) => format!(" · collected {t} UTC"),
        None if snap.collected_at.is_empty() => String::new(),
        None => format!(" · collected {}", md_escape(&snap.collected_at)),
    };
    // The share of checks says nothing about repositories the token could not list.
    let hidden = checks::hidden_repos(snap);
    let on = match hidden {
        Some(checks::Hidden::Unverified) => ", on the repositories listed",
        Some(_) => ", on the repositories this token could see",
        None => "",
    };
    match (audit.score, audit.grade) {
        (Some(score), Some(grade)) => {
            let _ = writeln!(m, "**Score {score}/100, grade {grade}** · {}% of checks assessed{on}{collected}\n", audit.assessed_percent);
        }
        _ => {
            let _ = writeln!(
                m,
                "**Not scored**: only {}% of the checks could be assessed with this token{collected}\n",
                audit.assessed_percent
            );
        }
    }

    if let Some(h) = hidden {
        let what = if h == checks::Hidden::Unverified { "Not confirmed" } else { "Not assessed" };
        let _ = writeln!(m, "**{what}:** {} See Coverage in the report.\n", h.sentence());
    }

    if let Some(d) = delta {
        // The date comes from the baseline file: print it only when it is one.
        let since = match crate::dates::parse_days(&d.since) {
            Some(_) => format!(" of {}", &d.since[..10]),
            None if d.since.is_empty() => String::new(),
            None => format!(" of {}", md_escape(&d.since)),
        };
        if d.is_empty() {
            let _ = writeln!(m, "**Since the baseline{since}:** nothing changed.\n");
        } else {
            let _ = writeln!(
                m,
                "**Since the baseline{since}:** {} new, {} worse, {} fixed, {} not re-checked.\n",
                d.new.len(),
                d.worse.len(),
                d.fixed.len(),
                d.unconfirmed.len()
            );
        }
    }

    if let Some(a) = acceptance {
        if !a.accepted.is_empty() || !a.expired.is_empty() {
            let _ = writeln!(m, "**Accepted risks:** {} Accepted risks still count toward the score.\n", accepted_risks(a));
        }
    }

    m.push_str("| Severity | Failing checks |\n|---|---|\n");
    for s in Severity::ALL {
        let _ = writeln!(m, "| {} | {} |", s.label(), audit.failed_at(s));
    }
    m.push('\n');

    let mut failing: Vec<&Finding> = audit.failed().collect();
    failing.sort_by_key(|f| report::priority(f));
    if !failing.is_empty() {
        m.push_str("### Failing checks\n\n| Check | Severity | Title | Affected | New |\n|---|---|---|---|---|\n");
        for f in failing.iter().take(SUMMARY_ROWS) {
            let mut affected = report::scope_text(f);
            if acceptance.is_some_and(|a| a.fully_accepted(f)) {
                affected.push_str(" (accepted)");
            }
            let new = delta.map(|d| d.new.iter().chain(&d.worse).filter(|c| c.id == f.id).count()).unwrap_or(0);
            let new = if new == 0 { String::new() } else { new.to_string() };
            let _ = writeln!(
                m,
                "| [{}]({}) | {} | {} | {} | {new} |",
                f.id,
                checks::doc_url(f.id),
                f.severity.label(),
                f.title.replace('|', "\\|"),
                affected.replace('|', "\\|")
            );
        }
        m.push('\n');
        if failing.len() > SUMMARY_ROWS {
            let _ = writeln!(m, "…and {} more failing checks; see the report.\n", failing.len() - SUMMARY_ROWS);
        }
    }

    let unknown = audit.count(Status::Unknown);
    if unknown > 0 {
        let checks = if unknown == 1 { "check" } else { "checks" };
        let _ = writeln!(m, "{unknown} {checks} could not be assessed with this token (see Coverage in the report).\n");
    }
    // These trip --fail-on-unknown too: say so, or the job fails with no visible reason.
    let partly = audit.partly_assessed();
    if partly > 0 {
        let checks = if partly == 1 { "check was" } else { "checks were" };
        let _ = writeln!(m, "{partly} {checks} only partly assessed (see Coverage in the report).\n");
    }
    if let Some(fix) = crate::advice::summary_line(snap) {
        let _ = writeln!(m, "{}\n", md_code_spans(&fix));
    }

    let _ = writeln!(
        m,
        "<sub>Shipshape {} · read-only · names of repositories and people are in the report, not here</sub>",
        env!("CARGO_PKG_VERSION")
    );
    m
}

/// The columns of findings.csv, in order.
pub const CSV_COLUMNS: [&str; 12] = [
    "check_id",
    "severity",
    "area",
    "check_title",
    "repository",
    "item",
    "detail",
    "url",
    "accepted",
    "accepted_reason",
    "accepted_until",
    "since_baseline",
];

/// findings.csv: one row per failing item, in the audit's order. A failing organization
/// setting is one row with no repository, item or url, and its note as the detail.
/// `accepted` is `yes` when the accept file covers the row and `expired` when only an expired
/// entry does; either way `accepted_reason` and `accepted_until` come from that entry, so an
/// expired row shows what was agreed and when it ran out.
/// RFC 4180 with every field quoted and CRLF after every record, UTF-8 without a BOM.
pub fn findings_csv(audit: &Audit, delta: Option<&Delta>, acceptance: Option<&Acceptance>) -> String {
    let marks = delta.map(Marks::new);
    let mut out = String::new();
    let mut record = |fields: &[&str]| {
        let cells: Vec<String> = fields.iter().map(|f| cell(f)).collect();
        out.push_str(&cells.join(","));
        out.push_str("\r\n");
    };
    record(&CSV_COLUMNS);
    for f in audit.failed() {
        let title = f.title.replace('`', "");
        let note = f.note.replace('`', "");
        // (repository, item, detail, url) for each row of this finding.
        let rows: Vec<(&str, &str, String, &str)> = if f.items.is_empty() {
            vec![("", "", note, "")]
        } else {
            f.items.iter().map(|i| (i.repo.as_str(), i.name.as_str(), i.detail.replace('`', ""), i.url.as_str())).collect()
        };
        for (repo, name, detail, url) in rows {
            let (accepted, decision) = match acceptance {
                Some(a) => match (a.decision(f.id, repo, name), a.expired_for(f.id, repo, name)) {
                    (Some(d), _) => ("yes", Some(d)),
                    (None, Some(d)) => ("expired", Some(d)),
                    (None, None) => ("", None),
                },
                None => ("", None),
            };
            let reason = decision.map(|d| d.reason.as_str()).unwrap_or("");
            let until = decision.and_then(|d| d.expires.as_deref()).unwrap_or("");
            let since = marks.as_ref().and_then(|m| m.get(f.id, repo, name)).unwrap_or("");
            record(&[f.id, f.severity.key(), f.category.label(), &title, repo, name, &detail, url, accepted, reason, until, since]);
        }
    }
    out
}

/// One CSV field. Every control or bidirectional character but a line feed becomes U+FFFD,
/// as on the terminal, so `cat` or `less -R` on the file cannot be steered by escape
/// sequences in GitHub data (a CRLF becomes a line feed first). Then it is neutralised so a
/// spreadsheet shows it as text rather than running it as a formula (a leading `=`, `+`,
/// `-` or `@`, after any spaces or replaced characters, gets a `'` in front), and quoted, with embedded quotes
/// doubled. Line breaks stay inside the quotes.
fn cell(s: &str) -> String {
    let s: String = s.replace("\r\n", "\n").chars().map(|c| if c == '\n' || crate::terminal_safe(&c) { c } else { '\u{FFFD}' }).collect();
    // What a control character was replaced with counts as space, so `\t=` is still caught.
    let risky = s.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{FFFD}').starts_with(['=', '+', '-', '@']);
    let mut out = String::with_capacity(s.len() + 3);
    out.push('"');
    if risky {
        out.push('\'');
    }
    for c in s.chars() {
        if c == '"' {
            out.push('"');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// `2026-11-01 12:00` from `2026-11-01T12:00:00Z`, or None when it is not that shape.
fn minute(ts: &str) -> Option<String> {
    crate::dates::parse_days(ts)?;
    let b = ts.as_bytes();
    let time_ok = b.len() >= 16 && b[13] == b':' && [11, 12, 14, 15].iter().all(|i| b[*i].is_ascii_digit());
    time_ok.then(|| format!("{} {}", &ts[..10], &ts[11..16]))
}

/// Escape text that Shipshape did not write for Markdown: a backslash before each
/// character Markdown or HTML gives a meaning to, and a space for each control
/// character (line breaks included) or bidirectional override.
pub fn md_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if !crate::terminal_safe(&c) {
            out.push(' ');
        } else if matches!(
            c,
            '\\' | '`' | '*' | '_' | '{' | '}' | '[' | ']' | '(' | ')' | '#' | '+' | '-' | '.' | '!' | '|' | '<' | '>' | '~' | '&'
        ) {
            out.push('\\');
            out.push(c);
        } else {
            out.push(c);
        }
    }
    out
}

/// Markdown for text with `backticked` spans: the spans stay code, the rest is escaped.
/// A span never holds a backtick, so it cannot close early.
fn md_code_spans(s: &str) -> String {
    s.split('`')
        .enumerate()
        .map(
            |(i, part)| {
                if i % 2 == 1 {
                    format!("`{}`", part.chars().filter(crate::terminal_safe).collect::<String>())
                } else {
                    md_escape(part)
                }
            },
        )
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accept::Decision;
    use crate::baseline::{key, Change};
    use crate::checks::Category;
    use crate::{checks, demo};
    use std::collections::HashSet;

    fn demo_audit() -> (Snapshot, Audit) {
        let snap = demo::snapshot();
        let audit = checks::run(&snap);
        (snap, audit)
    }

    /// The data rows of the failing checks table.
    fn failing_rows(md: &str) -> Vec<&str> {
        md.split("### Failing checks").nth(1).unwrap_or("").lines().filter(|l| l.starts_with("| ") && !l.starts_with("| Check ")).collect()
    }

    fn change(id: &str) -> Change {
        Change {
            id: id.into(),
            title: String::new(),
            severity: Severity::High,
            repo: "web-app".into(),
            name: "sam_fictional".into(),
            url: String::new(),
            detail: String::new(),
            reason: String::new(),
            hits: Vec::new(),
        }
    }

    #[test]
    fn one_row_per_failing_check_up_to_15() {
        let (snap, audit) = demo_audit();
        let md = summary_markdown(&snap, &audit, None, None);
        let failed = audit.failed().count();
        assert!(failed > 0);
        let rows = failing_rows(&md);
        assert_eq!(rows.len(), failed.min(15));
        let mut failing: Vec<&Finding> = audit.failed().collect();
        failing.sort_by_key(|f| report::priority(f));
        assert!(
            rows[0]
                .starts_with("| [SEC-001](https://github.com/Magellan-Security/shipshape/blob/main/docs/checks.md#sec-001) | Critical |"),
            "{}",
            rows[0]
        );
        // Every check ID links to its section of the catalogue.
        assert!(failing.iter().zip(&rows).all(|(f, r)| r.starts_with(&format!("| [{}]({}) |", f.id, checks::doc_url(f.id)))), "{rows:?}");
        let more = format!("…and {} more failing checks; see the report.", failed.saturating_sub(15));
        assert_eq!(md.contains(&more), failed > 15);
        // Every row has the five columns.
        assert!(rows.iter().all(|r| r.matches(" | ").count() == 4 && r.ends_with(" |")), "{rows:?}");
        // The severity table has all five rows, with the report's numbers.
        for s in Severity::ALL {
            assert!(md.contains(&format!("\n| {} | {} |\n", s.label(), audit.failed_at(s))), "{}", s.label());
        }
        assert!(md.starts_with("## Shipshape: acme\\_fictional\n\n**Score "));
        assert!(md.contains("collected 2026-11-01 12:00 UTC"));
        assert!(md.trim_end().ends_with("</sub>"));
    }

    #[test]
    fn no_names_in_the_summary() {
        let (snap, audit) = demo_audit();
        let delta = Delta { since: "2026-10-01T00:00:00Z".into(), new: vec![change("SEC-001")], ..Default::default() };
        let md = summary_markdown(&snap, &audit, Some(&delta), None);
        for name in
            ["web-app", "legacy-importer", "sam_fictional", "contractor_fictional", "former-intern", "ci-helper_fictional", "Amazon AWS"]
        {
            assert!(!md.contains(name), "{name} is in the summary");
            assert!(!md.contains(&md_escape(name)), "{name} is in the summary");
        }
    }

    #[test]
    fn org_login_is_escaped() {
        let (mut snap, audit) = demo_audit();
        snap.org = serde_json::json!({"login": "acme_*demo*<b>\n# x"});
        let md = summary_markdown(&snap, &audit, None, None);
        assert!(md.starts_with("## Shipshape: acme\\_\\*demo\\*\\<b\\> \\# x\n"), "{md}");
        assert!(!md.contains("<b>"));
        assert_eq!(md_escape("a|b`c\r\td"), "a\\|b\\`c  d");
        assert_eq!(md_escape("x\u{202E}y"), "x y");
    }

    #[test]
    fn unscored_audit_says_not_scored() {
        let snap = Snapshot::default();
        let audit = checks::run(&snap);
        assert!(audit.score.is_none());
        let md = summary_markdown(&snap, &audit, None, None);
        assert!(md.contains(&format!("**Not scored**: only {}% of the checks could be assessed with this token", audit.assessed_percent)));
        assert!(!md.contains("**Score"));
        let unknown = audit.count(Status::Unknown);
        assert!(unknown > 0);
        assert!(md.contains(&format!("{unknown} checks could not be assessed with this token (see Coverage in the report).")));
    }

    #[test]
    fn baseline_and_acceptance_lines() {
        let (snap, audit) = demo_audit();
        // An organization setting that fails, accepted in full.
        let org_wide = audit.failed().find(|f| f.items.is_empty()).expect("an organization setting fails on the demo");
        let mut acceptance = Acceptance::default();
        acceptance.accepted.insert(
            key(org_wide.id, "", ""),
            Decision {
                entry: 1,
                reason: "Reviewed.".into(),
                expires: None,
                by: None,
                id: org_wide.id.into(),
                repo: String::new(),
                name: String::new(),
            },
        );
        let delta = Delta {
            since: "2026-10-01T00:00:00Z".into(),
            new: vec![change("SEC-001"), change("SEC-001")],
            fixed: vec![change("BP-001")],
            ..Default::default()
        };
        let md = summary_markdown(&snap, &audit, Some(&delta), Some(&acceptance));
        assert!(md.contains("\n**Since the baseline of 2026-10-01:** 2 new, 0 worse, 1 fixed, 0 not re-checked.\n"), "{md}");
        assert!(md.contains("\n**Accepted risks:** 1. Accepted risks still count toward the score.\n"), "{md}");
        let rows = failing_rows(&md);
        assert!(rows[0].starts_with("| [SEC-001](") && rows[0].ends_with(" | 2 |"), "{}", rows[0]);
        assert!(rows[1..].iter().all(|r| r.ends_with(" |  |")), "{rows:?}");
        let accepted_row = rows.iter().find(|r| r.starts_with(&format!("| [{}](", org_wide.id))).expect("accepted row");
        assert!(accepted_row.contains("Organization setting (accepted)"), "{accepted_row}");

        // No changes, no accepted keys.
        let same = Delta { since: "2026-10-01T00:00:00Z".into(), ..Default::default() };
        let md = summary_markdown(&snap, &audit, Some(&same), Some(&Acceptance::default()));
        assert!(md.contains("\n**Since the baseline of 2026-10-01:** nothing changed.\n"));
        assert!(!md.contains("Accepted risks"));
        // Without a baseline the New column is empty.
        let md = summary_markdown(&snap, &audit, None, None);
        assert!(failing_rows(&md).iter().all(|r| r.ends_with(" |  |")));
        assert!(!md.contains("Since the baseline"));
    }

    #[test]
    fn r18_hidden_repositories_reach_the_job_summary() {
        let snap = checks::hidden_private_demo(false);
        let audit = checks::run(&snap);
        let md = summary_markdown(&snap, &audit, None, None);
        assert!(
            md.contains(&format!("· {}% of checks assessed, on the repositories this token could see ·", audit.assessed_percent)),
            "{md}"
        );
        assert!(
            md.contains("\n**Not assessed:** 5 private or internal repositories were not visible to this token, so they are missing from these results. See Coverage in the report.\n"),
            "{md}"
        );
        let classic = checks::hidden_private_demo(true);
        let md = summary_markdown(&classic, &checks::run(&classic), None, None);
        assert!(md.contains("\n**Not assessed:** Private or internal repositories may not have been visible to this token; any that exist are missing from these results."), "{md}");
        // Not confirmed either way: no claim that repositories are hidden.
        let mut unverified = crate::demo::snapshot();
        unverified.viewer.scopes = None;
        let audit = checks::run(&unverified);
        let md = summary_markdown(&unverified, &audit, None, None);
        assert!(md.contains("\n**Not confirmed:** The organization's private repository count was not available, so Shipshape cannot confirm that it saw every repository. See Coverage in the report.\n"), "{md}");
        assert!(md.contains("% of checks assessed, on the repositories listed ·") && !md.contains("visible to this token"), "{md}");
        // Everything visible: no such line, and the plain figure.
        let (snap, audit) = demo_audit();
        let md = summary_markdown(&snap, &audit, None, None);
        assert!(!md.contains("Not assessed:") && !md.contains("this token could see"), "{md}");
        assert!(md.contains(&format!("· {}% of checks assessed ·", audit.assessed_percent)));
    }

    #[test]
    fn the_scopes_to_add_reach_the_job_summary() {
        let (snap, audit) = demo_audit();
        let md = summary_markdown(&snap, &audit, None, None);
        // The command stays a code span, unescaped, so it can be copied.
        assert!(
            md.contains("\nTo read what was missed, with the GitHub CLI: `gh auth refresh -s admin:org` \\(`admin:org` would also let the token make changes, which Shipshape never does\\)\n"),
            "{md}"
        );
        let mut fine = snap.clone();
        fine.viewer.scopes = None;
        let md = summary_markdown(&fine, &checks::run(&fine), None, None);
        assert!(md.contains("this permission: Secrets \\(organization\\): read\\.\n"), "{md}");
        assert!(!md.contains("<code>"), "{md}");
        assert_eq!(md_code_spans("a_b `c_d` e"), "a\\_b `c_d` e");
    }

    #[test]
    fn r21_partly_assessed_checks_are_counted() {
        let (mut snap, _) = demo_audit();
        let api = snap.repos.iter_mut().find(|r| r.name == "api").unwrap();
        api.workflows = Some(vec![crate::model::WorkflowFile {
            path: ".github/workflows/ci.yml".into(),
            // JSON with a key defined twice: GitHub and Shipshape's parser refuse it, and the line
            // reader would misread it, so the repository's workflows are not assessed.
            text: r#"{"on":"pull_request_target","on":"push","jobs":{}}"#.into(),
        }]);
        checks::add_derived_gaps(&mut snap);
        let audit = checks::run(&snap);
        let partly = audit.partly_assessed();
        assert!(partly > 1);
        let md = summary_markdown(&snap, &audit, None, None);
        assert!(md.contains(&format!("\n{partly} checks were only partly assessed (see Coverage in the report).\n")), "{md}");
        let (snap, mut audit) = demo_audit();
        for f in &mut audit.findings {
            f.unknown = 0;
        }
        audit.findings[0].unknown = 1;
        let md = summary_markdown(&snap, &audit, None, None);
        assert!(md.contains("\n1 check was only partly assessed (see Coverage in the report).\n"), "{md}");
    }

    /// A small RFC 4180 reader: quoted and bare fields, doubled quotes, CRLF records.
    /// Panics on anything else, so a malformed file fails the test.
    fn parse_csv(text: &str) -> Vec<Vec<String>> {
        let mut records = Vec::new();
        let mut record = Vec::new();
        let mut field = String::new();
        let mut chars = text.chars().peekable();
        let mut quoted = false;
        let mut started = false;
        while let Some(c) = chars.next() {
            if quoted {
                if c == '"' {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        field.push('"');
                    } else {
                        quoted = false;
                    }
                } else {
                    field.push(c);
                }
                continue;
            }
            match c {
                '"' if !started => {
                    quoted = true;
                    started = true;
                }
                ',' => {
                    record.push(std::mem::take(&mut field));
                    started = false;
                }
                '\r' => {
                    assert_eq!(chars.next(), Some('\n'), "a CR outside quotes must start a CRLF");
                    record.push(std::mem::take(&mut field));
                    records.push(std::mem::take(&mut record));
                    started = false;
                }
                '"' => panic!("a quote inside a bare field"),
                _ => {
                    field.push(c);
                    started = true;
                }
            }
        }
        assert!(!quoted, "unterminated quoted field");
        assert!(field.is_empty() && record.is_empty(), "the last record must end with CRLF");
        records
    }

    #[test]
    fn cells_are_quoted_and_neutralised() {
        assert_eq!(cell("=HYPERLINK(\"x\")"), "\"'=HYPERLINK(\"\"x\"\")\"");
        assert_eq!(cell("-1+1"), "\"'-1+1\"");
        assert_eq!(cell("+cmd"), "\"'+cmd\"");
        assert_eq!(cell("@SUM(A1)"), "\"'@SUM(A1)\"");
        // A tab or carriage return is replaced, and a formula behind it or behind spaces is still caught.
        assert_eq!(cell("\tx"), "\"\u{FFFD}x\"");
        assert_eq!(cell("\rx"), "\"\u{FFFD}x\"");
        assert_eq!(cell("\t=1+1"), "\"'\u{FFFD}=1+1\"");
        assert_eq!(cell(" =1+1"), "\"' =1+1\"");
        assert_eq!(cell("a\r\nb"), "\"a\nb\"");
        assert_eq!(cell("plain"), "\"plain\"");
        assert_eq!(cell("a\nb"), "\"a\nb\"");
        assert_eq!(cell(""), "\"\"");
        // Only the first character counts.
        assert_eq!(cell("a=b"), "\"a=b\"");
    }

    #[test]
    fn csv_cells_carry_no_terminal_escapes() {
        let (_, mut audit) = demo_audit();
        let hostile = "\u{1b}]52;c;x\u{7} \u{1b}[8m \u{9b}31m \u{202e}lmth.exe";
        let f = audit.findings.iter_mut().find(|f| f.status == Status::Fail && !f.items.is_empty()).unwrap();
        f.items[0].name = format!("preview{hostile}.yml");
        f.items[0].detail = format!("=1+1 {hostile}\nsecond line");
        f.items[0].repo = format!("\t={hostile}");
        let csv = findings_csv(&audit, None, None);
        for bad in ['\u{1b}', '\u{7}', '\u{9b}', '\u{202e}'] {
            assert!(!csv.contains(bad), "{bad:?} in the CSV");
        }
        assert!(csv.contains("\"preview\u{FFFD}]52;c;x\u{FFFD} \u{FFFD}[8m \u{FFFD}31m \u{FFFD}lmth.exe.yml\""));
        assert!(csv.contains("\"'\u{FFFD}=\u{FFFD}]52;"), "a formula behind a replaced tab is still neutralised");
        assert!(csv.contains("\nsecond line\""), "line breaks stay");
    }

    #[test]
    fn demo_rows_match_failing_items() {
        let (_, audit) = demo_audit();
        let csv = findings_csv(&audit, None, None);
        assert!(!csv.starts_with('\u{feff}'), "no BOM");
        assert!(csv.ends_with("\r\n"));
        let rows = parse_csv(&csv);
        assert_eq!(rows[0], CSV_COLUMNS.map(String::from).to_vec());
        assert_eq!(
            CSV_COLUMNS.join(","),
            "check_id,severity,area,check_title,repository,item,detail,url,accepted,accepted_reason,accepted_until,since_baseline"
        );
        let expected: usize = audit.failed().map(|f| f.items.len().max(1)).sum();
        assert!(expected > 0);
        assert_eq!(rows.len() - 1, expected);
        assert!(rows.iter().all(|r| r.len() == 12), "every row has 12 fields");
        // Only failing checks have rows, and the first is the audit's first.
        let failing: HashSet<&str> = audit.failed().map(|f| f.id).collect();
        assert!(rows[1..].iter().all(|r| failing.contains(r[0].as_str())));
        assert_eq!(rows[1][0], audit.findings[0].id);

        let iam = rows.iter().find(|r| r[0] == "IAM-001").expect("IAM-001 row");
        assert_eq!((iam[4].as_str(), iam[5].as_str(), iam[7].as_str()), ("", "", ""));
        assert_eq!(iam[1], audit.findings.iter().find(|f| f.id == "IAM-001").unwrap().severity.key());
        assert_eq!(iam[2], Category::Access.label());
        assert!(!iam[6].is_empty(), "the note is the detail");
        let act = rows.iter().find(|r| r[0] == "ACT-002").expect("ACT-002 row");
        assert!(!act[6].is_empty() && !act[6].contains('`'), "{}", act[6]);
        assert!(!act[3].contains('`'));
        assert_eq!(act[4], "web-app");
        // Without --accept or --baseline those columns are empty.
        assert!(rows[1..].iter().all(|r| r[8..].iter().all(String::is_empty)));

        // Nothing failing: the header only.
        let empty = Audit { findings: vec![], ..audit };
        assert_eq!(findings_csv(&empty, None, None), format!("{}\r\n", CSV_COLUMNS.map(|c| format!("\"{c}\"")).join(",")));
    }

    #[test]
    fn hostile_detail_survives() {
        let (_, mut audit) = demo_audit();
        let hostile = "=cmd|' /C calc'!A0\r\n,\"x";
        let f = audit.findings.iter_mut().find(|f| f.id == "BP-001").unwrap();
        f.items[0].detail = hostile.into();
        f.items[0].name = "+name".into();
        let rows = parse_csv(&findings_csv(&audit, None, None));
        let row = rows.iter().find(|r| r[0] == "BP-001" && r[5] == "'+name").expect("the hostile row");
        // The line break inside the cell is kept as a line feed.
        assert_eq!(row[6], format!("'{}", hostile.replace("\r\n", "\n")));
        assert_eq!(row.len(), 12);
        assert_eq!(rows.len() - 1, audit.failed().map(|f| f.items.len().max(1)).sum::<usize>());
    }

    #[test]
    fn r7_expired_acceptances_read_as_extra_not_part_of_the_accepted_count() {
        let (snap, audit) = demo_audit();
        let decision = |repo: &str| Decision {
            entry: 1,
            reason: "Reviewed.".into(),
            expires: None,
            by: None,
            id: "BP-001".into(),
            repo: repo.into(),
            name: repo.into(),
        };
        let mut acceptance = Acceptance::default();
        acceptance.accepted.insert(key("SEC-001", "web-app", "web-app"), decision("web-app"));
        acceptance.accepted.insert(key("INT-003", "web-app", "web-app"), decision("web-app"));
        acceptance.expired.insert(key("BP-001", "api", "api"), decision("api"));
        assert_eq!(accepted_risks(&acceptance), "2; 1 expired acceptance counts again.");
        let md = summary_markdown(&snap, &audit, None, Some(&acceptance));
        assert!(
            md.contains("\n**Accepted risks:** 2; 1 expired acceptance counts again. Accepted risks still count toward the score.\n"),
            "{md}"
        );
        acceptance.expired.insert(key("BP-001", "legacy-importer", "legacy-importer"), decision("legacy-importer"));
        assert_eq!(accepted_risks(&acceptance), "2; 2 expired acceptances count again.");
        acceptance.accepted.clear();
        assert_eq!(accepted_risks(&acceptance), "0; 2 expired acceptances count again.");
        acceptance.expired.clear();
        assert_eq!(accepted_risks(&acceptance), "0.");
    }

    #[test]
    fn accept_and_baseline_columns() {
        let (_, audit) = demo_audit();
        let mut acceptance = Acceptance::default();
        let decision = |repo: &str, expires: &str| Decision {
            entry: 1,
            reason: "Archived next quarter.".into(),
            expires: Some(expires.into()),
            by: None,
            id: "BP-001".into(),
            repo: repo.into(),
            name: repo.into(),
        };
        acceptance.accepted.insert(key("BP-001", "api", "api"), decision("api", "2027-01-31"));
        acceptance.expired.insert(key("BP-001", "legacy-importer", "legacy-importer"), decision("legacy-importer", "2026-01-31"));
        let mut new = change("ACT-001");
        (new.repo, new.name) = ("web-app".into(), "web-app".into());
        let mut worse = change("ACT-002");
        (worse.repo, worse.name) = ("WEB-APP".into(), "Web-App".into());
        let delta = Delta { new: vec![new], worse: vec![worse], ..Default::default() };
        let rows = parse_csv(&findings_csv(&audit, Some(&delta), Some(&acceptance)));
        let row = |id: &str, repo: &str| rows.iter().find(|r| r[0] == id && r[4] == repo).unwrap_or_else(|| panic!("{id} {repo}"));
        assert_eq!(row("BP-001", "api")[8..], ["yes", "Archived next quarter.", "2027-01-31", ""]);
        assert_eq!(row("BP-001", "legacy-importer")[8..], ["expired", "Archived next quarter.", "2026-01-31", ""]);
        assert_eq!(row("ACT-001", "web-app")[8..], ["", "", "", "new"]);
        assert_eq!(row("ACT-002", "web-app")[8..], ["", "", "", "worse"]);
        assert_eq!(rows[1..].iter().filter(|r| !r[11].is_empty()).count(), 2);
        assert_eq!(rows[1..].iter().filter(|r| !r[8].is_empty()).count(), 2);
    }
}
