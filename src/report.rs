//! Renders the audit as one self-contained HTML file.
//!
//! The page is fully rendered here, so it reads the same with JavaScript off.
//! The script only adds filtering, sorting and the theme switch. Nothing is
//! loaded from the network, and the Content-Security-Policy allows only the
//! one inline style and one inline script, by hash.
//!
//! Everything from GitHub (names, descriptions, titles, URLs) is attacker-
//! influenced text. It is escaped on the way in; links are only emitted for
//! `https://` URLs.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use base64::Engine as _;
use sha2::{Digest, Sha256};

use crate::accept::{Acceptance, Decision};
use crate::advice;
use crate::baseline::{Delta, Marks};
use crate::checks::repos::effective;
use crate::checks::{self, plural, Audit, Category, Finding, Severity, Status};
use crate::dates::human_age;
use crate::incidents;
use crate::model::{Gap, Hook, Repo, Snapshot};
use crate::paths::{self, Path, Paths};

const CSS: &str = include_str!("../assets/report.css");
const JS: &str = include_str!("../assets/report.js");

const SHIP: &str = r###"<svg viewBox="0 0 32 32" fill="none" aria-hidden="true"><path d="M16 3v17M16 5l9 13H16M14 8l-7 10h7" stroke="currentColor" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/><path d="M4 22h24l-3.2 5.2a2 2 0 0 1-1.7.8H8.9a2 2 0 0 1-1.7-.8L4 22Z" fill="currentColor"/></svg>"###;
const INFO_ICON: &str = r###"<svg viewBox="0 0 20 20" fill="none" aria-hidden="true"><circle cx="10" cy="10" r="8" stroke="currentColor" stroke-width="1.6"/><path d="M10 9v5M10 6.2v.1" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>"###;

#[derive(Default)]
pub struct Meta<'a> {
    /// API requests made during collection, when this run did the collecting.
    pub api_calls: Option<usize>,
    /// File name of the PDF written next to the report, when one was made.
    pub pdf: Option<String>,
    /// File name of the CSV written next to the report (screen report only).
    pub csv: Option<String>,
    /// Render the variant that is printed to PDF: findings expanded, no controls.
    pub for_pdf: bool,
    /// What changed since the `--baseline` run, when one was given.
    pub delta: Option<&'a Delta>,
    /// What the `--accept` file covers, when one was given.
    pub acceptance: Option<&'a Acceptance>,
    /// The attack paths, worked out once per run. None: `render` works them out.
    pub paths: Option<&'a Paths>,
    /// The built-in fictional organization: Coverage does not tell anyone to change a real token.
    pub demo: bool,
}

/// Most affected rows a finding shows in the PDF; findings.csv and findings.json have them all.
const PDF_ITEM_ROWS: usize = 50;

/// Escape for HTML text and attribute values. Control characters and bidirectional overrides
/// or isolates (anything [`crate::terminal_safe`] refuses, except line breaks and tabs) become
/// U+FFFD, so a name from GitHub cannot reorder the sentence around it.
pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\n' | '\t' => out.push(c),
            c if !crate::terminal_safe(&c) => out.push('\u{FFFD}'),
            _ => out.push(c),
        }
    }
    out
}

/// Escape, then turn `backticked` spans into <code>.
fn rich(s: &str) -> String {
    let escaped = esc(s);
    let mut out = String::with_capacity(escaped.len() + 16);
    let mut open = false;
    for part in escaped.split('`') {
        if open {
            let _ = write!(out, "<code>{part}</code>");
        } else {
            out.push_str(part);
        }
        open = !open;
    }
    out
}

/// A link, but only to https. Anything else is shown as plain text.
fn link(url: &str, text: &str) -> String {
    if url.starts_with("https://") {
        format!(r###"<a href="{}" target="_blank" rel="noopener noreferrer">{}</a>"###, esc(url), esc(text))
    } else {
        esc(text)
    }
}

fn sri(content: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(Sha256::digest(content.as_bytes()))
}

fn meter(percent: f64, label: &str) -> String {
    let p = percent.clamp(0.0, 100.0);
    format!(
        r###"<svg class="meter" role="img" aria-label="{}" width="100%" height="8"><rect class="track" width="100%" height="100%" rx="4"/><rect class="fill" width="{p:.1}%" height="100%" rx="4"/></svg>"###,
        esc(label)
    )
}

fn pill(sev: Severity) -> String {
    format!(r###"<span class="pill"><span class="dot {}"></span>{}</span>"###, sev.key(), sev.label())
}

/// One letter per severity, for counts that must not rely on the dot colour alone.
fn sev_letter(sev: Severity) -> char {
    match sev {
        Severity::Critical => 'C',
        Severity::High => 'H',
        Severity::Medium => 'M',
        Severity::Low => 'L',
        Severity::Info => 'I',
    }
}

fn state(on: Option<bool>, yes: &str, no: &str) -> String {
    match on {
        Some(true) => format!(r###"<span class="state"><span class="dot good"></span>{yes}</span>"###),
        Some(false) => format!(r###"<span class="state"><span class="dot off"></span>{no}</span>"###),
        None => r###"<span class="muted" title="Could not be read">Unknown</span>"###.to_string(),
    }
}

fn when(ts: &str) -> String {
    match (ts.get(..10), ts.get(11..16)) {
        (Some(date), Some(time)) => format!("{date} {time} UTC"),
        _ => ts.to_string(),
    }
}

/// The buttons in the top bar. "Save as PDF" downloads the PDF made alongside
/// the report; when none could be made it falls back to the browser's print dialog.
fn actions(meta: &Meta, org: &str, collected_at: &str) -> String {
    if meta.for_pdf {
        return String::new();
    }
    let theme = r###"<button class="btn js-only" id="theme" type="button">Theme</button>"###;
    let safe: String = org.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')).collect();
    let pdf = match &meta.pdf {
        Some(file) => format!(
            r###"{theme}<a class="btn" href="{}" download="shipshape-{safe}-{}.pdf">Save as PDF</a>"###,
            esc(file),
            esc(day(collected_at)),
        ),
        None => format!(
            r###"{theme}<button class="btn js-only" id="print" type="button" title="No PDF was generated with this report, so this opens the print dialog">Save as PDF</button>"###
        ),
    };
    match &meta.csv {
        Some(file) => format!(
            r###"{pdf}<a class="btn" href="{}" download="shipshape-{safe}-{}.csv">Download CSV</a>"###,
            esc(file),
            esc(day(collected_at)),
        ),
        None => pdf,
    }
}

/// " They could not be read for N repositories." when a list was unread somewhere.
fn unread(snap: &Snapshot, missing: impl Fn(&Repo) -> bool) -> String {
    match snap.repos.iter().filter(|r| r.active() && missing(r)).count() {
        0 => String::new(),
        n => format!(" They could not be read for {}.", plural(n, "repository", "repositories")),
    }
}

/// The "GitHub said" column for a gap: its message, except for an organization ruleset's hidden
/// bypass list when the scan ran as an organization owner. Owners are shown that list, so
/// "only to organization owners" would read as if the account was not one; the token is what
/// hid it. Recognised by its area and the scope recorded with it, so an older snapshot's
/// wording is replaced too.
fn gap_said(gap: &Gap, snap: &Snapshot) -> String {
    let owner = snap.viewer.role.as_deref() == Some("admin");
    let org_ruleset = gap.area == crate::checks::AREA_BYPASS && gap.needed_scopes.split(',').any(|s| s.trim() == "admin:org");
    if !(owner && org_ruleset) {
        return gap.message.clone();
    }
    let token = if advice::classic_scopes(snap).is_some() {
        "a classic or OAuth token is shown it only with the admin:org scope."
    } else {
        "GitHub does not document which permission a fine-grained token or GitHub App needs to be shown it."
    };
    format!("GitHub returned an organization ruleset without its bypass list. This scan ran as an organization owner, who can see that list, so the token is what hid it: {token}")
}

/// " (it would also let the token make changes, which Shipshape never does)" for a scope that
/// is not read-only (`admin:org`, `admin:org_hook`), so no advice to add one goes without it.
fn writes_too(scope: &str) -> &'static str {
    if scope.starts_with("admin:") {
        " (it would also let the token make changes, which Shipshape never does)"
    } else {
        ""
    }
}

/// What would let the scan read something it was refused.
fn gap_hint(gap: &Gap, snap: &Snapshot) -> String {
    let message = gap.message.to_ascii_lowercase();
    let owner = snap.viewer.role.as_deref() == Some("admin");
    if gap.message == crate::checks::NOT_IN_SNAPSHOT {
        return "Nothing to change on the token; scan again with this version of Shipshape to include it.".into();
    }
    if crate::checks::is_unconfirmed_list(gap) {
        // No permission is named: which ones would give the count is not documented.
        let again = if gap.message == crate::checks::NO_PRIVATE_COUNT_IN_SNAPSHOT {
            "Scan again with this version of Shipshape."
        } else {
            "Run the scan as an organization owner with a classic token that has the <code>repo</code> and <code>read:org</code> scopes."
        };
        return format!("{again} Or ask an organization owner whether the Repositories section lists every repository.");
    }
    if message.contains("rate limit") {
        return "GitHub rate-limited the scan. Wait and run it again, or narrow it with <code>--repo</code>.".into();
    }
    if advice::ip_not_allowed(&message) {
        return "The organization's IP allow list does not include the address this scan ran from. Run it from an allowed address; the token is not the problem.".into();
    }
    // Before the advice for single sign-on gaps: a token not yet authorized for single sign-on
    // has every GraphQL read of the organization refused, and authorizing it is the fix.
    if advice::sso_unauthorized(&message) {
        return "Authorize the token for the organization's single sign-on, then run the scan again.".into();
    }
    if let Some(text) = identity_hint(gap, snap) {
        return text.into();
    }
    if gap.area == crate::checks::AREA_ACTION_TAGS && gap.status == 0 && message.contains("more than") {
        return "The action has more tags than Shipshape reads, so running the scan again will not help. Find the release that the pinned commit or short tag points at on the action's tags page and compare it with the advisory by hand.".into();
    }
    if gap.area == crate::checks::AREA_ACTION_TAGS && gap.status == 0 && message.contains("were not looked up") {
        return "A scan reads the tags of a limited number of actions, the most used first, so running it again reads the same ones. Narrow the run with <code>--repo</code>, or compare the remaining actions with their advisories by hand.".into();
    }
    if let Some(text) = advice::no_token_fix(&gap.area) {
        return rich(text);
    }
    if gap.status == 0 && message.contains("more than") {
        return "The list is longer than Shipshape reads. Narrow the run with <code>--repo</code>.".into();
    }
    if gap.status == 200 && gap.area == "Ruleset bypass lists" {
        return "Nothing to change on the token; check the bypass lists of the rulesets on these default branches by hand (repository Settings, Rules, Rulesets).".into();
    }
    // GraphQL answers that came back incomplete (200) or with errors (422).
    if gap.area == crate::checks::AREA_FORCE_PUSH_EXEMPT && matches!(gap.status, 200 | 422) {
        return "Check who may force push on these default branches by hand: repository Settings, Branches, the rule's Allow force pushes."
            .into();
    }
    let org_roles = [crate::checks::AREA_ORG_ROLES, crate::checks::AREA_ORG_ROLE_ASSIGNMENTS].contains(&gap.area.as_str());
    if org_roles && matches!(gap.status, 200 | 422) {
        return "Nothing to change on the token; check who holds each role under Organization settings, Organization roles, Role assignments by hand.".into();
    }
    if gap.status == 200 {
        return "Nothing to change on the token; review these files by hand.".into();
    }
    let Some(has) = advice::classic_scopes(snap) else {
        // No scopes reported: a fine-grained token or an App, which have permissions instead.
        if gap.status == 403 || gap.status == 404 {
            let who = if owner { "" } else { " Run the scan as an organization owner." };
            // What GitHub said would do, or else what its documentation lists for this area.
            let needed = advice::describe(&advice::gap_permissions(gap));
            if advice::workflow_token(snap) {
                return format!("{}{who}", rich(&advice::workflow_token_advice(needed.as_deref())));
            }
            if let Some(needed) = needed {
                return format!("The token needs {}. Add it to the token or its GitHub App, or use a classic token.{who}", rich(&needed));
            }
            return format!("The token is not allowed to read this. Give it the matching read permission, or use a classic token.{who}");
        }
        return "Run the scan again; this looks like a temporary failure.".into();
    };
    if let Some(scope) = advice::missing_scope(gap, &has) {
        // Seeing private repositories takes the scope, not ownership.
        let also = if owner || scope == "repo" { "" } else { ", and run as an organization owner" };
        let how = match advice::refresh_command(&snap.api_url, &[scope]) {
            // A classic personal access token is edited on GitHub, not with the CLI.
            Some(cmd) if snap.viewer.token_kind.as_deref() != Some("classic") => {
                format!("; with the GitHub CLI: <code>{}</code>", esc(&cmd))
            }
            _ => " to the token".to_string(),
        };
        return format!("Add the <code>{}</code> scope{how}{}{also}", esc(scope), writes_too(scope));
    }
    // GitHub lists every scope that would do; any one of them is enough.
    let scope = gap.needed_scopes.split(',').map(str::trim).find(|s| !s.is_empty()).unwrap_or("");
    if gap.status == 403 || gap.status == 404 || !scope.is_empty() {
        return if gap.repo.is_empty() && !owner {
            "Run the scan as an organization owner.".into()
        } else if owner {
            "The token needs admin access to these repositories.".into()
        } else {
            "Run as an organization owner, or with a token that has admin access to these repositories.".into()
        };
    }
    "Run the scan again; this looks like a temporary failure.".into()
}

/// What to do about a gap in single sign-on, the IP allow list or the enterprise owners: a
/// GraphQL error, an answer without the field, a refusal, or a list of identities cut off or
/// repeated. None for other gaps, and for a status-0 gap that is not one of those two (a
/// connection that failed is a temporary failure).
fn identity_hint(gap: &Gap, snap: &Snapshot) -> Option<&'static str> {
    use crate::checks::{AREA_ENTERPRISE_OWNERS, AREA_IP_ALLOW_LIST, AREA_SAML, AREA_SAML_IDENTITIES, NO_ORG_PROVIDER};
    let area = gap.area.as_str();
    if ![AREA_SAML, AREA_SAML_IDENTITIES, AREA_IP_ALLOW_LIST, AREA_ENTERPRISE_OWNERS].contains(&area) {
        return None;
    }
    let saml = area == AREA_SAML || area == AREA_SAML_IDENTITIES;
    if gap.status == 0 {
        if saml && gap.message.contains("more than") {
            return Some("The organization has more linked identities than Shipshape reads, so running the scan again will not help. Organization → People → a member → SAML identity linked shows each member's identity.");
        }
        if saml && gap.message.contains("did not advance") {
            return Some("GitHub gave a page of identities that had already been read, so the list was not read in full. Run the scan again; if it happens again, Organization → People → a member → SAML identity linked shows each member's identity.");
        }
        return None;
    }
    if !matches!(gap.status, 200 | 403 | 404 | 422) {
        return None;
    }
    if !saml {
        return Some(if area == AREA_IP_ALLOW_LIST {
            "GitHub does not document who can read this, so no change to the token is known to help. Check Organization settings → Authentication security by hand."
        } else {
            "GitHub does not document who can read this, so no change to the token is known to help. Shipshape only uses it to tell whether the organization belongs to an enterprise account."
        });
    }
    if saml_reader(snap) {
        return Some(if gap.message == NO_ORG_PROVIDER {
            "Nothing to change on the token: the scan ran as an owner with <code>read:org</code>, which GitHub documents as shown the organization's identity provider. Single sign-on set on the enterprise account is not visible to it, and single sign-on may not be set up; check Organization settings → Authentication security by hand."
        } else {
            "Nothing to change on the token: the scan ran as an owner with <code>read:org</code>, which GitHub documents as shown single sign-on. Check Organization settings → Authentication security, and each member's SAML identity under People, by hand."
        });
    }
    Some("Run the scan as an organization owner with a classic token that has <code>read:org</code>. A GitHub App with Members (organization): read is shown the identity provider too, but IAM-011 also needs the full member list, which GitHub shows only to members; GitHub does not document whether a fine-grained token is shown it. If single sign-on is set on the enterprise account, nothing on the token will show it; check Organization settings → Authentication security by hand.")
}

/// Whether the scan ran as GitHub documents for reading the organization's identity provider
/// and the full member list IAM-011 compares it with: an owner with a classic token that has
/// `read:org` (or `admin:org`, which includes it). A GitHub App is shown the provider with
/// Members read, but whether this one has it is not recorded, and it is never a member.
fn saml_reader(snap: &Snapshot) -> bool {
    let owner = snap.viewer.role.as_deref() == Some("admin");
    owner && advice::classic_scopes(snap).is_some_and(|has| has.iter().any(|s| *s == "read:org" || *s == "admin:org"))
}

fn product_use(name: &str, used: Option<&crate::model::ProductUse>) -> String {
    match used {
        Some(u) if u.repositories > 0 => format!(
            "{name}: active on {}, {} billed",
            plural(u.repositories as usize, "private repository", "private repositories"),
            plural(u.committers as usize, "committer", "committers")
        ),
        Some(_) => format!("{name}: not active on any private repository"),
        None => format!(r###"{name}: <span class="muted">could not be read</span>"###),
    }
}

fn role_label(role: &str) -> &'static str {
    match role {
        "admin" => "Owner",
        "billing_manager" => "Billing manager",
        _ => "Member",
    }
}

fn day(ts: &str) -> &str {
    ts.get(..10).unwrap_or(ts)
}

pub fn render(snap: &Snapshot, audit: &Audit, meta: &Meta) -> String {
    let org_login = snap.org.get("login").and_then(|v| v.as_str()).unwrap_or("organization");
    let org_name = snap.org.get("name").and_then(|v| v.as_str()).filter(|n| !n.is_empty()).unwrap_or(org_login);
    let today = crate::dates::parse_days(&snap.collected_at).unwrap_or(0);

    let failing = audit.count(Status::Fail);
    let unknown = audit.count(Status::Unknown);
    let inspected = snap.repos.iter().filter(|r| r.active()).count();

    let ctx = crate::checks::Ctx::new(snap);
    let inventory = crate::actions_supply::inventory(
        &ctx.supply,
        snap.repos.iter().filter(|r| r.active()).flat_map(|r| ctx.workflows(r).into_iter().flatten().map(|(_, a)| (r.name.as_str(), a))),
    );

    let computed;
    let paths = match meta.paths {
        Some(p) => p,
        None => {
            computed = paths::find(snap, audit);
            &computed
        }
    };

    let mut h = String::with_capacity(256 * 1024);
    let csp = format!(
        "default-src 'none'; style-src 'sha256-{}'; script-src 'sha256-{}'; img-src data:; base-uri 'none'; form-action 'none'",
        sri(CSS),
        sri(JS)
    );
    let _ = write!(
        h,
        r###"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex, nofollow">
<meta name="generator" content="shipshape {version}">
<title>Shipshape: {org}</title>
<style>{CSS}</style>
</head>
<body{body_class}>
<a class="skip" href="#main">Skip to the report</a>
<header class="top">
  <span class="brand">{SHIP}Shipshape</span>
  <h1 class="org">{name}</h1>
  <span class="spacer"></span>
  <span class="when">Collected {when}</span>
  {actions}
</header>
<div class="layout">
<nav class="side" aria-label="Sections">
  <a href="#overview">Overview</a>
  <a href="#paths">Attack paths <span class="count">{path_count}</span></a>
  <a href="#findings">Findings <span class="count">{failing}</span></a>
  <a href="#repositories">Repositories <span class="count">{repos}</span></a>
  <a href="#actions-inventory">Actions inventory <span class="count">{used_actions}</span></a>
  <a href="#people">People</a>
  <a href="#integrations">Apps, keys &amp; webhooks</a>
  <a href="#coverage">Coverage <span class="count">{gaps}</span></a>
</nav>
<main id="main">
"###,
        version = env!("CARGO_PKG_VERSION"),
        body_class = if meta.for_pdf { r###" class="pdf""### } else { "" },
        actions = actions(meta, org_login, &snap.collected_at),
        org = esc(org_login),
        name = esc(org_name),
        when = esc(&when(&snap.collected_at)),
        path_count = paths.found.len(),
        repos = snap.repos.len(),
        used_actions = inventory.len(),
        gaps = gap_groups(&snap.gaps).len(),
    );

    overview(&mut h, snap, audit, meta, failing, unknown, inspected);
    attack_paths(&mut h, paths, meta);
    findings(&mut h, snap, audit, meta);
    repositories(&mut h, snap, audit, today);
    actions_inventory(&mut h, snap, &inventory);
    people(&mut h, snap, today);
    integrations(&mut h, snap, today);
    coverage(&mut h, snap, audit, meta, inspected);

    let _ = write!(
        h,
        r###"<footer>
  <details{score_open}><summary>How the score is calculated</summary>
  <p>Each check that could be assessed carries a weight by severity: critical 10, high 6, medium 3, low 1, info 0. A check that passes earns its full weight. A failing check earns the share of the things it looked at that passed (11 of 13 repositories failing earns 2/13 of the weight), or nothing for an organization-wide setting. The score is earned weight over possible weight, as a percentage. A score of 100 means no weighted check (critical to low) is failing; any one that fails caps the score at 99. The three open-alert checks (SEC-001 to SEC-003) earn nothing while any alert is open. Checks that could not be assessed or do not apply are left out, and if less than half of the checks by weight could be assessed there is no score. Grades: A from 90, B from 80, C from 70, D from 60, F below. The score is a way to track one organization over time; it is not a certification and says nothing about what Shipshape does not check.</p></details>
  <p>Generated by <a href="https://github.com/Magellan-Security/shipshape" target="_blank" rel="noopener noreferrer">Shipshape</a> {version}, an open-source GitHub audit tool from <a href="https://www.magellansec.com" target="_blank" rel="noopener noreferrer">Magellan Security</a>. Read-only: nothing in the organization was changed. This file is self-contained and loads nothing from the network; it describes your organization's security posture, so share it accordingly.</p>
</footer>
</main>
</div>
<script>{JS}</script>
</body>
</html>
"###,
        score_open = if meta.for_pdf { " open" } else { "" },
        version = env!("CARGO_PKG_VERSION"),
    );
    h
}

/// Order for the Fix first list, most urgent first. Within a severity: open alerts (live
/// exposure) first, then organization-wide settings, then the checks failing on the larger
/// share of what was assessed, then by id so the order is stable.
pub(crate) fn priority(f: &Finding) -> (Severity, u8, u8, std::cmp::Reverse<u64>, &'static str) {
    let breadth = (f.items.len().min(f.assessed) * 10_000 / f.assessed.max(1)) as u64;
    (f.severity, if f.all_or_nothing { 0 } else { 1 }, if f.items.is_empty() { 0 } else { 1 }, std::cmp::Reverse(breadth), f.id)
}

fn overview(h: &mut String, snap: &Snapshot, audit: &Audit, meta: &Meta, failing: usize, unknown: usize, inspected: usize) {
    let assessed = failing + audit.count(Status::Pass);
    // A pass on part of what a check looks at is not "clear".
    let partly = audit.findings.iter().filter(|f| f.partly_clear()).count();
    let mut say = if failing == 0 && partly == 0 {
        format!("All {assessed} assessed checks are clear across {}.", plural(inspected, "repository", "repositories"))
    } else if failing == 0 {
        format!("Nothing failing in the {assessed} assessed checks across {}.", plural(inspected, "repository", "repositories"))
    } else {
        format!(
            "{failing} of {assessed} assessed checks need attention across {}.{}",
            plural(inspected, "repository", "repositories"),
            match audit.failed().filter(|f| f.upgrade.as_ref().is_some_and(|u| u.needs.starts_with("Needs"))).count() {
                0 => String::new(),
                n => format!(
                    " {} a plan or paid product this organization does not have; they still count, because the risk is real.",
                    plural(n, "of them needs", "of them need")
                ),
            }
        )
    };
    if !snap.scoped_to.is_empty() {
        let _ = write!(
            say,
            " This run was limited with --repo to {} of the organization's {}, so the score describes only that part.",
            inspected,
            plural(snap.repos.len(), "repository", "repositories")
        );
    }
    if partly > 0 {
        let _ = write!(
            say,
            " {} found nothing in what {} read, but could not read all of it.",
            plural(partly, "check", "checks"),
            if partly == 1 { "it" } else { "they" }
        );
    }
    if unknown > 0 {
        let _ = write!(say, " {} could not be assessed.", plural(unknown, "check", "checks"));
    }
    let _ = write!(
        h,
        r###"<section id="overview" aria-labelledby="h-overview">
<div class="head"><h2 id="h-overview">Overview</h2></div>
<div class="hero">
  <div class="card score">
    <h3>Posture score</h3>
    {figure}
    <p class="say">{say}</p>
  </div>
  <div class="right">
    <div class="tiles">"###,
        figure = match (audit.score, audit.grade) {
            (Some(score), Some(grade)) => format!(
                r###"<div class="figure"><span class="value">{score}</span><span class="of">/ 100</span><span class="grade" title="Grade {grade}">{grade}</span></div>{}"###,
                meter(score as f64, &format!("Score {score} out of 100"))
            ),
            _ => format!(
                r###"<div class="figure"><span class="value muted">–</span><span class="of">not scored</span></div><p class="muted">Only {}% of the checks could be assessed with this token, which is too little for a score.</p>"###,
                audit.assessed_percent
            ),
        },
        say = esc(&say),
    );
    for sev in Severity::ALL {
        let n = audit.failed_at(sev);
        let _ = write!(
            h,
            r###"<a class="card tile{zero}" href="#findings" data-filter="sev" data-value="{key}"><span class="label"><span class="dot {key}"></span>{label}</span><span class="value">{n}</span><span class="sub">{sub}</span></a>"###,
            zero = if n == 0 { " zero" } else { "" },
            key = sev.key(),
            label = sev.label(),
            sub = if n == 1 { "check failing" } else { "checks failing" },
        );
    }
    h.push_str("</div>");
    let groups = gap_groups(&snap.gaps);
    if !groups.is_empty() {
        // An unconfirmed repository list leaves no check unassessed, and may have missed nothing.
        // Only when every area needs a change to the token does the banner blame the token.
        let (read, so, see) = if snap.gaps.iter().any(checks::is_unconfirmed_list) {
            ("read or confirmed", ", and", "See Coverage for what this means.")
        } else if groups.iter().all(|g| token_gap(g.gap, snap)) {
            ("read with this token", ", so", "See what was missed and how to include it.")
        } else {
            ("read or matched", ", so", "See what was missed and how to include it.")
        };
        let _ = write!(
            h,
            r###"<div class="card banner">{INFO_ICON}<p>{} could not be {read}{}. <a href="#coverage">{see}</a></p></div>"###,
            plural(groups.len(), "area", "areas"),
            match unknown {
                0 => String::new(),
                1 => format!("{so} 1 check was not assessed"),
                n => format!("{so} {n} checks were not assessed"),
            },
        );
    }
    if let Some(d) = meta.delta {
        let since = esc(day(&d.since));
        let _ = write!(
            h,
            r###"<div class="card banner">{INFO_ICON}<p>Since the baseline{of}: <strong>{new} new</strong>{worse}, {fixed} fixed{unconfirmed}. <a href="#since">See what changed.</a></p></div>"###,
            of = if since.is_empty() { String::new() } else { format!(" of {since}") },
            new = d.new.len(),
            worse = if d.worse.is_empty() { String::new() } else { format!(", {} worse", d.worse.len()) },
            fixed = d.fixed.len(),
            unconfirmed = if d.unconfirmed.is_empty() { String::new() } else { format!(", {} not re-checked", d.unconfirmed.len()) },
        );
    }
    if let Some(a) = meta.acceptance.filter(|a| !a.accepted.is_empty() || !a.expired.is_empty()) {
        let (n, m) = (a.accepted.len(), a.expired.len());
        let lead = match (n, m) {
            (n, 0) => format!(
                "{} from the accept file {} marked on {}.",
                plural(n, "accepted risk", "accepted risks"),
                if n == 1 { "is" } else { "are" },
                if n == 1 { "its finding" } else { "their findings" }
            ),
            (0, m) => format!("{} from the accept file {} again.", plural(m, "expired acceptance", "expired acceptances"), count_verb(m)),
            (n, m) => format!(
                "{} from the accept file {} marked on {}; {} {} again.",
                plural(n, "accepted risk", "accepted risks"),
                if n == 1 { "is" } else { "are" },
                if n == 1 { "its finding" } else { "their findings" },
                plural(m, "expired acceptance", "expired acceptances"),
                count_verb(m)
            ),
        };
        let _ = write!(
            h,
            r###"<div class="card banner">{INFO_ICON}<p>{lead} Accepted risks still count toward the score, because the risk is still there. They are left out of <code>--fail-on</code> and <code>--fail-on-new</code>.</p></div>"###
        );
    }
    h.push_str("</div></div>");

    // Fix first + by area
    h.push_str(r###"<div class="two"><div class="card panel"><h3>Fix first</h3>"###);
    // Accepted in full: known and decided, so not something to fix first.
    let mut top: Vec<&Finding> =
        audit.failed().filter(|f| f.severity != Severity::Info && !meta.acceptance.is_some_and(|a| a.fully_accepted(f))).collect();
    top.sort_by_key(|f| priority(f));
    let rest = top.split_off(top.len().min(6));
    if top.is_empty() {
        h.push_str(
            r###"<p class="muted">Nothing is failing. Keep it that way: run this again after any change to organization settings.</p>"###,
        );
    } else {
        h.push_str(r###"<ol class="first">"###);
        for f in top {
            let _ = write!(
                h,
                r###"<li>{pill}<a href="#f-{id}" data-open="f-{id}">{title}</a><span class="n">{n}</span></li>"###,
                pill = pill(f.severity),
                id = f.id,
                title = rich(f.title),
                n = esc(&scope_text(f)),
            );
        }
        if let Some(next) = rest.first() {
            let hi = rest.iter().filter(|f| f.severity <= Severity::High).count();
            // The severity filter shows one severity, so only filter when every counted check
            // has it. Otherwise the filter would hide some of the checks the link counts.
            let one_sev = rest.iter().filter(|f| f.severity <= Severity::High).all(|f| f.severity == next.severity);
            if hi > 0 && one_sev {
                let _ = write!(
                    h,
                    r###"<li class="more"><a href="#findings" data-filter="sev" data-value="{key}">+{hi} more critical or high</a></li>"###,
                    key = next.severity.key(),
                );
            } else if hi > 0 {
                let _ = write!(h, r###"<li class="more"><a href="#findings">+{hi} more critical or high</a></li>"###);
            } else {
                let _ = write!(h, r###"<li class="more"><a href="#findings">+{} more failing checks</a></li>"###, rest.len());
            }
        }
        h.push_str("</ol>");
    }
    h.push_str(r###"</div><div class="card panel"><h3>By area</h3><div class="areas">"###);
    for cat in Category::ALL {
        let in_cat: Vec<&Finding> = audit.findings.iter().filter(|f| f.category == cat).collect();
        let fail = in_cat.iter().filter(|f| f.status == Status::Fail).count();
        let partly = in_cat.iter().filter(|f| f.partly_clear()).count();
        let pass = in_cat.iter().filter(|f| f.status == Status::Pass).count() - partly;
        let worst = in_cat.iter().filter(|f| f.status == Status::Fail).map(|f| f.severity).min();
        let total = fail + pass + partly;
        let pct = if total == 0 { 0.0 } else { 100.0 * pass as f64 / total as f64 };
        let n = match (total, partly) {
            (0, _) => "not assessed".to_string(),
            (_, 0) => format!("{pass} of {total} clear"),
            _ => format!("{pass} of {total} clear, {partly} partly assessed"),
        };
        // The worst severity goes into the link's text as well, since a colour and a tooltip
        // reach neither screen readers nor keyboard users.
        let (dot, worst) = match worst {
            Some(s) => (
                format!(r###"<span class="dot {}" title="Most severe failing: {}"></span>"###, s.key(), s.label()),
                format!(r###"<span class="sr"> (most severe failing: {})</span>"###, s.label()),
            ),
            None if total == 0 => (r###"<span class="dot info" title="Not assessed"></span>"###.to_string(), String::new()),
            None => (r###"<span class="dot good" title="Nothing failing"></span>"###.to_string(), String::new()),
        };
        let _ = write!(
            h,
            r###"<a class="area" href="#findings" data-filter="cat" data-value="{key}"><span class="name">{dot}{label}{worst}</span><span class="n">{n}</span>{meter}</a>"###,
            key = cat.key(),
            label = esc(cat.label()),
            meter = meter(pct, &format!("{pass} of {total} checks clear")),
        );
    }
    h.push_str("</div></div></div>");
    seen_in_the_wild(h, audit, meta.acceptance, meta.for_pdf);
    if let Some(d) = meta.delta {
        since(h, audit, d);
    }
    h.push_str("</section>\n");
}

/// The public incidents with at least one failing check that is not accepted in full.
/// Nothing at all when there are none. Each one opens to its summary, caveat and sources
/// (always open in the PDF).
fn seen_in_the_wild(h: &mut String, audit: &Audit, acceptance: Option<&Acceptance>, for_pdf: bool) {
    let open: Vec<&Finding> = audit.failed().filter(|f| !acceptance.is_some_and(|a| a.fully_accepted(f))).collect();
    let shown: Vec<_> = incidents::INCIDENTS
        .iter()
        .map(|i| (i, open.iter().filter(|f| i.checks.iter().any(|(c, ..)| *c == f.id)).collect::<Vec<_>>()))
        .filter(|(_, fs)| !fs.is_empty())
        .collect();
    if shown.is_empty() {
        return;
    }
    h.push_str(
        r###"<div class="card panel" id="incidents"><h3>Seen in the wild</h3><p class="muted">Public incidents in which a pattern failing here played a part. They show why a finding matters; they do not mean this organization was affected, or that fixing the finding is all it takes.</p><ul class="incidents">"###,
    );
    for (i, fs) in shown {
        let checks: Vec<String> =
            fs.iter().map(|f| format!(r###"<a href="#f-{id}" data-open="f-{id}">{id}</a>"###, id = esc(f.id))).collect();
        let sources: String = i.sources.iter().map(|u| format!("<li>{}</li>", link(u, u.trim_start_matches("https://")))).collect();
        let _ = write!(
            h,
            r###"<li id="i-{id}"><span class="when">{date}</span><details{open}><summary><strong>{name}</strong> <span class="checks">{checks}</span></summary><p>{summary}</p>{caveat}<ul class="refs">{sources}</ul></details></li>"###,
            open = if for_pdf { " open" } else { "" },
            id = esc(i.id),
            date = esc(i.date),
            name = esc(i.name),
            checks = checks.join(" "),
            summary = rich(i.summary),
            caveat = i.caveat.map(|c| format!(r###"<p class="muted">{}</p>"###, rich(c))).unwrap_or_default(),
        );
    }
    h.push_str("</ul></div>");
}

fn count_verb(n: usize) -> &'static str {
    if n == 1 {
        "counts"
    } else {
        "count"
    }
}

/// "Accepted: reason · until date · by someone", from the accept file, escaped.
fn accepted_note(d: &Decision) -> String {
    let mut s = format!("Accepted: {}", esc(&d.reason));
    if let Some(date) = &d.expires {
        let _ = write!(s, " · until {}", esc(date));
    }
    if let Some(by) = &d.by {
        let _ = write!(s, " · by {}", esc(by));
    }
    format!(r###"<span class="accepted-note">{s}</span>"###)
}

/// Most entries shown per list in "Since the baseline"; findings.json has them all.
const SINCE_CAP: usize = 50;

/// The "Since the baseline" panel. Fixed and unconfirmed entries come from the
/// baseline file, which is user-supplied: everything in them is escaped.
fn since(h: &mut String, audit: &Audit, d: &Delta) {
    h.push_str(r###"<div class="card panel" id="since"><h3>Since the baseline</h3>"###);
    if d.is_empty() {
        h.push_str(r###"<p class="muted">Nothing changed since the baseline.</p></div>"###);
        return;
    }
    let lists = [
        ("New or worse", d.new_or_worse().into_iter().map(|(_, c)| c).collect::<Vec<_>>()),
        ("Fixed", d.fixed.iter().collect()),
        ("Not re-checked", d.unconfirmed.iter().collect()),
    ];
    for (label, list) in lists {
        if list.is_empty() {
            continue;
        }
        let _ = write!(h, r###"<h4>{label} <span class="gcount num">{}</span></h4><ul>"###, list.len());
        for c in list.iter().take(SINCE_CAP) {
            let id = if audit.findings.iter().any(|f| f.id == c.id) {
                format!(r###"<a href="#f-{id}" data-open="f-{id}">{id}</a>"###, id = esc(&c.id))
            } else {
                esc(&c.id)
            };
            let name = if c.name.is_empty() { String::new() } else { format!(" · {}", link(&c.url, &c.name)) };
            let reason = if c.reason.is_empty() { String::new() } else { format!(r###" <span class="muted">{}</span>"###, esc(&c.reason)) };
            let _ = write!(
                h,
                r###"<li>{pill}<span class="what"><span class="id">{id}</span> {title}{name}{reason}</span></li>"###,
                pill = pill(c.severity),
                title = rich(&c.title),
            );
        }
        if list.len() > SINCE_CAP {
            let _ = write!(h, r###"<li class="muted">and {} more (see findings.json)</li>"###, list.len() - SINCE_CAP);
        }
        h.push_str("</ul>");
    }
    h.push_str("</div>");
}

/// Most rows shown for one step or list of routes; findings.json has them all.
const PATH_ROWS: usize = 6;

/// A link to a finding, by its id.
fn finding_link(id: &str) -> String {
    format!(r###"<a class="cite" href="#f-{id}" data-open="f-{id}">{id}</a>"###)
}

fn path_link(id: &str) -> String {
    format!(r###"<a href="#p-{id}" data-open="p-{id}">{id}</a>"###)
}

/// The "Attack paths" section: routes that several findings make together, and the fixes that close them.
fn attack_paths(h: &mut String, paths: &Paths, meta: &Meta) {
    let mut say = match paths.found.len() {
        0 => format!("None of the {} known patterns was found in what could be read.", paths.rules),
        1 => format!("1 of {} known patterns was found.", paths.rules),
        n => format!("{n} of {} known patterns were found.", paths.rules),
    };
    if !paths.not_assessed.is_empty() {
        let _ = write!(say, " {} could not be assessed in full.", paths.not_assessed.len());
    }
    let _ = write!(
        h,
        r###"<section id="paths" aria-labelledby="h-paths">
<div class="head"><h2 id="h-paths">Attack paths</h2><p>Where separate findings add up to one route an attacker could take</p></div>
<div class="stack">
<div class="card banner">{INFO_ICON}<p><strong>{say}</strong> {note} Paths do not change the score. <a href="https://github.com/Magellan-Security/shipshape/blob/main/docs/attack-paths.md" target="_blank" rel="noopener noreferrer">How they work</a></p></div>
"###,
        say = esc(&say),
        note = esc(paths.note),
    );
    if !paths.fix_first.is_empty() {
        h.push_str(r###"<div class="card panel paths-first"><h3>Fix first for paths</h3><ol class="first">"###);
        for f in &paths.fix_first {
            let closes: Vec<String> = f.closes.iter().map(|p| path_link(p)).collect();
            let _ = write!(
                h,
                r###"<li>{pill}<span class="what"><a href="#f-{id}" data-open="f-{id}">{title}</a><span class="under">{how}</span></span><span class="n">closes {closes}</span></li>"###,
                pill = pill(f.severity),
                id = f.check,
                title = rich(f.title),
                how = rich(&f.how.join(" ")),
                closes = closes.join(", "),
            );
        }
        h.push_str("</ol></div>");
    }
    if !paths.found.is_empty() {
        h.push_str(r###"<div class="list">"###);
        for p in &paths.found {
            attack_path(h, p, meta);
        }
        h.push_str("</div>");
    }
    if !paths.not_assessed.is_empty() || !paths.limits.is_empty() {
        h.push_str(r###"<div class="card"><h3>Not fully assessed</h3><ul class="plain">"###);
        for x in &paths.not_assessed {
            let found = if x.partly { " Found, and there may be more." } else { "" };
            let mut reasons: Vec<String> = x.reasons.iter().take(PATH_ROWS).map(|r| rich(r)).collect();
            if x.reasons.len() > PATH_ROWS {
                reasons.push(format!("And {} more (see findings.json).", x.reasons.len() - PATH_ROWS));
            }
            let _ = write!(h, r###"<li><strong>{}: {}.</strong>{found} {}</li>"###, x.id, esc(x.title), reasons.join(" "));
        }
        for l in &paths.limits {
            let _ = write!(h, "<li>{}</li>", rich(l));
        }
        h.push_str("</ul></div>");
    }
    h.push_str("</div></section>\n");
}

fn attack_path(h: &mut String, p: &Path, meta: &Meta) {
    let accepted = |l: &paths::Link| l.check.is_some_and(|c| meta.acceptance.is_some_and(|a| a.is_accepted(c, &l.repo, &l.item)));
    let _ = write!(
        h,
        r###"<details class="card path" id="p-{id}"{open}><summary><span class="id">{id}</span><span class="title">{title}</span><span class="where">{routes}</span></summary>
<div class="body"><div><h4>Who can start it</h4><p>{who}</p></div><div><h4>What they end up with</h4><p>{gains}</p></div>
<div class="wide"><h4>The route</h4><ol class="steps">"###,
        id = p.id,
        open = if meta.for_pdf { " open" } else { "" },
        title = esc(p.title),
        routes = plural(p.routes.len(), "route", "routes"),
        who = esc(p.who),
        gains = esc(p.gains),
    );
    let mut any_accepted = false;
    for step in &p.steps {
        let _ = write!(h, r###"<li><p class="step">{}</p><ul>"###, esc(step.title));
        for l in step.links.iter().take(PATH_ROWS) {
            let accepted = accepted(l);
            any_accepted |= accepted;
            let _ = write!(
                h,
                "<li>{lead}{cite}{subject}: {detail}{tag}</li>",
                lead = if l.sure { "" } else { r###"<span class="tag">not settled</span> "### },
                cite = l.check.map(|id| format!("{} ", finding_link(id))).unwrap_or_default(),
                subject = rich(&format!("`{}`", l.subject)),
                detail = rich(&l.detail),
                tag = if accepted { r###"<span class="tag accepted">accepted</span>"### } else { "" },
            );
        }
        if step.links.len() > PATH_ROWS {
            let _ = write!(h, r###"<li class="muted">and {} more (see findings.json)</li>"###, step.links.len() - PATH_ROWS);
        }
        h.push_str("</ul></li>");
    }
    h.push_str("</ol>");
    if any_accepted {
        h.push_str(r###"<p class="note accepted">An accepted risk is part of this route. Accepting a risk does not close the route, so the path is still listed.</p>"###);
    }
    h.push_str(r###"<p class="under">A way through marked “not settled” may be open; Shipshape could not tell. Shipshape does not count it as a path, and does not call a fix enough while it may still be open.</p></div><div class="wide"><h4>How to close it</h4>"###);
    if p.breaks.is_empty() {
        h.push_str(
            "<p>No fix that Shipshape checks for, alone or with up to two others, closes every route. Work through the steps above.</p>",
        );
    } else {
        let lead = if p.breaks.len() == 1 { "This closes every route:" } else { "Any one of these closes every route:" };
        let _ = write!(h, r###"<p>{lead}</p><ul class="bullets">"###);
        for b in &p.breaks {
            let cites: Vec<String> = b.checks.iter().map(|c| finding_link(c)).collect();
            let together = if b.checks.len() > 1 { " together" } else { "" };
            let _ = write!(h, "<li><strong>{}{together}:</strong> {}</li>", cites.join(" + "), rich(&b.how.join(" ")));
        }
        h.push_str("</ul>");
    }
    h.push_str(r###"</div><div class="wide"><h4>What this assumes</h4><p>The route above is what Shipshape read. It tested nothing. For the route to work:</p><ul class="bullets">"###);
    for a in &p.assumes {
        let _ = write!(h, "<li>{}</li>", rich(a));
    }
    h.push_str(r###"</ul></div><div><h4>Where it holds</h4><ul class="bullets">"###);
    for r in p.routes.iter().take(PATH_ROWS) {
        let _ = write!(h, "<li>{}</li>", esc(&r.join(" → ")));
    }
    if p.routes.len() > PATH_ROWS {
        let _ = write!(h, r###"<li class="muted">and {} more (see findings.json)</li>"###, p.routes.len() - PATH_ROWS);
    }
    h.push_str(r###"</ul></div><div><h4>References</h4><ul class="refs">"###);
    for url in &p.references {
        let _ = write!(h, "<li>{}</li>", link(url, url.trim_start_matches("https://")));
    }
    h.push_str("</ul></div></div></details>\n");
}

/// The `data-status` of a pass on part of what a check looks at, and its group in Findings.
const PARTLY: &str = "partly";

/// A finding's status as the Findings list groups and marks it: a pass with something
/// unread is "partly", never "pass".
fn status_key(f: &Finding) -> &'static str {
    if f.partly_clear() {
        PARTLY
    } else {
        f.status.key()
    }
}

/// "11 of 13 repositories", "3 affected", "Organization setting".
pub(crate) fn scope_text(f: &Finding) -> String {
    match f.status {
        Status::Pass if f.unknown > 0 => format!("Partly assessed · {} not assessed", f.unknown),
        Status::Pass => "Clear".into(),
        Status::Unknown => "Not assessed".into(),
        Status::NotApplicable => "Not applicable".into(),
        Status::Fail if f.items.is_empty() => "Organization setting".into(),
        Status::Fail => {
            let mut repos: Vec<&str> = f.items.iter().map(|i| i.repo.as_str()).filter(|r| !r.is_empty()).collect();
            repos.sort_unstable();
            repos.dedup();
            let what = if f.items.iter().any(|i| i.repo.is_empty()) {
                format!("{} affected", f.items.len())
            } else if f.per_repo && f.assessed >= repos.len() {
                format!("{} of {}", repos.len(), plural(f.assessed, "repository", "repositories"))
            } else {
                plural(repos.len(), "repository", "repositories")
            };
            if f.unknown > 0 {
                format!("{what} · {} not assessed", f.unknown)
            } else {
                what
            }
        }
    }
}

fn findings(h: &mut String, snap: &Snapshot, audit: &Audit, meta: &Meta) {
    let for_pdf = meta.for_pdf;
    let _ = write!(
        h,
        r###"<section id="findings" aria-labelledby="h-findings">
<div class="head"><h2 id="h-findings">Findings</h2><p>{} checks, most severe first</p></div>
<div class="card toolbar" role="search">
  <input type="search" id="q" placeholder="Search findings…" aria-label="Search findings">
  <div class="chips" role="group" aria-label="Severity">"###,
        audit.findings.len()
    );
    for sev in Severity::ALL {
        let _ = write!(
            h,
            r###"<button class="chip" type="button" data-sev="{k}" aria-pressed="false"><span class="dot {k}"></span>{l}</button>"###,
            k = sev.key(),
            l = sev.label()
        );
    }
    h.push_str(r###"</div><select id="f-cat" aria-label="Area"><option value="">All areas</option>"###);
    for cat in Category::ALL {
        let _ = write!(h, r###"<option value="{}">{}</option>"###, cat.key(), esc(cat.label()));
    }
    h.push_str(r###"</select><select id="f-repo" aria-label="Repository"><option value="">All repositories</option>"###);
    for r in snap.repos.iter().filter(|r| r.active()) {
        let _ = write!(h, r###"<option value="{n}">{n}</option>"###, n = esc(&r.name));
    }
    h.push_str(
        r###"</select><button class="btn" id="expand" type="button">Expand all</button><button class="btn hidden" id="clear" type="button">Clear filters</button><span class="shown" id="shown" aria-live="polite"></span></div>
"###,
    );

    let groups = [
        ("fail", "Needs attention", false),
        ("unknown", "Could not be assessed", false),
        (PARTLY, "Partly assessed, nothing found", false),
        ("pass", "Checked and clear", true),
        ("na", "Not applicable to this organization", true),
    ];
    let marks = meta.delta.map(Marks::new);
    for (key, label, collapsed) in groups {
        let list: Vec<&Finding> = audit.findings.iter().filter(|f| status_key(f) == key).collect();
        if list.is_empty() {
            continue;
        }
        if collapsed {
            let _ = write!(
                h,
                r###"<details class="group"{open}><summary><h3>{label} <span class="gcount num">{}</span></h3></summary><div class="list">"###,
                list.len(),
                open = if for_pdf { " open" } else { "" }
            );
        } else {
            let _ =
                write!(h, r###"<div class="group"><h3>{label} <span class="gcount num">{}</span></h3><div class="list">"###, list.len());
        }
        for f in list {
            let open = for_pdf && matches!(f.status, Status::Fail | Status::Unknown);
            finding(h, f, snap, open, for_pdf, marks.as_ref(), meta.acceptance);
        }
        h.push_str(if collapsed { "</div></details>\n" } else { "</div></div>\n" });
    }
    h.push_str(r###"<p class="card none hidden" id="none">No checks match these filters.</p></section>"###);
    h.push('\n');
}

/// One finding's card. `for_pdf`: the printed variant, with no search text and at most
/// [`PDF_ITEM_ROWS`] affected rows, so a large organization still prints in time.
fn finding(
    h: &mut String,
    f: &Finding,
    snap: &Snapshot,
    open: bool,
    for_pdf: bool,
    marks: Option<&Marks>,
    acceptance: Option<&Acceptance>,
) {
    // New or worse since the baseline: the organization setting itself, or any affected item.
    let marked = marks.is_some_and(|m| {
        f.status == Status::Fail && (m.get(f.id, "", "").is_some() || f.items.iter().any(|i| m.get(f.id, &i.repo, &i.name).is_some()))
    });
    // Covered by the accept file: everything from it is the user's text, escaped, never `rich`.
    let acceptance = acceptance.filter(|_| f.status == Status::Fail);
    let accepted = acceptance.map(|a| a.count_for(f)).unwrap_or(0);
    let expired = acceptance.map(|a| a.expired_count_for(f)).unwrap_or(0);
    let mut accept_tags = String::new();
    if accepted > 0 {
        if acceptance.is_some_and(|a| a.fully_accepted(f)) {
            accept_tags.push_str(r###" <span class="tag accepted">Accepted</span>"###);
        } else {
            let _ = write!(accept_tags, r###" <span class="tag accepted">{accepted} accepted</span>"###);
        }
    }
    if expired > 0 {
        accept_tags.push_str(r###" <span class="tag expired">Acceptance expired</span>"###);
    }
    // Only on a failing finding, accepted or not.
    let seen = incidents::for_finding(f);
    let mut repos: Vec<&str> = f.items.iter().map(|i| i.repo.as_str()).filter(|r| !r.is_empty()).collect();
    repos.sort_unstable();
    repos.dedup();
    // What the search box matches: the finding's own words, not the fixed headings,
    // the why/fix text or the reference URLs that every check carries.
    // The PDF has no search box.
    let text = if for_pdf {
        String::new()
    } else {
        let mut text: Vec<String> = vec![f.id.to_string(), f.title.replace('`', ""), scope_text(f), f.note.replace('`', "")];
        if let Some(u) = &f.upgrade {
            text.push(u.needs.clone());
        }
        if marked {
            text.push("new".into());
        }
        if accepted > 0 {
            text.push("accepted".into());
        }
        if expired > 0 {
            text.push("expired".into());
        }
        if !seen.is_empty() {
            text.push("seen in the wild incident".into());
        }
        for (i, ..) in &seen {
            text.push(i.name.to_string());
        }
        for i in &f.items {
            text.push(i.name.clone());
            text.push(i.detail.replace('`', ""));
        }
        let text = text.iter().map(|t| t.trim()).filter(|t| !t.is_empty()).collect::<Vec<_>>().join(" ").to_lowercase();
        format!(r###" data-text="{}""###, esc(&text))
    };
    let _ = write!(
        h,
        r###"<details class="card finding" id="f-{id}"{text} data-sev="{sev}" data-cat="{cat}" data-status="{status}" data-repos="{repos}"{open}>
<summary>{pill}<span class="id">{id}</span><span class="title">{title}{needs}{new}{accept_tags}{wild}</span><span class="where">{scope}</span></summary>
<div class="body">"###,
        open = if open { " open" } else { "" },
        id = f.id,
        sev = f.severity.key(),
        cat = f.category.key(),
        status = status_key(f),
        repos = esc(&repos.join(" ")),
        pill = pill(f.severity),
        title = if f.partly_clear() {
            format!(r###"<span class="muted">Not found in what could be read: </span>{}"###, rich(f.title))
        } else if f.status == Status::Pass {
            format!(r###"<span class="muted">Not found: </span>{}"###, rich(f.title))
        } else {
            rich(f.title)
        },
        scope = esc(&scope_text(f)),
        needs = f.upgrade.as_ref().map(|u| format!(r###" <span class="tag plan">{}</span>"###, esc(&u.needs))).unwrap_or_default(),
        new = if marked { r###" <span class="tag new">New</span>"### } else { "" },
        wild = if seen.is_empty() { "" } else { r###" <span class="tag incident">Seen in the wild</span>"### },
    );
    if !f.note.is_empty() {
        let _ = write!(h, r###"<div class="wide"><p class="note">{}</p></div>"###, rich(&f.note));
    }
    if let Some(u) = &f.upgrade {
        let _ =
            write!(h, r###"<div class="wide"><p class="note plan"><strong>{}.</strong> {}</p></div>"###, esc(&u.needs), rich(&u.detail));
    }
    if let Some(d) = acceptance.filter(|_| f.items.is_empty()).and_then(|a| a.decision(f.id, "", "")) {
        let until = d.expires.as_ref().map(|e| format!(" Until {}.", esc(e))).unwrap_or_default();
        let by = d.by.as_ref().map(|b| format!(" Accepted by {}.", esc(b))).unwrap_or_default();
        let _ = write!(
            h,
            r###"<div class="wide"><p class="note accepted"><strong>Accepted risk.</strong> {}{until}{by} It still counts toward the score.</p></div>"###,
            esc(&d.reason)
        );
    }
    let _ = write!(
        h,
        r###"<div><h4>Why it matters</h4><p>{}</p></div><div><h4>{}</h4><p>{}</p></div>"###,
        rich(f.why),
        if f.status == Status::Fail { "How to fix it" } else { "The recommended setup" },
        rich(f.fix),
    );
    if !f.items.is_empty() {
        h.push_str(r###"<div class="wide"><h4>Affected</h4><div class="tablewrap"><table><tbody>"###);
        let shown = if for_pdf { PDF_ITEM_ROWS } else { f.items.len() };
        for i in f.items.iter().take(shown) {
            let mut tag = match marks.and_then(|m| m.get(f.id, &i.repo, &i.name)) {
                Some(word) => format!(r###" <span class="tag new">{word}</span>"###),
                None => String::new(),
            };
            let mut note = String::new();
            if let Some(d) = acceptance.and_then(|a| a.decision(f.id, &i.repo, &i.name)) {
                tag.push_str(r###" <span class="tag accepted">accepted</span>"###);
                note = accepted_note(d);
            } else if let Some(d) = acceptance.and_then(|a| a.expired_for(f.id, &i.repo, &i.name)) {
                let _ = write!(tag, r###" <span class="tag expired">expired {}</span>"###, esc(d.expires.as_deref().unwrap_or_default()));
            }
            // SEC-001: what GitHub reports about the repository's open secrets, most urgent first.
            // The tags say it, so the detail leaves out the same words (the terminal, CSV and
            // findings.json keep them).
            let mut detail = std::borrow::Cow::Borrowed(i.detail.as_str());
            if f.id == "SEC-001" {
                let triage = crate::checks::code::Triage::of(snap.secret_alerts.iter().flatten().filter(|a| a.repo == i.repo));
                let tags = triage.tags();
                for (label, class) in &tags {
                    let _ = write!(tag, r###" <span class="tag triage {}">{}</span>"###, esc(class), esc(label));
                }
                let summary = triage.summary();
                if !tags.is_empty() && !summary.is_empty() && triage.inactive == 0 {
                    detail = std::borrow::Cow::Owned(i.detail.replacen(&format!(": {summary}"), "", 1));
                }
            }
            let _ = write!(
                h,
                r###"<tr data-repo="{}"><td class="name">{}{tag}</td><td class="detail">{}{note}</td></tr>"###,
                esc(&i.repo),
                link(&i.url, &i.name),
                rich(&detail)
            );
        }
        // Filled by report.js (textContent) when the repository filter hides rows.
        h.push_str(r###"</tbody></table></div><p class="muted others hidden"></p>"###);
        if f.items.len() > shown {
            let _ = write!(h, r###"<p class="muted">And {} more: see findings.csv.</p>"###, f.items.len() - shown);
        }
        if f.unknown > 0 {
            let _ = write!(h, r###"<p class="muted">{} more could not be assessed.</p>"###, f.unknown);
        }
        h.push_str("</div>");
    }
    if !seen.is_empty() {
        h.push_str(r###"<div class="wide"><h4>Seen in the wild</h4><ul class="refs">"###);
        for (i, rel, source) in &seen {
            let _ = write!(h, "<li><strong>{}</strong> ({}): {} {}</li>", esc(i.name), esc(i.date), rich(rel), link(source, "Source"));
        }
        h.push_str("</ul></div>");
    }
    let _ = write!(h, r###"<div class="wide"><h4>Reference</h4><ul class="refs">"###);
    for r in f.refs {
        let _ = write!(h, "<li>{}</li>", link(r, r.trim_start_matches("https://")));
    }
    // The check's section in the catalogue: a stable URL to paste into a ticket. Listed with
    // the references so it is easy to find, and on the ID in the footer.
    let docs = link(&checks::doc_url(f.id), f.id);
    let _ = write!(h, "<li>{}</li>", link(&checks::doc_url(f.id), &format!("Shipshape documentation for {}", f.id)));
    let _ = write!(h, r###"</ul><p class="muted">{} · {docs}</p></div></div></details>"###, esc(f.category_label));
    h.push('\n');
}

fn th(h: &mut String, labels: &[&str], sortable: bool) {
    h.push_str("<thead><tr>");
    for l in labels {
        if sortable {
            let _ = write!(h, r###"<th scope="col"><button type="button">{l}</button></th>"###);
        } else {
            let _ = write!(h, r###"<th scope="col">{l}</th>"###);
        }
    }
    h.push_str("</tr></thead><tbody>");
}

fn repositories(h: &mut String, snap: &Snapshot, audit: &Audit, today: i64) {
    let skipped = snap.repos.iter().filter(|r| !r.deep).count();
    let _ = write!(
        h,
        r###"<section id="repositories" aria-labelledby="h-repositories">
<div class="head"><h2 id="h-repositories">Repositories</h2><p>{}{}. Findings by severity: {legend}.</p></div>
<div class="card tablewrap"><table data-sortable>"###,
        plural(snap.repos.len(), "repository", "repositories"),
        if skipped > 0 { format!(", {skipped} archived or skipped and not inspected") } else { String::new() },
        legend = Severity::ALL.iter().map(|s| format!("{} {}", sev_letter(*s), s.label())).collect::<Vec<_>>().join(", "),
    );
    th(h, &["Repository", "Findings", "Default branch", "Secret scanning", "Dependabot", "Last push"], true);
    for r in &snap.repos {
        let mut tags = String::new();
        for (on, label) in [
            (r.is_public(), "public"),
            (r.visibility == "internal", "internal"),
            (r.archived, "archived"),
            (r.fork, "fork"),
            (r.empty, "empty"),
        ] {
            if on {
                let _ = write!(tags, r###" <span class="tag">{label}</span>"###);
            }
        }
        let age = crate::dates::age_days(&r.pushed_at, today);
        let pushed = match age {
            Some(d) => {
                format!(r###"<td class="num nowrap" data-sort="{d}" title="{}">{} ago</td>"###, esc(day(&r.pushed_at)), human_age(d))
            }
            None => r###"<td data-sort="999999" class="muted">never</td>"###.to_string(),
        };
        let (branch, secret, dependabot) = if r.deep {
            (
                branch_cell(r),
                state(r.security.as_ref().and_then(|s| s["secret_scanning"]["status"].as_str()).map(|s| s == "enabled"), "On", "Off"),
                state(r.vulnerability_alerts, "On", "Off"),
            )
        } else {
            let skip = r###"<span class="muted">not inspected</span>"###.to_string();
            (skip.clone(), skip.clone(), skip)
        };
        // Findings per severity for this repository
        let mut counts: BTreeMap<Severity, usize> = BTreeMap::new();
        for f in audit.failed() {
            if f.items.iter().any(|i| i.repo == r.name) {
                *counts.entry(f.severity).or_default() += 1;
            }
        }
        let weight: f64 = counts.iter().map(|(s, n)| s.weight().max(0.01) * *n as f64).sum();
        let found = if counts.is_empty() {
            // "none" only when something was actually readable for this repository.
            if r.deep && r.security.is_none() && r.workflows.is_none() && r.deploy_keys.is_none() {
                r###"<span class="muted">not assessed</span>"###.to_string()
            } else if r.deep {
                r###"<span class="muted">none</span>"###.to_string()
            } else {
                String::new()
            }
        } else {
            let mut s = format!(r###"<a class="sevs" href="#findings" data-filter="repo" data-value="{}">"###, esc(&r.name));
            for (sev, n) in &counts {
                let _ = write!(
                    s,
                    // The letter shows the severity without relying on colour (print, forced colours);
                    // screen readers get the full word instead.
                    r###"<span title="{n} {label}"><span class="dot {key}"></span><b class="sl" aria-hidden="true">{letter}</b>{n}<span class="sr"> {label}</span></span>"###,
                    label = sev.label(),
                    key = sev.key(),
                    letter = sev_letter(*sev),
                );
            }
            s.push_str("</a>");
            s
        };
        let _ = write!(
            h,
            r###"<tr{dim}><td class="name">{name}{tags}</td><td data-sort="{weight:.2}">{found}</td><td>{branch}</td><td>{secret}</td><td>{dependabot}</td>{pushed}</tr>"###,
            dim = if r.deep { "" } else { r###" class="dim""### },
            name = link(&r.html_url, &r.name),
        );
    }
    h.push_str("</tbody></table></div></section>\n");
}

/// Every action the inspected workflows use, with where, how it is pinned, whether its
/// repository is archived and the published advisories that name it. Everything from GitHub
/// or a workflow is escaped; an advisory is linked only by an id of GitHub's shape.
fn actions_inventory(h: &mut String, snap: &Snapshot, rows: &[crate::actions_supply::Row]) {
    use crate::actions_supply::{ghsa_ok, severity};
    let unread = match (rows.is_empty(), &snap.action_advisories, &snap.action_repos) {
        (true, ..) => "",
        (_, None, None) => {
            " The advisory database and whether repositories are archived were not read, so neither is shown (see Coverage)."
        }
        (_, None, _) => " The advisory database was not read, so advisories are not shown (see Coverage).",
        (_, _, None) => " Whether repositories are archived was not read (see Coverage).",
        _ => "",
    };
    let _ = write!(
        h,
        r###"<section id="actions-inventory" aria-labelledby="h-actions-inventory">
<div class="head"><h2 id="h-actions-inventory">Actions inventory</h2><p>{} used by the inspected workflows, with the published advisories that name them (ACT-017) and archived repositories (ACT-018).{unread}</p></div>
<div class="card tablewrap">"###,
        plural(rows.len(), "action", "actions"),
    );
    if rows.is_empty() {
        h.push_str(r###"<p class="empty">No actions from other repositories were found in the inspected workflows.</p></div></section>"###);
        h.push('\n');
        return;
    }
    h.push_str("<table data-sortable>");
    th(h, &["Action", "Used in", "Pinned to a commit", "Archived", "Advisories"], true);
    for r in rows {
        let mut refs: Vec<String> = r.refs.iter().take(4).map(|x| format!("<code>{}</code>", esc(x))).collect();
        if r.refs.len() > 4 {
            refs.push(format!("+{}", r.refs.len() - 4));
        }
        let archived = match r.archived {
            Some(true) => r###"<span class="state"><span class="dot off"></span>Archived</span>"###.to_string(),
            Some(false) => r###"<span class="muted">no</span>"###.to_string(),
            None if r.note.is_empty() => r###"<span class="muted" title="Could not be read">Unknown</span>"###.to_string(),
            None => format!(r###"<span class="muted">Unknown</span><span class="under">{}</span>"###, esc(r.note)),
        };
        let mut advisories = String::new();
        for (a, n) in &r.advisories {
            let id = if ghsa_ok(&a.ghsa_id) {
                link(&format!("https://github.com/advisories/{}", a.ghsa_id), &a.ghsa_id)
            } else {
                esc(&a.ghsa_id)
            };
            let patched = match &a.first_patched {
                Some(p) => format!("first patched <code>{}</code>", esc(p)),
                None => "no patched version".into(),
            };
            let used =
                if *n > 0 { format!(r###" <span class="tag hit">{} in range</span>"###, plural(*n, "use", "uses")) } else { String::new() };
            let _ = write!(
                advisories,
                r###"<div>{id} <span class="tag">{sev}</span>{used}<span class="under">affected <code>{range}</code>, {patched}</span><span class="under">{summary}</span></div>"###,
                sev = severity(a),
                range = esc(&a.range),
                summary = esc(&a.summary),
            );
        }
        if r.unknown > 0 {
            let _ = write!(
                advisories,
                r###"<span class="under">{} could not be matched (see Coverage)</span>"###,
                plural(r.unknown, "use", "uses")
            );
        }
        if snap.action_advisories.is_none() {
            advisories = r###"<span class="muted" title="Could not be read (see Coverage)">not read</span>"###.into();
        } else if advisories.is_empty() {
            advisories = r###"<span class="muted">none</span>"###.into();
        }
        let hits: usize = r.advisories.iter().map(|(_, n)| n).sum();
        let _ = write!(
            h,
            // data-label: the column name, shown above each value when a phone stacks the row.
            r###"<tr><td class="name"><code>{name}</code><span class="under">{refs}</span></td><td class="num" data-label="Used in" data-sort="{nrepos}">{repos}<span class="under">{workflows}</span></td><td class="num" data-label="Pinned to a commit" data-sort="{pinned}">{pinned} of {uses}</td><td data-label="Archived">{archived}</td><td class="detail" data-label="Advisories" data-sort="{hits}">{advisories}</td></tr>"###,
            name = esc(&r.name),
            refs = refs.join(" "),
            nrepos = r.repos.len(),
            repos = plural(r.repos.len(), "repository", "repositories"),
            workflows = plural(r.workflows, "workflow", "workflows"),
            pinned = r.pinned,
            uses = r.uses,
        );
    }
    h.push_str("</tbody></table></div></section>\n");
}

fn branch_cell(r: &Repo) -> String {
    if r.empty {
        return r###"<span class="muted">no commits</span>"###.into();
    }
    match effective(r) {
        None => r###"<span class="muted" title="Could not be read">Unknown</span>"###.into(),
        Some(e) if !e.protected => format!(
            r###"<span class="state"><span class="dot off"></span>Unprotected</span><span class="under"><code>{}</code></span>"###,
            esc(&r.default_branch)
        ),
        Some(e) => {
            let detail = if e.pull_request {
                format!("PR, {}", plural(e.approvals as usize, "approval", "approvals"))
            } else {
                "no PR required".into()
            };
            format!(r###"<span class="state"><span class="dot good"></span>Protected</span><span class="under">{detail}</span>"###)
        }
    }
}

fn people(h: &mut String, snap: &Snapshot, today: i64) {
    h.push_str(
        r###"<section id="people" aria-labelledby="h-people"><div class="head"><h2 id="h-people">People</h2></div><div class="stack">"###,
    );

    h.push_str(r###"<div class="card"><h3>Members</h3>"###);
    match &snap.members {
        None => h.push_str(r###"<p class="empty">The member list could not be read.</p>"###),
        Some(members) => {
            h.push_str(r###"<div class="tablewrap"><table data-sortable>"###);
            th(h, &["Login", "Role", "Two-factor"], true);
            for m in members {
                let two_factor = match (&snap.two_factor_disabled, &snap.two_factor_insecure) {
                    (Some(off), _) if off.contains(&m.login) => state(Some(false), "", "Off"),
                    (Some(_), Some(sms)) if sms.contains(&m.login) => {
                        r###"<span class="state"><span class="dot medium"></span>SMS only</span>"###.to_string()
                    }
                    (Some(_), _) => state(Some(true), "On", ""),
                    (None, _) => state(None, "", ""),
                };
                let _ = write!(
                    h,
                    r###"<tr><td class="name">{}</td><td>{}</td><td>{two_factor}</td></tr>"###,
                    link(&m.html_url, &m.login),
                    role_label(&m.role),
                );
            }
            h.push_str("</tbody></table></div>");
        }
    }
    h.push_str("</div>");

    h.push_str(r###"<div class="card"><h3>Outside collaborators</h3>"###);
    match &snap.outside_collaborators {
        None => h.push_str(r###"<p class="empty">Outside collaborators could not be listed.</p>"###),
        Some(list) if list.is_empty() => h.push_str(r###"<p class="empty">None.</p>"###),
        Some(list) => {
            h.push_str(r###"<div class="tablewrap"><table>"###);
            th(h, &["Login", "Access"], false);
            for u in list {
                let mut access: Vec<String> = Vec::new();
                for r in &snap.repos {
                    if let Some(c) = r.outside_collaborators.as_ref().and_then(|l| l.iter().find(|c| c.login == u.login)) {
                        access.push(format!("{} ({})", esc(&r.name), esc(&c.role)));
                    }
                }
                let _ = write!(
                    h,
                    r###"<tr><td class="name">{}</td><td class="detail">{}</td></tr>"###,
                    link(&u.html_url, &u.login),
                    if access.is_empty() {
                        r###"<span class="muted">no access found in inspected repositories</span>"###.to_string()
                    } else {
                        access.join(", ")
                    },
                );
            }
            h.push_str("</tbody></table></div>");
        }
    }
    h.push_str("</div>");

    h.push_str(r###"<div class="card"><h3>Pending invitations</h3>"###);
    match &snap.invitations {
        None => h.push_str(r###"<p class="empty">Pending invitations could not be listed.</p>"###),
        Some(list) if list.is_empty() => h.push_str(r###"<p class="empty">None.</p>"###),
        Some(list) => {
            h.push_str(r###"<div class="tablewrap"><table>"###);
            th(h, &["Invited", "Role", "Sent", "By", "State"], false);
            for i in list {
                let sent = crate::dates::age_days(&i.created_at, today).map(|d| format!("{} ago", human_age(d))).unwrap_or_default();
                let _ = write!(
                    h,
                    r###"<tr><td class="name">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>"###,
                    esc(&i.invitee),
                    role_label(&i.role),
                    sent,
                    esc(&i.inviter),
                    if i.failed { "Expired or failed" } else { "Pending" }
                );
            }
            h.push_str("</tbody></table></div>");
        }
    }
    h.push_str("</div></div></section>\n");
}

fn hook_row(h: &mut String, scope: &str, hook: &Hook) {
    let delivery = match hook.last_status {
        Some(code) if (200..300).contains(&code) => state(Some(true), &format!("{code}"), ""),
        Some(code) if code > 0 => format!(r###"<span class="state"><span class="dot high"></span>{code} failed</span>"###),
        _ => r###"<span class="muted">none yet</span>"###.to_string(),
    };
    let _ = write!(
        h,
        r###"<tr{dim}><td class="name">{scope}</td><td><code>{target}</code></td><td class="detail">{events}</td><td>{tls}</td><td>{secret}</td><td>{delivery}</td></tr>"###,
        dim = if hook.active { "" } else { r###" class="dim""### },
        scope = esc(scope),
        target = esc(&hook.target),
        events = esc(&hook.events.join(", ")),
        tls = if hook.target.starts_with("https://") {
            state(Some(!hook.insecure_ssl), "Verified", "Not verified")
        } else {
            state(Some(false), "", "No TLS")
        },
        secret = state(Some(hook.has_secret), "Set", "None"),
    );
}

fn integrations(h: &mut String, snap: &Snapshot, today: i64) {
    h.push_str(r###"<section id="integrations" aria-labelledby="h-integrations"><div class="head"><h2 id="h-integrations">Apps, keys &amp; webhooks</h2><p>Everything that reaches into the organization without being a person</p></div><div class="stack">"###);

    h.push_str(r###"<div class="card"><h3>Installed GitHub Apps</h3>"###);
    match &snap.installations {
        None => h.push_str(r###"<p class="empty">Installed apps could not be listed.</p>"###),
        Some(list) if list.is_empty() => h.push_str(r###"<p class="empty">None.</p>"###),
        Some(list) => {
            h.push_str(r###"<div class="tablewrap"><table data-sortable>"###);
            th(h, &["App", "Repositories", "Can write", "Read only", "Installed"], true);
            for a in list {
                let write_perms: Vec<&String> = a.permissions.iter().filter(|(_, v)| v.as_str() != "read").map(|(k, _)| k).collect();
                let reads = a.permissions.len() - write_perms.len();
                let mut tags = String::new();
                for p in &write_perms {
                    let _ = write!(tags, r###"<span class="tag">{}</span>"###, esc(&p.replace('_', " ")));
                }
                let _ = write!(
                    h,
                    r###"<tr{dim}><td class="name">{name}{susp}</td><td>{sel}</td><td data-sort="{nw}"><div class="perms">{tags}</div></td><td class="num">{reads}</td><td class="num">{created}</td></tr>"###,
                    dim = if a.suspended { r###" class="dim""### } else { "" },
                    name = esc(&a.app_slug),
                    susp = if a.suspended { r###" <span class="tag">suspended</span>"### } else { "" },
                    sel = if a.repository_selection == "all" { "All" } else { "Selected" },
                    nw = write_perms.len(),
                    tags = if tags.is_empty() { r###"<span class="muted">nothing</span>"###.to_string() } else { tags },
                    created = esc(day(&a.created_at)),
                );
            }
            h.push_str("</tbody></table></div>");
        }
    }
    h.push_str("</div>");

    h.push_str(r###"<div class="card"><h3>Deploy keys</h3>"###);
    let keys: Vec<(&Repo, &crate::model::DeployKey)> =
        snap.repos.iter().flat_map(|r| r.deploy_keys.iter().flatten().map(move |k| (r, k))).collect();
    if keys.is_empty() {
        let _ =
            write!(h, r###"<p class="empty">None found in the inspected repositories.{}</p>"###, unread(snap, |r| r.deploy_keys.is_none()));
    } else {
        h.push_str(r###"<div class="tablewrap"><table data-sortable>"###);
        th(h, &["Repository", "Key", "Access", "Added", "Last used"], true);
        for (r, k) in keys {
            let used = match k.last_used.as_deref().and_then(|t| crate::dates::age_days(t, today)) {
                Some(d) => format!(r###"<td class="num" data-sort="{d}">{} ago</td>"###, human_age(d)),
                None => r###"<td data-sort="999999" class="muted">never</td>"###.to_string(),
            };
            let _ = write!(
                h,
                r###"<tr><td class="name">{}</td><td>{}</td><td>{}</td><td class="num">{}</td>{used}</tr>"###,
                link(&format!("{}/settings/keys", r.html_url), &r.name),
                esc(&k.title),
                if k.read_only { "Read" } else { "Read and write" },
                esc(day(&k.created_at)),
            );
        }
        h.push_str("</tbody></table></div>");
    }
    h.push_str("</div>");

    h.push_str(r###"<div class="card"><h3>Webhooks</h3>"###);
    let repo_hooks: Vec<(&Repo, &Hook)> = snap.repos.iter().flat_map(|r| r.hooks.iter().flatten().map(move |k| (r, k))).collect();
    let org_hooks = snap.org_hooks.as_deref().unwrap_or(&[]);
    if repo_hooks.is_empty() && org_hooks.is_empty() {
        let _ = write!(
            h,
            r###"<p class="empty">None found{}{}</p>"###,
            if snap.org_hooks.is_none() { " in repositories. Organization-level webhooks could not be read." } else { "." },
            unread(snap, |r| r.hooks.is_none())
        );
    } else {
        h.push_str(r###"<div class="tablewrap"><table>"###);
        th(h, &["Where", "Sends to", "Events", "TLS", "Secret", "Last delivery"], false);
        for hook in org_hooks {
            hook_row(h, "organization", hook);
        }
        for (r, hook) in repo_hooks {
            hook_row(h, &r.name, hook);
        }
        h.push_str("</tbody></table></div>");
        if snap.org_hooks.is_none() {
            h.push_str(r###"<p class="empty">Organization-level webhooks could not be read.</p>"###);
        }
    }
    h.push_str("</div>");

    h.push_str(r###"<div class="card"><h3>Actions secrets</h3>"###);
    let with_secrets: Vec<(&str, &Vec<crate::model::Secret>)> = snap
        .org_secrets
        .iter()
        .filter(|l| !l.is_empty())
        .map(|l| ("organization", l))
        .chain(snap.repos.iter().filter_map(|r| r.secrets.as_ref().filter(|l| !l.is_empty()).map(|l| (r.name.as_str(), l))))
        .collect();
    if with_secrets.is_empty() {
        let _ = write!(
            h,
            r###"<p class="empty">None found. Names and dates only are ever read; GitHub does not reveal secret values.{}{}</p>"###,
            if snap.org_secrets.is_none() { " Organization-level secrets could not be listed." } else { "" },
            unread(snap, |r| r.secrets.is_none() && r.actions_permissions.as_ref().and_then(|p| p["enabled"].as_bool()) != Some(false))
        );
    } else {
        h.push_str(r###"<div class="tablewrap"><table data-sortable>"###);
        th(h, &["Where", "Secrets", "Oldest unchanged"], true);
        for (name, list) in with_secrets {
            let oldest = list.iter().filter_map(|s| crate::dates::age_days(&s.updated_at, today).map(|d| (d, s.name.as_str()))).max();
            let cell = match oldest {
                Some((d, n)) => {
                    format!(r###"<td data-sort="{d}"><code>{}</code> <span class="muted">{}</span></td>"###, esc(n), human_age(d))
                }
                None => "<td></td>".to_string(),
            };
            let _ = write!(h, r###"<tr><td class="name">{}</td><td class="num">{}</td>{cell}</tr>"###, esc(name), list.len());
        }
        h.push_str("</tbody></table></div>");
    }
    h.push_str("</div></div></section>\n");
}

struct GapGroup<'a> {
    gap: &'a Gap,
    repos: Vec<&'a str>,
}

/// Whether a change to the token (or who runs the scan) could fill this gap; false for the gaps
/// whose Coverage row says there is nothing to change on the token, and for rate limits.
fn token_gap(gap: &Gap, snap: &Snapshot) -> bool {
    let hint = gap_hint(gap, snap);
    if hint.starts_with("GitHub does not document who can read this") || hint.starts_with("The organization's IP allow list") {
        return false;
    }
    !hint.starts_with("Nothing to change on the token") && !hint.starts_with("GitHub rate-limited")
}

/// The same refusal across many repositories is one line, not fifty.
fn gap_groups(gaps: &[Gap]) -> Vec<GapGroup<'_>> {
    let mut groups: Vec<GapGroup> = Vec::new();
    for g in gaps {
        match groups.iter_mut().find(|x| x.gap.area == g.area && x.gap.status == g.status && x.gap.message == g.message) {
            Some(existing) => existing.repos.push(&g.repo),
            None => groups.push(GapGroup { gap: g, repos: vec![&g.repo] }),
        }
    }
    groups
}

/// A link to GitHub's prefilled page for a read-only fine-grained token that would read the
/// refused areas, when [`advice::coverage_template`] has one. Every part of the URL comes
/// from Shipshape's own allowlist or a checked login, and it still goes through `link`.
/// A token can read no more than the account that creates it, so unless this scan ran as an
/// organization owner the card does not promise that the token fills the gaps.
fn token_card(h: &mut String, snap: &Snapshot) {
    let Some((template, missing)) = advice::coverage_template(snap) else { return };
    let owner_scan = snap.viewer.role.as_deref() == Some("admin");
    let mut labels: Vec<String> = missing.iter().map(|k| advice::label(k)).collect();
    labels.sort_by_key(|l| (!l.ends_with("(organization)"), l.clone()));
    let asks = labels.iter().map(|l| format!("<code>{}: read</code>", esc(l))).collect::<Vec<_>>().join(", ");
    let classic = if advice::classic_scopes(snap).is_some() {
        " The classic scopes in the table above also work, but they allow changes too; this token cannot make any."
    } else {
        ""
    };
    let fills =
        if owner_scan { " Created by an organization owner, it can read the areas above that a read permission covers." } else { "" };
    let creator = if owner_scan {
        ""
    } else {
        "<li>A token reads only what the account that creates it can read. Organization settings, secrets and webhooks need an organization owner to create the token (or to run the scan), and repository settings need admin access to the repository.</li>\n"
    };
    let owner = if template.org_left_out {
        " is the organization".to_string()
    } else {
        snap.org.get("login").and_then(|v| v.as_str()).map(|o| format!(" is <code>{}</code>", esc(o))).unwrap_or_default()
    };
    let _ = write!(
        h,
        r###"<div class="card"><h3>A read-only token for the next scan</h3><ul class="plain">
<li>{link} on GitHub. The link asks for every read permission Shipshape uses, including {asks} for the areas above, because a link cannot add permissions to the token this scan used.{fills}{classic}</li>
{creator}<li>On that page, check that the resource owner{owner}, and choose All repositories: the link cannot choose them, and private repositories the token is not given are left out. The token expires in 7 days.</li>
<li>By default an organization owner must approve each fine-grained token, and until then it reads only public resources; a token created by an owner is approved straight away. GitHub documents no permission for the billing reads, so the paid security features may still show as not read.</li>
</ul></div>"###,
        link = link(&template.url, "Create a read-only token"),
        classic = rich(classic),
    );
}

/// The Coverage line for single sign-on. Plain text; the caller escapes it.
fn sso_line(snap: &Snapshot) -> String {
    use crate::checks::{host, no_enterprise_cloud, recorded_gap, Host, AREA_SAML};
    match host(snap) {
        Host::GheCom => return "not applicable (GHE.com uses Enterprise Managed Users)".into(),
        Host::Server => return "not applicable (set for the whole GitHub Enterprise Server instance)".into(),
        Host::DotCom => {}
    }
    // As IAM-011, IAM-013 and IAM-014 do: the plan decides, whatever the snapshot holds.
    if no_enterprise_cloud(snap).is_some() {
        return "needs GitHub Enterprise Cloud".into();
    }
    match &snap.saml {
        Some(s) if s.provider => match (s.linked_logins(), crate::model::full_member_list(snap)) {
            (Some(linked), Some(members)) => {
                let n = members.iter().filter(|m| linked.contains(&m.login.to_ascii_lowercase())).count();
                format!(
                    "organization identity provider; {n} of {} linked (whether it is required is not shown by GitHub's API)",
                    plural(members.len(), "member", "members")
                )
            }
            (None, _) => "organization identity provider; which members have linked to it was not read".into(),
            (Some(_), None) => {
                "organization identity provider; the full member list was not read, so who has not linked is not known".into()
            }
        },
        Some(_) => "none shown at organization level (enterprise SAML and Enterprise Managed Users are not visible)".into(),
        None if recorded_gap(snap, AREA_SAML, "").is_some() => "not read".into(),
        None => "not in this snapshot".into(),
    }
}

/// The Coverage line for the IP allow list. Plain text; the caller escapes it.
fn ip_allow_line(snap: &Snapshot) -> String {
    use crate::checks::{host, no_enterprise_cloud, recorded_gap, Host, AREA_IP_ALLOW_LIST};
    match (&snap.ip_allow_list, host(snap)) {
        (_, Host::Server) => "not read on GitHub Enterprise Server".into(),
        (None, _) if recorded_gap(snap, AREA_IP_ALLOW_LIST, "").is_some() => "not read".into(),
        (None, _) => "not in this snapshot".into(),
        (Some(ip), _) if ip.enabled => "on at organization level".into(),
        // The IP allow list, like SAML, is a GitHub Enterprise Cloud feature.
        (Some(_), Host::DotCom) if no_enterprise_cloud(snap).is_some() => "GitHub Enterprise Cloud only".into(),
        (Some(_), _) => "off at organization level (an enterprise list or an identity provider's list is not visible)".into(),
    }
}

/// What Shipshape does not read or judge, one entry per item: the report's "Not covered by
/// Shipshape" card and the README's "What it does not do" list say the same, and a test
/// compares them (README links are compared by their text). Backticks mark code.
pub(crate) const NOT_COVERED: &[&str] = &[
    "OAuth app access restrictions. GitHub's API does not show this setting. On GitHub Enterprise Cloud the audit log records when it changes, but only within its retention period; ORG-007 lists the restrictions turned off in the last 30 days. Check Organization settings → Third-party Access → OAuth app policy by hand. New organizations have it on by default.",
    "Whether SAML single sign-on is required. GitHub's API shows whether the organization has its own identity provider and which members have linked to it, not the requirement itself. Shipshape lists members without a linked identity (IAM-011). SAML set on an enterprise account and Enterprise Managed Users are not visible to an organization's token.",
    "Enterprise policies. GitHub shows enterprise settings only to enterprise owners. Where an enterprise setting appears in the organization's own data (inherited runner groups, enterprise organization roles, enterprise rulesets), Shipshape reads it there. An enterprise IP allow list or an identity provider's allow list is not visible.",
    "Personal access tokens and SSH keys, except in organizations that use SAML single sign-on: there GitHub lists the ones members have authorized for the organization, and Shipshape checks them for no expiry date and no recent recorded access. Outside collaborators' tokens are never listed. Elsewhere GitHub offers no such list to an organization-level token: fine-grained tokens can be listed only by a GitHub App, and the full inventory is an enterprise-owner export. Token policies (restricting classic tokens, approving fine-grained ones, maximum lifetimes) and SSH certificate authorities have no API to read.",
    "The audit log beyond a fixed list of security-relevant changes and owner activity (GitHub Enterprise Cloud only). Shipshape does not look for unusual activity, and it cannot list dormant members: GitHub's dormant-user report is an enterprise report with no organization API. Secret scanning changes made through code security configurations are not interpreted.",
    "The contents of your code. Shipshape reads settings and workflow files; it does not scan source for secrets or vulnerabilities. It reports whether GitHub's scanners are on and what they have found.",
    "Full workflow analysis. Workflow files are parsed as YAML (aliases expanded, flow style and quoting resolved) and searched for known patterns. Shipshape does not run them or evaluate expressions, and does not read reusable workflows or composite actions in other repositories. A file its parser rejects is read line by line instead, and a file over its size, depth or alias limits, or a JSON-style file it cannot parse, is not assessed; each is listed under Coverage. A dedicated workflow linter such as zizmor goes deeper.",
    "Actions policies for events. Since 2 December 2026 GitHub blocks `pull_request_target` in public repositories unless an Actions policy allows it. Shipshape does not read those policies, so ACT-001 still lists such a workflow (and says GitHub blocks it by default), and an attack path that rests on it is listed as not fully assessed.",
    "Some ruleset bypass lists. GitHub returns a ruleset's bypass list only to people who can edit that ruleset (for example repository admins for a repository ruleset, organization owners for an organization ruleset and enterprise owners for an enterprise ruleset), and only when the token allows it: a classic token needs `admin:org` for an organization ruleset. Where a list is hidden, the administrator-bypass check is marked not assessed for that repository, unless another rule on the branch already shows a bypass. GitHub does say whether the account running the scan can bypass each ruleset, and the report repeats that answer where it is plain (an organization owner who cannot, or an account that can at any time). It is never counted as a pass: it describes one account, not the list. Bypasses that already happened (Rule Insights) are not read.",
    "Organizations with thousands of repositories will hit the API rate limit (about 16 requests per repository, plus one for each ruleset that protects a default branch, and up to 50 audit log requests on Enterprise Cloud, an endpoint GitHub also limits to 1,750 an hour). Use `--repo` to scope a run.",
];

/// What the demo report says instead of a change to the token.
const DEMO_HINT: &str = "Nothing to change: this is the fictional demo organization. On a real organization, this column says which scope or permission to add, if any.";

fn coverage(h: &mut String, snap: &Snapshot, audit: &Audit, meta: &Meta, inspected: usize) {
    let role = match snap.viewer.role.as_deref() {
        Some("admin") => "organization owner",
        Some(_) => "organization member",
        None => "not a member",
    };
    let _ = write!(
        h,
        r###"<section id="coverage" aria-labelledby="h-coverage">
<div class="head"><h2 id="h-coverage">Coverage</h2><p>What this report could and could not see</p></div>
<div class="stack">
<div class="card"><dl class="kv">
<dt>Scanned as</dt><dd>{login} <span class="muted">({role})</span></dd>
<dt>Token scopes</dt><dd>{scopes}</dd>
<dt>Plan</dt><dd>{plan}</dd>
<dt>Paid security features</dt><dd>{paid_secret}<br>{paid_code}</dd>
<dt>Single sign-on</dt><dd>{sso}</dd>
<dt>IP allow list</dt><dd>{ip}</dd>{enterprise}
<dt>Repositories</dt><dd>{inspected} inspected of {total}{skipped}</dd>
<dt>Collected</dt><dd>{when}{calls}</dd>
<dt>API</dt><dd><code>{api}</code>, read-only requests</dd>
</dl></div>"###,
        login = if snap.viewer.login.is_empty() { "unknown".to_string() } else { esc(&snap.viewer.login) },
        scopes = match snap.viewer.scopes.as_deref() {
            Some(s) if !s.is_empty() => format!("<code>{}</code>", esc(s)),
            _ => r###"<span class="muted">not reported (fine-grained token or GitHub App)</span>"###.to_string(),
        },
        plan = match snap.org.get("plan").and_then(|v| v.as_str()) {
            Some(p) => format!("<code>{}</code>", esc(p)),
            None => r###"<span class="muted">not returned by GitHub</span>"###.to_string(),
        },
        paid_secret = product_use("Secret Protection", snap.secret_protection.as_ref()),
        paid_code = product_use("Code Security", snap.code_security.as_ref()),
        sso = esc(&sso_line(snap)),
        ip = esc(&ip_allow_line(snap)),
        enterprise = if snap.in_enterprise() {
            "\n<dt>Enterprise</dt><dd>part of an enterprise account (its settings are shown only to enterprise owners)</dd>"
        } else {
            ""
        },
        total = snap.repos.len(),
        skipped = if !snap.scoped_to.is_empty() {
            " (limited with --repo; the others are listed but not inspected)"
        } else if inspected < snap.repos.len() {
            " (archived and disabled repositories are listed but not inspected)"
        } else {
            ""
        },
        when = esc(&when(&snap.collected_at)),
        calls = meta.api_calls.map(|n| format!(", {n} API requests")).unwrap_or_default(),
        api = esc(&snap.api_url),
    );

    let groups = gap_groups(&snap.gaps);
    let card = advice::coverage_template(snap).is_some();
    h.push_str(r###"<div class="card"><h3>Could not be read</h3>"###);
    let unknown: Vec<&Finding> = audit.findings.iter().filter(|f| f.status == Status::Unknown).collect();
    if groups.is_empty() && unknown.is_empty() {
        h.push_str(r###"<p class="empty">Nothing was refused. Every area Shipshape reads was available to this token.</p>"###);
    } else if groups.is_empty() {
        h.push_str(r###"<p class="empty">GitHub refused no request outright, but it left out the parts of its answers that this token is not allowed to see. Run the scan as an organization owner to include them.</p>"###);
    } else {
        h.push_str(r###"<div class="tablewrap"><table>"###);
        th(h, &["Area", "Where", "GitHub said", "To include it"], false);
        for g in groups {
            let place = if g.repos.iter().all(|r| r.is_empty()) {
                "organization".to_string()
            } else if g.repos.len() <= 3 {
                g.repos.iter().map(|r| if r.is_empty() { "organization".to_string() } else { esc(r) }).collect::<Vec<_>>().join(", ")
            } else {
                plural(g.repos.len(), "repository", "repositories")
            };
            let mut how = gap_hint(g.gap, snap);
            if meta.demo {
                // Advice for a login that exists, about an organization that does not.
                how = DEMO_HINT.into();
            } else if card && !advice::gap_read_permissions(std::slice::from_ref(g.gap)).is_empty() {
                if !how.ends_with('.') {
                    how.push('.');
                }
                how.push_str(" Or create the read-only token below.");
            }
            let status = if matches!(g.gap.status, 0 | 200) { String::new() } else { format!("{} ", g.gap.status) };
            let _ = write!(
                h,
                r###"<tr><td class="name">{}</td><td>{place}</td><td class="detail">{status}{}</td><td class="detail">{how}</td></tr>"###,
                esc(&g.gap.area),
                esc(&gap_said(g.gap, snap)),
            );
        }
        h.push_str("</tbody></table></div>");
    }
    h.push_str("</div>");
    token_card(h, snap);

    if !unknown.is_empty() {
        h.push_str(r###"<div class="card"><h3>Checks that could not be assessed</h3><div class="tablewrap"><table>"###);
        th(h, &["Check", "Title", "Why"], false);
        for f in &unknown {
            let _ = write!(
                h,
                r###"<tr><td class="num"><a href="#f-{id}" data-open="f-{id}">{id}</a></td><td class="name">{}</td><td class="detail">{}</td></tr>"###,
                rich(f.title),
                rich(&f.note),
                id = f.id,
            );
        }
        h.push_str("</tbody></table></div></div>");
    }

    h.push_str(r###"<div class="card"><h3>Not covered by Shipshape</h3><ul class="plain">"###);
    for item in NOT_COVERED {
        let _ = write!(h, "\n<li>{}</li>", rich(item));
    }
    h.push_str("\n</ul></div></div></section>\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::baseline;

    #[test]
    fn identity_gaps_get_their_own_advice_never_a_temporary_failure() {
        use crate::checks::{AREA_ENTERPRISE_OWNERS, AREA_IP_ALLOW_LIST, AREA_SAML, AREA_SAML_IDENTITIES};
        let with = |scopes: Option<&str>| Snapshot {
            viewer: crate::model::Viewer { scopes: scopes.map(str::to_string), role: Some("admin".into()), ..Default::default() },
            ..Default::default()
        };
        for scopes in [None, Some("read:org, repo")] {
            for area in [AREA_SAML, AREA_SAML_IDENTITIES, AREA_IP_ALLOW_LIST, AREA_ENTERPRISE_OWNERS] {
                for status in [200, 422] {
                    // GitHub's error names the field it refused; it is not a single sign-on authorization problem.
                    let gap = Gap {
                        area: area.into(),
                        status,
                        message: "Resource not accessible by integration: 'samlIdentityProvider'".into(),
                        ..Default::default()
                    };
                    let hint = gap_hint(&gap, &with(scopes));
                    assert!(!hint.contains("temporary failure") && !hint.contains("Authorize the token"), "{area} {status}: {hint}");
                    assert!(hint.contains("by hand") || hint.contains("enterprise account"), "{area} {status}: {hint}");
                    assert!(!hint.contains("admin:org"), "{area}: admin:org is not known to help");
                }
            }
        }
        let saml = Gap { area: AREA_SAML.into(), status: 422, ..Default::default() };
        assert!(gap_hint(&saml, &with(None)).contains("<code>read:org</code>"));
        let cut = Gap {
            area: AREA_SAML_IDENTITIES.into(),
            status: 0,
            message: "more than 5000 identities; the list was not read in full".into(),
            ..Default::default()
        };
        assert!(gap_hint(&cut, &with(None)).contains("SAML identity linked"));
        // Nothing on the token is known to help these two, so the banner does not blame it.
        for area in [AREA_IP_ALLOW_LIST, AREA_ENTERPRISE_OWNERS] {
            assert!(!token_gap(&Gap { area: area.into(), status: 422, ..Default::default() }, &with(None)), "{area}");
        }
        // The SSO authorization message still gets its advice, whatever the area.
        let sso = Gap {
            area: "Organization webhooks".into(),
            status: 403,
            message: "Resource protected by organization SAML enforcement. You must grant your Personal Access token access to this organization.".into(),
            ..Default::default()
        };
        assert!(gap_hint(&sso, &with(Some("read:org"))).starts_with("Authorize the token"));
        assert!(!advice::is_refusal(&sso));
    }

    #[test]
    fn single_sign_on_advice_fits_what_went_wrong() {
        use crate::checks::{AREA_ENTERPRISE_OWNERS, AREA_IP_ALLOW_LIST, AREA_SAML, AREA_SAML_IDENTITIES, NO_ORG_PROVIDER};
        let as_owner = |scopes: Option<&str>| Snapshot {
            viewer: crate::model::Viewer { scopes: scopes.map(str::to_string), role: Some("admin".into()), ..Default::default() },
            ..Default::default()
        };
        let gap = |area: &str, status: u16, message: &str| Gap { area: area.into(), status, message: message.into(), ..Default::default() };
        // A token not authorized for single sign-on: authorizing it is the fix, in every area.
        let enforcement =
            "Resource protected by organization SAML enforcement. You must grant your Personal Access token access to this organization.";
        for area in [AREA_SAML, AREA_SAML_IDENTITIES, AREA_IP_ALLOW_LIST, AREA_ENTERPRISE_OWNERS] {
            let g = gap(area, 422, enforcement);
            let hint = gap_hint(&g, &as_owner(Some("read:org, repo")));
            assert!(hint.starts_with("Authorize the token"), "{area}: {hint}");
            assert!(token_gap(&g, &as_owner(Some("read:org, repo"))), "{area}");
        }
        // A connection that failed is a temporary failure, not a token problem.
        for scopes in [None, Some("read:org, repo")] {
            for area in [AREA_SAML, AREA_SAML_IDENTITIES] {
                let g = gap(area, 0, "connection reset");
                let hint = gap_hint(&g, &as_owner(scopes));
                assert!(hint.contains("temporary failure"), "{area} {scopes:?}: {hint}");
            }
        }
        // A list that repeated a page: run again, then check by hand.
        let repeated = gap(AREA_SAML_IDENTITIES, 0, "pagination did not advance: the next page's cursor was one already read");
        assert!(gap_hint(&repeated, &as_owner(None)).starts_with("GitHub gave a page of identities that had already been read"));
        // No organization provider on Enterprise Cloud: an owner with read:org has nothing to change.
        for scopes in ["read:org, repo", "admin:org, repo"] {
            let g = gap(AREA_SAML, 200, NO_ORG_PROVIDER);
            let hint = gap_hint(&g, &as_owner(Some(scopes)));
            assert!(hint.starts_with("Nothing to change on the token") && hint.contains("Authentication security"), "{scopes}: {hint}");
            assert!(!token_gap(&g, &as_owner(Some(scopes))));
        }
        // Without read:org, or not as an owner, the token is what to change.
        let mut member = as_owner(Some("read:org, repo"));
        member.viewer.role = Some("member".into());
        for snap in [as_owner(Some("repo")), member, as_owner(None)] {
            let hint = gap_hint(&gap(AREA_SAML, 200, NO_ORG_PROVIDER), &snap);
            assert!(hint.starts_with("Run the scan as an organization owner"), "{hint}");
        }
        // A 403 on these organization-level areas is not about repository admin access.
        for area in [AREA_SAML, AREA_IP_ALLOW_LIST, AREA_ENTERPRISE_OWNERS] {
            let hint = gap_hint(&gap(area, 403, "Must have admin rights to Repository."), &as_owner(Some("repo")));
            assert!(!hint.contains("admin access to these repositories"), "{area}: {hint}");
        }
        // A refusal that only names the IP allow list is not a refusal of the scan's address.
        let named = gap(AREA_IP_ALLOW_LIST, 403, "You must be an organization owner to view the IP allow list");
        assert!(!gap_hint(&named, &as_owner(None)).contains("does not include the address"));
        assert!(!advice::ip_not_allowed(&named.message.to_ascii_lowercase()));
    }

    #[test]
    fn an_ip_allow_list_refusal_is_not_blamed_on_the_token() {
        // Constructed: the wording GitHub uses for this 403 is not in its documentation, so the
        // match is on "IP allow list" alone.
        let gap = Gap {
            area: "Organization webhooks".into(),
            status: 403,
            message: "Although you appear to have the correct authorization credentials, the `acme_fictional` organization has an IP allow list enabled, and your IP address is not permitted to access this resource.".into(),
            needed_permissions: "organization_hooks=read".into(),
            ..Default::default()
        };
        assert!(!advice::is_refusal(&gap));
        assert!(advice::gap_permissions(&gap).is_empty());
        let snap = Snapshot { viewer: crate::model::Viewer { role: Some("admin".into()), ..Default::default() }, ..Default::default() };
        assert!(gap_hint(&gap, &snap).contains("not include the address this scan ran from"));
        assert!(!token_gap(&gap, &snap));
    }

    #[test]
    fn coverage_lines_for_single_sign_on_and_the_ip_allow_list() {
        use crate::model::{IpAllowList, Saml};
        let mut snap = crate::demo::snapshot();
        assert_eq!(sso_line(&snap), "needs GitHub Enterprise Cloud");
        assert_eq!(ip_allow_line(&snap), "GitHub Enterprise Cloud only");
        // On Enterprise Cloud, as a scan reads it with no organization provider shown.
        snap.org["plan"] = serde_json::json!("enterprise");
        snap.saml = Some(Saml { provider: false, linked: None });
        assert!(sso_line(&snap).starts_with("none shown at organization level"));
        assert!(ip_allow_line(&snap).starts_with("off at organization level"));
        snap.saml = Some(Saml { provider: true, linked: Some(vec!["robin_fictional".into(), "noor_fictional".into()]) });
        snap.ip_allow_list = Some(IpAllowList { enabled: true });
        assert_eq!(
            sso_line(&snap),
            "organization identity provider; 2 of 5 members linked (whether it is required is not shown by GitHub's API)"
        );
        assert_eq!(ip_allow_line(&snap), "on at organization level");
        snap.saml.as_mut().unwrap().linked = None;
        assert!(sso_line(&snap).contains("was not read"));
        snap.saml = None;
        snap.ip_allow_list = None;
        // An older snapshot did not hold them; a recorded gap means they were not read.
        assert_eq!((sso_line(&snap), ip_allow_line(&snap)), ("not in this snapshot".to_string(), "not in this snapshot".to_string()));
        for area in [crate::checks::AREA_SAML, crate::checks::AREA_IP_ALLOW_LIST] {
            snap.gaps.push(Gap { area: area.into(), status: 422, ..Default::default() });
        }
        assert_eq!((sso_line(&snap), ip_allow_line(&snap)), ("not read".to_string(), "not read".to_string()));
        // On Free and Team, unread single sign-on is still a feature the plan does not have, and
        // a provider in the snapshot does not change that (IAM-011 is not applicable there too).
        snap.org["plan"] = serde_json::json!("team");
        assert_eq!(sso_line(&snap), "needs GitHub Enterprise Cloud");
        snap.saml = Some(Saml { provider: true, linked: Some(vec![]) });
        assert_eq!(sso_line(&snap), "needs GitHub Enterprise Cloud");
        snap.org["plan"] = serde_json::json!("enterprise");
        // Linked identities read, but not by a member: the member list is what is missing.
        snap.saml = Some(Saml { provider: true, linked: Some(vec!["ROBIN_fictional".into()]) });
        snap.viewer.role = None;
        assert!(sso_line(&snap).contains("full member list was not read"), "{}", sso_line(&snap));
        snap.viewer.role = Some("admin".into());
        assert!(sso_line(&snap).starts_with("organization identity provider; 1 of 5 members linked"), "{}", sso_line(&snap));
        snap.api_url = "https://ghe.example.com/api/v3".into();
        assert!(sso_line(&snap).starts_with("not applicable"));
        snap.api_url = "https://api.octocorp.ghe.com".into();
        assert!(sso_line(&snap).contains("GHE.com"));

        // The rows are in the report, and the enterprise row only with a positive sign.
        let mut snap = crate::demo::snapshot();
        let html = render(&snap, &crate::checks::run(&snap), &Meta::default());
        assert!(html.contains("<dt>Single sign-on</dt><dd>needs GitHub Enterprise Cloud</dd>"));
        assert!(html.contains("<dt>IP allow list</dt><dd>GitHub Enterprise Cloud only</dd>"));
        assert!(!html.contains("<dt>Enterprise</dt>"));
        snap.enterprise_owners = Some(1);
        let html = render(&snap, &crate::checks::run(&snap), &Meta::default());
        assert!(html.contains("<dt>Enterprise</dt><dd>part of an enterprise account"));
        // What is not read says why, in the card and the README alike.
        // (The README and the card say the same: not_covered_says_what_the_readme_says.)
        for said in [
            "OAuth app access restrictions. GitHub's API does not show this setting.",
            "Whether SAML single sign-on is required.",
            "Enterprise policies. GitHub shows enterprise settings only to enterprise owners.",
        ] {
            assert!(html.contains(&esc(said)), "{said}");
        }
        assert!(!html.contains("Shipshape does not read them"));
    }

    #[test]
    fn unlinked_members_with_hostile_logins_stay_escaped() {
        use crate::model::Saml;
        let mut snap = crate::demo::snapshot();
        snap.org["plan"] = serde_json::json!("enterprise");
        snap.members.as_mut().unwrap()[4].login = "<img src=x onerror=alert(1)>".into();
        snap.saml = Some(Saml { provider: true, linked: Some(vec!["robin_fictional".into()]) });
        let audit = crate::checks::run(&snap);
        let f = audit.findings.iter().find(|f| f.id == "IAM-011").unwrap();
        assert_eq!(f.status, Status::Fail);
        let html = render(&snap, &audit, &Meta::default());
        assert!(!html.contains("<img src=x"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
    }

    #[test]
    fn scope_advice_fits_the_token() {
        let gap = |scopes: &str| Gap { status: 403, needed_scopes: scopes.into(), ..Default::default() };
        let with = |scopes: Option<&str>| Snapshot {
            viewer: crate::model::Viewer { scopes: scopes.map(str::to_string), ..Default::default() },
            ..Default::default()
        };
        // The narrowest scope that also reads private repositories, not the first one listed.
        assert!(gap_hint(&gap("public_repo, repo, security_events"), &with(Some("read:org"))).contains("-s security_events"));
        // `repo` already covers it: no scope to add.
        assert!(!gap_hint(&gap("public_repo, repo, security_events"), &with(Some("read:org, repo"))).contains("gh auth refresh"));
        // No scopes reported, or an empty list: never classic-token advice.
        for scopes in [None, Some("")] {
            assert!(!gap_hint(&gap("admin:org"), &with(scopes)).contains("gh auth refresh"));
        }
        // A ruleset bypass list read without its ruleset ids has no files to review.
        let bypass = Gap { status: 200, area: "Ruleset bypass lists".into(), ..Default::default() };
        assert!(gap_hint(&bypass, &with(Some("repo"))).contains("bypass lists"));
        for status in [200, 422] {
            let force = Gap { status, area: crate::checks::AREA_FORCE_PUSH_EXEMPT.into(), ..Default::default() };
            assert!(gap_hint(&force, &with(Some("repo"))).contains("Allow force pushes"), "{status}");
        }
        // Organization roles GitHub says are not enabled: no scope would help.
        let roles = |status: u16| Gap {
            status,
            area: "Organization role assignments".into(),
            needed_scopes: "admin:org".into(),
            ..Default::default()
        };
        assert!(gap_hint(&roles(422), &with(Some("read:org, repo"))).contains("Role assignments by hand"));
        assert!(gap_hint(&roles(403), &with(Some("read:org, repo"))).contains("-s admin:org"));
        // Actions past the tag lookup limit: the same ones would be skipped again.
        let capped = Gap {
            area: crate::checks::AREA_ACTION_TAGS.into(),
            message: "3 actions with an advisory that a workflow pins to a commit or uses by a short tag were not looked up".into(),
            ..Default::default()
        };
        let hint = gap_hint(&capped, &with(Some("repo")));
        assert!(hint.contains("<code>--repo</code>") && !hint.contains("run the scan again"), "{hint}");
        // Hidden repository and organization bypass lists stay separate rows with their own advice.
        let hidden = |message: &str, scopes: &str| Gap {
            status: 403,
            area: "Ruleset bypass lists".into(),
            repo: "web-app".into(),
            message: message.into(),
            needed_scopes: scopes.into(),
            ..Default::default()
        };
        let gaps = [hidden(crate::checks::BYPASS_HIDDEN_REPOSITORY, ""), hidden(crate::checks::BYPASS_HIDDEN_ORGANIZATION, "admin:org")];
        let groups = gap_groups(&gaps);
        assert_eq!(groups.len(), 2);
        assert!(gap_hint(groups[1].gap, &with(Some("repo"))).contains("-s admin:org"));
        assert!(!gap_hint(groups[0].gap, &with(Some("repo"))).contains("gh auth refresh"));
    }

    /// `[text](url)` as `text`, the way the report shows a README link.
    fn link_text(s: &str) -> String {
        let mut out = String::new();
        let mut rest = s;
        while let Some(open) = rest.find('[') {
            let tail = &rest[open + 1..];
            let Some(close) = tail.find("](") else { break };
            let Some(end) = tail[close + 2..].find(')') else { break };
            out.push_str(&rest[..open]);
            out.push_str(&tail[..close]);
            rest = &tail[close + 2 + end + 1..];
        }
        out.push_str(rest);
        out
    }

    #[test]
    fn not_covered_says_what_the_readme_says() {
        let readme = include_str!("../README.md");
        let start = readme.find("## What it does not do\n\n").expect("the README section") + "## What it does not do\n\n".len();
        let section = &readme[start..];
        let section = &section[..section.find("\n## ").expect("a next section")];
        let mut items: Vec<String> = Vec::new();
        for line in section.trim_end().lines() {
            match (line.strip_prefix("- "), items.last_mut()) {
                (Some(first), _) => items.push(first.to_string()),
                (None, Some(item)) => {
                    item.push(' ');
                    item.push_str(line.trim());
                }
                (None, None) => panic!("text before the first item: {line}"),
            }
        }
        let items: Vec<String> = items.iter().map(|i| link_text(i)).collect();
        assert_eq!(items, NOT_COVERED, "README \"What it does not do\" and report::NOT_COVERED differ");
        // Every entry is in the card, in order.
        let snap = crate::demo::snapshot();
        let html = render(&snap, &checks::run(&snap), &Meta::default());
        let card = &html[html.find("<h3>Not covered by Shipshape</h3>").expect("the card")..];
        let mut at = 0;
        for item in NOT_COVERED {
            let li = format!("<li>{}</li>", rich(item));
            at += card[at..].find(&li).unwrap_or_else(|| panic!("not in the card, or out of order: {item}"));
        }
        assert_eq!(link_text("a [zizmor](https://example.invalid/z) b"), "a zizmor b");
    }

    #[test]
    fn a_hidden_organization_bypass_list_is_worded_for_an_owner_scan() {
        use crate::checks::{AREA_BYPASS, BYPASS_HIDDEN_ORGANIZATION};
        // The demo scans as an owner with a classic token without `admin:org`.
        let snap = crate::demo::snapshot();
        let html = render(&snap, &checks::run(&snap), &Meta::default());
        let row = &html[html.find("<td class=\"name\">Ruleset bypass lists</td>").expect("the row")..];
        let row = &row[..row.find("</tr>").unwrap()];
        assert!(row.contains("This scan ran as an organization owner, who can see that list, so the token is what hid it: a classic or OAuth token is shown it only with the admin:org scope."), "{row}");
        assert!(!row.contains("only to organization owners"), "{row}");
        // Wherever `admin:org` is suggested for it, so is the warning that it also writes.
        assert!(row.contains("Add the <code>admin:org</code> scope") && row.contains("make changes, which Shipshape never does"), "{row}");
        // An older snapshot's wording is replaced too; a fine-grained token is not told about scopes.
        let old = Gap {
            area: AREA_BYPASS.into(),
            repo: "billing".into(),
            status: 403,
            message: "GitHub returned an organization ruleset without its bypass list; it shows that list only to organization owners."
                .into(),
            needed_scopes: "admin:org".into(),
            ..Default::default()
        };
        let mut fine = snap.clone();
        fine.viewer.scopes = None;
        let said = gap_said(&old, &fine);
        assert!(said.contains("organization owner, who can see that list") && said.contains("does not document"), "{said}");
        // Not an owner: GitHub's reason stands, with the token's part in it.
        let mut member = snap.clone();
        member.viewer.role = Some("member".into());
        let new = Gap { message: BYPASS_HIDDEN_ORGANIZATION.into(), ..old.clone() };
        assert_eq!(gap_said(&new, &member), BYPASS_HIDDEN_ORGANIZATION);
        assert!(BYPASS_HIDDEN_ORGANIZATION
            .contains("only to organization owners, and to a classic or OAuth token only when it has the admin:org scope"));
        // Other rows are left as GitHub said them.
        let other = Gap { area: "Organization webhooks".into(), message: "Not Found".into(), needed_scopes: "admin:org".into(), ..old };
        assert_eq!(gap_said(&other, &snap), "Not Found");
    }

    #[test]
    fn an_unconfirmed_repository_list_is_explained_without_naming_a_permission() {
        let mut snap = crate::demo::snapshot();
        snap.gaps.clear();
        snap.viewer.scopes = None;
        snap.viewer.role = Some("member".into());
        snap.org["total_private_repos"] = serde_json::Value::Null;
        for kind in [None, Some("fine-grained"), Some("actions"), Some("installation")] {
            let mut s = snap.clone();
            s.viewer.token_kind = kind.map(str::to_string);
            checks::add_derived_gaps(&mut s);
            let html = render(&s, &checks::run(&s), &Meta::default());
            assert!(
                html.contains("<td class=\"detail\">GitHub did not give this token the organization&#39;s private repository count"),
                "{kind:?}"
            );
            let banner = &html[html.find("<p>1 area could not be read or confirmed").expect("the banner")..];
            let banner = &banner[..banner.find("</p>").unwrap()];
            assert!(!banner.contains(", so") && !banner.contains("missed"), "{banner}");
            let hint = gap_hint(&s.gaps[0], &s);
            assert!(hint.starts_with("Run the scan as an organization owner with a classic token"), "{hint}");
            assert!(!hint.contains(": read") && !hint.contains("permission") && !hint.contains("temporary"), "{hint}");
        }
        // An older snapshot: nothing about the token.
        snap.org.as_object_mut().unwrap().remove("total_private_repos");
        checks::add_derived_gaps(&mut snap);
        let hint = gap_hint(&snap.gaps[0], &snap);
        assert!(hint.starts_with("Scan again with this version") && !hint.contains("token"), "{hint}");
    }

    #[test]
    fn permission_advice_names_what_github_shows() {
        let token = |kind: &str| Snapshot {
            api_url: "https://api.github.com".into(),
            viewer: crate::model::Viewer { role: Some("admin".into()), token_kind: Some(kind.into()), ..Default::default() },
            ..Default::default()
        };
        let refused = |area: &str, status: u16, permissions: &str| Gap {
            area: area.into(),
            status,
            message: "Resource not accessible by personal access token".into(),
            needed_permissions: permissions.into(),
            ..Default::default()
        };
        // What GitHub said, named as its settings show it.
        let said = refused("Organization webhooks", 403, "organization_hooks=read");
        let hint = gap_hint(&said, &token("fine-grained"));
        assert!(hint.starts_with("The token needs Webhooks (organization): read. Add it to the token or its GitHub App"), "{hint}");
        // A 404 says nothing: the documented permission for the area.
        let hint = gap_hint(&refused("Deploy keys", 404, ""), &token("fine-grained"));
        assert!(hint.contains("The token needs Administration (repository): read."), "{hint}");
        // Neither: the generic advice, not a guess.
        let hint = gap_hint(&refused("Private repositories", 403, ""), &token("fine-grained"));
        assert!(hint.starts_with("The token is not allowed to read this. Give it the matching read permission"), "{hint}");
        // A name Shipshape does not know is shown as sent, as code.
        let hint = gap_hint(&refused("Organization webhooks", 403, "brand_new=read"), &token("app-user"));
        assert!(hint.contains("The token needs <code>brand_new</code>: read."), "{hint}");
        // A hostile value replayed from a snapshot is no answer, and never reaches the page.
        let hint = gap_hint(&refused("Private repositories", 403, "<img src=x onerror=alert(1)>=read"), &token("fine-grained"));
        assert!(!hint.contains("<img") && !hint.contains("onerror"), "{hint}");
        // Probably the workflow's GITHUB_TOKEN: a dedicated token, and the permission in case
        // it is a GitHub App's token instead.
        let hint = gap_hint(&said, &token("actions"));
        assert!(hint.starts_with("If this is the workflow&#39;s <code>GITHUB_TOKEN</code>") && hint.contains("dedicated token"), "{hint}");
        assert!(hint.ends_with("If it is a GitHub App&#39;s token, give the App Webhooks (organization): read."), "{hint}");
        // An App's installation token: only the permission.
        let hint = gap_hint(&said, &token("installation"));
        assert!(hint.starts_with("The token needs Webhooks (organization): read.") && !hint.contains("GITHUB_TOKEN"), "{hint}");
        // Classic scopes on GitHub Enterprise Server: the CLI is told the host.
        let mut ghes = token("oauth");
        ghes.api_url = "https://ghe.example.com/api/v3".into();
        ghes.viewer.scopes = Some("repo".into());
        let hint = gap_hint(&Gap { needed_scopes: "admin:org_hook".into(), ..said.clone() }, &ghes);
        assert!(hint.contains("with the GitHub CLI: <code>gh auth refresh --hostname ghe.example.com -s admin:org_hook</code>"), "{hint}");
        // A classic personal access token is edited on GitHub.
        ghes.viewer.token_kind = Some("classic".into());
        let hint = gap_hint(&Gap { needed_scopes: "admin:org_hook".into(), ..said }, &ghes);
        assert_eq!(
            hint,
            "Add the <code>admin:org_hook</code> scope to the token (it would also let the token make changes, which Shipshape never does)"
        );
    }

    #[test]
    fn escapes_and_formats() {
        assert_eq!(esc(r###"<img src=x onerror="a('b')">&"###), "&lt;img src=x onerror=&quot;a(&#39;b&#39;)&quot;&gt;&amp;");
        assert_eq!(rich("set `a<b` now"), "set <code>a&lt;b</code> now");
        assert_eq!(rich("no code"), "no code");
    }

    #[test]
    fn links_only_to_https() {
        assert!(link("https://github.com/a", "a").starts_with("<a href=\"https://github.com/a\""));
        assert_eq!(link("javascript:alert(1)", "x<y"), "x&lt;y");
        assert_eq!(link("http://insecure.example", "x"), "x");
        assert_eq!(link("", "x"), "x");
    }

    #[test]
    fn assets_cannot_break_out_of_their_tags() {
        assert!(!CSS.to_ascii_lowercase().contains("</style"));
        assert!(!JS.to_ascii_lowercase().contains("</script"));
    }

    fn failing(id: &'static str, severity: Severity, failed: usize, assessed: usize, all_or_nothing: bool) -> Finding {
        let item = |n: usize| crate::checks::Item { name: format!("r{n}"), repo: format!("r{n}"), ..Default::default() };
        Finding {
            id,
            title: "t",
            severity,
            category: Category::Access,
            category_label: "Access",
            why: "",
            fix: "",
            refs: &[],
            status: Status::Fail,
            items: (0..failed).map(item).collect(),
            assessed,
            unknown: 0,
            note: String::new(),
            upgrade: None,
            all_or_nothing,
            per_repo: failed > 0,
            unread: vec![],
        }
    }

    #[test]
    fn a_pass_on_part_of_a_check_is_never_shown_as_clear() {
        let demo = crate::demo::snapshot();
        let snap = crate::checks::failing_repo_unread_demo();
        let audit = crate::checks::run(&snap);
        let int003 = audit.findings.iter().find(|f| f.id == "INT-003").unwrap();
        assert_eq!(scope_text(int003), "Partly assessed · 1 not assessed");
        assert_eq!(status_key(int003), PARTLY);
        let prior = serde_json::to_string(&crate::findings_json(&demo, &crate::checks::run(&demo), None, None)).unwrap();
        let delta = crate::baseline::compare(&crate::baseline::parse(&prior, "f").unwrap(), &audit, &snap);
        let html = render(&snap, &audit, &Meta { delta: Some(&delta), ..Meta::default() });
        // Its own group, before "Checked and clear", and marked for filtering and printing.
        let partly = html.find("Partly assessed, nothing found <span").expect("a partly assessed group");
        let clear = html.find("Checked and clear <span").expect("a clear group");
        for id in ["INT-003", "INT-004", "IAM-007"] {
            let card = html.find(&format!(r#"id="f-{id}""#)).unwrap();
            assert!(partly < card && card < clear, "{id} is not in the partly assessed group");
            assert!(html[card..].starts_with(&format!(r#"id="f-{id}" data-text="#)), "{id}");
            let tag_end = card + html[card..].find('>').unwrap();
            assert!(html[card..tag_end].contains(r#"data-status="partly""#), "{id}: {}", &html[card..tag_end]);
        }
        assert!(html.contains("Not found in what could be read: </span>"));
        assert!(!html.contains("Clear · "), "a partial pass reads as clear");
        assert!(html.contains(" found nothing in what they read, but could not read all of it."));
        let integrations = html.find(r#"data-value="integrations""#).unwrap();
        assert!(html[integrations..].contains(" partly assessed</span>"), "the area tile counts partial passes apart");
        // Since the baseline: listed as not re-checked, not as fixed.
        assert!(html.contains(", 0 fixed, 3 not re-checked."), "banner");
        assert!(html.contains(r#"<h4>Not re-checked <span class="gcount num">3</span></h4>"#));
        assert!(!html.contains("<h4>Fixed "));
        // With everything read, nothing is partial.
        let full = render(&demo, &crate::checks::run(&demo), &Meta::default());
        assert!(!full.contains(r#"data-status="partly""#) && !full.contains("Partly assessed, nothing found"));
    }

    /// The attack paths section of a report.
    fn paths_section(snap: &Snapshot, meta: &Meta) -> String {
        let html = render(snap, &crate::checks::run(snap), meta);
        let start = html.find(r#"<section id="paths""#).expect("attack paths section");
        assert!(html.find(r#"<section id="overview""#).unwrap() < start && start < html.find(r#"<section id="findings""#).unwrap());
        assert!(html.contains(r##"<a href="#paths">Attack paths <span class="count">"##));
        html[start..start + html[start..].find("</section>").unwrap()].to_string()
    }

    #[test]
    fn attack_paths_are_rendered_for_screen_and_print() {
        let snap = crate::demo::snapshot();
        let screen = paths_section(&snap, &Meta::default());
        assert!(screen.contains("Fix first for paths") && screen.contains(r#"id="p-PATH-001"><summary>"#));
        assert!(screen.contains("2 of 4 known patterns were found. 1 could not be assessed in full."));
        assert!(screen.contains(r#"<span class="tag">not settled</span>"#) && screen.contains("Not fully assessed"));
        assert!(!screen.contains("style=") && !screen.contains("accepted"));
        let pdf = paths_section(&snap, &Meta { for_pdf: true, ..Default::default() });
        assert_eq!(pdf.matches(r#" open><summary>"#).count(), 2, "every path is expanded in the PDF");
        let none = paths_section(&Snapshot::default(), &Meta::default());
        assert!(none.contains("None of the 4 known patterns was found") && none.contains("does not mean there is none"));
        assert!(!none.contains("Fix first for paths"));
    }

    #[test]
    fn hostile_names_stay_escaped_in_attack_paths() {
        let mut snap = crate::demo::snapshot();
        let hostile = "x`\"><img src=x onerror=alert(1)>";
        for name in ["web-app", "infra"] {
            snap.repos.iter_mut().find(|r| r.name == name).unwrap().name = format!("{name}{hostile}");
        }
        snap.runner_groups.as_mut().unwrap()[1].name = hostile.into();
        snap.org_runners.as_mut().unwrap()[0].name = hostile.into();
        snap.two_factor_disabled = Some(vec![format!("sam_fictional{hostile}")]);
        snap.members.as_mut().unwrap()[1].login = format!("sam_fictional{hostile}");
        for r in &mut snap.repos {
            r.default_branch = hostile.into();
            for w in r.workflows.iter_mut().flatten() {
                w.path = format!(".github/workflows/{hostile}{}", w.path.rsplit('/').next().unwrap());
            }
        }
        let section = paths_section(&snap, &Meta::default());
        assert!(section.contains("&lt;img src=x") && !section.contains("<img"), "{section}");
        assert!(section.contains("PATH-001") && section.contains("PATH-003"));
    }

    #[test]
    fn an_accepted_risk_is_marked_in_its_path_and_stays() {
        let snap = crate::demo::snapshot();
        let audit = crate::checks::run(&snap);
        let file = crate::accept::parse(
            &serde_json::json!({"accepted": [{"check": "ACT-015", "repo": "web-app", "reason": "Reviewed."}]}).to_string(),
            "accept.json",
        )
        .unwrap();
        let a = crate::accept::apply(&audit, &file, 0);
        let section = paths_section(&snap, &Meta { acceptance: Some(&a), ..Default::default() });
        let start = section.find(r#"id="p-PATH-001""#).unwrap();
        let card = &section[start..start + section[start..].find("</details>").unwrap()];
        assert!(
            card.contains(r#"<span class="tag accepted">accepted</span>"#) && card.contains("Accepting a risk does not close the route"),
            "{card}"
        );
    }

    #[test]
    fn fix_first_priority_within_a_severity() {
        let alerts = failing("Z-1", Severity::High, 1, 5, true);
        let per_repo = failing("A-1", Severity::High, 4, 5, false);
        let org_wide = failing("Y-1", Severity::High, 0, 1, false);
        let one_of_five = failing("B-1", Severity::High, 1, 5, false);
        let one_of_five_later = failing("C-1", Severity::High, 1, 5, false);
        let critical = failing("Z-9", Severity::Critical, 1, 50, false);
        // Open alerts before a per-repository check of the same severity.
        assert!(priority(&alerts) < priority(&per_repo));
        // An organization-wide setting before 1 of 5 repositories.
        assert!(priority(&org_wide) < priority(&one_of_five));
        // Broader before narrower.
        assert!(priority(&per_repo) < priority(&one_of_five));
        // Equal otherwise: by id.
        assert!(priority(&one_of_five) < priority(&one_of_five_later));
        // Critical beats everything below it.
        for f in [&alerts, &per_repo, &org_wide, &one_of_five] {
            assert!(priority(&critical) < priority(f));
        }
    }

    #[test]
    fn a_failing_finding_links_to_its_check_documentation() {
        let snap = crate::demo::snapshot();
        let audit = crate::checks::run(&snap);
        let html = render(&snap, &audit, &Meta::default());
        assert!(audit.findings.iter().any(|f| f.id == "SEC-001" && f.status == Status::Fail));
        let docs = format!(
            r#"· <a href="{}/blob/main/docs/checks.md#sec-001" target="_blank" rel="noopener noreferrer">SEC-001</a></p>"#,
            "https://github.com/Magellan-Security/shipshape"
        );
        assert!(html.contains(&docs), "SEC-001 footer has no documentation link");
        let item = format!(
            r#"<li><a href="{}#sec-001" target="_blank" rel="noopener noreferrer">Shipshape documentation for SEC-001</a></li></ul>"#,
            crate::checks::CHECK_DOCS
        );
        assert!(html.contains(&item), "SEC-001 references have no documentation item");
    }

    fn fix_first_block(audit: &Audit) -> String {
        let snap = crate::demo::snapshot();
        let html = render(&snap, audit, &Meta::default());
        let start = html.find(r#"<ol class="first">"#).expect("Fix first list");
        let end = start + html[start..].find("</ol>").expect("end of list");
        html[start..end].to_string()
    }

    #[test]
    fn fix_first_ranks_the_demo_and_counts_the_rest() {
        let audit = crate::checks::run(&crate::demo::snapshot());
        let first = fix_first_block(&audit);
        let pos = |id: &str| first.find(&format!("#f-{id}\""));
        assert_eq!(first.find("#f-"), pos("SEC-001"), "SEC-001 comes first");
        let sec2 = pos("SEC-002").expect("SEC-002 shown");
        assert!(pos("ACT-001").is_none_or(|act| sec2 < act), "SEC-002 before ACT-001");
        assert!(first.contains(r#"class="more""#));
        assert!(first.contains(r#"data-filter="sev" data-value="high""#));
        assert!(first.contains("more critical or high"));
        // Six checks and the "more" line.
        assert_eq!(first.matches("<li").count(), 7);
    }

    #[test]
    fn fix_first_has_no_more_line_when_everything_fits() {
        let mut audit = crate::checks::run(&crate::demo::snapshot());
        let mut kept_high = false;
        for f in audit.findings.iter_mut().filter(|f| f.status == Status::Fail) {
            let keep = match f.severity {
                Severity::Critical => true,
                Severity::High if !kept_high => {
                    kept_high = true;
                    true
                }
                _ => false,
            };
            if !keep {
                f.status = Status::Pass;
            }
        }
        let first = fix_first_block(&audit);
        assert_eq!(first.matches("<li").count(), audit.failed().count());
        assert!(!first.contains(r#"class="more""#));
    }

    #[test]
    fn fix_first_more_line_does_not_filter_away_what_it_counts() {
        let mut audit = crate::checks::run(&crate::demo::snapshot());
        // Make seven of the failing highs critical: eight criticals, so the rest holds two
        // criticals and the remaining highs.
        for f in audit.findings.iter_mut().filter(|f| f.status == Status::Fail && f.severity == Severity::High).take(7) {
            f.severity = Severity::Critical;
        }
        let first = fix_first_block(&audit);
        let more = &first[first.find(r#"class="more""#).expect("more line")..];
        // Six are shown; the line counts the rest, whatever the demo's number of highs.
        let urgent = audit.findings.iter().filter(|f| f.status == Status::Fail && f.severity <= Severity::High).count();
        assert!(more.contains(&format!("+{} more critical or high", urgent - 6)), "{more}");
        assert!(!more.contains("data-filter"), "a critical filter would hide the highs it counts: {more}");
    }

    fn change(id: &str, repo: &str, name: &str, url: &str) -> baseline::Change {
        baseline::Change {
            id: id.into(),
            title: "`a` title".into(),
            severity: Severity::High,
            repo: repo.into(),
            name: name.into(),
            url: url.into(),
            detail: String::new(),
            reason: String::new(),
            hits: Vec::new(),
        }
    }

    #[test]
    fn secret_alert_triage_tags_only_what_github_reports() {
        let mut snap = crate::demo::snapshot();
        let html = render(&snap, &crate::checks::run(&snap), &Meta::default());
        for (class, label) in
            [("hot", "GitHub reports an active secret"), ("hot", "publicly leaked secret"), ("warn", "pushed past push protection")]
        {
            assert_eq!(html.matches(&format!(r#"<span class="tag triage {class}">{label}</span>"#)).count(), 1, "{label}");
        }
        assert!(!html.contains("found in several repositories</span>"));
        // The tags say it, so the detail beside them does not say it again.
        let sec001 = &html[html.find(r#"id="f-SEC-001""#).unwrap()..];
        let sec001 = &sec001[sec001.find("<h4>Affected</h4>").unwrap()..sec001.find("</table>").unwrap()];
        assert!(!sec001.contains("GitHub reports 1") && !sec001.contains(": 1 publicly leaked"), "{sec001}");
        assert!(sec001.contains("1 open alert; oldest open"), "{sec001}");
        // Unknown and inactive validity, or an older snapshot with none of the fields: no tags.
        for a in snap.secret_alerts.iter_mut().flatten() {
            a.validity = Some(if a.title.starts_with("Stripe") { "unknown" } else { "inactive" }.into());
            (a.publicly_leaked, a.bypassed) = (None, None);
        }
        let html = render(&snap, &crate::checks::run(&snap), &Meta::default());
        assert!(!html.contains("tag triage"));
    }

    #[test]
    fn since_the_baseline_is_shown_and_escaped() {
        let snap = crate::demo::snapshot();
        let audit = crate::checks::run(&snap);
        let hostile = "<img src=x onerror=alert(1)>";
        let delta = Delta {
            since: "2026-10-01T09:00:00Z".into(),
            new: vec![change("ACT-001", "web-app", "web-app", "https://github.example/acme_fictional/web-app")],
            fixed: vec![change("<b>OLD-1</b>", hostile, hostile, "javascript:alert(1)")],
            ..Default::default()
        };
        let html = render(&snap, &audit, &Meta { delta: Some(&delta), ..Default::default() });
        assert!(html.contains(r#"id="since""#));
        assert!(html.contains("Since the baseline of 2026-10-01: <strong>1 new</strong>, 1 fixed."));
        assert!(html.contains(r#"<span class="tag new">New</span>"#));
        assert!(html.contains(r#"<span class="tag new">new</span></td>"#));
        assert!(html.contains(r##"<a href="#f-ACT-001" data-open="f-ACT-001">ACT-001</a>"##));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("&lt;b&gt;OLD-1&lt;/b&gt;"));
        assert!(!html.contains("<img src=x"));
        assert!(!html.contains("href=\"javascript:"));
        assert!(!html.contains(r##"href="#f-<b>"##));
        // Only ACT-001 is tagged, and search finds it by "new".
        assert_eq!(html.matches(r#"<span class="tag new">New</span>"#).count(), 1);
        let start = html.find(r#"id="f-ACT-001""#).unwrap();
        let tag = &html[start..start + html[start..].find('>').unwrap()];
        assert!(tag.contains(" new "), "{tag}");

        let pdf = render(&snap, &audit, &Meta { delta: Some(&delta), for_pdf: true, ..Default::default() });
        assert!(pdf.contains(r#"id="since""#));

        let quiet = render(&snap, &audit, &Meta { delta: Some(&Delta::default()), ..Default::default() });
        assert!(quiet.contains("Nothing changed since the baseline."));
        assert!(quiet.contains("Since the baseline: <strong>0 new</strong>, 0 fixed."));
        let plain = render(&snap, &audit, &Meta::default());
        assert!(!plain.contains(r#"id="since""#) && !plain.contains("tag new"));
    }

    #[test]
    fn since_lists_are_capped() {
        let snap = crate::demo::snapshot();
        let audit = crate::checks::run(&snap);
        let many: Vec<_> = (0..SINCE_CAP + 3).map(|n| change("BP-001", &format!("r{n:03}"), &format!("r{n:03}"), "")).collect();
        let delta = Delta { fixed: many, ..Default::default() };
        let html = render(&snap, &audit, &Meta { delta: Some(&delta), ..Default::default() });
        assert!(html.contains(r#"<li class="muted">and 3 more (see findings.json)</li>"#));
        assert!(!html.contains("r050"));
    }

    #[test]
    fn accepted_items_are_marked_escaped_and_leave_fix_first() {
        let mut snap = crate::demo::snapshot();
        // Close the demo's open runner group (ACT-016) and leave the organization roles unread (IAM-010),
        // so BP-001 is within the six Fix first rows.
        snap.runner_groups.as_mut().unwrap().iter_mut().for_each(|g| g.allows_public_repositories = Some(false));
        snap.org_roles = None;
        let audit = crate::checks::run(&snap);
        let today = crate::dates::parse_days("2026-11-22").unwrap();
        let file = |entries: serde_json::Value| {
            crate::accept::parse(&serde_json::json!({ "accepted": entries }).to_string(), "accept.json").unwrap()
        };
        let hostile = "<img src=x onerror=alert(1)> `code`";
        let one = crate::accept::apply(
            &audit,
            &file(serde_json::json!([
                {"check": "BP-001", "repo": "api", "reason": hostile, "expires": "2099-12-31", "by": "<b>robin</b>"},
                {"check": "BP-002", "reason": "Old.", "expires": "2000-01-01"},
                {"check": "IAM-001", "reason": "Enforced at the <i>identity provider</i>.", "by": "robin_fictional"},
            ])),
            today,
        );
        let html = render(&snap, &audit, &Meta { acceptance: Some(&one), ..Default::default() });
        assert!(html.contains(r#"class="tag accepted""#));
        assert!(html.contains(r#"<span class="tag accepted">1 accepted</span>"#));
        assert!(html.contains(r#"<span class="tag accepted">accepted</span></td>"#));
        assert!(html.contains(
            r#"<span class="accepted-note">Accepted: &lt;img src=x onerror=alert(1)&gt; `code` · until 2099-12-31 · by &lt;b&gt;robin&lt;/b&gt;</span>"#
        ));
        assert!(!html.contains("<img src=x"));
        assert!(!html.contains("<b>robin"));
        // Expired: tagged, not accepted.
        assert!(html.contains(r#"<span class="tag expired">Acceptance expired</span>"#));
        assert!(html.contains(r#"<span class="tag expired">expired 2000-01-01</span>"#));
        // The organization setting gets a note.
        assert!(html.contains(
            "<strong>Accepted risk.</strong> Enforced at the &lt;i&gt;identity provider&lt;/i&gt;. Accepted by robin_fictional. It still counts toward the score."
        ));
        assert!(html.contains("2 accepted risks from the accept file are marked on their findings; 1 expired acceptance counts again."));
        // Search finds them.
        let start = html.find(r#"id="f-BP-001""#).unwrap();
        let tag = &html[start..start + html[start..].find('>').unwrap()];
        assert!(tag.contains(" accepted"), "{tag}");
        // BP-001 is still in Fix first: legacy-importer is not accepted. IAM-001 is not.
        let first = |html: &str| {
            let start = html.find(r#"<ol class="first">"#).unwrap();
            html[start..start + html[start..].find("</ol>").unwrap()].to_string()
        };
        assert!(first(&html).contains("#f-BP-001\""));
        assert!(!first(&html).contains("#f-IAM-001\""));

        let both = crate::accept::apply(
            &audit,
            &file(
                serde_json::json!([{"check": "BP-001", "repo": "api", "reason": "x"}, {"check": "BP-001", "repo": "legacy-importer", "reason": "y"}]),
            ),
            today,
        );
        let html = render(&snap, &audit, &Meta { acceptance: Some(&both), ..Default::default() });
        assert!(!first(&html).contains("#f-BP-001\""));
        assert!(html.contains(r#"<span class="tag accepted">Accepted</span>"#));
        // Without the accept file nothing is marked.
        assert_eq!(render(&snap, &audit, &Meta::default()).matches(r#"class="tag accepted""#).count(), 0);
    }

    /// The `<details>` of one finding.
    fn finding_html<'a>(html: &'a str, id: &str) -> &'a str {
        let start = html.find(&format!(r#"id="f-{id}""#)).unwrap();
        &html[start..start + html[start..].find("</details>").unwrap()]
    }

    /// The incident panel, up to the end of the Overview.
    fn incident_panel(html: &str) -> Option<&str> {
        let start = html.find(r#"<div class="card panel" id="incidents">"#)?;
        Some(&html[start..start + html[start..].find("</section>").unwrap()])
    }

    #[test]
    fn incidents_are_shown_for_failing_checks_only() {
        let snap = crate::demo::snapshot();
        let audit = crate::checks::run(&snap);
        let html = render(&snap, &audit, &Meta::default());
        let chip = r#"<span class="tag incident">Seen in the wild</span>"#;
        for f in &audit.findings {
            let mapped = crate::incidents::for_check(f.id).next().is_some();
            let shown = finding_html(&html, f.id).contains(chip);
            assert_eq!(shown, mapped && f.status == Status::Fail, "{} ({:?})", f.id, f.status);
        }
        for id in ["ACT-001", "ACT-002", "ACT-004", "ACT-005"] {
            assert!(finding_html(&html, id).contains(chip), "the demo shows {id} failing with its incident");
        }
        let panel = incident_panel(&html).expect("the demo has an incident panel");
        for i in crate::incidents::INCIDENTS {
            assert!(panel.contains(&format!(r#"id="i-{}""#, i.id)), "{}", i.id);
        }
        assert!(panel.contains(r##"<a href="#f-ACT-004" data-open="f-ACT-004">ACT-004</a>"##));
        // It prints: the PDF variant has it too, and no print rule hides it.
        // Collapsed on screen, open in the PDF.
        assert!(panel.contains("<details><summary>") && !panel.contains("<details open>"));
        let pdf = render(&snap, &audit, &Meta { for_pdf: true, ..Default::default() });
        assert!(incident_panel(&pdf).unwrap().contains("<details open><summary>"));
        // Each line on a finding links the source behind that line, not the incident's first one.
        let act001 = finding_html(&html, "ACT-001");
        assert!(act001.contains("unit42.paloaltonetworks.com") && !act001.contains("GHSA-mrrh-fwg8-r2c3"));
        assert!(finding_html(&html, "ACT-004").contains("GHSA-mrrh-fwg8-r2c3"));
        // Searching for the tag's own text finds the finding.
        assert!(act001.split("data-sev").next().unwrap().contains("seen in the wild"));
        let print = &CSS[CSS.find("@media print").unwrap()..];
        assert!(print.contains(".incidents > li { break-inside: avoid"));

        // Nothing mapped failing: no chip and no panel.
        let mut clear = audit.clone();
        for f in clear.findings.iter_mut().filter(|f| crate::incidents::for_check(f.id).next().is_some()) {
            f.status = Status::Pass;
            f.items.clear();
        }
        let html = render(&snap, &clear, &Meta::default());
        assert!(incident_panel(&html).is_none() && !html.contains(chip) && !html.contains(r#"id="incidents""#));
    }

    #[test]
    fn phone_and_print_layout_hooks_are_in_place() {
        let snap = crate::demo::snapshot();
        let audit = crate::checks::run(&snap);
        let html = render(&snap, &audit, &Meta::default());
        // A phone stacks each inventory row and labels every value but the name with its column.
        let start = html.find(r#"<section id="actions-inventory""#).unwrap();
        let inventory = &html[start..start + html[start..].find("</section>").unwrap()];
        let rows = inventory.matches("<tr><td class=\"name\">").count();
        assert!(rows > 0);
        for label in ["Used in", "Pinned to a commit", "Archived", "Advisories"] {
            assert_eq!(inventory.matches(&format!(r#"data-label="{label}""#)).count(), rows, "{label}");
        }
        let phone = &CSS[CSS.find("@media screen and (max-width: 860px)").unwrap()..];
        assert!(phone.contains("#actions-inventory td[data-label]::before {") && phone.contains("content: attr(data-label)"));
        // Above the breakpoint the name stays on one line; the two queries must meet.
        assert!(CSS.contains("@media (min-width: 861px) { #actions-inventory td.name > code"));
        // In print the incident panel may break between incidents, never inside one.
        let print = &CSS[CSS.find("@media print").unwrap()..];
        assert!(print.contains("#incidents { break-inside: auto;") && print.contains(".incidents > li { break-inside: avoid"));
    }

    #[test]
    fn accepted_findings_keep_the_chip_but_leave_the_panel() {
        let snap = crate::demo::snapshot();
        let audit = crate::checks::run(&snap);
        let act001 = audit.findings.iter().find(|f| f.id == "ACT-001").unwrap();
        let entries: Vec<_> = act001
            .items
            .iter()
            .map(|i| serde_json::json!({"check": "ACT-001", "repo": i.repo, "item": i.name, "reason": "Reviewed."}))
            .collect();
        let file = crate::accept::parse(&serde_json::json!({ "accepted": entries }).to_string(), "accept.json").unwrap();
        let today = crate::dates::parse_days("2026-11-22").unwrap();
        let acceptance = crate::accept::apply(&audit, &file, today);
        assert!(acceptance.fully_accepted(act001));
        let html = render(&snap, &audit, &Meta { acceptance: Some(&acceptance), ..Default::default() });
        assert!(finding_html(&html, "ACT-001").contains(r#"<span class="tag incident">Seen in the wild</span>"#));
        let panel = incident_panel(&html).unwrap();
        // PostHog maps to ACT-001 alone; tj-actions/changed-files is still there through ACT-004.
        assert!(!panel.contains(r#"id="i-posthog-shai-hulud""#));
        assert!(panel.contains(r#"id="i-tj-actions-changed-files""#));
        assert!(!panel.contains("f-ACT-001"));
    }

    #[test]
    fn csv_download_on_the_screen_report_only() {
        let snap = crate::demo::snapshot();
        let audit = crate::checks::run(&snap);
        let csv = || Some("findings.csv".to_string());
        let link = r#"<a class="btn" href="findings.csv" download="shipshape-acme_fictional-2026-11-01.csv">Download CSV</a>"#;
        let screen = render(&snap, &audit, &Meta { csv: csv(), ..Default::default() });
        assert!(screen.contains(link));
        // After the PDF button, whichever form it takes.
        assert!(screen.find(r#"id="print""#).unwrap() < screen.find(link).unwrap());
        let with_pdf = render(&snap, &audit, &Meta { csv: csv(), pdf: Some("report.pdf".into()), ..Default::default() });
        assert!(with_pdf.find("Save as PDF</a>").unwrap() < with_pdf.find(link).unwrap());
        let pdf = render(&snap, &audit, &Meta { csv: csv(), for_pdf: true, ..Default::default() });
        assert!(!pdf.contains("findings.csv") && !pdf.contains("Download CSV"));
        assert!(!render(&snap, &audit, &Meta::default()).contains("Download CSV"));
    }

    #[test]
    fn narrow_layout_rules_are_present() {
        assert!(CSS.contains(".first li.more"));
        let start = CSS.find("@media (max-width: 720px)").expect("720px block");
        let block = &CSS[start..start + CSS[start..].find("\n}").expect("end of block")];
        assert!(block.contains(".tag.plan"));
        assert!(block.contains(".first a"));
    }

    /// The text of the first CSS block that starts with `head`, up to its closing brace at column 0.
    fn css_block(head: &str) -> &'static str {
        let start = CSS.find(head).unwrap_or_else(|| panic!("no CSS block {head}"));
        &CSS[start..start + CSS[start..].find("\n}").expect("end of block")]
    }

    /// The value in px of `prop` in the first rule of `block` whose selector contains `selector`.
    fn css_px(block: &str, selector: &str, prop: &str) -> Option<u32> {
        let rule = &block[block.find(selector)?..];
        let rule = &rule[..rule.find('}')?];
        let value = &rule[rule.find(&format!("{prop}:"))? + prop.len() + 1..];
        value.trim_start().split("px").next()?.trim().parse().ok()
    }

    #[test]
    fn focus_is_not_hidden_under_the_sticky_toolbar() {
        // Q8. Wide screens: the top bar (60px) and the sticky findings toolbar (top 68px, two rows,
        // about 109px tall) cover the first 177px. A focused control in the findings list must
        // be scrolled below that, not to the 76px that clears the top bar only.
        let padding = css_px(css_block("html {"), "html", "scroll-padding-top").expect("scroll-padding-top");
        let wide = css_block("@media (min-width: 1081px)");
        // `.group`, not `.list`: the summary of the collapsible "Checked and clear" group is
        // inside the group but outside its list, and it was left under the toolbar.
        let head = "#findings .group :is(";
        let rule = &wide[wide.find(head).expect("rule scoped to the findings groups")..];
        let selectors = &rule[head.len()..rule.find(')').unwrap()];
        let selectors: Vec<&str> = selectors.split(',').map(str::trim).collect();
        for sel in ["summary", "a", "button", "input", "select", "[tabindex]"] {
            assert!(selectors.contains(&sel), "focusable {sel} is not covered");
        }
        let margin = css_px(wide, head, "scroll-margin-top").expect("scroll-margin-top in the wide block");
        assert!(padding + margin >= 190, "focus lands at {}px, under the toolbar", padding + margin);
        // Every findings list and the collapsible group's summary sit inside a `.group` in #findings.
        let snap = crate::demo::snapshot();
        let audit = crate::checks::run(&snap);
        let html = render(&snap, &audit, &Meta::default());
        let findings = &html[html.find(r#"<section id="findings""#).expect("findings section")..];
        let findings = &findings[..findings.find("</section>").unwrap()];
        assert!(findings.contains(r#"<details class="group"><summary>"#), "demo has no collapsible group");
        for (i, _) in findings.match_indices(r#"<div class="list">"#) {
            let before = &findings[..i];
            assert!(before.ends_with("</h3></summary>") || before.ends_with("</h3>"), "a list outside a group heading");
            assert!(before.rfind(r#"class="group""#).is_some(), "a list outside a .group");
        }
        // A long repository name must not widen the select and push the toolbar to a third row.
        assert!(css_px(CSS, ".toolbar select { max-width", "max-width").is_some());
    }

    #[test]
    fn severity_counts_do_not_rely_on_colour() {
        // Q10. Repositories > Findings: each count carries a visible letter, and a legend says what the letters mean.
        let snap = crate::demo::snapshot();
        let audit = crate::checks::run(&snap);
        let html = render(&snap, &audit, &Meta::default());
        let repos = &html[html.find(r#"<section id="repositories""#).unwrap()..];
        let repos = &repos[..repos.find("</section>").unwrap()];
        assert!(repos.contains(r#"<span class="dot critical"></span><b class="sl" aria-hidden="true">C</b>"#));
        assert!(repos.contains(r#"<b class="sl" aria-hidden="true">H</b>"#));
        assert!(repos.contains("C Critical, H High, M Medium, L Low, I Info"));
        // By area: the worst severity is in the link's text for screen readers, not only in a tooltip.
        assert!(html.contains(r#"<span class="sr"> (most severe failing: Critical)</span></span>"#));
        // Forced colours drop the dot backgrounds; a border keeps the dots visible.
        let forced = css_block("@media (forced-colors: active)");
        assert!(forced.contains(".dot") && forced.contains("CanvasText"));
    }

    #[test]
    fn top_bar_wraps_on_a_phone() {
        // Q11. At 390px the organization name (the h1) was cut to one letter and at 320px the buttons
        // ran off-screen. With the CSV button the name is still cut off up to about 920px.
        let narrow = css_block("@media screen and (max-width: 960px)");
        let top = &narrow[narrow.find(".top {").expect(".top rule")..];
        let top = &top[..top.find('}').unwrap()];
        assert!(top.contains("flex-wrap: wrap") && top.contains("height: auto"));
        let org = &narrow[narrow.find(".top .org").expect(".top .org rule")..];
        let org = &org[..org.find('}').unwrap()];
        assert!(org.contains("flex: 1 0 100%") && org.contains("white-space: normal"));
        // Not inside the plain 720px block: that one also applies to the A4 print layout.
        assert!(!css_block("@media (max-width: 720px)").contains(".top .org"));
        // Screen-reader text in a wide table is absolutely positioned; the scrolling wrapper must
        // contain it, or it widens the page past 320px.
        let wrap = &CSS[CSS.find(".tablewrap {").unwrap()..];
        assert!(wrap[..wrap.find('}').unwrap()].contains("position: relative"));
    }

    #[test]
    fn pressed_chip_is_visible_in_forced_colours() {
        // Q14. Forced colours replace background and border colours, so the pressed chip needs system colours.
        let forced = css_block("@media (forced-colors: active)");
        let rule = &forced[forced.find(r#".chip[aria-pressed="true"]"#).expect("pressed chip rule")..];
        let rule = &rule[..rule.find('}').unwrap()];
        assert!(rule.contains("background: Highlight") && rule.contains("color: HighlightText"));
        assert!(rule.contains("forced-color-adjust: none"));
    }

    #[test]
    fn toggle_buttons_announce_a_consistent_state() {
        // Q15. Expand all changes its label, so it must not also be a pressed toggle.
        let snap = crate::demo::snapshot();
        let audit = crate::checks::run(&snap);
        let html = render(&snap, &audit, &Meta::default());
        let expand = &html[html.find(r#"id="expand""#).unwrap()..];
        assert!(!expand[..expand.find('>').unwrap()].contains("aria-pressed"));
        assert!(!JS.contains(r#"toggle.setAttribute("aria-pressed""#) && !JS.contains(r#"expand.setAttribute("aria-pressed""#));
        // Theme says what it will do, and keeps its visible word at the start of its name.
        assert!(JS.contains(r#"themeBtn.setAttribute("aria-label", "Theme: switch to " + "#));
    }

    #[test]
    fn clearing_filters_keeps_keyboard_focus() {
        // Q16. Clear filters hides itself; focus must move to the search box, not drop to the page.
        let handler = &JS[JS.find(r#"clearBtn.addEventListener("click""#).expect("clear handler")..];
        let handler = &handler[..handler.find("});").unwrap()];
        assert!(handler.contains(r#"setFilter("", "");"#) && handler.contains("search.focus()"));
    }

    #[test]
    fn coverage_links_to_a_read_only_token_for_the_demo_gaps() {
        let snap = crate::demo::snapshot();
        let audit = crate::checks::run(&snap);
        let html = render(&snap, &audit, &Meta::default());
        assert!(snap.gaps.iter().any(|g| g.area == "Organization Actions secrets"), "the demo has a mappable gap");
        let card = &html[html.find("A read-only token for the next scan").expect("token card")..];
        let card = &card[..card.find("</div>").unwrap()];
        let href = format!(r#"<a href="{}?name=shipshape-read-only&amp;"#, advice::TOKEN_TEMPLATE_BASE);
        assert!(card.contains(&href), "{card}");
        // The demo organization's login is one GitHub cannot issue, so it is left out of the URL
        // (`advice` tests target_name with a valid login) and the card names no resource owner.
        assert!(
            !card.contains("target_name") && card.contains("&amp;expires_in=7&amp;") && card.contains("organization_secrets=read"),
            "{card}"
        );
        assert!(card.contains("check that the resource owner is the organization,"), "{card}");
        assert!(!card.contains("=write") && !card.contains("=admin"), "{card}");
        // The demo's token is classic: the card offers a token that cannot change anything.
        assert!(card.contains("this token cannot make any") && card.contains("All repositories"), "{card}");
        assert!(card.contains("<code>Secrets (organization): read</code>"), "{card}");
        // The demo scanned as an owner, so the token would fill the gaps.
        assert!(card.contains("Created by an organization owner, it can read") && !card.contains("account that creates it"), "{card}");
        // The row above names a classic scope and points to the card, so the two do not compete.
        let row = &html[html.find("<td class=\"name\">Organization Actions secrets</td>").expect("the row")..];
        let row = &row[..row.find("</tr>").unwrap()];
        assert!(row.contains("admin:org") && row.ends_with("Shipshape never does). Or create the read-only token below.</td>"), "{row}");
        // The Action versions row needs nothing on the token, so it does not point to the card,
        // and the Overview does not blame the token for it.
        let versions = &html[html.find("<td class=\"name\">Action versions</td>").expect("the row")..];
        assert!(!versions[..versions.find("</tr>").unwrap()].contains("token below"));
        assert!(html.contains("3 areas could not be read or matched") && !html.contains("could not be read with this token"));
        assert!(!card.contains("style="));
        // It follows the table of what was refused.
        assert!(html.find("<h3>Could not be read</h3>").unwrap() < html.find("A read-only token for the next scan").unwrap());
        // A member's token reads no more than the member can, so the card promises nothing.
        for role in [Some("member"), None] {
            let mut member = snap.clone();
            member.viewer.role = role.map(str::to_string);
            member.viewer.scopes = None;
            member.viewer.token_kind = Some("fine-grained".into());
            let html = render(&member, &crate::checks::run(&member), &Meta::default());
            let card = &html[html.find("A read-only token for the next scan").expect("token card")..];
            let card = &card[..card.find("</div>").unwrap()];
            assert!(
                !card.contains("Created by an organization owner") && card.contains(">Create a read-only token</a>"),
                "{role:?}: {card}"
            );
            assert!(card.contains("need an organization owner to create the token (or to run the scan)"), "{card}");
            assert!(!card.contains("this token cannot"), "{card}");
            // Every area that remains is one a token permission covers: the banner blames the token.
            let mut only_token = member.clone();
            only_token.gaps.retain(|g| g.area == "Organization Actions secrets");
            let html = render(&only_token, &crate::checks::run(&only_token), &Meta::default());
            assert!(html.contains("1 area could not be read with this token"), "{role:?}");
        }
        // A GitHub App's token gets no card.
        let mut app = snap.clone();
        app.viewer.token_kind = Some("installation".into());
        assert!(!render(&app, &crate::checks::run(&app), &Meta::default()).contains("A read-only token for the next scan"));
        // Nothing refused: no card.
        let mut clean = snap.clone();
        clean.gaps.clear();
        let html = render(&clean, &crate::checks::run(&clean), &Meta::default());
        assert!(!html.contains("A read-only token for the next scan"));
    }

    #[test]
    fn every_column_header_has_a_name() {
        // Q17. The demo has a check that could not be assessed, so Coverage shows that table.
        let snap = crate::demo::snapshot();
        let audit = crate::checks::run(&snap);
        let html = render(&snap, &audit, &Meta::default());
        assert!(html.contains("Checks that could not be assessed"));
        assert!(!html.contains(r#"<th scope="col"></th>"#));
    }

    /// The body of the first `window.addEventListener("<event>", ...)` handler in report.js.
    fn js_handler(event: &str) -> &'static str {
        let head = format!(r#"window.addEventListener("{event}", function () {{"#);
        let start = JS.find(&head).unwrap_or_else(|| panic!("no {event} handler")) + head.len();
        &JS[start..start + JS[start..].find("\n  });").expect("end of handler")]
    }

    #[test]
    fn printing_with_a_filter_is_never_silently_partial() {
        // Q9. Print hides the toolbar, so a filter left on printed 1 of 56 checks with nothing saying so.
        // Printing clears the filters and puts them back afterwards.
        let before = js_handler("beforeprint");
        assert!(before.contains(r#"setFilter("", "");"#), "beforeprint does not clear the filters");
        for state in ["search.value", "aria-pressed", "catSel.value", "repoSel.value"] {
            assert!(before.contains(state), "beforeprint does not save {state}");
        }
        let after = js_handler("afterprint");
        for state in ["search.value", "aria-pressed", "catSel.value", "repoSel.value", "apply()"] {
            assert!(after.contains(state), "afterprint does not restore {state}");
        }
    }

    #[test]
    fn printing_from_the_browser_expands_like_report_pdf() {
        // Q12. report.pdf opens Unknown findings and the collapsed groups; browser print opened
        // failing findings only, so "Checked and clear" printed as a heading with nothing under it.
        let before = js_handler("beforeprint");
        for sel in ["details.group", r#".finding[data-status="fail"]"#, r#".finding[data-status="unknown"]"#] {
            assert!(before.contains(sel), "beforeprint does not open {sel}");
        }
        // The status keys the selectors rely on.
        let snap = crate::demo::snapshot();
        let audit = crate::checks::run(&snap);
        let html = render(&snap, &audit, &Meta::default());
        assert!(html.contains(r#"data-status="unknown""#) && html.contains(r#"data-status="fail""#));
        // What was opened only for the printout is closed again afterwards.
        assert!(js_handler("afterprint").contains(".open = false"));
    }

    #[test]
    fn print_keeps_group_headings_with_their_first_finding() {
        // Q13. The rule named `.secthead`, which nothing renders; "Needs attention" and "Could not
        // be assessed" are `<div class="group"><h3>` and were left alone at a page bottom.
        let print = css_block("@media print");
        let rule = &print[print.find(".group > summary,").expect("group heading rule")..];
        let rule = &rule[..rule.find('}').unwrap()];
        assert!(rule.contains(".group > h3") && rule.contains("break-after: avoid"));
        assert!(!CSS.contains("secthead"));
        // With the heading rule alone Chrome still broke inside the first card, above its summary.
        let summary = &print[print.find(".finding > summary { break-").expect("finding summary break rule")..];
        assert!(summary[..summary.find('}').unwrap()].contains("break-inside: avoid"));
        // Section heads too: report.pdf ended a page on "Repositories" with its line of text on the next.
        let head = &print[print.find("section > .head {").expect("section head break rule")..];
        let head = &head[..head.find('}').unwrap()];
        assert!(head.contains("break-inside: avoid") && head.contains("break-after: avoid"));
        let snap = crate::demo::snapshot();
        let audit = crate::checks::run(&snap);
        let html = render(&snap, &audit, &Meta { for_pdf: true, ..Default::default() });
        assert!(html.contains(r#"<div class="group"><h3>Could not be assessed "#));
    }

    #[test]
    fn bidi_and_control_characters_cannot_reorder_the_report() {
        // A right-to-left override in a branch name would make the sentence after it read backwards.
        assert_eq!(esc("main\u{202e}txt.exe"), "main\u{FFFD}txt.exe");
        for c in
            ['\u{202a}', '\u{2066}', '\u{2069}', '\u{200e}', '\u{200f}', '\u{061c}', '\u{1b}', '\u{85}', '\u{200b}', '\u{feff}', '\u{2028}']
        {
            assert_eq!(esc(&format!("a{c}b")), "a\u{FFFD}b", "{c:?}");
        }
        assert_eq!(esc("a\nb\tc é 東京"), "a\nb\tc é 東京");
        let mut snap = crate::demo::snapshot();
        for r in &mut snap.repos {
            r.default_branch = "main\u{202e}evitcetorp".into();
        }
        let audit = crate::checks::run(&snap);
        let html = render(&snap, &audit, &Meta::default());
        assert!(!html.contains('\u{202e}'), "no override reaches the page");
        // The checks already turn it into a space in a finding's code span (`plain_name`); the
        // repositories inventory shows the raw name, where `esc` replaces it.
        assert!(finding_html(&html, "BP-001").contains("<code>main evitcetorp</code>"), "{}", finding_html(&html, "BP-001"));
        assert!(html.contains("<code>main\u{FFFD}evitcetorp</code>"), "the inventory escapes the raw branch name");
    }

    #[test]
    fn the_pdf_caps_the_affected_rows_of_a_finding() {
        let mut snap = crate::demo::snapshot();
        let first = crate::checks::run(&snap).findings.iter().find(|f| f.id == "BP-001").unwrap().items[0].repo.clone();
        let template = snap.repos.iter().find(|r| r.name == first).unwrap().clone();
        for n in 0..PDF_ITEM_ROWS + 7 {
            snap.repos.push(Repo { name: format!("unprotected-{n}"), ..template.clone() });
        }
        let audit = crate::checks::run(&snap);
        let failing = audit.findings.iter().find(|f| f.id == "BP-001").unwrap();
        let total = failing.items.len();
        assert!(total > PDF_ITEM_ROWS, "{total}");
        let rows = |html: &str| finding_html(html, "BP-001").matches("<tr data-repo=").count();
        let screen = render(&snap, &audit, &Meta::default());
        assert_eq!(rows(&screen), total);
        assert!(!finding_html(&screen, "BP-001").contains("see findings.csv"));
        let pdf = render(&snap, &audit, &Meta { for_pdf: true, ..Default::default() });
        assert_eq!(rows(&pdf), PDF_ITEM_ROWS);
        let more = format!("And {} more: see findings.csv.", total - PDF_ITEM_ROWS);
        assert!(finding_html(&pdf, "BP-001").contains(&more), "{}", finding_html(&pdf, "BP-001"));
        // The PDF has no search box, so it carries no search text either.
        assert!(!pdf.contains("data-text=") && screen.contains("data-text="));
        assert!(!pdf.contains("style=") && !screen.contains("style="));
    }

    #[test]
    fn the_demo_report_does_not_tell_anyone_to_change_a_real_token() {
        let snap = crate::demo::snapshot();
        let audit = crate::checks::run(&snap);
        let coverage = |html: &str| html[html.find(r#"<section id="coverage""#).unwrap()..].to_string();
        let scan = coverage(&render(&snap, &audit, &Meta::default()));
        assert!(scan.contains("gh auth refresh"), "a real scan names the change");
        for for_pdf in [false, true] {
            let demo = coverage(&render(&snap, &audit, &Meta { demo: true, for_pdf, ..Default::default() }));
            assert!(!demo.contains("gh auth refresh") && !demo.contains("Add the <code>"), "{demo}");
            assert!(demo.contains("this is the fictional demo organization"), "{demo}");
        }
    }

    #[test]
    fn paths_worked_out_once_are_the_ones_shown() {
        let snap = crate::demo::snapshot();
        let audit = crate::checks::run(&snap);
        let mut paths = paths::find(&snap, &audit);
        paths.found.retain(|p| p.id == "PATH-003");
        let html = render(&snap, &audit, &Meta { paths: Some(&paths), ..Default::default() });
        assert!(html.contains(r#"id="p-PATH-003""#) && !html.contains(r#"id="p-PATH-001""#));
    }
}
