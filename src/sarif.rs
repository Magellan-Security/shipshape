//! `--sarif`: the findings as SARIF 2.1.0, for GitHub code scanning and other SARIF readers.
//!
//! One upload goes to one repository, and GitHub resolves every location against it, so the
//! first location of every result is the same anchor file in the repository that uploads
//! (by default the workflow that runs Shipshape). Where a finding really is, such as
//! `web-app/.github/workflows/ci.yml:12`, goes in the message and the result's properties.
//!
//! Text from GitHub is hostile input here too. GitHub turns `[text](n)` in `message.text`
//! into a link and shows the first sentence as the alert's title, so every message starts
//! with the check's own title, GitHub-sourced text has its control characters dropped and its
//! square brackets turned into parentheses, and `message.markdown` is never written.
//!
//! A workflow check's item gives one result per place it was found: repeats on one line are
//! one result with a count, an item lists at most [`PER_ITEM`] places and counts the rest in
//! one more result, and a run stops at GitHub's limit of 25,000 results, keeping the most
//! severe. What is left out is counted in the run's properties; findings.json has it all.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::accept::Acceptance;
use crate::baseline::Delta;
use crate::checks::{self, Audit, Check, Finding, Hit, Severity, Status};
use crate::model::Snapshot;

/// The rule for checks that could not read all of their data.
pub const COVERAGE_RULE: &str = "SHIP-COVERAGE";

/// The anchor file when neither `--sarif-anchor` nor `$GITHUB_WORKFLOW_REF` gives one.
pub const DEFAULT_ANCHOR: &str = ".github/workflows/shipshape.yml";

/// Whether anchor locations carry `region.startLine: 1`. Off: without a region,
/// github/codeql-action/upload-sarif leaves the fingerprints set here alone instead of
/// hashing line 1 of the anchor and warning about every result. GitHub's documentation
/// lists the region as required; turn this on if results without one are not displayed.
const ANCHOR_REGION: bool = false;

/// GitHub shows the 5,000 most severe results of a run (and takes up to 25,000).
const GITHUB_SHOWN: usize = 5_000;
const GITHUB_LIMIT: usize = 25_000;

/// The places of one item listed as their own results; the rest are counted in one more.
const PER_ITEM: usize = 50;

/// The run property that counts results left out to stay within [`GITHUB_LIMIT`].
const OMITTED: &str = "shipshape/omitted-results";

/// GitHub rejects uploads over 10 MB gzip-compressed. SARIF compresses well, so only a
/// file far above that is likely to be refused.
const LARGE_BYTES: usize = 40 * 1024 * 1024;

/// What `--sarif` needs from the run besides the audit.
pub struct Input<'a> {
    pub snap: &'a Snapshot,
    pub audit: &'a Audit,
    /// The anchor path, already checked and encoded by [`parse_anchor`].
    pub anchor: &'a str,
    pub delta: Option<&'a Delta>,
    pub acceptance: Option<&'a Acceptance>,
}

/// Check an anchor path and encode it as a relative URI: no scheme, not absolute, no `..`.
pub fn parse_anchor(path: &str) -> Result<String, String> {
    let bad = |why: &str| Err(format!("{why}; expected a relative path in the uploading repository, such as {DEFAULT_ANCHOR}"));
    if path.trim().is_empty() {
        return bad("the anchor path is empty");
    }
    let scheme = path.split_once(':').is_some_and(|(s, _)| !s.contains('/'));
    if scheme {
        return bad("the anchor path must not have a URI scheme or drive letter");
    }
    if path.starts_with('/') || path.contains('\\') {
        return bad("the anchor path must be relative and use `/`");
    }
    if path.split('/').any(|seg| seg == ".." || seg == ".") || path.split('/').any(str::is_empty) {
        return bad("the anchor path must not contain `.`, `..` or empty segments");
    }
    if path.chars().any(|c| c.is_control() || matches!(c, '?' | '#' | '%')) {
        return bad("the anchor path must not contain control characters, `?`, `#` or `%`");
    }
    Ok(encode_path(path))
}

/// Percent-encodes everything but unreserved characters, sub-delimiters, `:`, `@` and `/`.
fn encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The anchor when `--sarif-anchor` is not given: the running workflow's file from
/// `$GITHUB_WORKFLOW_REF` (`owner/repo/.github/workflows/file.yml@ref`), else the default.
pub fn default_anchor(workflow_ref: Option<&str>) -> String {
    workflow_ref
        .and_then(|r| r.splitn(3, '/').nth(2))
        .map(|rest| rest.split_once('@').map_or(rest, |(path, _)| path))
        .and_then(|path| parse_anchor(path).ok())
        .unwrap_or_else(|| DEFAULT_ANCHOR.to_string())
}

/// GitHub-sourced text for a message or property: no control or bidirectional characters,
/// and no square brackets that GitHub would read as a link placeholder.
fn clean(s: &str) -> String {
    crate::terminal_line(s).replace('[', "(").replace(']', ")")
}

/// Static check text for plain-text fields: the backticks are Markdown.
fn plain(s: &str) -> String {
    s.replace('`', "")
}

/// At most `n` characters (GitHub's limit on rule descriptions and names).
fn cap(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        return s.to_string();
    }
    let mut out: String = s.chars().take(n - 1).collect();
    out.push('…');
    out
}

fn level(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

/// GitHub reads over 9.0 as critical, 7.0-8.9 high, 4.0-6.9 medium and 0.1-3.9 low.
fn security_severity(sev: Severity) -> Option<&'static str> {
    match sev {
        Severity::Critical => Some("9.5"),
        Severity::High => Some("8.0"),
        Severity::Medium => Some("5.5"),
        Severity::Low => Some("2.0"),
        Severity::Info => None,
    }
}

fn problem_severity(level: &str) -> &'static str {
    match level {
        "error" => "error",
        "warning" => "warning",
        _ => "recommendation",
    }
}

fn rule(c: &Check) -> Value {
    let refs: String = c.refs.iter().map(|r| format!("\n- {r}")).collect();
    let lvl = level(c.severity);
    let mut properties = json!({
        "tags": ["security", c.category.key()],
        "precision": "high",
        "problem.severity": problem_severity(lvl),
    });
    if let Some(score) = security_severity(c.severity) {
        properties["security-severity"] = json!(score);
    }
    json!({
        "id": c.id,
        "name": cap(&plain(c.title), 255),
        "shortDescription": {"text": cap(&plain(c.title), 1024)},
        "fullDescription": {"text": cap(&plain(c.why), 1024)},
        // The check's section in docs/checks.md, as the report and job summary link it.
        "helpUri": checks::doc_url(c.id),
        "help": {
            "text": format!("{}\n\nHow to fix: {}\n\nReferences:{refs}", plain(c.why), plain(c.fix)),
            "markdown": format!("{}\n\n**How to fix:** {}\n\n**References:**{refs}", c.why, c.fix),
        },
        "defaultConfiguration": {"level": lvl},
        "properties": properties,
    })
}

fn coverage_rule() -> Value {
    let why = "Part or all of the data this check needs could not be read with the token used, so its result is incomplete. Unknown is not a pass: findings in the unread part would be missing.";
    let fix = "Run again with a token that can read what the report's Coverage section lists. This alert closes once the check can be fully assessed.";
    json!({
        "id": COVERAGE_RULE,
        "name": "Check not fully assessed",
        "shortDescription": {"text": "A check could not read all of its data"},
        "fullDescription": {"text": why},
        "help": {"text": format!("{why}\n\nHow to fix: {fix}"), "markdown": format!("{why}\n\n**How to fix:** {fix}")},
        "defaultConfiguration": {"level": "note"},
        "properties": {"tags": ["coverage"], "precision": "high", "problem.severity": "recommendation"},
    })
}

/// `primaryLocationLineHash`: a hash of what the result is about, never of a line number,
/// so it stays the same across runs while the finding does.
fn fingerprint(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    h.update(b"v1");
    for p in parts {
        h.update([0u8]);
        h.update(p.as_bytes());
    }
    let hex: String = h.finalize().iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("{hex}:1")
}

/// Builds the results, keeping every fingerprint unique within the run.
struct Results<'a> {
    org: String,
    anchor: &'a str,
    index: HashMap<&'static str, usize>,
    seen: HashSet<String>,
    out: Vec<Value>,
    /// How many more results of each severity (by `Severity as usize`) fit within GitHub's
    /// limit, or None for no limit. Coverage notes are not counted against it.
    room: Option<[usize; 5]>,
    /// Results left out because there was no room.
    omitted: usize,
}

/// One place a result points at: a repository item, or a hit inside it.
#[derive(Clone, Copy)]
struct Target<'a> {
    repo: &'a str,
    name: &'a str,
    url: &'a str,
    detail: &'a str,
    hit: Option<(&'a Hit, usize)>,
    /// How many times the hit occurs on its line (or in its file, for line 0).
    count: usize,
    /// With no hit: how many more places of the item are not listed as their own results.
    more: usize,
    /// Appended to the message.
    suffix: &'a str,
}

impl Results<'_> {
    /// The anchor file, with the organization or repository the result is about.
    fn location(&self, logical: Value) -> Value {
        let mut physical = json!({"artifactLocation": {"uri": self.anchor}});
        if ANCHOR_REGION {
            physical["region"] = json!({"startLine": 1});
        }
        json!([{"physicalLocation": physical, "logicalLocations": [logical]}])
    }

    /// A result with a unique fingerprint for `key`; a repeat gets a numbered key.
    fn push(&mut self, rule_id: &str, lvl: &str, text: String, key: &[&str], logical: Value, properties: Value) -> &mut Value {
        let mut fp = fingerprint(key);
        let mut n = 1;
        while !self.seen.insert(fp.clone()) {
            n += 1;
            let numbered = format!("#{n}");
            let mut k = key.to_vec();
            k.push(&numbered);
            fp = fingerprint(&k);
        }
        let mut result = json!({
            "ruleId": rule_id,
            "level": lvl,
            "message": {"text": text},
            "locations": self.location(logical),
            "partialFingerprints": {"primaryLocationLineHash": fp},
            "properties": properties,
        });
        if let Some(i) = self.index.get(rule_id) {
            result["ruleIndex"] = json!(i);
        }
        self.out.push(result);
        self.out.last_mut().expect("just pushed")
    }

    /// A failing (or not confirmed) item of a check.
    fn item(&mut self, id: &str, title: &str, sev: Severity, t: &Target) -> &mut Value {
        let title = plain(title);
        let (repo, name) = (clean(t.repo), clean(t.name));
        let (logical, mut props) = if repo.is_empty() {
            (json!({"fullyQualifiedName": clean(&self.org), "kind": "namespace"}), json!({}))
        } else {
            (json!({"fullyQualifiedName": format!("{}/{repo}", clean(&self.org)), "kind": "module"}), json!({"shipshape/repo": repo}))
        };
        if !name.is_empty() {
            props["shipshape/item"] = json!(name);
        }
        if !t.url.is_empty() {
            props["shipshape/url"] = json!(crate::terminal_line(t.url));
        }
        let who = match (repo.is_empty(), name.is_empty()) {
            (true, true) => format!("organization {}", clean(&self.org)),
            (true, false) => name.clone(),
            (false, _) if name.is_empty() || name == repo => repo.clone(),
            (false, _) => format!("{name} in {repo}"),
        };
        let lower = (t.repo.to_lowercase(), t.name.to_lowercase());
        let (text, key) = match t.hit {
            Some((hit, occurrence)) => {
                let (path, what) = (clean(&hit.path), plain(&clean(&hit.what)));
                props["shipshape/path"] = json!(path);
                if hit.line > 0 {
                    props["shipshape/line"] = json!(hit.line);
                }
                let place = if hit.line > 0 { format!("{repo}/{path}:{}", hit.line) } else { format!("{repo}/{path}:") };
                let key = vec![id.to_string(), lower.0, lower.1, hit.path.clone(), hit_key(hit).to_string(), occurrence.to_string()];
                let times = match (t.count, hit.line) {
                    (0 | 1, _) => String::new(),
                    (n, 0) => format!(" ({n} times in this file)"),
                    (n, _) => format!(" ({n} times on this line)"),
                };
                if t.count > 1 {
                    props["shipshape/count"] = json!(t.count);
                }
                (format!("{title}: {place} {what}{times}"), key)
            }
            None if t.more > 0 => {
                props["shipshape/more"] = json!(t.more);
                let places = if t.more == 1 { "1 more place" } else { &format!("{} more places", t.more) };
                let text =
                    format!("{title}: {who}. {places} in workflow files, not listed as separate results; findings.json lists every one.");
                (text, vec![id.to_string(), lower.0, lower.1, "more".to_string()])
            }
            None => {
                let detail = plain(&clean(t.detail));
                let text = if detail.is_empty() { format!("{title}: {who}.") } else { format!("{title}: {who}. {detail}") };
                (text, vec![id.to_string(), lower.0, lower.1])
            }
        };
        let key: Vec<&str> = key.iter().map(String::as_str).collect();
        self.push(id, level(sev), format!("{text}{}", t.suffix), &key, logical, props)
    }

    /// Whether one more result of this severity fits, counting it if so.
    fn take(&mut self, sev: Severity) -> bool {
        match self.room.as_mut().map(|room| &mut room[sev as usize]) {
            None => true,
            Some(0) => {
                self.omitted += 1;
                false
            }
            Some(n) => {
                *n -= 1;
                true
            }
        }
    }

    /// One result per place for a workflow check's item (see [`grouped`]), at most
    /// [`PER_ITEM`] and one that counts the rest; else one for the item.
    fn items(&mut self, id: &str, title: &str, sev: Severity, t: Target, hits: &[Hit], extra: &dyn Fn(&mut Value)) {
        if hits.is_empty() {
            if self.take(sev) {
                extra(self.item(id, title, sev, &t));
            }
            return;
        }
        let places = grouped(hits);
        // The fingerprint counts repeats of a hit in its file by place, not by occurrence, so
        // another copy on a line already listed moves no other result's fingerprint.
        let mut occurrence: HashMap<(&str, &str), usize> = HashMap::new();
        for &(hit, count) in places.iter().take(PER_ITEM) {
            let n = occurrence.entry((hit.path.as_str(), hit_key(hit))).or_default();
            let target = Target { hit: Some((hit, *n)), count, ..t };
            *n += 1;
            if self.take(sev) {
                extra(self.item(id, title, sev, &target));
            }
        }
        if places.len() > PER_ITEM && self.take(sev) {
            let target = Target { more: places.len() - PER_ITEM, ..t };
            extra(self.item(id, title, sev, &target));
        }
    }
}

/// An item's hits with one entry per place (path, line and what the hit is), in order of
/// first appearance, each with how many times it occurs there.
fn grouped(hits: &[Hit]) -> Vec<(&Hit, usize)> {
    let mut at: HashMap<(&str, usize, &str), usize> = HashMap::new();
    let mut out: Vec<(&Hit, usize)> = Vec::new();
    for hit in hits {
        match at.entry((hit.path.as_str(), hit.line, hit_key(hit))) {
            Entry::Occupied(e) => out[*e.get()].1 += 1,
            Entry::Vacant(e) => {
                e.insert(out.len());
                out.push((hit, 1));
            }
        }
    }
    out
}

/// How many results [`Results::items`] gives for an item with these hits.
fn planned(hits: &[Hit]) -> usize {
    if hits.is_empty() {
        return 1;
    }
    let places = grouped(hits).len();
    places.min(PER_ITEM) + usize::from(places > PER_ITEM)
}

/// How many results of each severity fit within `limit`, the most severe first, given how
/// many each would have.
fn room(wanted: [usize; 5], mut limit: usize) -> [usize; 5] {
    let mut room = [0; 5];
    for sev in Severity::ALL {
        let i = sev as usize;
        room[i] = wanted[i].min(limit);
        limit -= room[i];
    }
    room
}

/// What a hit is, for its fingerprint: never its line, and not the context `what` mentions.
fn hit_key(hit: &Hit) -> &str {
    if hit.key.is_empty() {
        &hit.what
    } else {
        &hit.key
    }
}

fn suppression(acceptance: Option<&Acceptance>, id: &str, repo: &str, name: &str) -> Option<Value> {
    let d = acceptance?.decision(id, repo, name)?;
    Some(json!([{"kind": "external", "status": "accepted", "justification": clean(&d.reason)}]))
}

/// The SARIF log for this run.
pub fn render(input: &Input) -> Value {
    let Input { snap, audit, anchor, delta, acceptance } = *input;
    let org = snap.org.get("login").and_then(|v| v.as_str()).unwrap_or("organization").to_string();
    let all = checks::all();
    let mut rules: Vec<Value> = all.iter().map(rule).collect();
    rules.push(coverage_rule());
    let mut index: HashMap<&'static str, usize> = all.iter().enumerate().map(|(i, c)| (c.id, i)).collect();
    index.insert(COVERAGE_RULE, all.len());
    let unconfirmed: Vec<(&Check, &crate::baseline::Change)> = delta
        .map(|d| d.unconfirmed.as_slice())
        .unwrap_or_default()
        .iter()
        .filter_map(|c| all.iter().find(|k| k.id == c.id).map(|check| (check, c)))
        .collect();
    let coverage = audit.findings.iter().filter(|f| not_fully_assessed(f)).count() + usize::from(checks::hidden_repos(snap).is_some());
    // Room under GitHub's limit, worked out before any result is built: the most severe
    // results first, after the coverage notes, which are few and say what was not seen.
    let mut wanted = [0usize; 5];
    for f in audit.failed() {
        wanted[f.severity as usize] += if f.items.is_empty() { 1 } else { f.items.iter().map(|i| planned(&i.hits)).sum() };
    }
    for (_, c) in &unconfirmed {
        wanted[c.severity as usize] += planned(&c.hits);
    }
    let room = room(wanted, GITHUB_LIMIT.saturating_sub(coverage));
    let mut results = Results { org: org.clone(), anchor, index, seen: HashSet::new(), out: Vec::new(), room: Some(room), omitted: 0 };

    for f in audit.failed() {
        let org_setting = Target { repo: "", name: "", url: "", detail: &f.note, hit: None, count: 1, more: 0, suffix: "" };
        if f.items.is_empty() {
            let accepted = suppression(acceptance, f.id, "", "");
            results.items(f.id, f.title, f.severity, org_setting, &[], &|r| set(r, "suppressions", accepted.clone()));
            continue;
        }
        for i in &f.items {
            let t = Target { repo: &i.repo, name: &i.name, url: &i.url, detail: &i.detail, hit: None, count: 1, more: 0, suffix: "" };
            let accepted = suppression(acceptance, f.id, &i.repo, &i.name);
            results.items(f.id, f.title, f.severity, t, &i.hits, &|r| set(r, "suppressions", accepted.clone()));
        }
    }

    // Failing in the baseline and not confirmed either way now: without a result, GitHub
    // would close the alert as fixed. The baseline carries these forward run after run
    // while the data stays unreadable (see `baseline::parse`).
    for (check, c) in unconfirmed {
        let suffix = " (not confirmed this run: data could not be read)";
        let t = Target { repo: &c.repo, name: &c.name, url: &c.url, detail: &c.detail, hit: None, count: 1, more: 0, suffix };
        let status = |r: &mut Value| r["properties"]["shipshape-status"] = json!("not confirmed this run");
        results.items(check.id, check.title, c.severity, t, &c.hits, &status);
    }

    for f in audit.findings.iter().filter(|f| not_fully_assessed(f)) {
        let partly = f.status != Status::Unknown;
        let what = if partly { "Partly assessed" } else { "Not assessed" };
        let text = format!("{what}: {} {}. {}", f.id, plain(f.title), clean(&plain(&f.note)));
        let props = json!({"shipshape/check": f.id, "shipshape-status": if partly { "partly unknown" } else { "unknown" }});
        let logical = json!({"fullyQualifiedName": clean(&org), "kind": "namespace"});
        results.push(COVERAGE_RULE, "note", text.trim().to_string(), &[COVERAGE_RULE, "check", f.id], logical, props);
    }
    if let Some(hidden) = checks::hidden_repos(snap) {
        let text = format!("Not assessed: repository list. {}", hidden.sentence());
        let logical = json!({"fullyQualifiedName": clean(&org), "kind": "namespace"});
        let props = json!({"shipshape-status": "unknown"});
        results.push(COVERAGE_RULE, "note", text, &[COVERAGE_RULE, "repositories"], logical, props);
    }

    // GitHub ignores these, other SARIF readers show them.
    let mut notifications: Vec<Value> = snap
        .gaps
        .iter()
        .map(|g| {
            let place = if g.repo.is_empty() { String::new() } else { format!(" ({})", clean(&g.repo)) };
            json!({"level": "warning", "message": {"text": format!("Not read: {}{place}: {}", clean(&g.area), clean(&g.message))}})
        })
        .collect();
    let omitted = results.omitted;
    if omitted > 0 {
        let text = format!("{} less severe results were left out to stay within GitHub's limit of {GITHUB_LIMIT} results per run; findings.json lists every finding.", results.omitted);
        notifications.push(json!({"level": "warning", "message": {"text": text}}));
    }

    let mut log = json!({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": "shipshape",
                "semanticVersion": env!("CARGO_PKG_VERSION"),
                "informationUri": env!("CARGO_PKG_REPOSITORY"),
                "rules": rules,
            }},
            "automationDetails": {"id": format!("shipshape/{}/", clean(&org).replace('/', "_"))},
            "invocations": [{"executionSuccessful": true, "toolExecutionNotifications": notifications}],
            "results": results.out,
        }],
    });
    if omitted > 0 {
        log["runs"][0]["properties"] = json!({ OMITTED: omitted });
    }
    log
}

fn set(result: &mut Value, key: &str, value: Option<Value>) {
    if let Some(v) = value {
        result[key] = v;
    }
}

/// Unknown, or a result with part of its data unread.
fn not_fully_assessed(f: &Finding) -> bool {
    f.status == Status::Unknown || f.unknown > 0
}

/// Warnings for the terminal about how GitHub will treat this file.
pub fn warnings(input: &Input, log: &Value, bytes: usize) -> Vec<String> {
    let mut out = Vec::new();
    let n = log["runs"][0]["results"].as_array().map_or(0, Vec::len);
    if let Some(omitted) = log["runs"][0]["properties"][OMITTED].as_u64() {
        out.push(format!(
            "the SARIF file leaves out {omitted} less severe results to stay within GitHub code scanning's limit of {GITHUB_LIMIT} per run; findings.json lists them all"
        ));
    }
    if n > GITHUB_LIMIT {
        out.push(format!("the SARIF file has {n} results; GitHub code scanning rejects a run with more than {GITHUB_LIMIT}"));
    } else if n > GITHUB_SHOWN {
        out.push(format!("the SARIF file has {n} results; GitHub code scanning shows only the {GITHUB_SHOWN} most severe"));
    }
    if bytes > LARGE_BYTES {
        out.push(format!(
            "the SARIF file is {} MB; GitHub rejects uploads over 10 MB gzip-compressed, so it may be refused",
            bytes / (1024 * 1024)
        ));
    }
    let unread = input.audit.findings.iter().any(not_fully_assessed) || checks::hidden_repos(input.snap).is_some();
    if unread && input.delta.is_none() {
        out.push("some data could not be read, so code scanning alerts for what was not seen this run may show as fixed; pass --baseline with the previous findings.json to keep them open".into());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demo() -> Snapshot {
        let mut snap = crate::demo::snapshot();
        checks::add_derived_gaps(&mut snap);
        snap
    }

    fn sarif(snap: &Snapshot, acceptance: Option<&Acceptance>) -> Value {
        let audit = checks::run(snap);
        render(&Input { snap, audit: &audit, anchor: DEFAULT_ANCHOR, delta: None, acceptance })
    }

    fn results(log: &Value) -> &Vec<Value> {
        log["runs"][0]["results"].as_array().expect("results")
    }

    #[test]
    fn has_the_required_fields_and_every_rule_it_uses() {
        let log = sarif(&demo(), None);
        assert_eq!(log["version"], "2.1.0");
        assert_eq!(log["$schema"], "https://json.schemastore.org/sarif-2.1.0.json");
        let driver = &log["runs"][0]["tool"]["driver"];
        assert_eq!(driver["name"], "shipshape");
        let rules: Vec<&str> = driver["rules"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap()).collect();
        assert_eq!(rules.len(), checks::all().len() + 1);
        assert!(!results(&log).is_empty());
        for r in results(&log) {
            let id = r["ruleId"].as_str().expect("ruleId");
            let at = rules.iter().position(|x| *x == id).unwrap_or_else(|| panic!("{id} is not in rules"));
            assert_eq!(r["ruleIndex"], json!(at));
            assert!(!r["message"]["text"].as_str().unwrap().is_empty());
            assert_eq!(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], DEFAULT_ANCHOR);
            assert!(r.get("message").unwrap().get("markdown").is_none());
        }
        for rule in driver["rules"].as_array().unwrap() {
            for key in ["shortDescription", "fullDescription", "help"] {
                let text = rule[key]["text"].as_str().unwrap();
                assert!(!text.is_empty() && (key == "help" || text.chars().count() <= 1024), "{}: {key}", rule["id"]);
            }
            // Each check's rule links to its section of the check catalogue.
            let id = rule["id"].as_str().unwrap();
            if id != COVERAGE_RULE {
                assert_eq!(rule["helpUri"], json!(checks::doc_url(id)), "{id}");
            }
        }
    }

    #[test]
    fn workflow_checks_give_one_result_per_hit_with_the_real_place() {
        let log = sarif(&demo(), None);
        let hits: Vec<&Value> = results(&log).iter().filter(|r| r["properties"]["shipshape/path"].is_string()).collect();
        assert!(hits.len() > 1, "the demo has workflow findings");
        for r in hits {
            let (repo, path) = (r["properties"]["shipshape/repo"].as_str().unwrap(), r["properties"]["shipshape/path"].as_str().unwrap());
            assert!(path.starts_with(".github/workflows/"));
            assert!(r["message"]["text"].as_str().unwrap().contains(&format!("{repo}/{path}")));
            assert_eq!(r["locations"][0]["logicalLocations"][0]["kind"], "module");
        }
    }

    #[test]
    fn fingerprints_are_unique_and_stable() {
        let fps = |log: &Value| -> Vec<String> {
            results(log).iter().map(|r| r["partialFingerprints"]["primaryLocationLineHash"].as_str().unwrap().to_string()).collect()
        };
        let (a, b) = (fps(&sarif(&demo(), None)), fps(&sarif(&demo(), None)));
        assert_eq!(a, b);
        assert_eq!(a.iter().collect::<HashSet<_>>().len(), a.len(), "duplicate fingerprint");
        assert!(a.iter().all(|f| f.len() == 18 && f.ends_with(":1")));
    }

    #[test]
    fn a_line_moving_does_not_change_a_hit_fingerprint() {
        let hit = |line| Hit { path: ".github/workflows/ci.yml".into(), line, what: "`x`".into(), key: String::new() };
        let fp = |h: &Hit| {
            let mut r = Results {
                org: "o".into(),
                anchor: DEFAULT_ANCHOR,
                index: HashMap::new(),
                seen: HashSet::new(),
                out: vec![],
                room: None,
                omitted: 0,
            };
            let t = Target { repo: "r", name: "r", url: "", detail: "", hit: None, count: 1, more: 0, suffix: "" };
            r.items("ACT-002", "t", Severity::High, t, std::slice::from_ref(h), &|_| {});
            r.out[0]["partialFingerprints"]["primaryLocationLineHash"].clone()
        };
        assert_eq!(fp(&hit(12)), fp(&hit(40)));
    }

    #[test]
    fn hostile_names_are_neutralised() {
        let mut snap = demo();
        let evil = "evil]()[x](1)\u{7}";
        let target = snap.repos.iter().find(|r| r.workflows.is_some()).unwrap().name.clone();
        for r in snap.repos.iter_mut().filter(|r| r.name == target) {
            r.name = evil.into();
        }
        let log = sarif(&snap, None);
        let texts: Vec<&str> = results(&log).iter().map(|r| r["message"]["text"].as_str().unwrap()).collect();
        assert!(texts.iter().any(|t| t.contains("evil)()(x)(1)")), "the renamed repository fails something");
        for t in texts {
            assert!(!t.contains(['[', ']', '\u{7}']), "{t}");
        }
        let text = serde_json::to_string(&log).unwrap();
        assert!(!text.contains('\u{7}') && !text.contains("\\u0007"));
    }

    #[test]
    fn accepted_items_stay_and_carry_a_suppression() {
        let snap = demo();
        let audit = checks::run(&snap);
        let f = audit.failed().find(|f| f.items.first().is_some_and(|i| !i.repo.is_empty())).unwrap();
        let file = crate::accept::parse(
            &format!(r#"{{"accepted":[{{"check":"{}","repo":"{}","reason":"Reviewed [ok]"}}]}}"#, f.id, f.items[0].repo),
            "accept.json",
        )
        .unwrap();
        let acceptance = crate::accept::apply(&audit, &file, 0);
        let with = sarif(&snap, Some(&acceptance));
        assert_eq!(results(&with).len(), results(&sarif(&snap, None)).len(), "accepted items are not dropped");
        let suppressed: Vec<&Value> = results(&with).iter().filter(|r| r.get("suppressions").is_some()).collect();
        assert!(!suppressed.is_empty());
        for r in suppressed {
            assert_eq!(r["ruleId"], f.id);
            assert_eq!(r["suppressions"], json!([{"kind": "external", "status": "accepted", "justification": "Reviewed (ok)"}]));
        }
    }

    #[test]
    fn an_unknown_check_is_a_coverage_note_not_a_failure() {
        let snap = demo();
        let audit = checks::run(&snap);
        let unknown = audit.findings.iter().find(|f| f.status == Status::Unknown).expect("the demo has an unknown check");
        let log = sarif(&snap, None);
        assert!(!results(&log).iter().any(|r| r["ruleId"] == unknown.id));
        let notes: Vec<&Value> = results(&log).iter().filter(|r| r["ruleId"] == COVERAGE_RULE).collect();
        let note = notes.iter().find(|r| r["properties"]["shipshape/check"] == unknown.id).expect("a coverage note");
        assert_eq!(note["level"], "note");
        assert!(note["message"]["text"].as_str().unwrap().contains(unknown.id));
        let gaps = &log["runs"][0]["invocations"][0]["toolExecutionNotifications"];
        assert_eq!(gaps.as_array().unwrap().len(), snap.gaps.len());
    }

    /// A run's findings.json, read back as the next run's baseline.
    fn findings_of(snap: &Snapshot, audit: &Audit, delta: Option<&Delta>) -> crate::baseline::Prior {
        let text = serde_json::to_string(&crate::findings_json(snap, audit, delta, None)).unwrap();
        crate::baseline::parse(&text, "last/findings.json").unwrap()
    }

    fn failing_fingerprints(log: &Value) -> HashSet<String> {
        results(log)
            .iter()
            .filter(|r| r["ruleId"] != COVERAGE_RULE)
            .map(|r| r["partialFingerprints"]["primaryLocationLineHash"].as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn unread_data_keeps_its_alerts_run_after_run() {
        let first = demo();
        let before = failing_fingerprints(&sarif(&first, None));
        // From the second run on, web-app's workflow files cannot be read. Each run's
        // findings.json is the next run's baseline, as in docs/github-action.md.
        let mut unread = crate::demo::snapshot();
        unread.repos.iter_mut().find(|r| r.name == "web-app").unwrap().workflows = None;
        checks::add_derived_gaps(&mut unread);
        let mut baseline = findings_of(&first, &checks::run(&first), None);
        for run in 2..=4 {
            let audit = checks::run(&unread);
            let delta = crate::baseline::compare(&baseline, &audit, &unread);
            assert!(delta.new.is_empty() && delta.fixed.is_empty(), "run {run}: {delta:?}");
            assert!(delta.unconfirmed.iter().any(|c| !c.hits.is_empty()), "run {run}: the hits are carried");
            let log = render(&Input { snap: &unread, audit: &audit, anchor: DEFAULT_ANCHOR, delta: Some(&delta), acceptance: None });
            let now = failing_fingerprints(&log);
            let closed: Vec<&String> = before.difference(&now).collect();
            assert!(closed.is_empty(), "run {run} would close {closed:?} as fixed");
            let kept: Vec<&Value> =
                results(&log).iter().filter(|r| r["properties"]["shipshape-status"] == "not confirmed this run").collect();
            assert!(kept.iter().any(|r| r["properties"]["shipshape/path"].is_string()), "run {run}: one result per hit");
            for r in kept {
                assert!(r["message"]["text"].as_str().unwrap().ends_with("(not confirmed this run: data could not be read)"));
            }
            baseline = findings_of(&unread, &audit, Some(&delta));
        }
        // Readable again and still failing: nothing is new, fixed or unconfirmed.
        let delta = crate::baseline::compare(&baseline, &checks::run(&first), &first);
        assert!(delta.is_empty(), "{delta:?}");
    }

    #[test]
    fn a_pass_on_part_of_a_check_is_a_note_and_keeps_the_old_alert() {
        let first = demo();
        let now = checks::failing_repo_unread_demo();
        let audit = checks::run(&now);
        let delta = crate::baseline::compare(&findings_of(&first, &checks::run(&first), None), &audit, &now);
        let log = render(&Input { snap: &now, audit: &audit, anchor: DEFAULT_ANCHOR, delta: Some(&delta), acceptance: None });
        let int003: Vec<&Value> = results(&log).iter().filter(|r| r["ruleId"] == "INT-003").collect();
        assert_eq!(int003.len(), 1, "{int003:?}");
        assert_eq!(int003[0]["properties"]["shipshape-status"], "not confirmed this run");
        let note = results(&log)
            .iter()
            .find(|r| r["ruleId"] == COVERAGE_RULE && r["properties"]["shipshape/check"] == "INT-003")
            .expect("a coverage note for INT-003");
        assert_eq!(note["properties"]["shipshape-status"], "partly unknown");
        assert!(note["message"]["text"].as_str().unwrap().starts_with("Partly assessed: INT-003"), "{note}");
    }

    #[test]
    fn a_hit_keeps_its_fingerprint_when_its_context_changes() {
        let act001 = |snap: &Snapshot| -> Vec<(String, String)> {
            let log = sarif(snap, None);
            results(&log)
                .iter()
                .filter(|r| r["ruleId"] == "ACT-001")
                .map(|r| (r["partialFingerprints"]["primaryLocationLineHash"].to_string(), r["message"]["text"].to_string()))
                .collect()
        };
        let mut snap = demo();
        let before = act001(&snap);
        assert!(before.iter().any(|(_, text)| text.contains("GitHub blocks")), "{before:?}");
        // Made private, the repository loses GitHub's default block, and the text changes.
        let repo = checks::run(&snap).findings.iter().find(|f| f.id == "ACT-001").unwrap().items[0].repo.clone();
        snap.repos.iter_mut().find(|r| r.name == repo).unwrap().visibility = "private".into();
        let after = act001(&snap);
        assert_ne!(before, after);
        let fps = |v: &[(String, String)]| v.iter().map(|(f, _)| f.clone()).collect::<Vec<_>>();
        assert_eq!(fps(&before), fps(&after));
    }

    #[test]
    fn severities_fall_in_githubs_bands() {
        let log = sarif(&demo(), None);
        for rule in log["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap() {
            let check = checks::all().into_iter().find(|c| c.id == rule["id"]);
            let score = rule["properties"]["security-severity"].as_str().map(|s| s.parse::<f64>().unwrap());
            let (lo, hi) = match check.map(|c| c.severity) {
                Some(Severity::Critical) => (9.01, 10.0),
                Some(Severity::High) => (7.0, 8.9),
                Some(Severity::Medium) => (4.0, 6.9),
                Some(Severity::Low) => (0.1, 3.9),
                Some(Severity::Info) | None => {
                    assert!(score.is_none(), "{}", rule["id"]);
                    continue;
                }
            };
            let score = score.unwrap();
            assert!((lo..=hi).contains(&score), "{}: {score}", rule["id"]);
        }
    }

    #[test]
    fn anchors_must_be_relative_paths() {
        for bad in ["../x", "a/../x", "https://x", "/etc/x", "C:/x", "a\\b", "", "a?b", "a//b"] {
            assert!(parse_anchor(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_anchor(".github/workflows/my scan.yml").unwrap(), ".github/workflows/my%20scan.yml");
        assert_eq!(parse_anchor(".github/workflows/a<b>\"{é}.yml").unwrap(), ".github/workflows/a%3Cb%3E%22%7B%C3%A9%7D.yml");
        assert_eq!(default_anchor(Some("acme/sec/.github/workflows/audit.yml@refs/heads/main")), ".github/workflows/audit.yml");
        assert_eq!(default_anchor(Some("garbage")), DEFAULT_ANCHOR);
        assert_eq!(default_anchor(None), DEFAULT_ANCHOR);
    }
}

#[cfg(test)]
mod size_tests {
    use super::*;
    use crate::checks::Item;

    fn hit(line: usize, what: &str) -> Hit {
        Hit { path: ".github/workflows/ci.yml".into(), line, what: what.into(), key: String::new() }
    }

    /// The demo audit with one failing workflow item per entry of `items`, each with those hits.
    fn render_with(check: &str, items: Vec<Vec<Hit>>) -> (Value, usize) {
        let snap = crate::demo::snapshot();
        let mut audit = checks::run(&snap);
        let f = audit.findings.iter_mut().find(|f| f.id == check).unwrap();
        f.status = Status::Fail;
        f.items = items
            .into_iter()
            .enumerate()
            .map(|(n, hits)| Item { name: format!("repo{n}"), repo: format!("repo{n}"), hits, ..Default::default() })
            .collect();
        let log = render(&Input { snap: &snap, audit: &audit, anchor: DEFAULT_ANCHOR, delta: None, acceptance: None });
        let coverage = audit.findings.iter().filter(|f| not_fully_assessed(f)).count() + usize::from(checks::hidden_repos(&snap).is_some());
        (log, coverage)
    }

    fn of<'a>(log: &'a Value, check: &str) -> Vec<&'a Value> {
        log["runs"][0]["results"].as_array().unwrap().iter().filter(|r| r["ruleId"] == check).collect()
    }

    #[test]
    fn repeats_on_one_line_are_one_result_with_a_count() {
        let expr = "`${{ github.event.issue.title }}`";
        let (log, _) = render_with("ACT-002", vec![vec![hit(7, expr); 30_000]]);
        let found = of(&log, "ACT-002");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0]["properties"]["shipshape/count"], json!(30_000));
        assert!(found[0]["message"]["text"].as_str().unwrap().ends_with("(30000 times on this line)"), "{}", found[0]["message"]["text"]);
    }

    #[test]
    fn an_item_lists_at_most_50_places_and_counts_the_rest() {
        let (log, _) = render_with("ACT-002", vec![(1..=120).map(|l| hit(l, "`x`")).collect()]);
        let found = of(&log, "ACT-002");
        assert_eq!(found.len(), PER_ITEM + 1);
        let more = found.last().unwrap();
        assert_eq!(more["properties"]["shipshape/more"], json!(70));
        assert!(more["message"]["text"].as_str().unwrap().contains("70 more places in workflow files"), "{}", more["message"]["text"]);
        assert_eq!(found[PER_ITEM - 1]["properties"]["shipshape/line"], json!(50));
    }

    #[test]
    fn another_copy_on_a_listed_line_moves_no_fingerprint() {
        let fps = |hits: Vec<Hit>| -> Vec<Value> {
            let (log, _) = render_with("ACT-002", vec![hits]);
            of(&log, "ACT-002").iter().map(|r| r["partialFingerprints"]["primaryLocationLineHash"].clone()).collect()
        };
        let once = fps(vec![hit(10, "`x`"), hit(20, "`x`")]);
        let thrice = fps(vec![hit(10, "`x`"), hit(10, "`x`"), hit(10, "`x`"), hit(20, "`x`")]);
        assert_eq!(once.len(), 2);
        assert_eq!(once, thrice);
    }

    #[test]
    fn a_run_stops_at_githubs_limit_keeping_the_most_severe() {
        // 600 items of 50 places: 30,000 High results wanted, and the demo's own besides.
        let items: Vec<Vec<Hit>> = (0..600).map(|_| (1..=50).map(|l| hit(l, "`x`")).collect()).collect();
        let (log, coverage) = render_with("ACT-002", items);
        let results = log["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), GITHUB_LIMIT);
        let omitted = log["runs"][0]["properties"][OMITTED].as_u64().unwrap() as usize;
        assert!(omitted > 5_000, "{omitted}");
        // Every Critical result and every coverage note stays; nothing less severe than High does.
        let snap = crate::demo::snapshot();
        let critical: HashSet<&str> = checks::all().iter().filter(|c| c.severity == Severity::Critical).map(|c| c.id).collect();
        let (plain, _) = render_with("ACT-002", vec![]);
        let count = |log: &Value| {
            log["runs"][0]["results"].as_array().unwrap().iter().filter(|r| critical.contains(r["ruleId"].as_str().unwrap())).count()
        };
        assert!(count(&plain) > 0);
        assert_eq!(count(&log), count(&plain));
        assert_eq!(results.iter().filter(|r| r["ruleId"] == COVERAGE_RULE).count(), coverage);
        let levels: HashSet<&str> = results.iter().filter(|r| r["ruleId"] != COVERAGE_RULE).map(|r| r["level"].as_str().unwrap()).collect();
        assert_eq!(levels, HashSet::from(["error"]), "only Critical and High results fit");
        let input_audit = checks::run(&snap);
        let input = Input { snap: &snap, audit: &input_audit, anchor: DEFAULT_ANCHOR, delta: None, acceptance: None };
        assert!(warnings(&input, &log, 0).iter().any(|w| w.contains(&format!("leaves out {omitted} less severe results"))));
        assert_eq!(room([3, 10, 4, 0, 1], 12), [3, 9, 0, 0, 0]);
        assert_eq!(room([3, 10, 4, 0, 1], 100), [3, 10, 4, 0, 1]);
    }
}
