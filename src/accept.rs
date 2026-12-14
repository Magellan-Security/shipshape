//! Accepted risks: failing findings a team has decided to live with, named in a
//! user-supplied JSON file with a reason and, usually, an end date.
//!
//! Acceptance never changes a finding: its status, items and score stay as they
//! are, and nothing that could not be assessed can be accepted. It only keeps
//! accepted items out of `--fail-on` and `--fail-on-new`, and marks them in the
//! report. Everything read from the file is escaped in the report and filtered
//! on the terminal, like data from GitHub.

use std::collections::{HashMap, HashSet};

use serde::de::IgnoredAny;
use serde::Deserialize;

use crate::baseline::{key, without_value, Key};
use crate::checks::{Audit, Finding, Status};

/// The accept file, validated.
#[derive(Debug, Clone)]
pub struct AcceptFile {
    pub accepted: Vec<Entry>,
}

/// One accepted risk as written in the file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// Defaults to empty so a missing value is reported with its entry number.
    #[serde(default)]
    pub check: String,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub item: Option<String>,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub expires: Option<String>,
    #[serde(default)]
    pub by: Option<String>,
}

/// Read and validate an accept file. `source` is the path, for messages.
///
/// Error messages can quote the file (an unknown field's name), so they are
/// filtered like the warnings before they reach a terminal.
pub fn parse(text: &str, source: &str) -> Result<AcceptFile, String> {
    parse_unfiltered(text, source).map_err(|e| clean(&e))
}

fn parse_unfiltered(text: &str, source: &str) -> Result<AcceptFile, String> {
    use serde_json::Value;
    // Not JSON at all: serde's message names a position, not content.
    let top: Value = serde_json::from_str(text).map_err(|e| format!("{source}: {}", without_value(&e.to_string())))?;
    let shape = || format!("{source}: expected an object with an \"accepted\" list");
    let Value::Object(mut top) = top else { return Err(shape()) };
    if let Some(other) = top.keys().find(|k| *k != "accepted") {
        return Err(format!("{source}: unknown field `{other}`, expected `accepted`"));
    }
    let Some(Value::Array(list)) = top.remove("accepted") else { return Err(shape()) };
    let mut accepted = Vec::with_capacity(list.len());
    for (i, value) in list.into_iter().enumerate() {
        let n = i + 1;
        if !value.is_object() {
            return Err(format!("{source}: entry {n}: expected an object with `check` and `reason`"));
        }
        // An explicit null is read as absent, so a template variable that was
        // never set would widen the entry (repo, item) or make it permanent (expires).
        if let Some(field) = ["repo", "item", "expires"].into_iter().find(|f| value.get(f).is_some_and(Value::is_null)) {
            return Err(format!("{source}: entry {n}: `{field}` cannot be null; leave the field out instead"));
        }
        let mut entry: Entry =
            serde_json::from_value(value).map_err(|e| format!("{source}: entry {n}: {}", without_value(&e.to_string())))?;
        if entry.check.trim().is_empty() || entry.reason.trim().is_empty() {
            return Err(format!("{source}: entry {n}: `check` and `reason` are required"));
        }
        if let Some(date) = &entry.expires {
            if date.len() != 10 || crate::dates::parse_days(date).is_none() {
                return Err(format!("{source}: entry {n}: `expires` must be a date like 2027-03-31"));
            }
        }
        // A blank repo or item is usually a template variable that expanded to
        // nothing. Dropping it would widen the entry to every item of the check.
        if [&entry.repo, &entry.item].into_iter().flatten().any(|s| s.trim().is_empty()) {
            return Err(format!(
                "{source}: entry {n}: `repo` and `item` cannot be blank; leave them out to cover every failing item of the check"
            ));
        }
        entry.check = entry.check.trim().to_string();
        if entry.by.as_deref().is_some_and(|s| s.trim().is_empty()) {
            entry.by = None;
        }
        accepted.push(entry);
    }
    // A JSON object keeps only the last of a repeated key, so a file that names
    // `accepted` (or a field of an entry) twice would show entries that are never
    // applied. A derived struct rejects the repeat; nothing else can fail here,
    // as the shape is already checked and every value is ignored.
    serde_json::from_str::<DuplicateCheck>(text)
        .map_err(|e| format!("{source}: {}; each field can appear only once", without_value(&e.to_string())))?;
    Ok(AcceptFile { accepted })
}

/// The file's known keys with their values ignored, to catch a repeated key.
#[derive(Deserialize)]
#[allow(dead_code)]
struct DuplicateCheck {
    accepted: Vec<DuplicateCheckEntry>,
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct DuplicateCheckEntry {
    check: Option<IgnoredAny>,
    repo: Option<IgnoredAny>,
    item: Option<IgnoredAny>,
    reason: Option<IgnoredAny>,
    expires: Option<IgnoredAny>,
    by: Option<IgnoredAny>,
}

/// The entry that accepted (or, once expired, used to accept) one affected item.
#[derive(Debug, Clone)]
pub struct Decision {
    /// The entry's number in the file, from 1.
    pub entry: usize,
    pub reason: String,
    pub expires: Option<String>,
    pub by: Option<String>,
    /// The item it covers, as this run named it.
    pub id: String,
    pub repo: String,
    pub name: String,
}

/// What the accept file covers in this run.
#[derive(Debug, Clone, Default)]
pub struct Acceptance {
    pub accepted: HashMap<Key, Decision>,
    /// Covered only by entries past their `expires` date: these count again.
    pub expired: HashMap<Key, Decision>,
    pub warnings: Vec<String>,
}

/// The failing keys of a finding: each affected item, or (id, "", "") for an
/// organization setting. Empty when the finding is not failing.
fn failing_keys(f: &Finding) -> Vec<(Key, &str, &str)> {
    if f.status != Status::Fail {
        return vec![];
    }
    if f.items.is_empty() {
        return vec![(key(f.id, "", ""), "", "")];
    }
    let mut seen = HashSet::new();
    f.items.iter().map(|i| (key(f.id, &i.repo, &i.name), i.repo.as_str(), i.name.as_str())).filter(|k| seen.insert(k.0.clone())).collect()
}

/// A finding's failing keys, with indexes by lowercased repository and item, so what an
/// entry names is looked up instead of compared with every item. Built once per finding.
struct Indexed<'a> {
    keys: Vec<(Key, &'a str, &'a str)>,
    /// Positions in `keys`, in order. A key is lowercased already, and unique.
    by_pair: HashMap<(String, String), usize>,
    by_repo: HashMap<String, Vec<usize>>,
    by_item: HashMap<String, Vec<usize>>,
}

impl<'a> Indexed<'a> {
    fn new(f: &'a Finding) -> Indexed<'a> {
        let keys = failing_keys(f);
        let (mut by_pair, mut by_repo, mut by_item) =
            (HashMap::new(), HashMap::<String, Vec<usize>>::new(), HashMap::<String, Vec<usize>>::new());
        for (n, ((_, repo, item), _, _)) in keys.iter().enumerate() {
            by_pair.insert((repo.clone(), item.clone()), n);
            by_repo.entry(repo.clone()).or_default().push(n);
            by_item.entry(item.clone()).or_default().push(n);
        }
        Indexed { keys, by_pair, by_repo, by_item }
    }

    /// The keys an entry scoped to this repository and item covers (None: any), in order.
    fn matching(&self, repo: Option<&str>, item: Option<&str>) -> Vec<(Key, &'a str, &'a str)> {
        let positions: Vec<usize> = match (repo.map(str::to_lowercase), item.map(str::to_lowercase)) {
            (None, None) => (0..self.keys.len()).collect(),
            (Some(r), Some(i)) => self.by_pair.get(&(r, i)).copied().into_iter().collect(),
            (Some(r), None) => self.by_repo.get(&r).cloned().unwrap_or_default(),
            (None, Some(i)) => self.by_item.get(&i).cloned().unwrap_or_default(),
        };
        positions.into_iter().map(|n| self.keys[n].clone()).collect()
    }
}

/// Text from the file, safe for a terminal.
fn clean(s: &str) -> String {
    s.chars().filter(crate::terminal_safe).collect()
}

/// Match the file against this run. `today` is days since the epoch, from the
/// wall clock: an expiry is a calendar promise, whatever date the data is from.
pub fn apply(audit: &Audit, file: &AcceptFile, today: i64) -> Acceptance {
    let mut out = Acceptance::default();
    // Expired entries: where their warning goes, and what they matched. Whether
    // anything counts again is known only once every entry has been applied.
    let mut expired_entries: Vec<(usize, String, Vec<Key>)> = Vec::new();
    // Each finding's failing keys, indexed the first time an entry names it.
    let mut indexed: HashMap<usize, Indexed> = HashMap::new();
    for (i, entry) in file.accepted.iter().enumerate() {
        let n = i + 1;
        let Some(at) = audit.findings.iter().position(|f| f.id.eq_ignore_ascii_case(&entry.check)) else {
            out.warnings.push(format!("entry {n}: there is no check {}", clean(&entry.check)));
            continue;
        };
        let f = &audit.findings[at];
        // Unknown is not a pass, and not something to accept either.
        if f.status == Status::Unknown {
            out.warnings.push(format!("entry {n}: {} could not be assessed this time, so there is nothing to accept", f.id));
            continue;
        }
        let unscoped = entry.repo.is_none() && entry.item.is_none();
        let keys = indexed.entry(at).or_insert_with(|| Indexed::new(f));
        let matched: Vec<(Key, &str, &str)> = if f.items.is_empty() {
            // An organization setting has no repository or item to narrow to.
            if unscoped {
                keys.keys.clone()
            } else {
                vec![]
            }
        } else {
            keys.matching(entry.repo.as_deref(), entry.item.as_deref())
        };
        if matched.is_empty() {
            let mut scope = String::new();
            if let Some(r) = &entry.repo {
                scope.push_str(&format!(", repo {}", clean(r)));
            }
            if let Some(it) = &entry.item {
                scope.push_str(&format!(", item {}", clean(it)));
            }
            out.warnings.push(format!("entry {n} ({}{scope}): matches nothing that failed in this run", f.id));
            continue;
        }
        // In force through its `expires` date.
        let expires_on = entry.expires.as_deref().and_then(crate::dates::parse_days);
        let in_force = expires_on.is_none_or(|d| today <= d);
        let keys: Vec<Key> = matched.iter().map(|(k, _, _)| k.clone()).collect();
        for (k, repo, name) in matched {
            let decision = Decision {
                entry: n,
                reason: entry.reason.clone(),
                expires: entry.expires.clone(),
                by: entry.by.clone(),
                id: f.id.to_string(),
                repo: repo.to_string(),
                name: name.to_string(),
            };
            // The first entry in force wins; an expired one only shows when nothing in force covers the item.
            if in_force {
                out.expired.remove(&k);
                out.accepted.entry(k).or_insert(decision);
            } else if !out.accepted.contains_key(&k) {
                out.expired.entry(k).or_insert(decision);
            }
        }
        if !in_force {
            let date = clean(entry.expires.as_deref().unwrap_or_default());
            expired_entries.push((out.warnings.len(), format!("entry {n} ({}) expired on {date}", f.id), keys));
            out.warnings.push(String::new());
        } else if f.unknown > 0 {
            out.warnings.push(format!("entry {n}: part of {} could not be assessed, and acceptance only covers what was seen", f.id));
        }
    }
    // An expired entry is only worth a warning for what no entry in force covers.
    let mut drop = HashSet::new();
    for (at, lead, keys) in expired_entries {
        let again = keys.iter().filter(|k| out.expired.contains_key(*k)).count();
        if again == 0 {
            drop.insert(at);
        } else if again == keys.len() {
            out.warnings[at] = format!("{lead}; what it covered counts again");
        } else {
            let verb = if again == 1 { "counts" } else { "count" };
            out.warnings[at] = format!("{lead}; {again} of the {} items it covered {verb} again", keys.len());
        }
    }
    if !drop.is_empty() {
        out.warnings =
            std::mem::take(&mut out.warnings).into_iter().enumerate().filter(|(i, _)| !drop.contains(i)).map(|(_, w)| w).collect();
    }
    out
}

impl Acceptance {
    pub fn is_accepted(&self, id: &str, repo: &str, name: &str) -> bool {
        !self.accepted.is_empty() && self.accepted.contains_key(&key(id, repo, name))
    }

    /// The entry accepting this item, if one is in force.
    pub fn decision(&self, id: &str, repo: &str, name: &str) -> Option<&Decision> {
        if self.accepted.is_empty() {
            return None;
        }
        self.accepted.get(&key(id, repo, name))
    }

    /// The expired entry that used to accept this item, when nothing in force does.
    pub fn expired_for(&self, id: &str, repo: &str, name: &str) -> Option<&Decision> {
        if self.expired.is_empty() {
            return None;
        }
        self.expired.get(&key(id, repo, name))
    }

    /// Every failing item of this finding (or the organization setting itself) is accepted.
    pub fn fully_accepted(&self, f: &Finding) -> bool {
        let keys = failing_keys(f);
        !keys.is_empty() && keys.iter().all(|(k, _, _)| self.accepted.contains_key(k))
    }

    /// How many of this finding's failing items are accepted.
    pub fn count_for(&self, f: &Finding) -> usize {
        if self.accepted.is_empty() {
            return 0;
        }
        failing_keys(f).iter().filter(|(k, _, _)| self.accepted.contains_key(k)).count()
    }

    /// How many of this finding's failing items are covered only by expired entries.
    pub fn expired_count_for(&self, f: &Finding) -> usize {
        if self.expired.is_empty() {
            return 0;
        }
        failing_keys(f).iter().filter(|(k, _, _)| self.expired.contains_key(k)).count()
    }

    /// The `acceptance` section of findings.json.
    pub fn to_json(&self) -> serde_json::Value {
        let list = |map: &HashMap<Key, Decision>| {
            let mut all: Vec<&Decision> = map.values().collect();
            all.sort_by(|a, b| (&a.id, &a.repo, &a.name).cmp(&(&b.id, &b.repo, &b.name)));
            all.iter()
                .map(|d| {
                    serde_json::json!({
                        "entry": d.entry,
                        "id": d.id,
                        "repo": d.repo,
                        "name": d.name,
                        "reason": d.reason,
                        "expires": d.expires,
                        "by": d.by,
                    })
                })
                .collect::<Vec<_>>()
        };
        serde_json::json!({
            "accepted": list(&self.accepted),
            "expired": list(&self.expired),
            "warnings": self.warnings,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::{self, Severity};
    use crate::demo;
    use serde_json::json;

    fn file(entries: serde_json::Value) -> AcceptFile {
        parse(&json!({ "accepted": entries }).to_string(), "accept.json").expect("valid accept file")
    }

    fn today() -> i64 {
        crate::dates::parse_days("2026-11-22").unwrap()
    }

    fn demo_audit() -> Audit {
        checks::run(&demo::snapshot())
    }

    fn gate(fail_on: Option<Severity>, acceptance: Option<&Acceptance>) -> crate::Gate<'_> {
        crate::Gate { fail_on, fail_on_new: None, fail_on_unknown: false, acceptance }
    }

    #[test]
    fn accepting_both_unprotected_repos_clears_bp001_from_the_gate() {
        let mut audit = demo_audit();
        for f in audit.findings.iter_mut().filter(|f| f.id != "BP-001") {
            f.status = Status::Pass;
            f.unknown = 0;
        }
        let accept = file(json!([
            {"check": "BP-001", "repo": "api", "reason": "Internal mirror; protected upstream."},
            {"check": "bp-001", "item": "legacy-importer", "reason": "Being retired.", "expires": "2099-01-01", "by": "robin_fictional"},
        ]));
        let acceptance = apply(&audit, &accept, today());
        assert!(acceptance.is_accepted("BP-001", "api", "api"));
        assert!(acceptance.is_accepted("BP-001", "legacy-importer", "Legacy-Importer"));
        assert_eq!(acceptance.accepted.len(), 2);
        assert!(acceptance.warnings.is_empty(), "{:?}", acceptance.warnings);
        let bp1 = audit.findings.iter().find(|f| f.id == "BP-001").unwrap();
        assert!(acceptance.fully_accepted(bp1));
        assert_eq!(acceptance.count_for(bp1), 2);
        assert_eq!(crate::exit_code(&audit, &gate(Some(Severity::High), Some(&acceptance)), None), 0);
        assert_eq!(crate::exit_code(&audit, &gate(Some(Severity::High), None), None), 2);
    }

    #[test]
    fn r1_item_entry_for_one_webhook_does_not_cover_a_later_one() {
        let audit = checks::run(&crate::checks::integrations::demo_with_second_hooks());
        let accept = file(json!([
            {"check": "INT-005", "repo": "web-app", "item": "web-app webhook 21", "reason": "Internal network only."},
            {"check": "INT-005", "item": "organization webhook 1", "reason": "Vendor fixing their certificate."},
        ]));
        let acceptance = apply(&audit, &accept, today());
        assert!(acceptance.warnings.is_empty(), "{:?}", acceptance.warnings);
        assert!(acceptance.is_accepted("INT-005", "web-app", "web-app webhook 21"));
        assert!(acceptance.is_accepted("INT-005", "", "organization webhook 1"));
        assert!(!acceptance.is_accepted("INT-005", "web-app", "web-app webhook 22"));
        assert!(!acceptance.is_accepted("INT-005", "", "organization webhook 2"));
        let int005 = audit.findings.iter().find(|f| f.id == "INT-005").unwrap();
        assert_eq!(acceptance.count_for(int005), 2);
        assert!(!acceptance.fully_accepted(int005));
    }

    #[test]
    fn repo_scoped_entry_covers_only_that_repo() {
        let audit = demo_audit();
        let acceptance = apply(&audit, &file(json!([{"check": "BP-001", "repo": "API", "reason": "Mirror."}])), today());
        assert!(acceptance.is_accepted("BP-001", "api", "api"));
        assert!(!acceptance.is_accepted("BP-001", "legacy-importer", "legacy-importer"));
        let bp1 = audit.findings.iter().find(|f| f.id == "BP-001").unwrap();
        assert!(!acceptance.fully_accepted(bp1));
        assert_eq!(acceptance.count_for(bp1), 1);
        // BP-001 still trips a high gate through legacy-importer.
        let mut only_bp1 = audit.clone();
        for f in only_bp1.findings.iter_mut().filter(|f| f.id != "BP-001") {
            f.status = Status::Pass;
        }
        assert_eq!(crate::exit_code(&only_bp1, &gate(Some(Severity::High), Some(&acceptance)), None), 2);
    }

    #[test]
    fn expired_entry_counts_again() {
        let audit = demo_audit();
        let acceptance =
            apply(&audit, &file(json!([{"check": "BP-001", "repo": "api", "reason": "Mirror.", "expires": "2000-01-01"}])), today());
        let k = key("BP-001", "api", "api");
        assert!(acceptance.expired.contains_key(&k));
        assert!(!acceptance.is_accepted("BP-001", "api", "api"));
        assert!(acceptance.warnings.iter().any(|w| w == "entry 1 (BP-001) expired on 2000-01-01; what it covered counts again"));

        // Expires today: still in force. An entry in force wins over an earlier expired one.
        let acceptance = apply(
            &audit,
            &file(json!([
                {"check": "BP-001", "repo": "api", "reason": "Old.", "expires": "2000-01-01"},
                {"check": "BP-001", "repo": "api", "reason": "Renewed.", "expires": "2026-11-22"},
            ])),
            today(),
        );
        assert_eq!(acceptance.decision("BP-001", "api", "api").map(|d| d.reason.as_str()), Some("Renewed."));
        assert!(acceptance.expired.is_empty());
        assert!(acceptance.expired_for("BP-001", "api", "api").is_none());
        // Nothing counts again, so the old entry is not warned about, in either order.
        assert!(acceptance.warnings.is_empty(), "{:?}", acceptance.warnings);
        let acceptance = apply(
            &audit,
            &file(json!([
                {"check": "BP-001", "repo": "api", "reason": "Renewed.", "expires": "2026-11-22"},
                {"check": "BP-001", "repo": "api", "reason": "Old.", "expires": "2000-01-01"},
            ])),
            today(),
        );
        assert_eq!(acceptance.decision("BP-001", "api", "api").map(|d| d.reason.as_str()), Some("Renewed."));
        assert!(acceptance.expired.is_empty() && acceptance.warnings.is_empty(), "{:?}", acceptance.warnings);
        // Renewed for one repository only: the rest of the old entry counts again, and the warning says how much.
        let acceptance = apply(
            &audit,
            &file(json!([
                {"check": "BP-001", "reason": "Old.", "expires": "2000-01-01"},
                {"check": "BP-001", "repo": "api", "reason": "Renewed.", "expires": "2026-11-22"},
            ])),
            today(),
        );
        assert!(acceptance.is_accepted("BP-001", "api", "api"));
        assert_eq!(acceptance.warnings, vec!["entry 1 (BP-001) expired on 2000-01-01; 1 of the 2 items it covered counts again"]);
        let tomorrow = apply(&audit, &file(json!([{"check": "BP-001", "reason": "x", "expires": "2026-11-22"}])), today() + 1);
        assert!(tomorrow.accepted.is_empty() && tomorrow.expired.len() == 2);
    }

    #[test]
    fn unmatched_and_unknown_entries_warn() {
        let audit = demo_audit();
        let acceptance = apply(
            &audit,
            &file(json!([
                {"check": "BP-001", "repo": "no\u{202e}pe\u{2066}", "reason": "x"},
                {"check": "ACT-010", "reason": "x"},
                {"check": "XYZ-999\u{1b}[2J", "reason": "x"},
                {"check": "IAM-004", "reason": "x"},
                {"check": "IAM-002", "repo": "web-app", "item": "sam_fictional", "reason": "x"},
                {"check": "ACT-011", "reason": "x"},
            ])),
            today(),
        );
        let w = &acceptance.warnings;
        // Bidirectional overrides from the file are dropped, like control characters.
        assert!(w.contains(&"entry 1 (BP-001, repo nope): matches nothing that failed in this run".to_string()), "{w:?}");
        assert!(w.contains(&"entry 2: ACT-010 could not be assessed this time, so there is nothing to accept".to_string()), "{w:?}");
        assert!(w.contains(&"entry 3: there is no check XYZ-999[2J".to_string()), "{w:?}");
        assert!(w.contains(&"entry 4 (IAM-004): matches nothing that failed in this run".to_string()), "{w:?}");
        // IAM-002 people have no repository, so a repo-scoped entry matches nothing.
        assert!(w.contains(&"entry 5 (IAM-002, repo web-app, item sam_fictional): matches nothing that failed in this run".to_string()));
        assert!(w.contains(&"entry 6: part of ACT-011 could not be assessed, and acceptance only covers what was seen".to_string()));
        assert_eq!(w.len(), 6);
        assert!(acceptance.accepted.keys().all(|k| k.0 == "ACT-011"));
    }

    #[test]
    fn organization_setting_needs_an_unscoped_entry() {
        let audit = demo_audit();
        let iam1 = audit.findings.iter().find(|f| f.id == "IAM-001").unwrap();
        let acceptance = apply(&audit, &file(json!([{"check": "IAM-001", "reason": "Enforced through SSO."}])), today());
        assert!(acceptance.is_accepted("IAM-001", "", ""));
        assert!(acceptance.fully_accepted(iam1));
        let acceptance = apply(&audit, &file(json!([{"check": "IAM-001", "repo": "x", "reason": "x"}])), today());
        assert!(acceptance.accepted.is_empty());
        assert!(!acceptance.fully_accepted(iam1));
        let acceptance = apply(&audit, &file(json!([{"check": "IAM-001", "item": "x", "reason": "x"}])), today());
        assert!(acceptance.accepted.is_empty());
    }

    #[test]
    fn acceptance_does_not_change_status_score_or_unknown_gate() {
        let audit = demo_audit();
        let before: Vec<(String, Status, usize)> = audit.findings.iter().map(|f| (f.id.to_string(), f.status, f.items.len())).collect();
        let every: Vec<serde_json::Value> = audit
            .findings
            .iter()
            .filter(|f| matches!(f.status, Status::Fail | Status::Unknown))
            .map(|f| json!({"check": f.id, "reason": "Everything, for the test."}))
            .collect();
        let acceptance = apply(&audit, &file(json!(every)), today());
        assert!(audit.failed().all(|f| acceptance.fully_accepted(f)));
        let after: Vec<(String, Status, usize)> = audit.findings.iter().map(|f| (f.id.to_string(), f.status, f.items.len())).collect();
        assert_eq!(before, after);
        assert_eq!(audit.score, demo_audit().score);
        // Unknown keys are never accepted.
        assert!(!acceptance.accepted.keys().any(|k| k.0 == "ACT-010"));
        let unknown_gate =
            crate::Gate { fail_on: Some(Severity::Info), fail_on_new: None, fail_on_unknown: true, acceptance: Some(&acceptance) };
        assert_eq!(crate::exit_code(&audit, &unknown_gate, None), 3);
        assert_eq!(crate::exit_code(&audit, &gate(Some(Severity::Info), Some(&acceptance)), None), 0);
        // The findings in findings.json are the same with and without the accept file.
        let snap = demo::snapshot();
        let plain = crate::findings_json(&snap, &audit, None, None);
        let with = crate::findings_json(&snap, &audit, None, Some(&acceptance));
        assert_eq!(plain["findings"], with["findings"]);
        assert_eq!(plain["score"], with["score"]);
        assert!(plain["acceptance"].is_null());
        assert_eq!(with["acceptance"]["accepted"].as_array().unwrap().len(), acceptance.accepted.len());
    }

    #[test]
    fn fail_on_new_skips_accepted_items() {
        let audit = demo_audit();
        let acceptance = apply(&audit, &file(json!([{"check": "BP-001", "repo": "api", "reason": "Mirror."}])), today());
        let change = |repo: &str| crate::baseline::Change {
            id: "BP-001".into(),
            title: String::new(),
            severity: Severity::High,
            repo: repo.into(),
            name: repo.into(),
            url: String::new(),
            detail: String::new(),
            reason: String::new(),
            hits: Vec::new(),
        };
        let gate = crate::Gate { fail_on: None, fail_on_new: Some(Severity::High), fail_on_unknown: false, acceptance: Some(&acceptance) };
        let accepted_new = crate::baseline::Delta { new: vec![change("API")], ..Default::default() };
        assert_eq!(crate::exit_code(&audit, &gate, Some(&accepted_new)), 0);
        let other_new = crate::baseline::Delta { new: vec![change("legacy-importer")], ..Default::default() };
        assert_eq!(crate::exit_code(&audit, &gate, Some(&other_new)), 2);
    }

    #[test]
    fn r3_blank_repo_or_item_is_an_error_not_a_wider_entry() {
        for (repo, item) in [(Some(""), None), (None, Some("  ")), (Some("\t"), Some(""))] {
            let mut entry = json!({"check": "SEC-001", "reason": "templated entry, variables empty"});
            if let Some(r) = repo {
                entry["repo"] = json!(r);
            }
            if let Some(i) = item {
                entry["item"] = json!(i);
            }
            let err = parse(&json!({"accepted": [{"check": "BP-001", "reason": "ok"}, entry]}).to_string(), "a.json").unwrap_err();
            assert_eq!(
                err, "a.json: entry 2: `repo` and `item` cannot be blank; leave them out to cover every failing item of the check",
                "{repo:?} {item:?}"
            );
        }
        // A blank `by` narrows nothing and is simply dropped.
        let ok = parse(&json!({"accepted": [{"check": "BP-001", "reason": "ok", "by": " "}]}).to_string(), "a.json").expect("valid");
        assert_eq!(ok.accepted[0].by, None);
    }

    #[test]
    fn r4_shape_errors_describe_the_file_not_internal_types() {
        let shape = "p.json: expected an object with an \"accepted\" list";
        for text in ["[]", "\"x\"", "5", "null", "{}", r#"{"accepted": {}}"#, r#"{"accepted": "x"}"#] {
            assert_eq!(parse(text, "p.json").unwrap_err(), shape, "{text}");
        }
        for entry in ["\"x\"", "5", "[]", "null"] {
            let err = parse(&format!(r#"{{"accepted": [{entry}]}}"#), "p.json").unwrap_err();
            assert_eq!(err, "p.json: entry 1: expected an object with `check` and `reason`", "{entry}");
        }
        let err = parse(r#"{"accept": []}"#, "p.json").unwrap_err();
        assert_eq!(err, "p.json: unknown field `accept`, expected `accepted`");
        // Not JSON at all: serde's message, which names a position, not content.
        let err = parse("not json", "p.json").unwrap_err();
        assert!(err.starts_with("p.json: expected ") && err.contains("line 1"), "{err}");
    }

    #[test]
    fn explicit_null_repo_item_or_expires_is_an_error_not_a_wider_entry() {
        for field in ["repo", "item", "expires"] {
            let mut entry = json!({"check": "SEC-001", "reason": "templated entry, variable never set"});
            entry[field] = serde_json::Value::Null;
            let err = parse(&json!({"accepted": [{"check": "BP-001", "reason": "ok"}, entry]}).to_string(), "a.json").unwrap_err();
            assert_eq!(err, format!("a.json: entry 2: `{field}` cannot be null; leave the field out instead"));
        }
        // A null `by` narrows nothing and reads as absent.
        let ok = parse(r#"{"accepted": [{"check": "BP-001", "reason": "ok", "by": null}]}"#, "a.json").expect("valid");
        assert_eq!(ok.accepted[0].by, None);
    }

    #[test]
    fn a_repeated_key_is_an_error_rather_than_last_one_wins() {
        let entry = r#"{"check": "SEC-001", "reason": "x"}"#;
        let err = parse(&format!(r#"{{"accepted": [{entry}], "accepted": []}}"#), "a.json").unwrap_err();
        assert!(err.starts_with("a.json: duplicate field `accepted`") && err.ends_with("; each field can appear only once"), "{err}");
        let err = parse(r#"{"accepted": [{"check": "SEC-001", "repo": "web-app", "reason": "x", "repo": "api"}]}"#, "a.json").unwrap_err();
        assert!(err.starts_with("a.json: duplicate field `repo`"), "{err}");
        // The same entry twice is two entries, not a repeated key.
        assert_eq!(parse(&format!(r#"{{"accepted": [{entry}, {entry}]}}"#), "a.json").unwrap().accepted.len(), 2);
    }

    #[test]
    fn r6_parse_errors_keep_control_characters_off_the_terminal() {
        let evil = "\u{1b}]8;;https://evil.example\u{7}click\u{1b}]8;;\u{7}\u{1b}[2J\u{1b}[31mFAKE\u{202e}";
        let mut entry = json!({"check": "BP-001", "reason": "x"});
        entry[evil] = json!(1);
        let err = parse(&json!({ "accepted": [entry] }).to_string(), "acc.json").unwrap_err();
        assert!(err.starts_with("acc.json: entry 1: unknown field `]8;;https://evil.exampleclick]8;;[2J[31mFAKE`"), "{err:?}");
        assert!(err.chars().all(|c| crate::terminal_safe(&c)), "{err:?}");
        let mut top = json!({ "accepted": [] });
        top[evil] = json!(1);
        let err = parse(&top.to_string(), "acc.json").unwrap_err();
        assert!(err.chars().all(|c| crate::terminal_safe(&c)), "{err:?}");
        assert!(err.starts_with("acc.json: unknown field `]8;;"), "{err:?}");
    }

    #[test]
    fn parse_accept_rejects_bad_files() {
        let bad =
            |entry: serde_json::Value| parse(&json!({"accepted": [{"check": "BP-001", "reason": "ok"}, entry]}).to_string(), "a.json");
        assert_eq!(bad(json!({"check": "BP-001"})).unwrap_err(), "a.json: entry 2: `check` and `reason` are required");
        assert_eq!(bad(json!({"check": "BP-001", "reason": "  "})).unwrap_err(), "a.json: entry 2: `check` and `reason` are required");
        assert_eq!(bad(json!({"reason": "x"})).unwrap_err(), "a.json: entry 2: `check` and `reason` are required");
        for date in ["2027-13-01", "2027-3-1", "2027-02-29", "2027-03-31T00:00:00Z", ""] {
            assert_eq!(
                bad(json!({"check": "BP-001", "reason": "x", "expires": date})).unwrap_err(),
                "a.json: entry 2: `expires` must be a date like 2027-03-31",
                "{date}"
            );
        }
        let err = bad(json!({"check": "BP-001", "reason": "x", "expiry": "2027-01-01"})).unwrap_err();
        assert!(err.starts_with("a.json: entry 2: unknown field `expiry`"), "{err}");
        // The file's content is not echoed back.
        let err = bad(json!({"check": "BP-001", "reason": 12345})).unwrap_err();
        assert_eq!(err, "a.json: entry 2: invalid type: integer, expected a string");
        let err = parse(r#"{"accept": []}"#, "a.json").unwrap_err();
        assert!(err.starts_with("a.json: unknown field `accept`"), "{err}");
        assert!(parse("not json", "a.json").unwrap_err().starts_with("a.json: "));

        let ok = parse(
            &json!({"accepted": [
                {"check": "HYG-002", "repo": "web-app", "reason": "Public by design.", "expires": "2027-06-30", "by": "robin_fictional"},
                {"check": "IAM-009", "item": "former-intern@example.com", "reason": "Start date pending."},
            ]})
            .to_string(),
            "a.json",
        )
        .expect("valid");
        assert_eq!(ok.accepted.len(), 2);
        assert_eq!(ok.accepted[1].repo, None);

        let missing = std::env::temp_dir().join("shipshape-no-such-dir").join("accept.json");
        let err = crate::parse_accept(missing.to_str().unwrap()).unwrap_err();
        assert!(err.starts_with(&format!("{}: ", missing.display())), "{err}");
    }
}

#[cfg(test)]
mod scale_tests {
    use super::*;
    use crate::checks::{self, Item};

    /// The demo audit with BP-001 failing on `n` repositories named `Repo-<i>`.
    fn wide_audit(n: usize) -> Audit {
        let mut audit = checks::run(&crate::demo::snapshot());
        let f = audit.findings.iter_mut().find(|f| f.id == "BP-001").unwrap();
        f.items = (0..n).map(|i| Item { name: format!("Repo-{i}"), repo: format!("Repo-{i}"), ..Default::default() }).collect();
        audit
    }

    fn entry(check: &str, repo: Option<&str>, item: Option<&str>) -> Entry {
        Entry {
            check: check.into(),
            repo: repo.map(String::from),
            item: item.map(String::from),
            reason: "r".into(),
            expires: None,
            by: None,
        }
    }

    #[test]
    fn many_entries_on_many_items_stay_fast() {
        let audit = wide_audit(3_000);
        let mut accepted: Vec<Entry> =
            (0..12_500).map(|i| entry("BP-001", Some(&format!("repo-{}", i % 3_000)), Some(&format!("REPO-{}", i % 3_000)))).collect();
        accepted.push(entry("BP-001", Some("repo-7"), None));
        accepted.push(entry("BP-001", None, Some("repo-8")));
        let start = std::time::Instant::now();
        let a = apply(&audit, &AcceptFile { accepted }, 0);
        assert!(start.elapsed().as_secs() < 3, "{:?}", start.elapsed());
        assert_eq!(a.accepted.len(), 3_000);
        // The first entry that covers an item is the one that counts, matched without regard to case.
        assert_eq!(a.decision("BP-001", "REPO-7", "repo-7").map(|d| d.entry), Some(8));
        assert!(a.warnings.is_empty(), "{:?}", a.warnings);
    }

    #[test]
    fn scoped_entries_match_as_before() {
        let audit = wide_audit(3);
        let entries = vec![
            entry("BP-001", Some("REPO-1"), None),
            entry("BP-001", None, Some("repo-2")),
            entry("BP-001", Some("repo-0"), Some("repo-1")),
            entry("BP-001", None, None),
            // An organization-wide check with nothing to narrow to.
            entry("ORG-001", Some("x"), None),
        ];
        let mut audit = audit;
        let org = audit.findings.iter_mut().find(|f| f.id == "ORG-001").unwrap();
        (org.status, org.items) = (Status::Fail, vec![]);
        let a = apply(&audit, &AcceptFile { accepted: entries }, 0);
        let by = |repo: &str| a.decision("BP-001", repo, repo).map(|d| d.entry);
        assert_eq!((by("Repo-0"), by("Repo-1"), by("Repo-2")), (Some(4), Some(1), Some(2)));
        assert_eq!(a.warnings.len(), 2, "{:?}", a.warnings);
        assert!(a.warnings[0].starts_with("entry 3 (BP-001, repo repo-0, item repo-1)"), "{:?}", a.warnings);
        assert!(a.warnings[1].starts_with("entry 5 (ORG-001, repo x)"), "{:?}", a.warnings);
    }
}
