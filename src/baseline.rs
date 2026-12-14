//! Compare this run with a findings.json from an earlier run on the same organization.
//!
//! The earlier file is user-supplied: every string read from it is treated like
//! data from GitHub (escaped in the report, filtered on the terminal).

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::checks::{self, Audit, Finding, Severity, Status};
use crate::model::Snapshot;
use crate::FINDINGS_FORMAT;

/// The parts of an earlier findings.json that the comparison needs. Unknown
/// fields are ignored: later formats add keys.
#[derive(Debug, Clone, Deserialize)]
pub struct Prior {
    /// Missing in files from 0.1.0, which count as format 0.
    #[serde(default)]
    pub format: u32,
    pub tool: String,
    pub organization: String,
    #[serde(default)]
    pub collected_at: String,
    pub findings: Vec<PriorFinding>,
    /// The earlier run's own comparison with its baseline. Only what it could not confirm
    /// is read, and [`parse`] folds that into `findings`.
    #[serde(default)]
    pub baseline: Option<PriorDelta>,
    /// The path it was read from, for error messages only. Never written to any output.
    #[serde(skip)]
    pub source: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PriorFinding {
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub items: Vec<PriorItem>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct PriorItem {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub url: String,
    /// A workflow check's places in workflow files (missing in older files). `--sarif`
    /// uses them to keep the alerts for an item it could not confirm this run.
    #[serde(default)]
    pub hits: Vec<checks::Hit>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct PriorDelta {
    #[serde(default)]
    pub unconfirmed: Vec<PriorChange>,
}

/// An item the earlier run could not confirm, as its `baseline.unconfirmed` lists it.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PriorChange {
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub severity: String,
    #[serde(flatten)]
    pub item: PriorItem,
}

/// What changed since the baseline.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Delta {
    /// When the baseline was collected (empty when the file did not say).
    pub since: String,
    pub new: Vec<Change>,
    pub worse: Vec<Change>,
    pub fixed: Vec<Change>,
    /// Failing in the baseline, and not seen failing now, but not seen fixed either: not
    /// re-checked. The key keeps its older name, which later runs read back.
    pub unconfirmed: Vec<Change>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Change {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub repo: String,
    pub name: String,
    pub url: String,
    pub detail: String,
    /// Why it is listed (worse / unconfirmed / check added), plain words.
    pub reason: String,
    /// For an unconfirmed item of a workflow check: the places the baseline found it, so
    /// `--sarif` keeps each one's alert, and the next run can carry them forward again.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hits: Vec<checks::Hit>,
}

impl Delta {
    /// New and worse together, each with its label, in severity order.
    pub fn new_or_worse(&self) -> Vec<(&'static str, &Change)> {
        let mut all: Vec<(&'static str, &Change)> =
            self.new.iter().map(|c| ("new", c)).chain(self.worse.iter().map(|c| ("worse", c))).collect();
        all.sort_by(|a, b| order(a.1).cmp(&order(b.1)));
        all
    }

    pub fn is_empty(&self) -> bool {
        self.new.is_empty() && self.worse.is_empty() && self.fixed.is_empty() && self.unconfirmed.is_empty()
    }
}

/// Why an item in a repository missing from this run is not called fixed, when the
/// token could not see every private repository.
pub const HIDDEN: &str = "the repository was not visible to this token: it may be private, or no longer in the organization";

/// Why an item is not called fixed when this check could not read its repository this time.
pub const NOT_READ: &str = "this check could not read the repository this time";

pub type Key = (String, String, String);

/// An affected item's identity across runs: GitHub names are case-insensitive.
pub fn key(id: &str, repo: &str, name: &str) -> Key {
    (id.to_string(), repo.to_lowercase(), name.to_lowercase())
}

/// Read and validate an earlier findings.json. `source` is the path, for messages.
pub fn parse(text: &str, source: &str) -> Result<Prior, String> {
    let not_ours = |e: serde_json::Error| format!("{source} is not a Shipshape findings.json ({})", without_value(&e.to_string()));
    let other_tool = || format!("{source} was not written by Shipshape");
    let newer = |n: u64| format!("{source} uses findings format {n}; this version reads format {FINDINGS_FORMAT} or older");
    let value: serde_json::Value = serde_json::from_str(text).map_err(not_ours)?;
    let mut prior: Prior = match serde_json::from_value(value.clone()) {
        Ok(p) => p,
        Err(e) => {
            // Another tool's file, or a newer format with another shape: say that,
            // not which field is missing.
            if value.get("tool").and_then(|t| t.as_str()).is_some_and(|t| t != "shipshape") {
                return Err(other_tool());
            }
            if let Some(n) = value.get("format").and_then(|f| f.as_u64()).filter(|n| *n > u64::from(FINDINGS_FORMAT)) {
                return Err(newer(n));
            }
            return Err(not_ours(e));
        }
    };
    if prior.tool != "shipshape" {
        return Err(other_tool());
    }
    if prior.format > FINDINGS_FORMAT {
        return Err(newer(u64::from(prior.format)));
    }
    prior.source = source.to_string();
    carry_unconfirmed(&mut prior);
    Ok(prior)
}

/// What the earlier run could not confirm was failing as far as anyone knows, so it
/// counts as failing in the baseline. Otherwise, with each run's findings.json the next
/// run's baseline, an item that stays unreadable is unconfirmed once and then forgotten:
/// gone from the comparison, and its code scanning alert closed as fixed.
///
/// An item of a check that is no longer in Shipshape is not carried: the run that wrote this
/// file already said so once, and no later run can ever confirm it.
fn carry_unconfirmed(prior: &mut Prior) {
    let Some(carried) = prior.baseline.take() else { return };
    let ids: HashSet<&str> = checks::all().iter().map(|c| c.id).collect();
    for c in carried.unconfirmed.into_iter().filter(|c| ids.contains(c.id.as_str())) {
        let at = match prior.findings.iter().position(|f| f.id == c.id) {
            Some(at) => at,
            None => {
                let (id, title, severity) = (c.id.clone(), c.title.clone(), c.severity.clone());
                prior.findings.push(PriorFinding { id, title, severity, status: String::new(), items: vec![] });
                prior.findings.len() - 1
            }
        };
        let f = &mut prior.findings[at];
        if f.status != "fail" {
            // Unknown or not failing then: its items, if any, are not failing ones.
            f.status = "fail".into();
            f.items.clear();
        } else if f.items.is_empty() {
            // Failing as an organization setting: keep that key next to the item.
            f.items.push(PriorItem::default());
        }
        if f.severity.is_empty() {
            f.severity = c.severity;
        }
        f.items.push(c.item);
    }
}

/// serde's "invalid type" and "invalid value" messages quote the value they found,
/// which is the file's content. Keep the kind of value and what was expected.
pub(crate) fn without_value(msg: &str) -> String {
    for prefix in ["invalid type: ", "invalid value: "] {
        let Some(rest) = msg.strip_prefix(prefix) else { continue };
        let Some(at) = rest.rfind(", expected ") else { continue };
        let found = &rest[..at];
        // `string "..."`, `integer `5``, `map`: the kind is what comes before the quote.
        let cut = [found.find(" \""), found.find(" `")].into_iter().flatten().min().unwrap_or(found.len());
        let kind = &found[..cut];
        return format!("{prefix}{kind}{}", &rest[at..]);
    }
    msg.to_string()
}

/// (critical, total) from the start of an open-alert item's detail, as written by
/// `alerts()` in checks/code.rs: "N open alert(s)", "C critical, H high" or "H high".
pub fn alert_counts(detail: &str) -> Option<(u64, u64)> {
    let (first, rest) = detail.split_once(' ')?;
    let n: u64 = first.parse().ok()?;
    if rest.starts_with("open alert") {
        return Some((0, n));
    }
    if let Some(after) = rest.strip_prefix("critical, ") {
        let (h, tail) = after.split_once(' ')?;
        let h: u64 = h.parse().ok()?;
        return tail.starts_with("high").then_some((n, n + h));
    }
    rest.starts_with("high").then_some((0, n))
}

fn describe((critical, total): (u64, u64)) -> String {
    if critical > 0 {
        format!("{total}, {critical} critical")
    } else {
        total.to_string()
    }
}

fn order(c: &Change) -> (Severity, &str, &str, &str) {
    (c.severity, c.id.as_str(), c.repo.as_str(), c.name.as_str())
}

/// One affected thing of a finding: (key, repo, name, url, detail).
/// A failing finding with no items (an organization setting) has the single key (id, "", "").
fn current_keys(f: &Finding) -> Vec<(Key, &str, &str, &str, &str)> {
    if f.status != Status::Fail {
        return vec![];
    }
    if f.items.is_empty() {
        return vec![(key(f.id, "", ""), "", "", "", "")];
    }
    let mut seen = HashSet::new();
    f.items
        .iter()
        .map(|i| (key(f.id, &i.repo, &i.name), i.repo.as_str(), i.name.as_str(), i.url.as_str(), i.detail.as_str()))
        .filter(|k| seen.insert(k.0.clone()))
        .collect()
}

/// The keys an earlier finding failed on, each with the item it came from.
fn prior_keys(f: &PriorFinding) -> Vec<(Key, PriorItem)> {
    if f.status != "fail" {
        return vec![];
    }
    if f.items.is_empty() {
        return vec![(key(&f.id, "", ""), PriorItem::default())];
    }
    let mut seen = HashSet::new();
    f.items.iter().map(|i| (key(&f.id, &i.repo, &i.name), i.clone())).filter(|k| seen.insert(k.0.clone())).collect()
}

pub fn compare(prior: &Prior, audit: &Audit, snap: &Snapshot) -> Delta {
    // Duplicate ids in the earlier file: the first one counts.
    let mut by_id: HashMap<&str, &PriorFinding> = HashMap::new();
    for f in &prior.findings {
        by_id.entry(f.id.as_str()).or_insert(f);
    }
    let mut delta = Delta { since: prior.collected_at.clone(), ..Default::default() };

    for f in &audit.findings {
        let before = by_id.get(f.id).copied();
        let failed_before: HashMap<Key, PriorItem> = before.map(prior_keys).unwrap_or_default().into_iter().collect();
        for (k, repo, name, url, detail) in current_keys(f) {
            let change = |reason: String| Change {
                id: f.id.to_string(),
                title: f.title.to_string(),
                severity: f.severity,
                repo: repo.to_string(),
                name: name.to_string(),
                url: url.to_string(),
                detail: detail.to_string(),
                reason,
                hits: Vec::new(),
            };
            let Some(before) = before else {
                delta.new.push(change("check added since the baseline".into()));
                continue;
            };
            // Unknown is not a pass: an item that was not seen before is new now.
            let Some(item) = failed_before.get(&k) else {
                delta.new.push(change(String::new()));
                continue;
            };
            if let Some(old) = Severity::parse(&before.severity).filter(|old| *old > f.severity) {
                delta.worse.push(change(format!("severity raised from {} to {}", old.key(), f.severity.key())));
                continue;
            }
            if matches!(f.id, "SEC-001" | "SEC-002" | "SEC-003") {
                if let (Some(old), Some(now)) = (alert_counts(&item.detail), alert_counts(detail)) {
                    if now.0 > old.0 || now.1 > old.1 {
                        delta.worse.push(change(format!("more open alerts ({} → {})", describe(old), describe(now))));
                    }
                }
            }
        }
    }

    let current: HashMap<&str, &Finding> = audit.findings.iter().map(|f| (f.id, f)).collect();
    // Unknown is not a pass: unless this run can tell it saw every repository (the
    // organization's private repository count is known and matched), a repository
    // missing from the list may still be there.
    let hidden = !checks::all_repos_visible(snap);
    let mut seen_ids = HashSet::new();
    for before in prior.findings.iter().filter(|f| seen_ids.insert(f.id.as_str())) {
        let now = current.get(before.id.as_str()).copied();
        let failing_now: HashSet<Key> = now.map(current_keys).unwrap_or_default().into_iter().map(|k| k.0).collect();
        for (k, item) in prior_keys(before) {
            if failing_now.contains(&k) {
                continue;
            }
            let repo = snap.repos.iter().find(|r| !k.1.is_empty() && r.name.to_lowercase() == k.1);
            let (fixed, reason) = match now {
                None => (false, "this check is no longer in Shipshape"),
                // The more specific reason first: a check can be Unknown as a whole
                // because the token sees none of the repositories it applies to.
                _ if !k.1.is_empty() && repo.is_none() && hidden => (false, HIDDEN),
                Some(f) if f.status == Status::Unknown => (false, "could not be assessed this time"),
                _ if !k.1.is_empty() && repo.is_none() => (true, "the repository is no longer in the organization"),
                _ if repo.is_some_and(|r| !r.active()) => (false, "the repository was not inspected this time"),
                Some(f) if !k.1.is_empty() && f.unread.iter().any(|r| r.to_lowercase() == k.1) => (false, NOT_READ),
                Some(f) if f.unknown > 0 => (false, "part of this check could not be assessed this time"),
                _ => (true, ""),
            };
            let change = Change {
                id: before.id.clone(),
                title: before.title.clone(),
                severity: Severity::parse(&before.severity).or(now.map(|f| f.severity)).unwrap_or(Severity::Info),
                repo: item.repo,
                name: item.name,
                url: item.url,
                detail: item.detail,
                reason: reason.to_string(),
                hits: if fixed { Vec::new() } else { item.hits },
            };
            if fixed {
                delta.fixed.push(change);
            } else {
                delta.unconfirmed.push(change);
            }
        }
    }

    for list in [&mut delta.new, &mut delta.worse, &mut delta.fixed, &mut delta.unconfirmed] {
        list.sort_by(|a, b| order(a).cmp(&order(b)));
    }
    delta
}

/// "new" or "worse" for each affected item (or, with an empty repo and name, each
/// organization setting) listed as such. Built once per report, so marking every
/// item stays linear in the number of items.
pub struct Marks(HashMap<Key, &'static str>);

impl Marks {
    pub fn new(delta: &Delta) -> Self {
        let mut map = HashMap::with_capacity(delta.new.len() + delta.worse.len());
        // New wins over worse when an item is somehow in both lists.
        for (word, list) in [("worse", &delta.worse), ("new", &delta.new)] {
            for c in list {
                map.insert(key(&c.id, &c.repo, &c.name), word);
            }
        }
        Marks(map)
    }

    pub fn get(&self, id: &str, repo: &str, name: &str) -> Option<&'static str> {
        if self.0.is_empty() {
            return None;
        }
        self.0.get(&key(id, repo, name)).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks;
    use crate::demo;
    use serde_json::json;

    /// What a run on this snapshot writes, read back as a baseline.
    fn prior_of(snap: &Snapshot) -> Prior {
        let text = serde_json::to_string(&crate::findings_json(snap, &checks::run(snap), None, None)).unwrap();
        parse(&text, "last/findings.json").expect("our own findings.json reads back")
    }

    fn keys(list: &[Change]) -> Vec<(String, String, String)> {
        list.iter().map(|c| key(&c.id, &c.repo, &c.name)).collect()
    }

    fn has(list: &[Change], id: &str, repo: &str, name: &str) -> bool {
        keys(list).contains(&key(id, repo, name))
    }

    fn fixed_snapshot() -> Snapshot {
        let mut snap = demo::snapshot();
        snap.org["two_factor_requirement_enabled"] = json!(true);
        snap.org["default_repository_permission"] = json!("read");
        snap.two_factor_disabled = Some(vec![]);
        snap.outside_two_factor_disabled = Some(vec![]);
        snap.secret_alerts = Some(vec![]);
        snap
    }

    fn find<'a>(prior: &'a mut Prior, id: &str) -> &'a mut PriorFinding {
        prior.findings.iter_mut().find(|f| f.id == id).unwrap()
    }

    /// findings.json gains keys over time (`incidents` on each finding); a baseline ignores them.
    #[test]
    fn findings_with_incidents_load_as_a_baseline() {
        let snap = crate::demo::snapshot();
        let json = crate::findings_json(&snap, &checks::run(&snap), None, None);
        let act004 = json["findings"].as_array().unwrap().iter().find(|f| f["id"] == "ACT-004").unwrap();
        assert_eq!(act004["incidents"], serde_json::json!(["tj-actions-changed-files"]));
        let passing = json["findings"].as_array().unwrap().iter().find(|f| f["status"] == "pass").unwrap();
        assert_eq!(passing["incidents"], serde_json::json!([]));
        let prior = parse(&json.to_string(), "findings.json").unwrap();
        assert_eq!(prior.findings.len(), json["findings"].as_array().unwrap().len());
    }

    #[test]
    fn identical_runs_have_no_changes() {
        let snap = demo::snapshot();
        let prior = prior_of(&snap);
        assert_eq!(prior.format, FINDINGS_FORMAT);
        assert_eq!(prior.organization, "acme_fictional");
        let delta = compare(&prior, &checks::run(&snap), &snap);
        assert!(delta.is_empty(), "{delta:?}");
        assert_eq!(delta.since, snap.collected_at);
    }

    #[test]
    fn what_a_baseline_could_not_confirm_still_counts_as_failing() {
        let snap = demo::snapshot();
        let mut file = crate::findings_json(&snap, &checks::run(&snap), None, None);
        // The earlier run could assess neither of these, and listed them as not confirmed.
        for f in file["findings"].as_array_mut().unwrap().iter_mut().filter(|f| f["id"] == "IAM-001" || f["id"] == "IAM-002") {
            f["status"] = json!("unknown");
            f["items"] = json!([]);
        }
        file["baseline"] = json!({"unconfirmed": [
            {"id": "IAM-001", "severity": "high", "repo": "", "name": ""},
            {"id": "IAM-002", "severity": "high", "repo": "", "name": "sam_fictional"},
            {"id": "IAM-002", "severity": "high", "repo": "", "name": "contractor_fictional"},
        ]});
        let prior = parse(&file.to_string(), "last/findings.json").unwrap();
        // Failing now, as before the gap: not new.
        assert!(compare(&prior, &checks::run(&snap), &snap).is_empty());
        // Still unreadable: still not confirmed, not forgotten.
        let mut unread = checks::run(&snap);
        for f in unread.findings.iter_mut().filter(|f| f.id == "IAM-001" || f.id == "IAM-002") {
            f.status = Status::Unknown;
            f.items.clear();
        }
        let delta = compare(&prior, &unread, &snap);
        assert_eq!(keys(&delta.unconfirmed).len(), 3, "{delta:?}");

        // A check that is no longer in Shipshape was reported once; it is not carried for ever.
        file["baseline"]["unconfirmed"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "GONE-001", "severity": "high", "repo": "", "name": "x"}));
        let prior = parse(&file.to_string(), "last/findings.json").unwrap();
        let delta = compare(&prior, &unread, &snap);
        assert!(!delta.unconfirmed.iter().any(|c| c.id == "GONE-001"), "{delta:?}");
        assert_eq!(keys(&delta.unconfirmed).len(), 3, "{delta:?}");
    }

    #[test]
    fn fixes_show_as_fixed_and_reverse_as_new() {
        let (demo, fixed) = (demo::snapshot(), fixed_snapshot());
        let expected = [
            ("IAM-001", "", ""),
            ("IAM-006", "", ""),
            ("IAM-002", "", "sam_fictional"),
            ("IAM-002", "", "contractor_fictional"),
            ("SEC-001", "web-app", "web-app"),
        ];
        let delta = compare(&prior_of(&demo), &checks::run(&fixed), &fixed);
        for (id, repo, name) in expected {
            assert!(has(&delta.fixed, id, repo, name), "{id} {name} fixed: {:?}", keys(&delta.fixed));
        }
        assert!(delta.new.is_empty() && delta.worse.is_empty() && delta.unconfirmed.is_empty(), "{delta:?}");
        assert!(delta.fixed.iter().all(|c| c.reason.is_empty()));

        let back = compare(&prior_of(&fixed), &checks::run(&demo), &demo);
        for (id, repo, name) in expected {
            assert!(has(&back.new, id, repo, name), "{id} {name} new: {:?}", keys(&back.new));
        }
        assert_eq!(keys(&back.new).len(), keys(&delta.fixed).len());
        assert!(back.fixed.is_empty() && back.unconfirmed.is_empty());
    }

    #[test]
    fn r1_new_webhook_beside_a_known_bad_one_is_new() {
        let (demo, more) = (demo::snapshot(), checks::integrations::demo_with_second_hooks());
        let delta = compare(&prior_of(&demo), &checks::run(&more), &more);
        let mut got = keys(&delta.new);
        got.sort();
        let mut want = vec![
            key("INT-005", "", "organization webhook 2"),
            key("INT-005", "web-app", "web-app webhook 22"),
            key("INT-006", "", "organization webhook 2"),
            key("INT-006", "web-app", "web-app webhook 22"),
        ];
        want.sort();
        assert_eq!(got, want);
        assert!(delta.new.iter().filter(|c| c.id == "INT-005").all(|c| c.severity == Severity::Medium));

        // Removing one of two bad webhooks in one place shows as fixed.
        let back = compare(&prior_of(&more), &checks::run(&demo), &demo);
        let mut fixed = keys(&back.fixed);
        fixed.sort();
        assert_eq!(fixed, want);
        assert!(back.new.is_empty() && back.unconfirmed.is_empty(), "{back:?}");
    }

    #[test]
    fn unreadable_now_is_unconfirmed_not_fixed() {
        let demo = demo::snapshot();
        let mut now = demo::snapshot();
        now.secret_alerts = None;
        let delta = compare(&prior_of(&demo), &checks::run(&now), &now);
        assert!(!has(&delta.fixed, "SEC-001", "web-app", "web-app"));
        let c = delta.unconfirmed.iter().find(|c| c.id == "SEC-001" && c.name == "web-app").expect("SEC-001 web-app unconfirmed");
        assert_eq!(c.reason, "could not be assessed this time");
    }

    #[test]
    fn a_failing_repository_that_becomes_unreadable_is_not_re_checked_not_fixed() {
        let demo = demo::snapshot();
        let now = checks::failing_repo_unread_demo();
        let audit = checks::run(&now);
        let delta = compare(&prior_of(&demo), &audit, &now);
        for id in ["INT-003", "INT-004", "IAM-007"] {
            // The check passes on what it read, and that is not a fix.
            assert_eq!(audit.findings.iter().find(|f| f.id == id).unwrap().status, Status::Pass, "{id}");
            assert!(!has(&delta.fixed, id, "web-app", "web-app"), "{id}: {:?}", keys(&delta.fixed));
            let c = delta.unconfirmed.iter().find(|c| c.id == id && c.repo == "web-app").expect("listed as not re-checked");
            assert_eq!(c.reason, NOT_READ, "{id}");
        }
        assert!(delta.new.is_empty() && delta.worse.is_empty() && delta.fixed.is_empty(), "{delta:?}");
        assert_eq!(delta.unconfirmed.len(), 3, "{delta:?}");
        // --fail-on-new does not trip on it, and the next run still counts it as failing.
        let next = parse(&serde_json::to_string(&crate::findings_json(&now, &audit, Some(&delta), None)).unwrap(), "f").unwrap();
        assert!(compare(&next, &checks::run(&demo), &demo).is_empty(), "readable again and still failing: nothing new");
    }

    #[test]
    fn severity_and_alert_counts_make_worse() {
        let snap = demo::snapshot();
        let audit = checks::run(&snap);

        let mut prior = prior_of(&snap);
        find(&mut prior, "SEC-002").severity = "medium".into();
        let delta = compare(&prior, &audit, &snap);
        assert!(!delta.worse.is_empty());
        assert!(delta.worse.iter().all(|c| c.id == "SEC-002" && c.reason.starts_with("severity raised from medium to ")), "{delta:?}");
        assert!(delta.new.is_empty());

        let mut prior = prior_of(&snap);
        let sec2 = find(&mut prior, "SEC-002");
        sec2.items.iter_mut().find(|i| i.name == "api").unwrap().detail = "1 critical, 0 high".into();
        let delta = compare(&prior, &audit, &snap);
        assert_eq!(keys(&delta.worse), [key("SEC-002", "api", "api")]);
        assert_eq!(delta.worse[0].reason, "more open alerts (1, 1 critical → 2, 1 critical)");

        // Fewer alerts than before is not worse.
        let mut prior = prior_of(&snap);
        find(&mut prior, "SEC-002").items.iter_mut().find(|i| i.name == "api").unwrap().detail = "3 critical, 4 high".into();
        assert!(compare(&prior, &audit, &snap).worse.is_empty());

        assert_eq!(alert_counts("1 open alert"), Some((0, 1)));
        assert_eq!(alert_counts("3 open alerts; oldest open 2 months (AWS key)"), Some((0, 3)));
        assert_eq!(alert_counts("2 critical, 5 high; oldest open 1 year"), Some((2, 7)));
        assert_eq!(alert_counts("4 high (lodash)"), Some((0, 4)));
        assert_eq!(alert_counts("Pinned to a branch"), None);
        assert_eq!(alert_counts("3 workflows"), None);
        assert_eq!(alert_counts(""), None);
    }

    #[test]
    fn alert_detail_format_is_pinned() {
        // Pins the wording of `alerts()` in checks/code.rs: if it changes, `alert_counts` must follow.
        let audit = checks::run(&demo::snapshot());
        let detail = |id: &str, name: &str| {
            let f = audit.findings.iter().find(|f| f.id == id).unwrap();
            f.items.iter().find(|i| i.name == name).unwrap().detail.clone()
        };
        assert_eq!(alert_counts(&detail("SEC-002", "api")), Some((1, 2)));
        assert_eq!(alert_counts(&detail("SEC-001", "web-app")), Some((0, 1)));
        assert_eq!(alert_counts(&detail("SEC-001", "billing")), Some((0, 1)));
    }

    #[test]
    fn check_added_counts_as_new() {
        let snap = demo::snapshot();
        let audit = checks::run(&snap);
        let mut prior = prior_of(&snap);
        prior.findings.retain(|f| f.id != "ACT-013");
        let delta = compare(&prior, &audit, &snap);
        let added: Vec<&Change> = delta.new.iter().filter(|c| c.id == "ACT-013").collect();
        assert!(!added.is_empty());
        assert!(added.iter().all(|c| c.reason == "check added since the baseline"));
        assert!(has(&delta.new, "ACT-013", "", ""), "{:?}", keys(&delta.new));

        // Unknown before and failing now: the baseline never showed it was there.
        let mut prior = prior_of(&snap);
        let f = find(&mut prior, "IAM-001");
        f.status = "unknown".into();
        f.items.clear();
        let delta = compare(&prior, &audit, &snap);
        assert_eq!(keys(&delta.new), [key("IAM-001", "", "")]);
        assert_eq!(delta.new[0].reason, "");
    }

    #[test]
    fn repository_gone_or_not_inspected() {
        // An owner's token: GitHub gives the private repository count, and it matches.
        let mut snap = demo::snapshot();
        snap.org["total_private_repos"] = serde_json::json!(snap.repos.iter().filter(|r| !r.is_public()).count());
        let mut prior = prior_of(&snap);
        let bp1 = find(&mut prior, "BP-001");
        for name in ["Deleted-Repo", "old-marketing-site"] {
            bp1.items.push(PriorItem { name: name.into(), repo: name.into(), ..Default::default() });
        }
        let delta = compare(&prior, &checks::run(&snap), &snap);
        assert_eq!(keys(&delta.fixed), [key("BP-001", "deleted-repo", "deleted-repo")]);
        assert_eq!(delta.fixed[0].reason, "the repository is no longer in the organization");
        assert_eq!(keys(&delta.unconfirmed), [key("BP-001", "old-marketing-site", "old-marketing-site")]);
        assert_eq!(delta.unconfirmed[0].reason, "the repository was not inspected this time");

        // A check that is gone from Shipshape cannot confirm anything.
        let mut prior = prior_of(&snap);
        prior.findings[0].id = "OLD-001".into();
        prior.findings[0].status = "fail".into();
        prior.findings[0].severity = "bogus".into();
        let delta = compare(&prior, &checks::run(&snap), &snap);
        let gone: Vec<&Change> = delta.unconfirmed.iter().filter(|c| c.id == "OLD-001").collect();
        assert!(!gone.is_empty());
        assert!(gone.iter().all(|c| c.reason == "this check is no longer in Shipshape" && c.severity == Severity::Info));
    }

    /// Items in the repositories the token could not see are unconfirmed, with the hidden
    /// reason; none is fixed. The public repository is still compared as usual.
    fn assert_hidden_unconfirmed(prior: &Prior, now: &Snapshot) {
        let delta = compare(prior, &checks::run(now), now);
        let elsewhere: Vec<&Change> = delta.fixed.iter().filter(|c| !c.repo.is_empty() && c.repo != "web-app").collect();
        assert!(elsewhere.is_empty(), "fixed in hidden repositories: {:?}", keys(&delta.fixed));
        assert!(has(&delta.unconfirmed, "SEC-002", "api", "api"), "{:?}", keys(&delta.unconfirmed));
        assert!(has(&delta.unconfirmed, "BP-001", "legacy-importer", "legacy-importer"), "{:?}", keys(&delta.unconfirmed));
        let hidden: Vec<&Change> = delta.unconfirmed.iter().filter(|c| !c.repo.is_empty() && c.repo != "web-app").collect();
        assert!(hidden.len() > 10, "{hidden:?}");
        assert!(hidden.iter().all(|c| c.reason == HIDDEN), "{hidden:?}");
    }

    #[test]
    fn no_private_repository_count_is_not_a_mass_fix() {
        // A fine-grained token: no scopes header, no private repository count, so nothing
        // says repositories are hidden, and nothing says they are not.
        let mut now = checks::hidden_private_demo(false);
        now.org.as_object_mut().unwrap().remove("total_private_repos");
        now.gaps.retain(|g| g.area != "Private repositories");
        assert_eq!(checks::hidden_repos(&now), Some(checks::Hidden::Unverified));
        assert_hidden_unconfirmed(&prior_of(&demo::snapshot()), &now);
    }

    #[test]
    fn r2_classic_token_without_repo_scope_is_not_a_mass_fix() {
        assert_hidden_unconfirmed(&prior_of(&demo::snapshot()), &checks::hidden_private_demo(true));
    }

    #[test]
    fn r5_private_repositories_gap_alone_makes_missing_repos_unconfirmed() {
        // The collector's gap, with a classic token that has only `read:org`, and no derived gaps added.
        let mut now = checks::hidden_private_demo(true);
        now.viewer.scopes = Some("read:org".into());
        assert_hidden_unconfirmed(&prior_of(&demo::snapshot()), &now);
        // The organization's count alone, before any derived gap is added, says the same.
        let mut now = checks::hidden_private_demo(false);
        now.gaps.retain(|g| g.area != "Private repositories");
        assert_hidden_unconfirmed(&prior_of(&demo::snapshot()), &now);
    }

    #[test]
    fn r17_fine_grained_token_limited_to_public_repos_is_not_a_mass_fix() {
        let now = checks::hidden_private_demo(false);
        assert!(now.gaps.iter().any(|g| g.area == "Private repositories" && g.message.contains("could see 0")));
        assert_hidden_unconfirmed(&prior_of(&demo::snapshot()), &now);
    }

    #[test]
    fn r20_rolling_baseline_with_a_narrower_token() {
        // The baseline came from a full run that also knew the count.
        let mut full = demo::snapshot();
        full.org["total_private_repos"] = json!(5);
        assert_hidden_unconfirmed(&prior_of(&full), &checks::hidden_private_demo(false));
        // With every repository visible, a missing one is still gone (see repository_gone_or_not_inspected).
        let delta = compare(&prior_of(&full), &checks::run(&full), &full);
        assert!(delta.is_empty(), "{delta:?}");
    }

    #[test]
    fn parse_baseline_validates() {
        let good = json!({"tool": "shipshape", "organization": "acme_fictional", "findings": [], "extra": {"later": 1}});
        let prior = parse(&good.to_string(), "a.json").expect("missing format and unknown keys are fine");
        assert_eq!(prior.format, 0);
        assert_eq!(prior.source, "a.json");

        let mut other = good.clone();
        other["tool"] = json!("scoutsuite");
        assert_eq!(parse(&other.to_string(), "a.json").unwrap_err(), "a.json was not written by Shipshape");

        let mut newer = good.clone();
        newer["format"] = json!(2);
        assert_eq!(parse(&newer.to_string(), "a.json").unwrap_err(), "a.json uses findings format 2; this version reads format 1 or older");

        // A newer format whose shape changed still gets the format message.
        let reshaped = json!({"tool": "shipshape", "format": 3, "organization": "acme_fictional", "results": []});
        assert!(parse(&reshaped.to_string(), "a.json").unwrap_err().contains("uses findings format 3"));
        let foreign = json!({"tool": "scoutsuite", "provider": "aws"});
        assert_eq!(parse(&foreign.to_string(), "a.json").unwrap_err(), "a.json was not written by Shipshape");

        let err = parse("not json", "a.json").unwrap_err();
        assert!(err.starts_with("a.json is not a Shipshape findings.json ("), "{err}");
        let err = parse(r#"{"tool": "shipshape", "organization": "x"}"#, "a.json").unwrap_err();
        assert!(err.starts_with("a.json is not a Shipshape findings.json (") && err.contains("findings"), "{err}");
        // The file's content is not echoed back.
        let err = parse(r#"{"tool": "shipshape", "organization": "x", "findings": "SOME, expected CONTENT"}"#, "a.json").unwrap_err();
        assert_eq!(err, "a.json is not a Shipshape findings.json (invalid type: string, expected a sequence)");
        let err = parse(r#"{"tool": "shipshape", "organization": "x", "findings": [{"id": 12345}]}"#, "a.json").unwrap_err();
        assert_eq!(err, "a.json is not a Shipshape findings.json (invalid type: integer, expected a string)");
        let err = parse(r#"{"tool": "shipshape", "organization": "x", "findings": {"a": 1}}"#, "a.json").unwrap_err();
        assert_eq!(err, "a.json is not a Shipshape findings.json (invalid type: map, expected a sequence)");

        let missing = std::env::temp_dir().join("shipshape-no-such-dir").join("findings.json");
        let err = crate::parse_baseline(missing.to_str().unwrap()).unwrap_err();
        assert!(err.starts_with(&format!("could not read {}: ", missing.display())), "{err}");
    }

    #[test]
    fn marks_match_case_insensitively_and_new_wins() {
        let c = |id: &str, repo: &str, name: &str| Change {
            id: id.into(),
            title: String::new(),
            severity: Severity::High,
            repo: repo.into(),
            name: name.into(),
            url: String::new(),
            detail: String::new(),
            reason: String::new(),
            hits: Vec::new(),
        };
        let delta = Delta {
            new: vec![c("BP-001", "Web-App", "Web-App"), c("ORG-001", "", ""), c("SEC-002", "api", "api")],
            worse: vec![c("SEC-001", "api", "api"), c("SEC-002", "api", "api")],
            ..Default::default()
        };
        let marks = Marks::new(&delta);
        assert_eq!(marks.get("BP-001", "web-app", "WEB-APP"), Some("new"));
        assert_eq!(marks.get("ORG-001", "", ""), Some("new"));
        assert_eq!(marks.get("SEC-001", "api", "api"), Some("worse"));
        assert_eq!(marks.get("SEC-002", "api", "api"), Some("new"));
        assert_eq!(marks.get("BP-001", "api", "api"), None);
        assert_eq!(marks.get("bp-001", "web-app", "web-app"), None, "check ids are not folded");
        assert_eq!(Marks::new(&Delta::default()).get("BP-001", "web-app", "web-app"), None);
    }
}
