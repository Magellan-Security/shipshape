//! The Actions supply chain: which `uses:` references fall in the range of a published advisory
//! (GitHub's `actions` ecosystem) and which point at an archived repository. Pure functions of
//! a snapshot; the collector reads the advisories, archived flags and release tags.
//!
//! Versions are matched the way GitHub matches an action's ref against an advisory: a leading
//! `v` is dropped and missing components are zero, so `@v45` is 45.0.0 and is affected by
//! `<= 45.0.7`. A ref that is not a release version (a branch, a pre-release tag) and a commit
//! no release tag points at cannot be matched; they are unknown, never clear.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::model::{ActionAdvisory, ActionRepo, Snapshot};
use crate::workflows::{Analysis, Uses};

pub type Version = (u64, u64, u64);

/// A release tag as a version: `v45` is (45, 0, 0), `44.5.0` is (44, 5, 0). None for anything
/// else, such as `main`, `v1-beta` or four components.
pub fn parse_version(tag: &str) -> Option<Version> {
    let s = tag.strip_prefix(['v', 'V']).unwrap_or(tag);
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() > 3 {
        return None;
    }
    let mut n = [0u64; 3];
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() || p.len() > 18 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        n[i] = p.parse().ok()?;
    }
    Some((n[0], n[1], n[2]))
}

/// Whether a version is in an advisory's range, such as `<= 45.0.7`, `= 1` or
/// `>= 6.0.0, < 8.3.1` (every part must hold). None when any part cannot be read.
pub fn in_range(range: &str, v: Version) -> Option<bool> {
    let mut parts = Vec::new();
    for part in range.split(',') {
        let part = part.trim();
        let (op, rest) = ["<=", ">=", "<", ">", "="].iter().find_map(|op| part.strip_prefix(op).map(|r| (*op, r)))?;
        parts.push((op, parse_version(rest.trim())?));
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.iter().all(|(op, b)| match *op {
        "<=" => v <= *b,
        ">=" => v >= *b,
        "<" => v < *b,
        ">" => v > *b,
        _ => v == *b,
    }))
}

/// The versions a range's parts compare against, such as 6.0.0 and 8.3.1 for `>= 6.0.0, < 8.3.1`.
/// None when a part cannot be read.
fn range_bounds(range: &str) -> Option<Vec<Version>> {
    range
        .split(',')
        .map(|part| {
            let part = part.trim();
            let rest = ["<=", ">=", "<", ">", "="].iter().find_map(|op| part.strip_prefix(op))?;
            parse_version(rest.trim())
        })
        .collect()
}

/// The releases a moving short tag can point at: `v1` at any 1.x.y, from 1.0.0 up to but not
/// including 2.0.0, and `v1.2` at any 1.2.y. None for a full version or anything else.
pub fn span(tag: &str) -> Option<(Version, Version)> {
    let (a, b, _) = parse_version(tag)?;
    match tag.split('.').count() {
        1 => Some(((a, 0, 0), (a.checked_add(1)?, 0, 0))),
        2 => Some(((a, b, 0), (a, b.checked_add(1)?, 0))),
        _ => None,
    }
}

/// Whether some release a short tag can point at is in an advisory's range, although the
/// version GitHub reads it as (the start of the span) is not. The range is one interval, so if
/// it meets the span, the lowest release they share is the span's start, a lower bound of the
/// range, or the patch release after a bound. None when the range cannot be read.
fn span_meets(range: &str, (start, end): (Version, Version)) -> Option<bool> {
    let mut candidates = vec![start];
    for b in range_bounds(range)? {
        candidates.push(b);
        if let Some(next) = b.2.checked_add(1) {
            candidates.push((b.0, b.1, next));
        }
    }
    for v in candidates.into_iter().filter(|v| *v >= start && *v < end) {
        if in_range(range, v)? {
            return Some(true);
        }
    }
    Some(false)
}

/// The release tag a pinned commit stands for: of the tags pointing at it, the longest name
/// that reads as a version (`v4.2.2` over `v4`). A `# v4.2.2` comment beside the pin is never
/// used: anyone can write it.
pub fn tag_for_commit<'a>(tags: &[(&'a str, &str)], sha: &str) -> Option<&'a str> {
    tags.iter()
        .filter(|(_, commit)| commit.eq_ignore_ascii_case(sha))
        .filter_map(|(name, _)| parse_version(name).map(|v| (name.len(), v, *name)))
        .max()
        .map(|(_, _, name)| name)
}

/// `owner/repo` of a `uses:` path, lowercased: `super-linter/super-linter/slim` is
/// `super-linter/super-linter`.
pub fn repo_of(uses: &str) -> String {
    uses.split('/').take(2).collect::<Vec<_>>().join("/").to_ascii_lowercase()
}

/// Whether an advisory's package names this action: the whole `uses:` path or its repository.
/// `Supply::named` and the collector look this up by name instead; the tests hold them to it.
#[cfg(test)]
pub fn names(package: &str, uses: &str) -> bool {
    let p = package.to_ascii_lowercase();
    p == uses.to_ascii_lowercase() || p == repo_of(uses)
}

/// Whether a GHSA id has GitHub's shape, `GHSA-xxxx-xxxx-xxxx` from its own alphabet. Only such
/// an id is put in a link.
pub fn ghsa_ok(id: &str) -> bool {
    let parts: Vec<&str> = id.split('-').collect();
    parts.len() == 4
        && parts[0] == "GHSA"
        && parts[1..].iter().all(|p| p.len() == 4 && p.bytes().all(|b| b"23456789cfghjmpqrvwx".contains(&b)))
}

/// Advisory text for a finding's detail: backticks and characters that are not safe on a
/// terminal (control characters, bidirectional overrides) become spaces, so the text cannot
/// break a code span or reach the terminal, the job summary or findings.csv.
pub fn plain(s: &str) -> String {
    s.chars().map(|c| if c == '`' || !crate::terminal_safe(&c) { ' ' } else { c }).collect::<String>().trim().to_string()
}

/// How a version tag with fewer than three components is read, `4.0.0` for `v4`, as GitHub
/// matches it against advisories; None for a full version or anything else.
pub fn padded(tag: &str) -> Option<String> {
    let (a, b, c) = parse_version(tag)?;
    (tag.split('.').count() < 3).then(|| format!("{a}.{b}.{c}"))
}

/// The advisory's severity if it is one GitHub uses, else `unknown`.
pub fn severity(a: &ActionAdvisory) -> &str {
    match a.severity.as_str() {
        s @ ("low" | "medium" | "high" | "critical") => s,
        _ => "unknown",
    }
}

/// The snapshot's advisories and action repositories looked up by name, so that judging a
/// `uses:` costs a lookup rather than a pass over every advisory and repository.
pub struct Supply<'a> {
    /// None when the advisory database was not read.
    advisories: Option<HashMap<String, Vec<(usize, &'a ActionAdvisory)>>>,
    repos: HashMap<&'a str, &'a ActionRepo>,
}

impl<'a> Supply<'a> {
    pub fn new(snap: &'a Snapshot) -> Self {
        let advisories = snap.action_advisories.as_ref().map(|all| {
            let mut by_package: HashMap<String, Vec<(usize, &ActionAdvisory)>> = HashMap::new();
            for (i, a) in all.iter().enumerate() {
                by_package.entry(a.package.to_ascii_lowercase()).or_default().push((i, a));
            }
            by_package
        });
        let mut repos = HashMap::new();
        for r in snap.action_repos.iter().flatten() {
            repos.entry(r.name.as_str()).or_insert(r);
        }
        Supply { advisories, repos }
    }

    /// The advisories that name this action (see `names`), in the snapshot's order.
    pub fn named(&self, uses: &str) -> Vec<&'a ActionAdvisory> {
        let Some(by_package) = &self.advisories else { return Vec::new() };
        let (path, repo) = (uses.to_ascii_lowercase(), repo_of(uses));
        let mut hits: Vec<(usize, &ActionAdvisory)> = by_package.get(&path).into_iter().flatten().copied().collect();
        if repo != path {
            hits.extend(by_package.get(&repo).into_iter().flatten().copied());
            hits.sort_by_key(|(i, _)| *i);
        }
        hits.into_iter().map(|(_, a)| a).collect()
    }

    pub fn action_repo(&self, uses: &str) -> Option<&'a ActionRepo> {
        self.repos.get(repo_of(uses).as_str()).copied()
    }

    /// Whether the action's repository is archived; None when that could not be read.
    pub fn archived(&self, uses: &str) -> Option<bool> {
        self.action_repo(uses)?.archived
    }

    /// What the advisories say about one `uses:` reference.
    pub fn judge(&self, uses: &str, reference: &str, pinned: bool) -> Verdict<'a> {
        if self.advisories.is_none() {
            return Verdict::Unknown("the advisory database was not read".into());
        }
        let named = self.named(uses);
        if named.is_empty() {
            return Verdict::Clear;
        }
        let (version, tag) = if pinned {
            let short = reference.get(..7).unwrap_or(reference);
            match self.action_repo(uses).and_then(|r| r.pinned_tags.as_ref()) {
                None => return Verdict::Unknown(format!("the release tags of `{}` were not read", repo_of(uses))),
                Some(tags) => {
                    match tags.get(&reference.to_ascii_lowercase()).cloned().flatten().and_then(|t| Some((parse_version(&t)?, t))) {
                        Some((v, t)) => (v, Some(t)),
                        None => return Verdict::Unknown(format!("no release tag points at commit `{short}`")),
                    }
                }
            }
        } else {
            match parse_version(reference) {
                Some(v) => (v, None),
                None => return Verdict::Unknown("not a release version (a branch or a pre-release tag)".into()),
            }
        };
        // A short tag such as `@v1` is read as 1.0.0, as GitHub does, but it moves: it can point
        // at any later 1.x release, so a range that starts above 1.0.0 is not cleared by it.
        let moving = if pinned { None } else { span(reference) };
        let mut unreadable = None;
        let mut later = None;
        let mut advisories = Vec::new();
        for a in named {
            match in_range(&a.range, version) {
                Some(true) => advisories.push(a),
                Some(false) => match moving.map(|s| span_meets(&a.range, s)) {
                    Some(Some(true)) => later = later.or(Some(a)),
                    Some(None) => unreadable = Some(a),
                    _ => {}
                },
                None => unreadable = Some(a),
            }
        }
        match (advisories.is_empty(), unreadable, later) {
            (false, ..) => Verdict::Affected { advisories, tag },
            (true, Some(a), _) => Verdict::Unknown(format!("the range of {} could not be read", plain(&a.ghsa_id))),
            (true, None, Some(a)) => {
                let shown = plain(reference);
                let series = match version {
                    (major, _, _) if !shown.contains('.') => format!("{major}.x"),
                    (major, minor, _) => format!("{major}.{minor}.x"),
                };
                Verdict::Unknown(format!(
                    "`@{shown}` moves to later {series} releases, some of which {} lists as affected",
                    plain(&a.ghsa_id)
                ))
            }
            (true, None, None) => Verdict::Clear,
        }
    }
}

pub enum Verdict<'a> {
    /// No advisory names this action, or the version used is outside every range.
    Clear,
    /// The version used is in these advisories' ranges. `tag` is the release a pinned commit is.
    Affected { advisories: Vec<&'a ActionAdvisory>, tag: Option<String> },
    /// Why the version could not be matched.
    Unknown(String),
}

/// One action in the organization-wide inventory.
pub struct Row<'a> {
    /// The `uses:` path as first written, without the ref.
    pub name: String,
    pub repos: BTreeSet<&'a str>,
    pub workflows: usize,
    pub uses: usize,
    pub pinned: usize,
    pub refs: BTreeSet<String>,
    pub archived: Option<bool>,
    pub note: &'a str,
    /// Each advisory naming the action, with how many uses are in its range.
    pub advisories: Vec<(&'a ActionAdvisory, usize)>,
    /// Uses whose version could not be matched against the advisories.
    pub unknown: usize,
}

/// Every action used by the given workflows (repository name and analysis per file), with the
/// ones in an advisory's range first, then archived ones, then the most used.
pub fn inventory<'a>(supply: &Supply<'a>, files: impl IntoIterator<Item = (&'a str, &'a Analysis)>) -> Vec<Row<'a>> {
    let mut rows: BTreeMap<String, Row<'a>> = BTreeMap::new();
    for (repo, analysis) in files {
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for (_, u) in &analysis.uses {
            let Uses::Action { name, reference, pinned, .. } = u else { continue };
            let key = name.to_ascii_lowercase();
            let row = rows.entry(key.clone()).or_insert_with(|| Row {
                name: name.clone(),
                repos: BTreeSet::new(),
                workflows: 0,
                uses: 0,
                pinned: 0,
                refs: BTreeSet::new(),
                archived: supply.archived(name),
                note: supply.action_repo(name).map(|r| r.note.as_str()).unwrap_or(""),
                advisories: supply.named(name).into_iter().map(|a| (a, 0)).collect(),
                unknown: 0,
            });
            row.repos.insert(repo);
            row.workflows += usize::from(seen.insert(key));
            row.uses += 1;
            row.pinned += usize::from(*pinned);
            row.refs.insert(if *pinned { reference.get(..7).unwrap_or(reference).to_string() } else { reference.clone() });
            match supply.judge(name, reference, *pinned) {
                Verdict::Affected { advisories, .. } => {
                    for (a, n) in row.advisories.iter_mut() {
                        *n += usize::from(advisories.iter().any(|hit| std::ptr::eq(*hit, *a)));
                    }
                }
                Verdict::Unknown(_) if !row.advisories.is_empty() => row.unknown += 1,
                _ => {}
            }
        }
    }
    let mut out: Vec<Row> = rows.into_values().collect();
    out.sort_by_key(|r| {
        let hit = r.advisories.iter().any(|(_, n)| *n > 0);
        (!hit, r.archived != Some(true), std::cmp::Reverse(r.repos.len()), r.name.to_ascii_lowercase())
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adv(id: &str, package: &str, range: &str, patched: Option<&str>) -> ActionAdvisory {
        ActionAdvisory {
            ghsa_id: id.into(),
            severity: "high".into(),
            package: package.into(),
            range: range.into(),
            first_patched: patched.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn versions_are_padded_and_lose_their_v() {
        assert_eq!(parse_version("v45"), Some((45, 0, 0)));
        assert_eq!(parse_version("45"), Some((45, 0, 0)));
        assert_eq!(parse_version("v44.5.0"), Some((44, 5, 0)));
        assert_eq!(parse_version("V1.2"), Some((1, 2, 0)));
        for bad in ["main", "v1-beta", "1.2.3.4", "", "v", "1..2", "v1.x", "release-1", "99999999999999999999"] {
            assert_eq!(parse_version(bad), None, "{bad}");
        }
    }

    // Vectors checked against GitHub's own `affects=` matching.
    #[test]
    fn ranges_match_like_github() {
        let tj = "<= 45.0.7";
        for affected in ["v45", "45", "v44.5.0", "v41", "v45.0.7"] {
            assert_eq!(in_range(tj, parse_version(affected).unwrap()), Some(true), "{affected}");
        }
        for clear in ["v46", "v45.0.8", "v46.0.1"] {
            assert_eq!(in_range(tj, parse_version(clear).unwrap()), Some(false), "{clear}");
        }
        // @v40 is in both tj-actions/changed-files advisories.
        let v40 = parse_version("v40").unwrap();
        assert_eq!((in_range("<= 45.0.7", v40), in_range("< 41", v40)), (Some(true), Some(true)));
        // Comma-joined ranges: every part holds.
        let sl = ">= 6.0.0, < 8.3.1";
        assert_eq!(in_range(sl, (6, 0, 0)), Some(true));
        assert_eq!(in_range(sl, (8, 3, 0)), Some(true));
        assert_eq!(in_range(sl, (8, 3, 1)), Some(false));
        assert_eq!(in_range(sl, (5, 9, 9)), Some(false));
        assert_eq!(in_range(">= 87, < 90", parse_version("v89").unwrap()), Some(true));
        assert_eq!(in_range(">= 87, < 90", parse_version("v90").unwrap()), Some(false));
        // `= 1` with no patched version (reviewdog/action-setup): only @v1 is in it.
        assert_eq!(in_range("= 1", parse_version("v1").unwrap()), Some(true));
        assert_eq!(in_range("= 1", parse_version("v1.0.1").unwrap()), Some(false));
        for bad in ["", "~> 1", "<= 1.0.0-rc1", "<= 1, junk", "45.0.7"] {
            assert_eq!(in_range(bad, (1, 0, 0)), None, "{bad}");
        }
    }

    #[test]
    fn a_pinned_commit_is_the_longest_version_tag_on_it() {
        // From tj-actions/changed-files: two tags on one commit.
        let tags = [
            ("v12.2", "00f80efd45353091691a96565de08f4f50c685f8"),
            ("v2.0.1", "00f80efd45353091691a96565de08f4f50c685f8"),
            ("v45", "48d8f15b2aaa3d255ca5af3eba4870f807ce6b3c"),
            ("v45.0.7", "a284dc1814e3fd07f2e34267fc8f81227ed29fb8"),
            ("v1.0.0", "1111111111111111111111111111111111111111"),
            ("v1.0.0-rc.1", "1111111111111111111111111111111111111111"),
        ];
        assert_eq!(tag_for_commit(&tags, "00F80EFD45353091691A96565DE08F4F50C685F8"), Some("v2.0.1"));
        assert_eq!(tag_for_commit(&tags, "a284dc1814e3fd07f2e34267fc8f81227ed29fb8"), Some("v45.0.7"));
        assert_eq!(tag_for_commit(&tags, "1111111111111111111111111111111111111111"), Some("v1.0.0"), "a pre-release is not a version");
        assert_eq!(tag_for_commit(&tags, "2222222222222222222222222222222222222222"), None);
    }

    #[test]
    fn short_tags_say_how_they_are_read() {
        assert_eq!(padded("v4").as_deref(), Some("4.0.0"));
        assert_eq!(padded("4.1").as_deref(), Some("4.1.0"));
        assert_eq!((padded("v4.1.3"), padded("main"), padded("v1-beta")), (None, None, None));
    }

    #[test]
    fn advisory_text_cannot_break_code_spans_or_reach_a_terminal() {
        assert_eq!(plain(">= 1.0.0`x`, < 1.4.1\u{1b}[31m\u{202e}"), ">= 1.0.0 x , < 1.4.1 [31m");
        assert_eq!(plain("GHSA-2222-2222-2222"), "GHSA-2222-2222-2222");
    }

    #[test]
    fn packages_match_the_whole_path_or_the_repository() {
        assert!(names("super-linter/super-linter", "super-linter/super-linter/slim"));
        assert!(names("super-linter/super-linter/slim", "Super-Linter/super-linter/slim"));
        assert!(!names("super-linter/super-linter/slim", "super-linter/super-linter"));
        assert!(names("Samsung/CredSweeper", "samsung/credsweeper"));
        assert!(!names("tj-actions/changed-files", "tj-actions/changed-files-x"));
    }

    #[test]
    fn ghsa_ids_have_githubs_shape() {
        assert!(ghsa_ok("GHSA-mrrh-fwg8-r2c3"));
        for bad in
            ["GHSA-mrrh-fwg8-r2c", "GHSA-MRRH-fwg8-r2c3", "GHSA-aaaa-bbbb-cccc", "ghsa-mrrh-fwg8-r2c3", "GHSA-mrrh-fwg8-r2c3-", "x\"><b>"]
        {
            assert!(!ghsa_ok(bad), "{bad}");
        }
    }

    fn judge<'a>(snap: &'a Snapshot, uses: &str, reference: &str, pinned: bool) -> Verdict<'a> {
        Supply::new(snap).judge(uses, reference, pinned)
    }

    #[test]
    fn advisories_are_found_by_path_or_repository_in_the_snapshots_order() {
        let snap = Snapshot {
            action_advisories: Some(vec![
                adv("GHSA-2222-2222-2222", "super-linter/super-linter/slim", "< 1", None),
                adv("GHSA-3333-3333-3333", "Super-Linter/Super-Linter", "< 1", None),
                adv("GHSA-4444-4444-4444", "super-linter/super-linter/slim", "< 2", None),
                adv("GHSA-5555-5555-5555", "other/action", "< 1", None),
            ]),
            ..Default::default()
        };
        let supply = Supply::new(&snap);
        let ids = |uses: &str| supply.named(uses).iter().map(|a| a.ghsa_id.clone()).collect::<Vec<_>>();
        assert_eq!(ids("super-linter/super-linter/SLIM"), ["GHSA-2222-2222-2222", "GHSA-3333-3333-3333", "GHSA-4444-4444-4444"]);
        assert_eq!(ids("super-linter/super-linter"), ["GHSA-3333-3333-3333"]);
        assert!(ids("super-linter/super-linter-x").is_empty());
        // The index agrees with `names` on every pair.
        for uses in ["super-linter/super-linter/slim", "super-linter/super-linter", "other/action/sub", "x/y"] {
            let slow: Vec<String> =
                snap.action_advisories.iter().flatten().filter(|a| names(&a.package, uses)).map(|a| a.ghsa_id.clone()).collect();
            assert_eq!(ids(uses), slow, "{uses}");
        }
    }

    #[test]
    fn unmatchable_versions_are_unknown_never_clear() {
        let sha = "a284dc1814e3fd07f2e34267fc8f81227ed29fb8";
        let mut snap = Snapshot {
            action_advisories: Some(vec![
                adv("GHSA-mrrh-fwg8-r2c3", "tj-actions/changed-files", "<= 45.0.7", Some("46.0.1")),
                adv("GHSA-mcph-m25j-8j63", "tj-actions/changed-files", "< 41", Some("41")),
            ]),
            ..Default::default()
        };
        let ids = |v: Verdict| match v {
            Verdict::Affected { advisories, tag } => (advisories.iter().map(|a| a.ghsa_id.clone()).collect::<Vec<_>>(), tag),
            _ => panic!("not affected"),
        };
        let unknown = |v: Verdict| matches!(v, Verdict::Unknown(_));
        assert_eq!(ids(judge(&snap, "tj-actions/changed-files", "v40", false)).0.len(), 2);
        assert!(matches!(judge(&snap, "tj-actions/changed-files", "v46", false), Verdict::Clear));
        assert!(matches!(judge(&snap, "actions/checkout", "main", false), Verdict::Clear), "no advisory names it");
        assert!(unknown(judge(&snap, "tj-actions/changed-files", "main", false)));
        assert!(unknown(judge(&snap, "tj-actions/changed-files", "v1-beta", false)));
        assert!(unknown(judge(&snap, "tj-actions/changed-files", sha, true)), "tags not read");
        let mut tags = BTreeMap::new();
        tags.insert(sha.to_string(), Some("v45.0.7".to_string()));
        tags.insert("b".repeat(40), None);
        snap.action_repos =
            Some(vec![ActionRepo { name: "tj-actions/changed-files".into(), pinned_tags: Some(tags), ..Default::default() }]);
        assert_eq!(
            ids(judge(&snap, "tj-actions/changed-files", sha, true)),
            (vec!["GHSA-mrrh-fwg8-r2c3".to_string()], Some("v45.0.7".into()))
        );
        assert!(unknown(judge(&snap, "tj-actions/changed-files", &"b".repeat(40), true)), "no tag on the commit");
        assert!(unknown(judge(&snap, "tj-actions/changed-files", &"c".repeat(40), true)), "commit not looked up");
        snap.action_advisories.as_mut().unwrap().push(adv("GHSA-2222-2222-2222", "x/y", "~ 2", None));
        assert!(unknown(judge(&snap, "x/y", "v2", false)), "a range that cannot be read");
        snap.action_advisories = None;
        assert!(unknown(judge(&snap, "x/y", "v2", false)), "an older snapshot");
    }
}

#[cfg(test)]
mod span_tests {
    use super::*;

    #[test]
    fn short_tags_span_their_series() {
        assert_eq!(span("v1"), Some(((1, 0, 0), (2, 0, 0))));
        assert_eq!(span("1.2"), Some(((1, 2, 0), (1, 3, 0))));
        assert_eq!((span("v1.2.3"), span("main")), (None, None));
        let v1 = span("v1").unwrap();
        assert_eq!(span_meets(">= 1.1.0", v1), Some(true));
        assert_eq!(span_meets("> 1.4.0, < 1.4.2", v1), Some(true), "only 1.4.1, the patch after a bound");
        assert_eq!(span_meets("> 1.4.0, < 1.4.1", v1), Some(false), "nothing between");
        assert_eq!(span_meets(">= 2.0.0", v1), Some(false));
        assert_eq!(span_meets("= 1.4.0", span("v1.3").unwrap()), Some(false));
        assert_eq!(span_meets("~ 1", v1), None);
    }
}
