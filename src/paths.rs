//! Attack paths: how separate findings combine into one route an attacker could take, and which
//! fix closes it.
//!
//! A path is a pure function of the snapshot and the audit: no network, no guessing, and no effect
//! on findings, the score, exit codes, SARIF or baselines. Each rule is one known pattern. Three
//! things keep it honest:
//!
//! - **Links connect.** A rule builds routes, and each step of a route is about the same
//!   repository, job, runner group or person as the next one.
//! - **Unknown is neither a path nor its absence.** A step that rests only on something that
//!   could not be read or settled makes the route "not assessed", never a path and never nothing.
//! - **A fix is credited only if nothing goes round it.** Every way through a step is a link of
//!   its own, built from the snapshot whether or not the other links are there. A fix is credited
//!   for a path only when, in every route that holds or may hold, it closes every link of one
//!   step. A link lists a fix only when applying that fix, as the path's advice words it, takes
//!   the link out of the snapshot; a test applies each fix to the demo to check this.
//!
//! Nothing here renders: `report.rs` does. Names from GitHub are plain text here, with backticks
//! and control characters taken out, and are escaped where they are rendered.

mod jobs;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use serde::Serialize;
use serde_json::Value;

use crate::checks::repos::{effective, plain_name, ruleset_ids};
use crate::checks::{self, plural, role_kind, Audit, Ctx, Hit, RoleKind, Severity};
use crate::model::{b, Repo, Runner, RunnerGroup, Snapshot};
use jobs::Token;

/// What `find` found, for the report, the terminal and findings.json.
#[derive(Debug, Clone, Serialize)]
pub struct Paths {
    /// How many known patterns were looked for.
    pub rules: usize,
    pub found: Vec<Path>,
    /// Rules that could not be assessed, in whole or in part.
    pub not_assessed: Vec<NotAssessed>,
    /// Repositories that were not looked at, one sentence each.
    pub limits: Vec<String>,
    /// Fixes that each close at least one path on their own, those that close the most first.
    pub fix_first: Vec<FixFirst>,
    /// What an empty list does and does not mean. Goes wherever the paths go.
    pub note: &'static str,
}

/// Said wherever paths are shown: no paths found is not "safe".
pub const NOTE: &str = "Shipshape looks for a few known patterns in the data it read, and nothing else. A path it does not list can still exist, and finding none does not mean there is none.";

#[derive(Debug, Clone, Serialize)]
pub struct Path {
    /// The rule's id, the same in every run.
    pub id: &'static str,
    pub title: &'static str,
    /// Who can take the first step.
    pub who: &'static str,
    /// What they end up with.
    pub gains: &'static str,
    /// In order. Each step lists what was found for it, in the routes that hold.
    pub steps: Vec<Step>,
    /// Every place the whole path holds, as the things it runs through.
    pub routes: Vec<Vec<String>>,
    /// What has to be true beyond what Shipshape read.
    pub assumes: Vec<String>,
    /// Sets of fixes that close every route, including the ones that may hold. Any one set is
    /// enough and every fix in it is needed; a set of one is a fix credited on its own.
    pub breaks: Vec<Break>,
    pub references: Vec<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Step {
    pub title: &'static str,
    pub links: Vec<Link>,
}

/// One thing that lets an attacker through a step.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct Link {
    /// The failing check behind it. None when it rests on a setting or a file that no check fails.
    pub check: Option<&'static str>,
    /// The check's affected item, as the finding names it (for accepted risks).
    pub repo: String,
    pub item: String,
    /// The repository, person or setting, for display.
    pub subject: String,
    pub detail: String,
    /// Failing checks whose fix takes this link away. Any one is enough.
    pub fixes: Vec<&'static str>,
    /// Read from GitHub and settled. A route holds only when every step has a sure link; a link
    /// that is not sure may be a way through, so it keeps a fix for the others from being credited.
    pub sure: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Break {
    /// All of these together.
    pub checks: Vec<&'static str>,
    /// What to do for this path, one entry per check.
    pub how: Vec<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NotAssessed {
    pub id: &'static str,
    pub title: &'static str,
    /// True when the rule also found a path.
    pub partly: bool,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FixFirst {
    pub check: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    /// Ids of the paths this fix closes on its own.
    pub closes: Vec<&'static str>,
    /// What to do, as those paths word it.
    pub how: Vec<&'static str>,
}

/// One connected way from the first step to the last.
#[derive(Debug, Clone)]
struct Route {
    through: Vec<String>,
    /// Shared, not copied: one step's links can be the same list in thousands of routes.
    steps: Vec<Rc<Vec<Link>>>,
}

impl Route {
    fn holds(&self) -> bool {
        self.steps.iter().all(|links| links.iter().any(|l| l.sure))
    }

    /// Nothing read rules it out.
    fn live(&self) -> bool {
        self.steps.iter().all(|links| !links.is_empty())
    }
}

/// What a rule found.
#[derive(Default)]
struct Out {
    routes: Vec<Route>,
    /// What could not be read, and for which repositories or people.
    unread: BTreeMap<String, BTreeSet<String>>,
    /// Assumptions that depend on what was found.
    assumes: Vec<&'static str>,
}

impl Out {
    fn unread(&mut self, why: &str, subject: &str) {
        let list = self.unread.entry(why.to_string()).or_default();
        if !subject.is_empty() {
            list.insert(plain_name(subject));
        }
    }

    fn assume(&mut self, what: &'static str) {
        if !self.assumes.contains(&what) {
            self.assumes.push(what);
        }
    }
}

pub struct Rule {
    pub id: &'static str,
    pub title: &'static str,
    pub who: &'static str,
    pub gains: &'static str,
    pub steps: &'static [&'static str],
    pub assumes: &'static [&'static str],
    /// What to do for this path, by check. Every fix a link of this rule lists has an entry.
    pub how: &'static [(&'static str, &'static str)],
    pub references: &'static [&'static str],
    run: fn(&Cx, &mut Out),
}

/// Find the attack paths in an audited snapshot.
pub fn find(snap: &Snapshot, audit: &Audit) -> Paths {
    let cx = Cx::new(snap, audit);
    let rules = rules();
    let (mut found, mut not_assessed) = (Vec::new(), Vec::new());
    for rule in &rules {
        let mut out = Out::default();
        (rule.run)(&cx, &mut out);
        out.routes.retain(Route::live);
        // Routes that differ only in where they start share one reason: a runner group open to
        // thousands of public repositories gives one line, not one per repository.
        let mut by_rest: HashMap<&[String], Vec<&Route>> = HashMap::new();
        for r in out.routes.iter().filter(|r| !r.holds()) {
            by_rest.entry(r.through.get(1..).unwrap_or_default()).or_default().push(r);
        }
        let unsettled: Vec<String> = by_rest.into_iter().map(|(rest, routes)| unsettled(rest, &routes)).collect();
        for why in unsettled {
            out.unread(&why, "");
        }
        let holds = out.routes.iter().any(Route::holds);
        if !out.unread.is_empty() {
            let reasons =
                out.unread.iter().map(|(why, who)| if who.is_empty() { format!("{why}.") } else { format!("{why}: {}.", names(who)) });
            not_assessed.push(NotAssessed { id: rule.id, title: rule.title, partly: holds, reasons: reasons.collect() });
        }
        if holds {
            found.push(path(rule, &out));
        }
    }
    let fix_first = fix_first(audit, &found);
    Paths { rules: rules.len(), found, not_assessed, limits: limits(snap), fix_first, note: NOTE }
}

/// "Through a, b → runner group x → c, not settled: ...", for routes that share all but their start.
fn unsettled(rest: &[String], routes: &[&Route]) -> String {
    const SHOWN: usize = 4;
    let (mut lists, mut seen) = (HashSet::new(), HashSet::new());
    let mut open: Vec<&Link> = Vec::new();
    for r in routes {
        for links in r.steps.iter().filter(|links| !links.iter().any(|l| l.sure)) {
            if lists.insert(Rc::as_ptr(links)) {
                open.extend(links.iter().filter(|l| seen.insert(*l)));
            }
        }
    }
    let mut shown: Vec<String> = open.iter().take(SHOWN).map(|l| format!("{}: {}", l.subject, l.detail)).collect();
    if open.len() > SHOWN {
        shown.push(format!("and {} more", open.len() - SHOWN));
    }
    let mut distinct = HashSet::new();
    let starts: Vec<&str> = routes.iter().filter_map(|r| r.through.first()).map(String::as_str).filter(|s| distinct.insert(*s)).collect();
    let start = match starts.as_slice() {
        [one] => one.to_string(),
        _ => names(&starts).replace('`', ""),
    };
    let through: Vec<&str> = std::iter::once(start.as_str()).chain(rest.iter().map(String::as_str)).collect();
    format!("Through {}, not settled: {}", through.join(" → "), shown.join("; "))
}

/// "`a`, `b` and 3 more".
pub fn names<T: AsRef<str>>(list: impl IntoIterator<Item = T>) -> String {
    const SHOWN: usize = 5;
    let (mut shown, mut total) = (Vec::new(), 0);
    for n in list {
        // Each value is made plain first, so a backtick in a name cannot end the code span early.
        if total < SHOWN {
            shown.push(format!("`{}`", plain_name(n.as_ref())));
        }
        total += 1;
    }
    if total > SHOWN {
        shown.push(format!("{} more", total - SHOWN));
    }
    match shown.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        Some((last, _)) => last.clone(),
        None => String::new(),
    }
}

/// Repositories the rules could not look at.
fn limits(snap: &Snapshot) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(h) = checks::hidden_repos(snap) {
        out.push(h.sentence());
    }
    // An archived repository takes no pushes, pull requests or workflow runs, so it is no part of a path.
    let skipped = snap.repos.iter().filter(|r| !r.active() && !r.archived).count();
    if skipped > 0 {
        let them = if skipped == 1 { "it" } else { "them" };
        out.push(format!(
            "{} not inspected in this run, so no path through {them} was looked for.",
            plural(skipped, "repository was", "repositories were")
        ));
    }
    out
}

fn path(rule: &Rule, out: &Out) -> Path {
    let holding: Vec<&Route> = out.routes.iter().filter(|r| r.holds()).collect();
    let steps = rule
        .steps
        .iter()
        .enumerate()
        .map(|(i, title)| {
            let mut seen = HashSet::new();
            let mut lists = HashSet::new();
            let mut links: Vec<Link> = holding
                .iter()
                .map(|r| &r.steps[i])
                .filter(|s| lists.insert(Rc::as_ptr(s)))
                .flat_map(|s| s.iter())
                .filter(|l| seen.insert(*l))
                .cloned()
                .collect();
            links.sort_by_key(|l| !l.sure);
            Step { title, links }
        })
        .collect();
    Path {
        id: rule.id,
        title: rule.title,
        who: rule.who,
        gains: rule.gains,
        steps,
        routes: holding.iter().map(|r| r.through.clone()).collect(),
        assumes: rule.assumes.iter().chain(&out.assumes).map(|a| a.to_string()).collect(),
        breaks: breaks(rule, &out.routes),
        references: rule.references.to_vec(),
    }
}

/// The sets of up to three fixes that close every route, including the ones that only may hold.
/// No set contains another: each of its fixes is needed.
fn breaks(rule: &Rule, routes: &[Route]) -> Vec<Break> {
    const SHOWN: usize = 6;
    const MOST: usize = 12;
    let mut lists = HashSet::new();
    let all: BTreeSet<&'static str> = routes
        .iter()
        .flat_map(|r| &r.steps)
        .filter(|s| lists.insert(Rc::as_ptr(s)))
        .flat_map(|s| s.iter())
        .flat_map(|l| l.fixes.iter().copied())
        .collect();
    let all: Vec<&'static str> = all.into_iter().take(MOST).collect();
    let mut enough: Vec<Vec<&'static str>> = Vec::new();
    let mut sets: Vec<Vec<&'static str>> = vec![vec![]];
    for _ in 0..3 {
        // Every set one larger, in order, so none comes up twice.
        sets = sets
            .iter()
            .flat_map(|set| all.iter().filter(|f| set.last().is_none_or(|last| last < *f)).map(|f| [set.as_slice(), &[*f]].concat()))
            .filter(|set| !enough.iter().any(|e| e.iter().all(|f| set.contains(f))))
            .collect();
        let (closing, rest): (Vec<_>, Vec<_>) = sets.into_iter().partition(|set| {
            let mut memo: HashMap<*const Vec<Link>, bool> = HashMap::new();
            routes.iter().all(|r| {
                r.steps
                    .iter()
                    .any(|s| *memo.entry(Rc::as_ptr(s)).or_insert_with(|| s.iter().all(|l| l.fixes.iter().any(|f| set.contains(f)))))
            })
        });
        enough.extend(closing);
        sets = rest;
    }
    enough.truncate(SHOWN);
    let how = |c: &&'static str| rule.how.iter().find(|(id, _)| id == c).map_or("", |(_, how)| *how);
    enough.into_iter().map(|checks| Break { how: checks.iter().map(how).collect(), checks }).collect()
}

/// The fixes credited on their own, those that close the most paths first; severity decides between equals.
fn fix_first(audit: &Audit, found: &[Path]) -> Vec<FixFirst> {
    let mut out: Vec<FixFirst> = audit
        .failed()
        .filter_map(|f| {
            let mut how = Vec::new();
            let mut closes = Vec::new();
            for p in found {
                if let Some(b) = p.breaks.iter().find(|b| b.checks == [f.id]) {
                    closes.push(p.id);
                    if !how.contains(&b.how[0]) {
                        how.push(b.how[0]);
                    }
                }
            }
            (!closes.is_empty()).then_some(FixFirst { check: f.id, title: f.title, severity: f.severity, closes, how })
        })
        .collect();
    out.sort_by_key(|f| (std::cmp::Reverse(f.closes.len()), f.severity, f.check));
    out
}

/// Whether something holds, as far as was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tri {
    Yes,
    No,
    Unknown,
}

/// What the rules read, and the helpers they share.
struct Cx<'a> {
    snap: &'a Snapshot,
    ctx: Ctx<'a>,
    /// (check, repository, item in lower case) for every failing item; an organization-wide
    /// failing check has an empty repository and item.
    failing: HashSet<(&'static str, String, String)>,
    /// The places in workflow files that ACT-001 and ACT-002 list, by check and repository.
    hits: HashMap<(&'static str, &'a str), Vec<&'a Hit>>,
    /// The job structure of each repository's workflow files, in order. None where a file could
    /// not be read job by job.
    files: HashMap<&'a str, Vec<Option<jobs::File>>>,
    dotcom: bool,
    /// Why private or internal repositories this token could not see may be part of a route,
    /// without the full stop. None when the list is complete, or only unconfirmed (`limits` says that).
    hidden: Option<String>,
}

/// A place in a workflow where an outsider may get commands into a job.
struct Entry {
    link: Link,
    /// Index of the workflow file, and of the job in it.
    file: usize,
    job: Option<usize>,
}

impl<'a> Cx<'a> {
    fn new(snap: &'a Snapshot, audit: &'a Audit) -> Self {
        let ctx = Ctx::new(snap);
        let mut failing = HashSet::new();
        let mut hits: HashMap<(&'static str, &'a str), Vec<&'a Hit>> = HashMap::new();
        for f in audit.failed() {
            if f.items.is_empty() {
                failing.insert((f.id, String::new(), String::new()));
            }
            for i in &f.items {
                failing.insert((f.id, i.repo.clone(), i.name.to_lowercase()));
                if matches!(f.id, "ACT-001" | "ACT-002") {
                    hits.entry((f.id, i.repo.as_str())).or_default().extend(&i.hits);
                }
            }
        }
        let files = snap
            .repos
            .iter()
            .filter_map(|r| {
                let read = ctx.readings(r)?;
                Some((r.name.as_str(), r.workflows.iter().flatten().zip(read).map(|(f, rd)| jobs::read_with(&f.text, rd)).collect()))
            })
            .collect();
        let hidden = match checks::hidden_repos(snap) {
            Some(h @ (checks::Hidden::Count(_) | checks::Hidden::Unknown)) => Some(h.sentence().trim_end_matches('.').to_string()),
            _ => None,
        };
        Cx { snap, ctx, failing, hits, files, dotcom: crate::github::is_dotcom(&snap.api_url), hidden }
    }

    /// Repositories something can happen in: inspected, not archived, with commits.
    fn live(&self) -> impl Iterator<Item = &'a Repo> + '_ {
        self.snap.repos.iter().filter(|r| r.active() && !r.archived && !r.empty)
    }

    fn fails(&self, id: &'static str, repo: &str, item: &str) -> bool {
        self.failing.contains(&(id, repo.to_string(), item.to_lowercase()))
    }

    /// A sure link. A check that does not fail for this item is neither cited nor offered as a fix.
    fn link(&self, check: &'static str, repo: &str, item: &str, subject: &str, detail: impl Into<String>, fixes: &[&'static str]) -> Link {
        let cited = self.fails(check, repo, item);
        Link {
            check: cited.then_some(check),
            repo: if cited { repo.to_string() } else { String::new() },
            item: if cited { item.to_string() } else { String::new() },
            subject: plain_name(subject),
            detail: detail.into(),
            fixes: fixes.iter().copied().filter(|f| self.fails(f, repo, item) || self.fails(f, "", "")).collect(),
            sure: true,
        }
    }

    /// A link about a repository, named as per-repository findings name it.
    fn repo_link(&self, check: &'static str, r: &Repo, detail: impl Into<String>, fixes: &[&'static str]) -> Link {
        self.link(check, &r.name, &r.name, &r.name, detail, fixes)
    }

    /// A link that rests on no check, and that no fix closes.
    fn note(&self, subject: &str, detail: impl Into<String>) -> Link {
        Link {
            check: None,
            repo: String::new(),
            item: String::new(),
            subject: plain_name(subject),
            detail: detail.into(),
            fixes: vec![],
            sure: true,
        }
    }

    fn actions_on(&self, r: &Repo) -> Tri {
        if checks::org_actions_off(self.snap) {
            return Tri::No;
        }
        match r.actions_permissions.as_ref().map(|p| b(p, "enabled")) {
            Some(Some(true)) => Tri::Yes,
            Some(Some(false)) => Tri::No,
            _ => Tri::Unknown,
        }
    }

    /// `none`, `read`, `write` or `admin`.
    fn base(&self) -> Option<&'a str> {
        self.snap.org.get("default_repository_permission").and_then(Value::as_str)
    }

    /// Where ACT-001 or ACT-002 lists a place an outsider may get commands into a job that runs with
    /// the repository's own access. Err when the repository's workflows could not be read.
    fn entries(&self, r: &Repo) -> Result<Vec<Entry>, ()> {
        let analyses = self.ctx.workflows(r).ok_or(())?;
        let files = self.files.get(r.name.as_str()).ok_or(())?;
        let mut out = Vec::new();
        let index: HashMap<&str, usize> = analyses.iter().enumerate().map(|(n, (p, _))| (p.as_str(), n)).collect();
        // The expressions on each line, per file, built once: a file can have thousands.
        let mut exprs_at: HashMap<usize, HashMap<usize, Vec<&str>>> = HashMap::new();
        // Every hit on a line gives the same entry, and one line can hold thousands of them.
        let mut done: HashSet<(&str, usize, usize)> = HashSet::new();
        for check in ["ACT-001", "ACT-002"] {
            for hit in self.hits.get(&(check, r.name.as_str())).into_iter().flatten() {
                let Some(&n) = index.get(hit.path.as_str()) else { continue };
                if !done.insert((check, n, hit.line)) {
                    continue;
                }
                let (path, a) = &analyses[n];
                let file = files.get(n).and_then(Option::as_ref);
                // An expression Shipshape does not place on an event, on a workflow it may start.
                let mut unplaced = false;
                let events: Vec<&str> = if check == "ACT-001" {
                    a.privileged_triggers.clone()
                } else {
                    let at = exprs_at.entry(n).or_insert_with(|| {
                        let mut m: HashMap<usize, Vec<&str>> = HashMap::new();
                        for (l, e) in &a.injections {
                            m.entry(*l).or_default().push(e.as_str());
                        }
                        m
                    });
                    let mut ev: Vec<&str> = Vec::new();
                    for e in at.get(&hit.line).into_iter().flatten() {
                        match events_behind(e) {
                            Some(list) => ev.extend(list),
                            None => unplaced = true,
                        }
                    }
                    ev.sort_unstable();
                    ev.dedup();
                    ev.retain(|e| file.is_none_or(|f| f.has(e)));
                    if !ev.is_empty() {
                        unplaced = false;
                    } else if unplaced {
                        ev = file
                            .map(|f| f.triggers.iter().map(String::as_str).filter(|t| !QUIET.contains(t)).collect())
                            .unwrap_or_default();
                        unplaced = !ev.is_empty() || file.is_none();
                    }
                    ev
                };
                if events.is_empty() && !unplaced {
                    continue;
                }
                let job = file.and_then(|f| f.job_at(hit.line));
                let j = file.zip(job).map(|(f, i)| &f.jobs[i]);
                let direct = events.iter().any(|e| matches!(*e, "issue_comment" | "issues" | "discussion" | "discussion_comment"));
                let target = events.contains(&"pull_request_target");
                let blocked = target && self.dotcom && r.is_public();
                let why_not = if unplaced {
                    Some("Shipshape does not know which events fill this expression, or who can start them")
                } else if !direct && blocked {
                    Some("GitHub blocks `pull_request_target` in public repositories unless an Actions policy allows it, and Shipshape does not read those policies")
                } else if !direct && !target {
                    Some("whether an outsider can start it depends on the workflow run it follows")
                } else if j.is_none() {
                    Some("which job it belongs to could not be told")
                } else if j.is_some_and(|j| j.gated || j.conditional_at(hit.line)) || file.is_some_and(|f| f.label_only) {
                    Some("a condition or a label may decide who can start it")
                } else {
                    None
                };
                let short = plain_name(path.rsplit('/').next().unwrap_or(path));
                let what =
                    if check == "ACT-001" { "checks out the pull request's code" } else { "puts text an outsider wrote into a script" };
                let on: Vec<String> = events.iter().map(|e| format!("`{}`", plain_name(e))).collect();
                let on = if on.is_empty() { "events that could not be read".to_string() } else { on.join(", ") };
                let mut detail = format!("`{short}` line {} {what}, on {on}", hit.line);
                if let Some(why) = why_not {
                    detail = format!("{detail}; {why}");
                }
                let link = self.repo_link(check, r, detail, &[check]);
                out.push(Entry { link: Link { sure: why_not.is_none(), ..link }, file: n, job });
            }
        }
        Ok(out)
    }

    fn job(&self, r: &Repo, file: usize, job: Option<usize>) -> Option<(&jobs::File, &jobs::Job)> {
        let f = self.files.get(r.name.as_str())?.get(file)?.as_ref()?;
        Some((f, f.jobs.get(job?)?))
    }

    fn workflow_name(&self, r: &Repo, file: usize) -> String {
        let path = r.workflows.as_ref().and_then(|w| w.get(file)).map_or("", |w| w.path.as_str());
        plain_name(path.rsplit('/').next().unwrap_or(path))
    }
}

impl Link {
    fn unsure(mut self) -> Link {
        self.sure = false;
        self
    }
}

/// The events whose payload fills an expression with text an outsider wrote, in a run that has
/// the repository's own access. An `env.` value could hold any of them. None for an expression
/// this does not place.
fn events_behind(expr: &str) -> Option<&'static [&'static str]> {
    const ANY: &[&str] = &["discussion", "discussion_comment", "issue_comment", "issues", "pull_request_target", "workflow_run"];
    Some(if !expr.contains("github.") {
        ANY
    } else if expr.contains("workflow_run.") {
        &["workflow_run"]
    } else if expr.contains("pull_request.") || expr.contains("head_ref") {
        &["pull_request_target"]
    } else if expr.contains("comment.body") {
        &["discussion_comment", "issue_comment"]
    } else if expr.contains("event.issue.") {
        &["issue_comment", "issues"]
    } else if expr.contains("event.discussion.") {
        &["discussion", "discussion_comment"]
    } else if expr.contains("event.changes.") {
        // The old title or body of an edited issue, comment, discussion or pull request.
        &["discussion", "discussion_comment", "issue_comment", "issues", "pull_request_target"]
    } else if expr.contains("head_commit.") || expr.contains("event.commits") {
        // Commit messages and the like take a push, which takes write access.
        &[]
    } else if expr.contains("event.review.") || expr.contains("event.review_comment.") {
        // A review of a pull request from a fork runs with a read-only token and no secrets.
        &[]
    } else {
        return None;
    })
}

/// Events whose runs give an outsider no write token and no secrets, or that only someone with
/// write access can start.
const QUIET: &[&str] =
    &["pull_request", "pull_request_review", "pull_request_review_comment", "push", "schedule", "workflow_dispatch", "merge_group"];

const DOC_HARDEN: &str =
    "https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions";
const DOC_POLICY: &str = "https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/enabling-features-for-your-repository/managing-github-actions-settings-for-a-repository";
const DOC_RUNNER_GROUPS: &str = "https://docs.github.com/en/actions/hosting-your-own-runners/managing-self-hosted-runners/managing-access-to-self-hosted-runners-using-groups";
const DOC_TOKEN: &str = "https://docs.github.com/en/actions/security-for-github-actions/security-guides/automatic-token-authentication";
const DOC_BP: &str = "https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches";
const DOC_2FA: &str = "https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-two-factor-authentication-for-your-organization/requiring-two-factor-authentication-in-your-organization";
const DOC_ROLES: &str =
    "https://docs.github.com/en/organizations/managing-peoples-access-to-your-organization-with-roles/roles-in-an-organization";
const DOC_FORK: &str =
    "https://docs.github.com/en/organizations/managing-organization-settings/managing-the-forking-policy-for-your-organization";

const POLICIES: &str = "The workflows involved are switched on and no Actions policy stops them. Shipshape does not read either.";
const FIX_CHECKOUT: &str =
    "Stop checking out pull request code in the privileged workflows listed, or limit those jobs to branches of this repository.";
const FIX_INJECTION: &str = "Pass outsiders' text to the scripts listed through environment variables instead of `${{ }}`.";
const FIRST_MERGED: &str =
    "Where approval is asked only of first-time contributors, the stranger first gets one change merged, however small.";
const RUNS_IT: &str =
    "Where a workflow checks out a pull request's code, a later step runs something from it, such as a build or an install script.";

/// The known patterns, in the order the report shows them.
pub fn rules() -> Vec<Rule> {
    vec![
        Rule {
            id: "PATH-001",
            title: "A stranger's pull request reaches private repositories through a shared runner",
            who: "Anyone with a GitHub account",
            gains: "The code, secrets and tokens of private repositories whose jobs run on the same machine",
            steps: &[
                "Their code runs on a self-hosted runner without anyone approving it",
                "The runner group takes jobs from the public repository and keeps its machines between jobs",
                "Private repositories send their jobs to the same group",
            ],
            assumes: &[
                "The jobs involved are sent to the same machine. Shipshape does not compare runner labels.",
                "Nothing outside GitHub wipes the machine between jobs.",
                POLICIES,
            ],
            how: &[
                ("ACT-015", "On the public repositories listed, require approval for all external contributors. Requiring it only of first-time contributors still lets in anyone who has had one change merged."),
                ("ACT-016", "Turn off access for public repositories in the runner groups listed, or limit them to selected private repositories."),
                ("ACT-001", FIX_CHECKOUT),
                ("ACT-002", FIX_INJECTION),
            ],
            references: &[DOC_RUNNER_GROUPS, DOC_POLICY],
            run: shared_runner,
        },
        Rule {
            id: "PATH-002",
            title: "A stranger's comment or pull request changes the default branch",
            who: "Anyone with a GitHub account",
            gains: "Their own code on the default branch of a public repository",
            steps: &[
                "They get commands into a job that runs with the repository's own access",
                "That job's token can change the repository's code",
                "The default branch takes the change without a review",
            ],
            assumes: &["Nothing else in the workflow keeps outsiders from starting the job.", RUNS_IT, POLICIES],
            how: &[
                ("ACT-001", FIX_CHECKOUT),
                ("ACT-002", FIX_INJECTION),
                ("ACT-005", "Make the default workflow token read-only (Settings → Actions → General → Workflow permissions)."),
                ("ACT-008", "Replace `write-all` with the permissions the job needs, without `contents: write`."),
            ],
            references: &[DOC_HARDEN, DOC_TOKEN, DOC_BP],
            run: outsider_to_branch,
        },
        Rule {
            id: "PATH-003",
            title: "An account that can change code has no second factor",
            who: "Someone who gets the password of one of the accounts listed and gets past device verification",
            gains: "What the account can reach: the whole organization for an owner, otherwise the code of the repositories it can write to, and the Actions secrets their workflows can read",
            steps: &["The account has no second factor", "The account can change code or settings"],
            assumes: &[
                "The account's password leaks, is reused elsewhere or is phished. Nothing Shipshape read says that has happened.",
                "They also get past GitHub's device verification, which can ask an account without a second factor for a code sent by email when it signs in from a new device.",
                "The organization does not also require single sign-on through an identity provider. GitHub's API does not show whether it does; IAM-011 lists members without a linked identity.",
            ],
            how: &[
                ("IAM-001", "Require two-factor authentication for the organization. Members and outside collaborators without it lose access until they set it up, so warn people first."),
                ("IAM-002", "Have each person listed turn on two-factor authentication, then require it for the organization so the gap cannot reopen."),
            ],
            references: &[DOC_2FA, DOC_ROLES],
            run: no_second_factor,
        },
        Rule {
            id: "PATH-004",
            title: "Read access is enough to get a private repository's secrets",
            who: "Any member, or someone who takes over a member's account",
            gains: "The Actions secrets of the private repositories listed",
            steps: &[
                "Every member can read the repository",
                "Members can fork it",
                "A pull request from a fork gets the repository's secrets without anyone approving it",
                "There are secrets to take",
            ],
            assumes: &["Forking is not turned off in the repository itself. Shipshape reads only the organization's setting.", POLICIES],
            how: &[
                ("ACT-014", "Untick Send write tokens to workflows from pull requests and Send secrets and variables to workflows from pull requests, and keep Require approval for fork pull request workflows ticked, in the repositories listed and in the organization's settings."),
                ("ACT-001", FIX_CHECKOUT),
                ("ACT-002", FIX_INJECTION),
            ],
            references: &[DOC_POLICY, DOC_FORK],
            run: fork_of_private,
        },
    ]
}

const UNREAD_WORKFLOWS: &str = "Workflow files could not be read";

/// PATH-001
fn shared_runner(cx: &Cx, out: &mut Out) {
    let public: Vec<&Repo> = cx.live().filter(|r| r.is_public() && cx.actions_on(r) != Tri::No).collect();
    let victims = Rc::new(victims(cx));
    // A private repository this token could not see may send its jobs to a shared group.
    if public.is_empty() || (victims.is_empty() && cx.hidden.is_none()) {
        return;
    }
    let Some(runners) = cx.snap.org_runners.as_deref() else {
        out.unread("The organization's self-hosted runners could not be read", "");
        return;
    };
    let Some(groups) = cx.snap.runner_groups.as_deref() else {
        out.unread("The organization's runner groups could not be read", "");
        return;
    };
    if let Some(why) = &cx.hidden {
        if reaches_shared_runner(&public, runners, groups) {
            out.unread(why, "");
        }
    }
    if victims.is_empty() {
        return;
    }
    let victim_names: Vec<String> = victims.iter().map(|l| l.subject.clone()).collect();
    let victim_names = names(&victim_names).replace('`', "");
    // The first step depends only on the public repository: work it out once, when a group needs it.
    let mut firsts: Vec<Option<Rc<Vec<Link>>>> = vec![None; public.len()];
    let mut first = |i: usize, out: &mut Out| firsts[i].get_or_insert_with(|| Rc::new(stranger_runs(cx, public[i], out))).clone();
    // A runner in no group Shipshape read may be in one open to public repositories and every
    // private one. No fix it checks for closes that.
    let unmatched: Vec<String> = runners
        .iter()
        .filter(|r| r.runner_group_id.is_none_or(|id| !groups.iter().any(|g| g.id == id)) && r.ephemeral != Some(true))
        .map(|r| plain_name(&r.name))
        .collect();
    if !unmatched.is_empty() {
        let second = cx
            .note(
                "Runners",
                format!(
                    "{} could not be matched to a runner group, which may take jobs from public repositories, and may be kept between jobs",
                    names(&unmatched)
                ),
            )
            .unsure();
        for (i, p) in public.iter().enumerate() {
            let through = vec![plain_name(&p.name), "a runner group that could not be matched".into(), victim_names.clone()];
            let steps = vec![first(i, out), Rc::new(vec![second.clone()]), victims.clone()];
            out.routes.push(Route { through, steps });
        }
    }
    for g in groups.iter().filter(|g| g.visibility != "private" && g.allows_public() != Some(false)) {
        let name = plain_name(&g.name);
        let subject = format!("Runner group {name}");
        let second = if g.inherited {
            // Its runners are registered at the enterprise level, which Shipshape does not read.
            vec![cx.note(&subject, "is shared by the enterprise and may take jobs from public repositories; its runners are not in the organization's list").unsure()]
        } else {
            let members: Vec<&Runner> = runners.iter().filter(|r| r.runner_group_id == Some(g.id)).collect();
            let kept: Vec<String> = members.iter().filter(|r| r.ephemeral == Some(false)).map(|r| plain_name(&r.name)).collect();
            let unsaid = members.iter().any(|r| r.ephemeral.is_none());
            if kept.is_empty() && !unsaid {
                continue;
            }
            let mut detail = match kept.len() {
                0 => "takes jobs from public repositories; whether its runners are kept between jobs was not said".to_string(),
                n => format!(
                    "takes jobs from public repositories, and {} {} kept between jobs",
                    names(&kept),
                    if n == 1 { "is" } else { "are" }
                ),
            };
            let mut sure = !kept.is_empty();
            if g.allows_public().is_none() {
                detail.push_str("; whether it takes public repositories was not said");
                sure = false;
            }
            if g.restricted_to_workflows {
                detail.push_str("; it is limited to selected workflows, which Shipshape does not compare");
                sure = false;
            }
            let l = cx.link("ACT-016", "", &name, &subject, detail, &["ACT-016"]);
            vec![if sure { l } else { l.unsure() }]
        };
        let third = if g.visibility == "all" {
            victims.clone()
        } else {
            Rc::new(vec![cx.note(&subject, "which private repositories may use it is not collected").unsure()])
        };
        let selected = selected_set(g);
        for (i, &p) in public.iter().enumerate() {
            let open = group_open(g, selected.as_ref(), p);
            if open == Tri::No {
                continue;
            }
            let first = first(i, out);
            let second = Rc::new(second.iter().cloned().map(|l| if open == Tri::Yes { l } else { l.unsure() }).collect());
            let through = vec![plain_name(&p.name), format!("runner group {name}"), victim_names.clone()];
            out.routes.push(Route { through, steps: vec![first, second, third.clone()] });
        }
    }
}

/// The public repositories a `selected` runner group names, in lower case, built once per group.
fn selected_set(g: &RunnerGroup) -> Option<HashSet<String>> {
    g.public_repositories.as_ref().map(|list| list.iter().map(|n| n.to_lowercase()).collect())
}

/// Whether a runner group takes jobs from this public repository.
fn group_open(g: &RunnerGroup, selected: Option<&HashSet<String>>, p: &Repo) -> Tri {
    match (g.visibility.as_str(), selected) {
        ("all", _) => Tri::Yes,
        ("selected", Some(set)) if set.contains(&p.name.to_lowercase()) => Tri::Yes,
        ("selected", Some(_)) => Tri::No,
        _ => Tri::Unknown,
    }
}

/// Whether a public repository may get a job onto a self-hosted runner that private
/// repositories can share: a runner in no group Shipshape read, or a group that is not
/// private-only, may take public repositories, may take this one, and has a runner that may be
/// kept between jobs (or is the enterprise's, whose runners are not listed).
fn reaches_shared_runner(public: &[&Repo], runners: &[Runner], groups: &[RunnerGroup]) -> bool {
    let kept = |r: &&Runner| r.ephemeral != Some(true);
    if runners.iter().filter(kept).any(|r| r.runner_group_id.is_none_or(|id| !groups.iter().any(|g| g.id == id))) {
        return true;
    }
    groups.iter().filter(|g| g.visibility != "private" && g.allows_public() != Some(false)).any(|g| {
        let has_runner = g.inherited || runners.iter().filter(kept).any(|r| r.runner_group_id == Some(g.id));
        let selected = selected_set(g);
        has_runner && public.iter().any(|p| group_open(g, selected.as_ref(), p) != Tri::No)
    })
}

/// How an outsider's code gets to run on a self-hosted runner of a public repository, with
/// nobody approving it. A pull request's own workflow file can ask for any runner.
fn stranger_runs(cx: &Cx, p: &Repo, out: &mut Out) -> Vec<Link> {
    let mut links = Vec::new();
    match p.fork_pr_approval.as_ref().and_then(|v| v.get("approval_policy")).and_then(Value::as_str) {
        Some("first_time_contributors_new_to_github") => links.push(cx.repo_link(
            "ACT-015",
            p,
            "a pull request from anyone whose account is not new to GitHub runs workflows without approval",
            &["ACT-015"],
        )),
        // ACT-015 passes here, and one merged change is enough to get past it.
        Some("first_time_contributors") => {
            out.assume(FIRST_MERGED);
            links.push(cx.note(&p.name, "anyone who has had one change merged runs workflows without approval"));
        }
        Some("all_external_contributors") => {}
        _ => links.push(cx.note(&p.name, "whose pull requests need approval could not be read").unsure()),
    }
    // A privileged workflow does not wait for that approval.
    match cx.entries(p) {
        Err(()) => links.push(cx.note(&p.name, "its workflow files could not be read").unsure()),
        Ok(entries) => {
            for e in entries {
                match cx.job(p, e.file, e.job).map(|(_, j)| j.runner) {
                    Some(jobs::Runner::Hosted) => {}
                    Some(jobs::Runner::SelfHosted) => links.push(e.link),
                    _ => links
                        .push(Link { detail: format!("{}; the job may run on a self-hosted runner", e.link.detail), ..e.link }.unsure()),
                }
            }
        }
    }
    if cx.actions_on(p) == Tri::Unknown {
        links.push(cx.note(&p.name, "whether GitHub Actions is on could not be read").unsure());
        links = links.into_iter().map(Link::unsure).collect();
    }
    links
}

/// Private and internal repositories with a job that asks for a self-hosted runner, or may.
fn victims(cx: &Cx) -> Vec<Link> {
    let mut out = Vec::new();
    for r in cx.live().filter(|r| !r.is_public()) {
        let on = cx.actions_on(r);
        if on == Tri::No {
            continue;
        }
        let analyses = cx.ctx.workflows(r);
        let files = cx.files.get(r.name.as_str());
        let (mut sure, mut maybe) = (false, analyses.is_none());
        for (n, (_, a)) in analyses.into_iter().flatten().enumerate() {
            match files.and_then(|f| f.get(n)).and_then(Option::as_ref) {
                Some(f) => {
                    sure |= f.jobs.iter().any(|j| j.runner == jobs::Runner::SelfHosted);
                    maybe |= f.jobs.iter().any(|j| j.runner == jobs::Runner::Unknown);
                }
                None if a.self_hosted => sure = true,
                None => maybe = true,
            }
        }
        if sure {
            let l = cx.note(&r.name, "has a workflow job that asks for a self-hosted runner");
            out.push(if on == Tri::Yes { l } else { l.unsure() });
        } else if maybe {
            out.push(
                cx.note(&r.name, "may send a job to a self-hosted runner (a custom label, a group, an expression or an unread workflow)")
                    .unsure(),
            );
        }
    }
    out
}

/// PATH-002
fn outsider_to_branch(cx: &Cx, out: &mut Out) {
    for r in cx.live().filter(|r| r.is_public()) {
        let on = cx.actions_on(r);
        if on == Tri::No {
            continue;
        }
        let Ok(entries) = cx.entries(r) else {
            out.unread(UNREAD_WORKFLOWS, &r.name);
            continue;
        };
        if entries.is_empty() {
            continue;
        }
        let branch = Rc::new(branch_takes(cx, r));
        if branch.is_empty() {
            continue;
        }
        let mut by_job: BTreeMap<(usize, Option<usize>), Vec<Link>> = BTreeMap::new();
        for e in entries {
            by_job.entry((e.file, e.job)).or_default().push(if on == Tri::Yes { e.link } else { e.link.unsure() });
        }
        for ((file, job), first) in by_job {
            let token = token_writes(cx, r, file, job);
            if token.is_empty() {
                continue;
            }
            if first.iter().any(|l| l.check == Some("ACT-001")) {
                out.assume(RUNS_IT);
            }
            let through = vec![plain_name(&r.name), cx.workflow_name(r, file), plain_name(&r.default_branch)];
            out.routes.push(Route { through, steps: vec![first.into(), token.into(), branch.clone()] });
        }
    }
}

/// Whether the job's token can change the repository's code.
fn token_writes(cx: &Cx, r: &Repo, file: usize, job: Option<usize>) -> Vec<Link> {
    let name = cx.workflow_name(r, file);
    let Some((f, j)) = cx.job(r, file, job) else {
        return vec![cx.note(&r.name, format!("what the job's token in `{name}` may do could not be read")).unsure()];
    };
    let mut out = Vec::new();
    let token = j.token.or(f.token);
    if f.called() && token != Some(Token::NoWrite) {
        out.push(cx.note(&r.name, format!("`{name}` is a reusable workflow; its caller decides what the token may do")).unsure());
    } else {
        match token {
            Some(Token::NoWrite) => {}
            Some(Token::Unread) => {
                out.push(cx.note(&r.name, format!("the `permissions:` of the job in `{name}` could not be read")).unsure())
            }
            Some(Token::WriteAll) => {
                out.push(cx.repo_link("ACT-008", r, format!("`{name}` gives the job's token `write-all`"), &["ACT-008"]))
            }
            Some(Token::Contents) => out.push(cx.note(&r.name, format!("`{name}` gives the job's token `contents: write`"))),
            None => match r.actions_workflow.as_ref().and_then(|w| w.get("default_workflow_permissions")).and_then(Value::as_str) {
                Some("read") => {}
                Some("write") => {
                    out.push(cx.repo_link("ACT-005", r, "jobs without `permissions:` get a token that can write", &["ACT-005"]))
                }
                _ => out.push(cx.note(&r.name, "the default permission of the workflow token could not be read").unsure()),
            },
        }
    }
    // A secret can be a token that pushes too, and no fix to the workflow token touches it.
    if j.secrets {
        out.push(cx.note(&r.name, format!("the job in `{name}` also uses secrets, which may include a token that can push")).unsure());
    }
    out
}

/// GitHub Actions' own app on github.com, which a workflow's token acts as.
const ACTIONS_APP_ID: u64 = 15368;

/// What lets a change from a workflow's token onto the default branch with no review. Empty when
/// something read stops it.
fn branch_takes(cx: &Cx, r: &Repo) -> Vec<Link> {
    let branch = plain_name(&r.default_branch);
    let Some(e) = effective(r) else {
        return vec![cx.note(&r.name, format!("how `{branch}` is protected could not be read")).unsure()];
    };
    let rules = r.rules.as_deref().unwrap_or(&[]);
    let p = r.protection.as_ref().unwrap_or(&Value::Null);
    let kinds: Vec<&str> = rules.iter().map(|x| x["type"].as_str().unwrap_or("")).collect();
    let has = |k: &str| kinds.contains(&k);
    // Code owners must review only the files CODEOWNERS gives an owner, and Shipshape reads only
    // whether the file exists. Without the file the requirement asks for nothing.
    let owners = e.code_owner_review && r.files.as_ref().is_none_or(|f| f.codeowners);
    // A workflow's token gets past none of these; a bypass list is judged below.
    let hard = has("update")
        || p["lock_branch"]["enabled"].as_bool() == Some(true)
        || (p["restrictions"].is_object() && p["restrictions"]["apps"].as_array().is_none_or(Vec::is_empty));
    // These may stop it or not: a token can often meet a required check or sign a commit.
    const KNOWN: &[&str] = &["pull_request", "non_fast_forward", "deletion", "creation", "required_linear_history", "update"];
    let soft = e.status_checks
        || kinds.iter().any(|k| !KNOWN.contains(k))
        || p["required_signatures"]["enabled"].as_bool() == Some(true)
        || p["restrictions"].is_object();
    let mut out = Vec::new();
    let open = |check: &'static str, detail: String, sure: bool| {
        if sure {
            cx.repo_link(check, r, detail, &[])
        } else {
            let why = format!("; required checks or other rules on `{branch}` may stop it, and Shipshape does not judge them");
            cx.repo_link(check, r, format!("{detail}{why}"), &[]).unsure()
        }
    };
    if !e.protected {
        out.push(open("BP-001", format!("`{branch}` has no protection, so the token can push to it"), true));
    } else if hard {
        // Nothing but a bypass gets past.
    } else if !e.pull_request {
        out.push(open("BP-002", format!("`{branch}` takes direct pushes, so the token can push to it"), !soft));
    } else if e.approvals == 0 && !owners {
        out.push(open(
            "BP-003",
            format!("`{branch}` takes pull requests nobody approved, so the token can merge the stranger's own"),
            !soft,
        ));
    } else {
        if e.approvals == 0 {
            let detail = format!("`{branch}` asks only for code owners' review; CODEOWNERS may not cover every file, and Shipshape does not read its contents");
            out.push(cx.repo_link("BP-003", r, detail, &[]).unsure());
        } else {
            let can_approve = r.actions_workflow.as_ref().and_then(|w| b(w, "can_approve_pull_request_reviews"));
            if can_approve != Some(false) {
                let detail =
                    "a workflow may be able to approve the pull request itself; whether GitHub counts that approval is not settled";
                out.push(cx.repo_link("ACT-006", r, detail, &[]).unsure());
            }
        }
        // A code owner's approval goes stale the same way.
        if !e.dismiss_stale && !e.last_push_approval {
            out.push(cx.repo_link("BP-007", r, "an approval given to an earlier version still counts after new commits", &[]).unsure());
        }
    }
    // Who may skip the rules: the token is GitHub Actions' app.
    let mut bypass: Option<bool> = None;
    if let (Some(ids), Some(known)) = (ruleset_ids(rules), r.ruleset_bypass.as_deref()) {
        for k in known.iter().filter(|k| ids.contains(&k.id)) {
            for a in k.actors.iter().flatten().filter(|a| a.actor_type == "Integration") {
                let sure = cx.dotcom && a.actor_id == Some(ACTIONS_APP_ID);
                if sure || a.actor_id.is_none() || !cx.dotcom {
                    bypass = Some(bypass.unwrap_or(false) || sure);
                }
            }
        }
    }
    let apps = p["required_pull_request_reviews"]["bypass_pull_request_allowances"]["apps"].as_array().is_some_and(|l| !l.is_empty());
    match bypass {
        Some(true) => out.push(cx.note(&r.name, format!("GitHub Actions is on the bypass list of a ruleset on `{branch}`"))),
        Some(false) => {
            out.push(cx.note(&r.name, format!("an app on the bypass list of a ruleset on `{branch}` may be GitHub Actions")).unsure())
        }
        None if e.ruleset_bypass_unread => {
            out.push(cx.note(&r.name, format!("who may bypass the rulesets on `{branch}` could not be read")).unsure())
        }
        None if apps => {
            out.push(cx.note(&r.name, format!("an app allowed to bypass pull requests on `{branch}` may be GitHub Actions")).unsure())
        }
        None => {}
    }
    out
}

/// PATH-003
fn no_second_factor(cx: &Cx, out: &mut Out) {
    match cx.ctx.org_bool("two_factor_requirement_enabled") {
        Some(true) => return,
        Some(false) => {}
        None => return out.unread("Whether the organization requires two-factor authentication could not be read", ""),
    }
    let first = |login: &str| {
        vec![cx.link(
            "IAM-002",
            "",
            login,
            login,
            "has no second factor, and the organization does not require one",
            &["IAM-001", "IAM-002"],
        )]
    };
    // People who could not be listed: only requiring a second factor reaches them.
    let unlisted = |who: &str| {
        let detail = format!("{who} without a second factor could not be listed, and the organization does not require one");
        let first = cx.link("IAM-001", "", "", who, detail, &["IAM-001"]).unsure();
        let second = cx.note(who, "may have write access").unsure();
        Route {
            through: vec![who.to_lowercase(), "repositories they may write to".into()],
            steps: vec![Rc::new(vec![first]), Rc::new(vec![second])],
        }
    };
    match cx.snap.two_factor_disabled.as_deref() {
        None => out.routes.push(unlisted("Members")),
        Some(list) => {
            for login in list {
                let (access, what) = member_access(cx, login);
                out.routes.push(Route { through: vec![plain_name(login), what.into()], steps: vec![first(login).into(), access.into()] });
            }
        }
    }
    match cx.snap.outside_two_factor_disabled.as_deref() {
        None => out.routes.push(unlisted("Outside collaborators")),
        Some(list) => {
            for login in list {
                let (access, repos) = collaborator_access(cx, login);
                let what = if repos.is_empty() { "repositories they may write to".to_string() } else { names(&repos).replace('`', "") };
                let through = vec![plain_name(login), what];
                out.routes.push(Route { through, steps: vec![first(login).into(), access.into()] });
            }
        }
    }
}

/// What a member's account can change, and what the route runs through.
fn member_access(cx: &Cx, login: &str) -> (Vec<Link>, &'static str) {
    let mut out = Vec::new();
    let mut what = "repositories it may write to";
    // Someone who is not a member is shown public members only, without their roles.
    let members = cx.snap.members.as_deref().filter(|_| cx.snap.viewer.role.is_some());
    match members.map(|m| m.iter().find(|m| m.login.eq_ignore_ascii_case(login))) {
        None | Some(None) => out.push(cx.note(login, "their role in the organization could not be read").unsure()),
        Some(Some(m)) if m.role == "admin" => {
            out.push(cx.note(login, "is an owner of the organization"));
            what = "the organization";
        }
        Some(Some(_)) => {}
    }
    match cx.snap.org_roles.as_deref() {
        None => out.push(cx.note(login, "whether an organization role gives them access to every repository could not be read").unsure()),
        Some(roles) => {
            for role in roles.iter().filter(|r| matches!(role_kind(r), RoleKind::RepoAdmin | RoleKind::RepoWrite)) {
                let name = plain_name(&role.name);
                match role.users.as_deref() {
                    None => out.push(cx.note(login, format!("who holds the organization role `{name}` could not be read")).unsure()),
                    Some(users) if users.iter().any(|u| u.login.eq_ignore_ascii_case(login)) => {
                        let access = if role_kind(role) == RoleKind::RepoAdmin { "admin" } else { "write" };
                        let detail = format!("holds the organization role `{name}`, which gives `{access}` access to every repository");
                        out.push(cx.link("IAM-010", "", login, login, detail, &[]));
                        what = if what == "the organization" { what } else { "every repository" };
                    }
                    Some(_) => {}
                }
            }
        }
    }
    match cx.base() {
        Some(base @ ("write" | "admin")) => {
            out.push(cx.link(
                "IAM-006",
                "",
                "",
                login,
                format!("gets `{base}` access to every repository through the base permission"),
                &[],
            ));
            what = if what == "the organization" { what } else { "every repository" };
        }
        Some("read" | "none") => {}
        _ => out.push(cx.note(login, "the base permission could not be read").unsure()),
    }
    if !out.iter().any(|l| l.sure) {
        out.push(cx.note(login, "may have write access through a team or a repository role, which Shipshape does not collect").unsure());
    }
    (out, what)
}

/// What an outside collaborator's account can change, and the repositories.
fn collaborator_access(cx: &Cx, login: &str) -> (Vec<Link>, Vec<String>) {
    let (mut out, mut repos, mut unread) = (Vec::new(), Vec::new(), Vec::new());
    for r in cx.live() {
        let Some(list) = r.outside_collaborators.as_deref() else {
            unread.push(plain_name(&r.name));
            continue;
        };
        let Some(u) = list.iter().find(|u| u.login.eq_ignore_ascii_case(login)) else { continue };
        let repo = plain_name(&r.name);
        match u.role.as_str() {
            "admin" => out.push(cx.link("IAM-007", &r.name, &r.name, login, format!("is an admin of `{repo}`"), &[])),
            "write" | "maintain" => out.push(cx.note(login, format!("can push to `{repo}`"))),
            "read" | "triage" => continue,
            other => out
                .push(cx.note(login, format!("has the role `{}` on `{repo}`, which Shipshape does not judge", plain_name(other))).unsure()),
        }
        repos.push(repo);
    }
    if !unread.is_empty() {
        out.push(cx.note(login, format!("whether they have access to {} could not be read", names(&unread))).unsure());
    }
    if cx.hidden.is_some() && !out.iter().any(|l| l.sure) {
        out.push(cx.note(login, "may have access to repositories this token could not see").unsure());
    }
    (out, repos)
}

/// PATH-004
fn fork_of_private(cx: &Cx, out: &mut Out) {
    let base = cx.base();
    let forking = cx.ctx.org_bool("members_can_fork_private_repositories");
    // With write access a member needs no fork.
    if matches!(base, Some("write" | "admin")) {
        return;
    }
    // A private repository this token could not see may let a fork's pull request have its secrets.
    let org_runs_forks = cx.snap.org_fork_pr_private.as_ref().and_then(|v| b(v, "run_workflows_from_fork_pull_requests"));
    if let Some(why) = cx.hidden.as_ref().filter(|_| !checks::org_actions_off(cx.snap) && org_runs_forks != Some(false)) {
        out.unread(why, "");
    }
    for r in cx.live().filter(|r| !r.is_public()) {
        let on = cx.actions_on(r);
        if on == Tri::No {
            continue;
        }
        let first = match (r.visibility.as_str(), base) {
            ("internal", _) => cx.note(&r.name, "is internal, so every member of the enterprise can read it"),
            (_, Some("read")) => cx.note(&r.name, "every member can read it through the base permission `read`"),
            (_, Some("none")) => cx.note(&r.name, "members may read it through a team, which Shipshape does not collect").unsure(),
            _ => cx.note(&r.name, "the base permission could not be read").unsure(),
        };
        let second = match forking {
            Some(true) => cx.link("ORG-004", "", "", "Forking", "members can fork private repositories", &[]),
            // Not credited as a fix: GitHub does not say what happens to forks made before.
            Some(false) => cx
                .note("Forking", "is turned off for the organization; whether forks made before that remain and can still open pull requests is not settled")
                .unsure(),
            None => cx.note("Forking", "whether members can fork private repositories could not be read").unsure(),
        };
        let mut third = fork_gets_secrets(cx, r);
        // A privileged workflow may run a fork's code with the secrets too, whatever the settings.
        match cx.entries(r) {
            Ok(entries) => third.extend(entries.into_iter().map(|e| e.link.unsure())),
            Err(()) => third.push(cx.note(&r.name, "its workflow files could not be read").unsure()),
        }
        if third.is_empty() {
            continue;
        }
        if on == Tri::Unknown {
            third = third.into_iter().map(Link::unsure).collect();
            third.push(cx.note(&r.name, "whether GitHub Actions is on could not be read").unsure());
        }
        let fourth = secrets(cx, r);
        out.routes.push(Route {
            through: vec!["any member".into(), plain_name(&r.name)],
            steps: vec![Rc::new(vec![first]), Rc::new(vec![second]), third.into(), fourth.into()],
        });
    }
}

/// Whether a pull request from a fork of this private repository gets its secrets with nobody
/// approving it. The organization's setting caps the repository's.
fn fork_gets_secrets(cx: &Cx, r: &Repo) -> Vec<Link> {
    const RUN: &str = "run_workflows_from_fork_pull_requests";
    const SECRETS: &str = "send_secrets_and_variables";
    const WRITE: &str = "send_write_tokens_to_workflows";
    const APPROVAL: &str = "require_approval_for_fork_pr_workflows";
    let org = |k: &str| cx.snap.org_fork_pr_private.as_ref().and_then(|v| b(v, k));
    if org(RUN) == Some(false) {
        return vec![];
    }
    let unread = || vec![cx.note(&r.name, "what workflows from fork pull requests are given could not be read").unsure()];
    let Some(v) = r.fork_pr_private.as_ref() else { return unread() };
    let (run, approval) = (b(v, RUN), b(v, APPROVAL));
    if run == Some(false) || approval == Some(true) {
        return vec![];
    }
    if run.is_none() || approval.is_none() {
        return unread();
    }
    // Whether the organization asking for approval binds a repository that does not is not documented.
    let settled = org(RUN) == Some(true) && org(APPROVAL) == Some(false);
    let mut out = Vec::new();
    match (b(v, SECRETS), org(SECRETS)) {
        (Some(false), _) | (_, Some(false)) => {}
        (Some(true), org_secrets) => {
            let detail = "a pull request from a fork gets the repository's secrets, and no approval is required";
            let l = cx.repo_link("ACT-014", r, detail, &["ACT-014"]);
            out.push(if settled && org_secrets == Some(true) {
                l
            } else {
                Link { detail: format!("{detail}; the organization's setting, which can override it, could not be settled"), ..l }.unsure()
            });
        }
        (None, _) => return unread(),
    }
    // A write token can push a branch, and a push can start a workflow that uses secrets.
    match (b(v, WRITE), org(WRITE)) {
        (Some(false), _) | (_, Some(false)) => {}
        (Some(true), _) => {
            let detail = "a pull request from a fork gets a token that can write, and no approval is required; it may push a branch that starts a workflow with secrets, which Shipshape does not follow";
            out.push(cx.repo_link("ACT-014", r, detail, &["ACT-014"]).unsure());
        }
        _ if out.is_empty() => return unread(),
        _ => {}
    }
    out
}

/// The secrets a workflow in this repository can read. Empty when it surely has none.
fn secrets(cx: &Cx, r: &Repo) -> Vec<Link> {
    let mut out = Vec::new();
    match r.secrets.as_deref() {
        None => out.push(cx.note(&r.name, "its repository secrets could not be read").unsure()),
        Some([]) => {}
        Some(list) => {
            let shown = names(list.iter().map(|x| plain_name(&x.name)));
            out.push(cx.note(&r.name, format!("{}: {shown}", plural(list.len(), "repository secret", "repository secrets"))));
        }
    }
    // On the Free plan organization secrets do not reach private repositories.
    let plan = cx.ctx.plan();
    if plan != Some("free") || r.is_public() {
        match cx.snap.org_secrets.as_deref() {
            None => out.push(cx.note(&r.name, "the organization's secrets could not be read").unsure()),
            // One link per repository for each kind, not one per secret: thousands of private
            // repositories times dozens of secrets would fill findings.json. No fix closes these.
            Some(list) => {
                let (reach, selected): (Vec<_>, Vec<_>) = list.iter().partition(|x| matches!(x.visibility.as_str(), "all" | "private"));
                let what = |n: usize| if n == 1 { "organization secret" } else { "organization secrets" };
                if !reach.is_empty() {
                    let shown = names(reach.iter().map(|x| x.name.as_str()));
                    // Cites the first secret ACT-010 lists, if any; the finding lists every one.
                    let cited = reach.iter().map(|x| x.name.as_str()).find(|n| cx.fails("ACT-010", "", n)).unwrap_or("");
                    if plan.is_none() && !r.is_public() {
                        let detail = format!(
                            "can use the {} {shown} unless the organization is on the Free plan; the plan could not be read",
                            what(reach.len())
                        );
                        out.push(cx.link("ACT-010", "", cited, &r.name, detail, &[]).unsure());
                    } else {
                        out.push(cx.link("ACT-010", "", cited, &r.name, format!("can use the {} {shown}", what(reach.len())), &[]));
                    }
                }
                if !selected.is_empty() {
                    let shown = names(selected.iter().map(|x| x.name.as_str()));
                    let detail =
                        format!("may be given the {} {shown}; which repositories are selected is not collected", what(selected.len()));
                    out.push(cx.note(&r.name, detail).unsure());
                }
            }
        }
    }
    if !out.iter().any(|l| l.sure) && r.environments.as_ref().is_none_or(|e| !e.is_empty()) {
        out.push(cx.note(&r.name, "its environments may hold secrets, which Shipshape does not read").unsure());
    }
    out
}
