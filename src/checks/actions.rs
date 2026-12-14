//! GitHub Actions: policy, workflow content, secrets, runners and environments.

use super::repos::plain_name;
use super::{plural, Category, Check, Ctx, Hit, Item, Outcome, Severity, V};
use crate::dates::human_age;
use crate::lockfile::{Lock, Locked};
use crate::model::{b, Repo, Runner, RunnerGroup, Secret, SelectedActions};
use crate::workflows::{Analysis, ArtifactSource, ForkArtifacts, Uses};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;

const DOC_HARDEN: &str =
    "https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions";
const DOC_POLICY: &str = "https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/enabling-features-for-your-repository/managing-github-actions-settings-for-a-repository";
const DOC_TOKEN: &str = "https://docs.github.com/en/actions/security-for-github-actions/security-guides/automatic-token-authentication";
const DOC_PWN: &str = "https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/";
const DOC_INJECT: &str = "https://securitylab.github.com/resources/github-actions-untrusted-input/";
const DOC_RUNNERS: &str =
    "https://docs.github.com/en/actions/hosting-your-own-runners/managing-self-hosted-runners/about-self-hosted-runners";
const DOC_RUNNER_GROUPS: &str = "https://docs.github.com/en/actions/hosting-your-own-runners/managing-self-hosted-runners/managing-access-to-self-hosted-runners-using-groups";
const DOC_ENV: &str =
    "https://docs.github.com/en/actions/managing-workflow-runs-and-deployments/managing-deployments/managing-environments-for-deployment";
const DOC_SECRETS: &str = "https://docs.github.com/en/actions/security-for-github-actions/security-guides/using-secrets-in-github-actions";
const DOC_ADVISORIES: &str = "https://docs.github.com/en/code-security/security-advisories/working-with-global-security-advisories-from-the-github-advisory-database/about-the-github-advisory-database";
const DOC_ARCHIVED: &str = "https://docs.github.com/en/repositories/archiving-a-github-repository/archiving-repositories";
const DOC_ORG_ACTIONS: &str =
    "https://docs.github.com/en/organizations/managing-organization-settings/disabling-or-limiting-github-actions-for-your-organization";
const DOC_WORKFLOW_RUN: &str =
    "https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_run";
const DOC_LOCKFILE: &str = "https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles";
const DOC_ARTIFACT_POISONING: &str = "https://codeql.github.com/codeql-query-help/actions/actions-artifact-poisoning-critical/";
const GHSA_DOWNLOAD_ARTIFACT: &str = "https://github.com/advisories/GHSA-cxww-7g56-2vh6";
const GHSA_DAWIDD6: &str = "https://github.com/advisories/GHSA-5xr6-xhww-33m4";

/// Owners whose actions are maintained by GitHub itself.
const FIRST_PARTY: &[&str] = &["actions", "github"];

/// A per-repository check over workflow files. `find` returns one line of
/// evidence per problem, as `(line, what)`; line 0 is the whole file. Each failing
/// repository's item gets the first few as `detail` and all of them as `hits`.
fn workflow_check(c: &Ctx, find: impl Fn(&Repo, &str, &Analysis) -> Vec<(usize, String)>) -> Outcome {
    workflow_check_keyed(c, |r, path, a| find(r, path, a).into_iter().map(|(line, what)| (line, what, String::new())).collect())
}

/// [`workflow_check`] for a check whose `what` depends on more than the finding itself
/// (the repository's visibility, the workflow's other triggers): `find` also returns a
/// fixed `key` for each problem, so its code scanning alert is still matched when that
/// context changes.
fn workflow_check_keyed(c: &Ctx, find: impl Fn(&Repo, &str, &Analysis) -> Vec<(usize, String, String)>) -> Outcome {
    let found: RefCell<HashMap<String, Vec<Hit>>> = RefCell::default();
    let mut out = c.each_repo("No repositories with Actions enabled have workflow files.", |r| {
        // Workflows cannot run where Actions is switched off.
        if !actions_enabled(r) {
            return V::Skip;
        }
        let Some(files) = c.workflows(r) else {
            return V::Unknown;
        };
        if files.is_empty() {
            return V::Skip;
        }
        let mut hits: Vec<String> = Vec::new();
        let mut structured = Vec::new();
        for (path, analysis) in files {
            let short = path.rsplit('/').next().unwrap_or(path);
            for (line, what, key) in find(r, path, analysis) {
                hits.push(if line == 0 { format!("{short}: {what}") } else { format!("{short}:{line} {what}") });
                structured.push(Hit { path: path.clone(), line, what, key });
            }
        }
        if hits.is_empty() {
            V::Pass
        } else {
            found.borrow_mut().insert(r.name.clone(), structured);
            let shown = hits.iter().take(6).cloned().collect::<Vec<_>>().join(" · ");
            let more = if hits.len() > 6 { format!(" · and {} more", hits.len() - 6) } else { String::new() };
            V::Fail(format!("{shown}{more}"))
        }
    });
    let mut found = found.into_inner();
    for item in &mut out.items {
        item.hits = found.remove(&item.repo).unwrap_or_default();
    }
    out
}

fn setting(r: &Repo, which: fn(&Repo) -> &Option<serde_json::Value>, key: &str) -> Option<serde_json::Value> {
    which(r).as_ref().and_then(|v| v.get(key)).cloned()
}

/// `production`, `prod`, `prod-eu`, `live`: but not `nonprod`, `pre-prod` or `product-docs`.
fn is_production(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let words: Vec<&str> = lower.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).collect();
    words.iter().any(|w| matches!(*w, "prod" | "production" | "prd" | "live")) && !words.iter().any(|w| matches!(*w, "non" | "pre" | "not"))
}

pub(super) fn actions_enabled(r: &Repo) -> bool {
    r.actions_permissions.as_ref().and_then(|p| p.get("enabled")).and_then(|v| v.as_bool()).unwrap_or(true)
}

/// Whether an Actions policy (organization or repository) allows only selected actions.
pub(super) fn allows_selected(policy: Option<&serde_json::Value>) -> bool {
    policy.and_then(|p| p.get("allowed_actions")).and_then(|v| v.as_str()) == Some("selected")
}

/// What a list of allowed actions says, for ACT-007 and ACT-013.
enum AllowList {
    /// The list holds a pattern that matches every action and reusable workflow.
    Everything(String),
    /// Read, and narrower than that. `verified`: every action from a GitHub
    /// Marketplace verified creator is allowed as well.
    Limited { verified: bool },
    /// GitHub answered without a list of patterns.
    Unjudged,
}

/// `*`, `*/*` and `*/*@*` match every owner and repository. GitHub documents
/// `*, !space-org/action@*` as the way to allow everything but one action, so `!`
/// exclusions narrow such a list but do not make it an allow-list. Patterns for one
/// owner (`octo-org/*`) are what an allow-list is for and pass.
fn judge(sel: &SelectedActions) -> AllowList {
    let Some(patterns) = sel.patterns_allowed.as_deref() else {
        return AllowList::Unjudged;
    };
    let Some(all) = patterns.iter().map(|p| p.trim()).find(|p| matches!(*p, "*" | "*/*" | "*/*@*")) else {
        return AllowList::Limited { verified: sel.verified_allowed == Some(true) };
    };
    let excluded = patterns.iter().filter(|p| p.trim().starts_with('!')).count();
    let except = match excluded {
        0 => String::new(),
        n => format!(" except what its {} block{}", plural(n, "`!` exclusion", "`!` exclusions"), if n == 1 { "s" } else { "" }),
    };
    // `all` is one of three fixed strings, so it is safe inside a code span.
    AllowList::Everything(format!("the list of allowed actions contains `{all}`, which allows every action and reusable workflow{except}"))
}

/// GitHub's REST reference says the pattern list "only applies to public repositories";
/// its guide to the Actions settings makes no such distinction. Said wherever a `*`
/// is reported somewhere other than on a public repository.
const PATTERNS_PUBLIC_ONLY: &str = "GitHub's REST API reference says the list of allowed patterns applies only to public repositories, while its guide to the Actions settings makes no such distinction; Shipshape reports a `*` whatever the visibility.";

/// Whether the organization has turned GitHub Actions off for every repository.
pub(crate) fn org_actions_off(snap: &crate::model::Snapshot) -> bool {
    snap.org_actions_permissions.as_ref().and_then(|p| p.get("enabled_repositories")).and_then(|v| v.as_str()) == Some("none")
}

/// Why an organization-level setting is missing, to finish "The setting ...". The
/// `admin:org` scope is named only when the collector's gap for it asks for that scope.
/// `note` is the text so far, so the older-Shipshape cause is not given twice.
fn org_unread(c: &Ctx, area: &str, note: &str) -> &'static str {
    match super::recorded_gap(c.snap, area, "") {
        Some(g) if g.needed_scopes.split(',').any(|s| s.trim() == "admin:org") => "could not be read (it needs the `admin:org` scope)",
        Some(_) => "could not be read (see Coverage)",
        None if note.contains(super::OLDER_SHIPSHAPE) => "is not in this snapshot either",
        None => "is not in this snapshot, which was most likely written by an older version of Shipshape",
    }
}

const ACTIONS_OFF: &str = "GitHub Actions is disabled for every repository in the organization.";

/// ACT-013: the organization-level Actions defaults that every repository,
/// including ones created later, starts from. Unrecognised values are unread,
/// never a pass.
fn org_defaults(c: &Ctx) -> Outcome {
    let perms = c.snap.org_actions_permissions.as_ref();
    let wf = c.snap.org_actions_workflow.as_ref();
    if org_actions_off(c.snap) {
        return Outcome::from_items(vec![], 0, 0, ACTIONS_OFF);
    }
    let mut loose: Vec<String> = Vec::new();
    // Missing (not shown to this token) and present-but-unrecognised are told apart,
    // so an odd value is not blamed on a token scope.
    let mut unread: Vec<&str> = Vec::new();
    let mut odd: Vec<&str> = Vec::new();
    let field = |v: Option<&serde_json::Value>, key: &str| v.and_then(|v| v.get(key)).filter(|v| !v.is_null()).cloned();
    match field(wf, "default_workflow_permissions") {
        Some(v) if v == "write" => loose.push("the default `GITHUB_TOKEN` permission is read and write".into()),
        Some(v) if v == "read" => {}
        Some(_) => odd.push("the default token permission"),
        None => unread.push("the default token permission"),
    }
    match field(wf, "can_approve_pull_request_reviews") {
        Some(serde_json::Value::Bool(true)) => loose.push("workflows may create and approve pull requests".into()),
        Some(serde_json::Value::Bool(false)) => {}
        Some(_) => odd.push("whether workflows may approve pull requests"),
        None => unread.push("whether workflows may approve pull requests"),
    }
    // `selected` is judged by its list: a `*` in it allows everything. The list is a
    // separate read, so its absence is told apart from the policy's.
    let mut list_gap = String::new();
    let mut extra = String::new();
    match field(perms, "allowed_actions") {
        Some(v) if v == "all" => loose.push("any action or reusable workflow may run".into()),
        Some(v) if v == "local_only" => {}
        Some(v) if v == "selected" => match c.snap.org_selected_actions.as_ref().map(judge) {
            Some(AllowList::Everything(detail)) => {
                loose.push(detail);
                extra = format!(" {PATTERNS_PUBLIC_ONLY}");
            }
            Some(AllowList::Limited { verified }) => {
                if verified {
                    extra = " The list of allowed actions also allows every action from GitHub Marketplace verified creators, which is wider than naming the actions you use; that alone is not counted as a failure.".into();
                }
            }
            Some(AllowList::Unjudged) => odd.push("the list of allowed actions"),
            None => {
                list_gap = format!(
                    " The organization allows only selected actions, but the list of them {}.",
                    org_unread(c, super::AREA_ORG_SELECTED_ACTIONS, "")
                )
            }
        },
        Some(_) => odd.push("which actions are allowed"),
        None => unread.push("which actions are allowed"),
    }
    let mut gaps = String::new();
    if !unread.is_empty() {
        gaps.push_str(&format!(" Not read: {}.", unread.join("; ")));
    }
    gaps.push_str(&list_gap);
    if !odd.is_empty() {
        gaps.push_str(&format!(" Set to a value Shipshape does not know: {}.", odd.join("; ")));
    }
    let mut out = if !loose.is_empty() {
        let mut out = Outcome::fail(format!("Organization defaults: {}.{gaps}", loose.join("; ")));
        // Failing on what was read is right, but the rest was not assessed:
        // `--fail-on-unknown` must still see the gap.
        out.unknown = usize::from(!unread.is_empty() || !odd.is_empty() || !list_gap.is_empty());
        out
    } else if !unread.is_empty() {
        Outcome::unknown(format!(
            "The organization's Actions policy could not be read in full (it is shown to organization owners; a classic token needs the `admin:org` scope).{gaps}"
        ))
    } else if !list_gap.is_empty() || !odd.is_empty() {
        let lead = if odd.is_empty() { "" } else { "The organization's Actions policy was read, but some of it could not be judged." };
        Outcome::unknown(format!("{lead}{gaps}").trim().to_string())
    } else {
        Outcome::pass()
    };
    out.note = format!("{}{extra}", out.note).trim().to_string();
    out
}

/// ACT-007: which actions each repository lets its workflows use.
fn allowed_actions(c: &Ctx) -> Outcome {
    let odd = Cell::new(0usize);
    let old = Cell::new(0usize);
    let verified = Cell::new(0usize);
    let star_not_public = Cell::new(false);
    let mut out = c.each_repo("GitHub Actions is disabled everywhere.", |r| {
        if !actions_enabled(r) {
            return V::Skip;
        }
        match setting(r, |r| &r.actions_permissions, "allowed_actions").as_ref().and_then(|v| v.as_str()) {
            Some("all") => V::Fail("all actions and reusable workflows are allowed".into()),
            Some("local_only") => V::Pass,
            // The repository's own list is judged: it is what GitHub returns for this
            // repository and what applies to it. A repository is not failed for the
            // organization's list, which ACT-013 reports. With the repository's list
            // unread it stays unknown rather than borrowing the organization's.
            Some("selected") => match r.selected_actions.as_ref().map(judge) {
                Some(AllowList::Everything(detail)) => {
                    if !r.is_public() {
                        star_not_public.set(true);
                    }
                    V::Fail(detail)
                }
                Some(AllowList::Limited { verified: v }) => {
                    verified.set(verified.get() + usize::from(v));
                    V::Pass
                }
                Some(AllowList::Unjudged) => {
                    odd.set(odd.get() + 1);
                    V::Unknown
                }
                None => {
                    if super::not_in_snapshot(c.snap, r).contains(&super::AREA_SELECTED_ACTIONS) {
                        old.set(old.get() + 1);
                    }
                    V::Unknown
                }
            },
            // A value Shipshape does not know is not a pass.
            Some(_) | None => V::Unknown,
        }
    });
    super::add_not_in_snapshot_note(&mut out, old.get(), "list of allowed actions");
    add_unjudged_note(&mut out, odd.get());
    let mut notes = vec![out.note.clone()];
    if star_not_public.get() {
        notes.push(PATTERNS_PUBLIC_ONLY.into());
    }
    match verified.get() {
        0 => {}
        n => notes.push(format!(
            "{} with a list of allowed actions also allow{} every action from GitHub Marketplace verified creators, which is wider than naming the actions you use; that alone is not counted as a failure.",
            plural(n, "repository", "repositories"),
            if n == 1 { "s" } else { "" }
        )),
    }
    out.note = notes.join(" ").trim().to_string();
    out
}

/// ACT-014: what workflows from fork pull requests get on private and internal
/// repositories. The organization setting caps the repository one.
fn fork_pr_private(c: &Ctx) -> Outcome {
    const RUN: &str = "run_workflows_from_fork_pull_requests";
    let org = c.snap.org_fork_pr_private.as_ref();
    let capped = org.and_then(|v| b(v, RUN)) == Some(false);
    // Read but not judged: GitHub answered, so there is no Coverage gap to point at.
    let odd = Cell::new(0usize);
    // Not in the snapshot and no gap recorded: an older Shipshape wrote it.
    let old = Cell::new(0usize);
    let mut out = c.each_repo("No private or internal repositories with Actions enabled.", |r| {
        if r.is_public() || !actions_enabled(r) {
            return V::Skip;
        }
        if capped {
            return V::Pass;
        }
        let Some(v) = r.fork_pr_private.as_ref() else {
            if super::not_in_snapshot(c.snap, r).contains(&super::AREA_FORK_PRIVATE) {
                old.set(old.get() + 1);
            }
            return V::Unknown;
        };
        let unjudged = || {
            odd.set(odd.get() + 1);
            V::Unknown
        };
        match b(v, RUN) {
            Some(false) => V::Pass,
            None => unjudged(),
            Some(true) => {
                let secrets = b(v, "send_secrets_and_variables");
                let write = b(v, "send_write_tokens_to_workflows");
                let what = match (secrets == Some(true), write == Some(true)) {
                    (true, true) => "secrets and variables and a write token",
                    (true, false) => "secrets and variables",
                    (false, true) => "a write token",
                    (false, false) if secrets == Some(false) && write == Some(false) => return V::Pass,
                    // Neither is on as far as was read, but not both were read.
                    (false, false) => return unjudged(),
                };
                let approval =
                    if b(v, "require_approval_for_fork_pr_workflows") == Some(false) { "; no approval is required first" } else { "" };
                V::Fail(format!("workflows from forks get {what}{approval}"))
            }
        }
    });
    super::add_not_in_snapshot_note(&mut out, old.get(), "fork pull request settings");
    add_unjudged_note(&mut out, odd.get());
    let mut notes = vec![out.note.clone()];
    if out.status == super::Status::Fail && c.org_bool("members_can_fork_private_repositories") == Some(false) {
        notes.push("Forking of private repositories is turned off for the organization, which limits who can open these pull requests today; the settings take effect again if forking is turned back on.".into());
    }
    // A cap, not a separate exposure: an unread organization value adds no unknown.
    if out.status != super::Status::NotApplicable {
        if org.is_none() {
            notes.push(format!(
                "The organization-level setting {}, so it could not be taken into account.",
                org_unread(c, super::AREA_ORG_FORK_PRIVATE, &notes.join(" "))
            ));
        } else if !capped && org.and_then(|v| b(v, RUN)).is_none() {
            notes.push(
                "The organization-level setting was read but holds a value Shipshape does not know, so each repository's own setting was used."
                    .into(),
            );
        }
    }
    out.note = notes.join(" ").trim().to_string();
    // No private repository in view is not the same as none existing: those the
    // token could not see were not assessed.
    let hidden_unknown = super::hidden_unknown(c.snap);
    if out.status == super::Status::NotApplicable && !org_actions_off(c.snap) {
        let hidden = super::private_repos_hidden(c.snap);
        if hidden_unknown.is_some() {
            if capped {
                out = Outcome::pass();
                out.note = "This token could see no private or internal repository, but the organization setting keeps workflows from fork pull requests from running on all of them.".into();
            } else {
                let which = match hidden {
                    Some((total, _)) => format!(
                        "the organization's {}",
                        plural(total as usize, "private or internal repository", "private or internal repositories")
                    ),
                    None => "the organization's private or internal repositories, if it has any".into(),
                };
                out = Outcome::unknown(format!(
                    "This token could not see {which}, so their fork pull request settings were not read (see Coverage)."
                ));
            }
        }
    } else if let Some((n, text)) = hidden_unknown.filter(|_| !capped && !org_actions_off(c.snap)) {
        // Some private repositories were seen and some were not: those not seen were not assessed.
        out.unknown += n;
        out.note = format!("{} {text}", out.note).trim().to_string();
    }
    out
}

/// `2 persistent runners`, or `3 runners (1 ephemeral, 2 persistent)` for a mix.
fn runner_mix(members: &[&Runner]) -> String {
    let n = members.len();
    let count = |want: Option<bool>| members.iter().filter(|r| r.ephemeral == want).count();
    let kinds = [(count(Some(true)), "ephemeral"), (count(Some(false)), "persistent"), (count(None), "not said whether ephemeral")];
    match kinds {
        [(e, _), _, _] if e == n => plural(n, "ephemeral runner", "ephemeral runners"),
        [_, (p, _), _] if p == n => plural(n, "persistent runner", "persistent runners"),
        _ => {
            let parts: Vec<String> = kinds.iter().filter(|(k, _)| *k > 0).map(|(k, what)| format!("{k} {what}")).collect();
            format!("{} ({})", plural(n, "runner", "runners"), parts.join(", "))
        }
    }
}

/// Groups shared by the enterprise that public repositories may use. Their runners are
/// registered at the enterprise level and do not appear in the organization's runner list.
fn inherited_open_note<'a>(groups: impl IntoIterator<Item = &'a RunnerGroup>) -> String {
    let open: Vec<String> = groups
        .into_iter()
        .filter(|g| g.inherited && g.allows_public() == Some(true))
        .map(|g| format!("`{}`", super::repos::plain_name(&g.name)))
        .collect();
    if open.is_empty() {
        return String::new();
    }
    let (groups, allow) = if open.len() == 1 { ("runner group", "allows") } else { ("runner groups", "allow") };
    format!(
        "The {groups} {} inherited from the enterprise {allow} public repositories. Runners registered at the enterprise level do not appear in the organization's runner list, so check them in the enterprise settings.",
        open.join(", ")
    )
}

/// ACT-016: organization runner groups that public repositories can send jobs to.
fn runner_groups(c: &Ctx) -> Outcome {
    const NONE: &str = "The organization has no self-hosted runners registered at the organization level.";
    if org_actions_off(c.snap) {
        return Outcome::from_items(vec![], 0, 0, ACTIONS_OFF);
    }
    let Some(runners) = c.snap.org_runners.as_deref() else {
        return Outcome::unknown(format!(
            "The organization's self-hosted runner list {}, so the runner groups were not checked.",
            org_unread(c, super::AREA_ORG_RUNNERS, "")
        ));
    };
    let public = c.snap.repos.iter().filter(|r| r.is_public() && !r.archived && !r.disabled).count();
    // Groups shared by the enterprise that a public repository here may use. Their runners are
    // registered at the enterprise level, out of Shipshape's sight, so such a group is not
    // assessed: not a pass, and not "no runners" either.
    let enterprise_open = |g: &RunnerGroup| {
        g.inherited
            && g.allows_public() == Some(true)
            && match g.visibility.as_str() {
                "private" => false,
                "all" => public > 0,
                "selected" => g.public_repositories.as_ref().is_none_or(|names| !names.is_empty()),
                _ => true,
            }
    };
    let open_inherited: Vec<&RunnerGroup> = c.snap.runner_groups.iter().flatten().filter(|g| enterprise_open(g)).collect();
    // Said as a note when no such group is counted as unknown; otherwise it is the reason.
    let inherited = if open_inherited.is_empty() {
        c.snap.runner_groups.as_deref().map(inherited_open_note).unwrap_or_default()
    } else {
        String::new()
    };
    let with_note = |mut out: Outcome, note: &str| {
        out.note = format!("{} {note}", out.note).trim().to_string();
        out
    };
    if runners.is_empty() && open_inherited.is_empty() {
        return with_note(Outcome::from_items(vec![], 0, 0, NONE), &inherited);
    }
    let Some(groups) = c.snap.runner_groups.as_deref() else {
        return Outcome::unknown(format!(
            "The organization has {}, but the runner group list {}, so it is not known which repositories can use them.",
            plural(runners.len(), "self-hosted runner", "self-hosted runners"),
            org_unread(c, super::AREA_RUNNER_GROUPS, "")
        ));
    };
    let mut items = Vec::new();
    let (mut assessed, mut unknown) = (0, 0);
    // Why each unassessed group or runner was not assessed.
    let mut unread: Vec<String> = Vec::new();
    if !open_inherited.is_empty() {
        unread.push(inherited_open_note(open_inherited.iter().copied()));
    }
    for g in groups {
        let members: Vec<&Runner> = runners.iter().filter(|r| r.runner_group_id == Some(g.id)).collect();
        if members.is_empty() {
            // An enterprise group open to public repositories is unknown, not empty: its runners
            // are not in the organization's list.
            unknown += usize::from(open_inherited.iter().any(|o| std::ptr::eq(*o, g)));
            continue;
        }
        let name = super::repos::plain_name(&g.name);
        let open_to = match (g.visibility.as_str(), g.allows_public()) {
            // Only private repositories may use it, whatever the public setting says.
            ("private", _) | (_, Some(false)) => None,
            (_, None) => {
                unread.push(format!("GitHub did not say whether public repositories may use runner group `{name}`."));
                unknown += 1;
                continue;
            }
            ("all", Some(true)) if public == 0 => None,
            ("all", Some(true)) => {
                Some(format!("open to every repository, including {}", plural(public, "public repository", "public repositories")))
            }
            ("selected", Some(true)) => match &g.public_repositories {
                None => {
                    unread.push(format!("The repositories selected for runner group `{name}` could not be read (see Coverage)."));
                    unknown += 1;
                    continue;
                }
                Some(names) if names.is_empty() => None,
                Some(names) => {
                    let shown: Vec<String> = names.iter().take(5).map(|n| format!("`{}`", super::repos::plain_name(n))).collect();
                    let more = if names.len() > 5 { format!(" and {} more", names.len() - 5) } else { String::new() };
                    Some(format!("selected repositories include public ones: {}{more}", shown.join(", ")))
                }
            },
            (_, Some(true)) => {
                unread.push(format!("Runner group `{name}` has a repository access value Shipshape does not know."));
                unknown += 1;
                continue;
            }
        };
        assessed += 1;
        if let Some(open_to) = open_to {
            let mut detail = format!("{}; {open_to}", runner_mix(&members));
            if g.restricted_to_workflows {
                detail.push_str("; limited to selected workflows");
            }
            items.push(Item { name, url: String::new(), detail, repo: String::new(), ..Default::default() });
        }
    }
    let unplaced = runners.iter().filter(|r| r.runner_group_id.is_none_or(|id| !groups.iter().any(|g| g.id == id))).count();
    if unplaced > 0 {
        let (it, was) = if unplaced == 1 { ("it", "was") } else { ("they", "were") };
        unread.push(format!(
            "{} could not be matched to a listed runner group, so {it} {was} not assessed.",
            plural(unplaced, "organization runner", "organization runners")
        ));
        unknown += 1;
    }
    let mut out = Outcome::from_items(items, assessed, unknown, NONE);
    let unread = unread.join(" ");
    if out.status == super::Status::Unknown {
        out.note = unread;
    } else {
        out = with_note(out, &unread);
    }
    with_note(out, &inherited)
}

/// Says how many repositories answered with a value Shipshape does not know.
fn unjudged_text(n: usize) -> String {
    let (it, is) = if n == 1 { ("it was", "it is") } else { ("they were", "they are") };
    format!(
        "{} returned a value Shipshape does not know for this setting, so {it} not judged; GitHub did answer, so {is} not listed under Coverage.",
        plural(n, "repository", "repositories")
    )
}

/// Adds `unjudged_text` to an outcome. When every unknown is such a value, the
/// generic "could not be read with this token" note is wrong, so it is replaced.
fn add_unjudged_note(out: &mut Outcome, n: usize) {
    if n == 0 {
        return;
    }
    if out.status == super::Status::Unknown && out.assessed == 0 && out.unknown == n {
        out.note = unjudged_text(n);
    } else {
        out.note = format!("{} {}", out.note, unjudged_text(n)).trim().to_string();
    }
}

/// ACT-015: which outside contributors' pull requests on public repositories
/// start workflows without a maintainer's approval, plus the organization default.
fn fork_pr_approval(c: &Ctx) -> Outcome {
    const WEAKEST: &str = "first_time_contributors_new_to_github";
    let policy = |v: Option<&serde_json::Value>| v.and_then(|v| v.get("approval_policy")).and_then(|v| v.as_str()).map(str::to_string);
    let known = |p: &str| matches!(p, "first_time_contributors" | "all_external_contributors");
    // With Actions off for every repository, the default for new ones has no effect.
    let org_off = org_actions_off(c.snap);
    let empty = if org_off { ACTIONS_OFF } else { "No public repositories with Actions enabled." };
    let odd = Cell::new(0usize);
    let old = Cell::new(0usize);
    let repos = c.each_repo(empty, |r| {
        if !r.is_public() || !actions_enabled(r) {
            return V::Skip;
        }
        match policy(r.fork_pr_approval.as_ref()).as_deref() {
            Some(WEAKEST) => V::Fail("only accounts new to GitHub need approval".into()),
            Some(p) if known(p) => V::Pass,
            None if r.fork_pr_approval.is_none() => {
                if super::not_in_snapshot(c.snap, r).contains(&super::AREA_FORK_APPROVAL) {
                    old.set(old.get() + 1);
                }
                V::Unknown
            }
            // Read, but a value Shipshape does not know: not a pass.
            Some(_) | None => {
                odd.set(odd.get() + 1);
                V::Unknown
            }
        }
    });
    let (mut items, mut assessed, mut unknown) = (repos.items, repos.assessed, repos.unknown);
    let org = policy(c.snap.org_fork_pr_approval.as_ref());
    // Why the organization default was not assessed, when it was not.
    let mut org_part = None;
    if !org_off {
        match org.as_deref() {
            Some(WEAKEST) => {
                items.push(Item {
                    name: "Organization default".into(),
                    url: String::new(),
                    detail: "new public repositories start with approval only for accounts new to GitHub".into(),
                    repo: String::new(),
                    ..Default::default()
                });
                assessed += 1;
            }
            Some(p) if known(p) => assessed += 1,
            Some(_) | None => {
                unknown += 1;
                org_part = Some(if c.snap.org_fork_pr_approval.is_none() {
                    format!("the organization's default {}", org_unread(c, super::AREA_ORG_FORK_APPROVAL, ""))
                } else {
                    "the organization's default is set to a value Shipshape does not know".to_string()
                });
            }
        }
    }
    let mut out = Outcome::from_items(items, assessed, unknown, empty);
    // The counts include the organization default, which is not a repository.
    out.per_repo = org_off;
    if let Some(org_part) = org_part {
        if out.status == super::Status::Unknown && repos.assessed == 0 {
            out.note = format!("No public repository with Actions enabled could be checked, and {org_part}.");
        } else {
            let org_part = org_part.replacen("the organization's", "The organization's", 1);
            out.note = format!("{} {org_part}, so it was not assessed.", out.note).trim().to_string();
        }
    }
    super::add_not_in_snapshot_note(&mut out, old.get(), "fork pull request approval policy");
    let n = odd.get();
    if n > 0 {
        out.note = format!("{} {}", out.note, unjudged_text(n)).trim().to_string();
    }
    out
}

/// ACT-001.
fn untrusted_checkouts(c: &Ctx) -> Outcome {
    let dotcom = crate::github::is_dotcom(&c.snap.api_url);
    let (refused, blocked) = (Cell::new(0), Cell::new(0));
    let mut out = workflow_check_keyed(c, |r, _, a| {
        // The analysis judged a locked actions/checkout by its locked commit. Where a lockfile was not
        // read, or nobody looked for one, another commit than `uses:` names may run.
        let settled = Lock::of(r) != Lock::Unknown;
        let counts = |l: &&usize| !(dotcom && settled && a.refused_checkouts.binary_search(l).is_ok());
        let lines: Vec<&usize> = a.pr_head_checkouts.iter().filter(counts).collect();
        refused.set(refused.get() + a.pr_head_checkouts.len() - lines.len());
        let by_default = dotcom && r.is_public() && a.privileged_triggers == ["pull_request_target"];
        if by_default && !lines.is_empty() {
            blocked.set(blocked.get() + 1);
        }
        let triggers: Vec<String> = a.privileged_triggers.iter().map(|t| format!("`{t}`")).collect();
        let what = format!("checks out pull request code in a workflow triggered by {}", triggers.join(" / "));
        let what = if by_default { what + ", which GitHub blocks here unless a policy allows it" } else { what };
        let note = |l: &usize| {
            if a.deleted_fork_checkouts.binary_search(l).is_ok() {
                "; its fork check may let a deleted fork through"
            } else {
                ""
            }
        };
        // The text names the triggers and whether GitHub blocks them; the finding is the checkout.
        lines.into_iter().map(|l| (*l, format!("{what}{}", note(l)), "checkout of pull request code".to_string())).collect()
    });
    if blocked.get() > 0 {
        let these = plural(blocked.get(), "workflow listed here has", "workflows listed here have");
        out.note = format!(
            "{} {these} `pull_request_target` as the only privileged trigger, in a public repository. Since 2 December 2026 GitHub blocks that trigger there by default, unless an Actions policy allows it. Shipshape does not read those policies.",
            out.note
        );
    }
    if refused.get() > 0 {
        let were = plural(refused.get(), "checkout was", "checkouts were");
        out.note = format!(
            "{} {were} not counted, because `actions/checkout` refuses fork code there or looks for the branch only in the repository itself.",
            out.note
        );
    }
    out.note = out.note.trim().to_string();
    out
}

pub fn checks() -> Vec<Check> {
    vec![
        Check {
            id: "ACT-001",
            title: "Privileged workflow checks out untrusted pull request code",
            severity: Severity::High,
            category: Category::Actions,
            why: "Workflows started by `pull_request_target`, `workflow_run` or `issue_comment` run with the base repository's secrets and, unless restricted, a write token, even when a fork's pull request set them off. One that then checks out and builds the pull request's code hands those secrets to whoever opened it. This is the \"pwn request\" pattern behind several real supply-chain compromises. Since June 2026 (v7, backported to v2 to v6 in July 2026) `actions/checkout` refuses the most common forms of it, and a checkout that is certain to be refused is not listed. It does not refuse code for `issue_comment`, code fetched with git or gh, or code from a fork that has been deleted, and neither `v1`, an older pinned release nor a step with `allow-unsafe-pr-checkout: true` refuses anything. A checkout pinned to a commit that this version of Shipshape does not know is listed too. In a workflow onboarded to a workflow dependency lockfile, the commit locked there for `actions/checkout` is what is judged, and where a lockfile could not be read, or in a workflow not onboarded to it that an onboarded workflow calls, no checkout is taken as refused.",
            fix: "Build and test contributor code under `pull_request`, which gets no secrets from forks. Keep the privileged workflow for labelling, commenting or publishing results, and have it treat anything produced from the pull request (artifacts included) as untrusted instead of checking the code out. If it must check out, limit the job to branches of this repository: on `pull_request_target`, `if: github.event.pull_request.head.repo.full_name == github.repository`. A test of `head.repo.fork` is not enough, because it can let a pull request through once its fork has been deleted. Do not rely on `actions/checkout` refusing the code: a current release is worth having as a safety net, but the job fails for forks instead of doing its work, and code that gets in another way still runs with the secrets. Never set `allow-unsafe-pr-checkout`. On public repositories, keep GitHub's default block on `pull_request_target` rather than allowing it in an Actions policy.",
            refs: &[DOC_PWN, DOC_HARDEN, DOC_LOCKFILE],
            run: untrusted_checkouts,
        },
        Check {
            id: "ACT-002",
            title: "Attacker-controlled text is expanded into a workflow script",
            severity: Severity::High,
            category: Category::Actions,
            why: "`${{ ... }}` is substituted into the script before the shell runs it. A branch name, issue title or comment containing shell syntax becomes commands in the job, with access to its token and secrets.",
            fix: "Pass the value through an environment variable (`env: TITLE: ${{ github.event.issue.title }}`) and use `\"$TITLE\"` in the script. Never put `github.event.*` text or `github.head_ref` directly in `run:` or `script:`.",
            refs: &[DOC_INJECT, DOC_HARDEN],
            run: |c| workflow_check(c, |_, _, a| a.injections.iter().map(|(l, e)| (*l, format!("`${{{{ {} }}}}`", plain_name(e)))).collect()),
        },
        Check {
            id: "ACT-003",
            title: "Self-hosted runners on public repositories",
            severity: Severity::High,
            category: Category::Actions,
            why: "Anyone can open a pull request against a public repository. If its workflows run on a self-hosted runner, a stranger's code executes on your machine, which usually persists between jobs and sits inside your network.",
            fix: "Use GitHub-hosted runners for public repositories. If self-hosted is unavoidable, use ephemeral, isolated runners and turn on \"Require approval for all external contributors\".",
            refs: &[DOC_RUNNERS],
            run: |c| {
                let mut out = c.each_repo("The organization has no public repositories with Actions enabled.", |r| {
                    if !r.is_public() || !actions_enabled(r) {
                        return V::Skip;
                    }
                    let registered = r.runners.as_ref().map(|x| x.len());
                    let in_workflows = c.workflows(r).map(|w| w.iter().filter(|(_, a)| a.self_hosted).count());
                    match (registered, in_workflows) {
                        (Some(n), _) if n > 0 => V::Fail(format!("{} registered", plural(n, "self-hosted runner", "self-hosted runners"))),
                        (_, Some(n)) if n > 0 => V::Fail(format!("{} `self-hosted`", plural(n, "workflow targets", "workflows target"))),
                        (Some(0), Some(0)) => V::Pass,
                        // One of the two could not be read: not enough to call it clear.
                        _ => V::Unknown,
                    }
                });
                // Organization-level runners are judged by ACT-016 from their runner groups.
                if let Some(n) = c.snap.org_runners.as_ref().map(|r| r.len()).filter(|n| *n > 0) {
                    let runners = plural(n, "self-hosted runner", "self-hosted runners");
                    let more = if c.snap.runner_groups.is_some() {
                        format!("The organization also has {runners} registered at the organization level; ACT-016 checks whether their runner groups let public repositories use them.")
                    } else {
                        format!("The organization also has {runners} registered at the organization level, and its runner groups could not be read. Check under Settings → Actions → Runner groups that no group with them allows public repositories.")
                    };
                    out.note = format!("{} {more}", out.note).trim().to_string();
                }
                out
            },
        },
        Check {
            id: "ACT-004",
            title: "Third-party actions are not pinned to a commit",
            severity: Severity::Medium,
            category: Category::Actions,
            why: "A tag such as `@v4` or a branch such as `@main` can be moved by whoever controls the action's repository. If that account is compromised, the next run of your workflow executes the attacker's code with your secrets. This is how the tj-actions/changed-files compromise in 2025 spread.",
            fix: "Pin each third-party action to a full 40-character commit SHA with the version in a comment (`uses: owner/action@<sha> # v1.2.3`) and let Dependabot or Renovate keep the pins current, or onboard the workflows to a workflow dependency lockfile with `gh actions-lock`; locked actions need no SHA in the workflow file, but `docker://` images and reusable workflow calls are not locked and still need one. The Actions setting \"Require actions to be pinned to a full-length commit SHA\" enforces this, but it also applies to GitHub's own actions and your organization's, which this check does not list.",
            refs: &[DOC_HARDEN, DOC_LOCKFILE],
            run: |c| {
                let org = c.org_login.to_ascii_lowercase();
                // Repositories with a lockfile that could not be read and an action listed that it may lock.
                let unread: RefCell<std::collections::HashSet<String>> = RefCell::default();
                // Uses a lockfile locks for their workflow, by repository.
                let locked: RefCell<HashMap<String, usize>> = RefCell::default();
                let mut out = workflow_check(c, |r, path, a| {
                    let lock = Lock::of(r);
                    let present = r.files.as_ref().is_some_and(|f| f.actions_lock == Some(true));
                    a.uses
                        .iter()
                        .filter_map(|(line, u)| match u {
                            Uses::Action { owner, name, reference, pinned: false } => {
                                let owner = owner.to_ascii_lowercase();
                                if FIRST_PARTY.contains(&owner.as_str()) || owner == org {
                                    return None;
                                }
                                match lock {
                                    // `lookup` never locks a reusable workflow call.
                                    Lock::Read(l) if matches!(l.lookup(path, name, reference), Locked::Commit(_)) => {
                                        *locked.borrow_mut().entry(r.name.clone()).or_default() += 1;
                                        return None;
                                    }
                                    // A reusable workflow call is not locked by the caller's lockfile.
                                    Lock::Unknown if present && !name.contains("/.github/workflows/") => {
                                        unread.borrow_mut().insert(r.name.clone());
                                    }
                                    _ => {}
                                }
                                Some((*line, format!("`{}@{}`", plain_name(name), plain_name(reference))))
                            }
                            Uses::Docker { image, pinned: false } => Some((*line, format!("`docker://{}`", plain_name(image)))),
                            _ => None,
                        })
                        .collect()
                });
                // A lockfile that could not be read may cover these: say so on the item rather than
                // drop it. The hits, which SARIF fingerprints, stay as they are.
                let (unread, locked) = (unread.into_inner(), locked.into_inner());
                for item in out.items.iter_mut() {
                    if unread.contains(&item.repo) {
                        item.detail.push_str(" · this repository has a workflow dependency lockfile (`.github/workflows/actions.lock`) that could not be read (see Coverage): in a workflow onboarded to it, a listed action runs the commit locked there, not whatever its tag points at now (`docker://` images and reusable workflow calls are not locked)");
                    }
                    if let Some(n) = locked.get(&item.repo) {
                        let them = if *n == 1 { "it" } else { "them" };
                        item.detail.push_str(&format!(" · {} not listed: the workflow dependency lockfile locks {them}", plural(*n, "use", "uses")));
                    }
                }
                let n: usize = locked.values().sum();
                if n > 0 {
                    out.note = format!(
                        "{} {} of third-party actions by tag or branch in {} {} not listed, because {} workflow dependency lockfile (`.github/workflows/actions.lock`) locks {} to a commit for {}.",
                        out.note,
                        plural(n, "use", "uses"),
                        plural(locked.len(), "repository", "repositories"),
                        if n == 1 { "was" } else { "were" },
                        if locked.len() == 1 { "the repository's" } else { "each repository's" },
                        if n == 1 { "it" } else { "them" },
                        if n == 1 { "its workflow" } else { "their workflows" },
                    )
                    .trim()
                    .to_string();
                }
                let sha_required = c.snap.org_actions_permissions.as_ref().and_then(|v| v.get("sha_pinning_required")).and_then(|v| v.as_bool());
                if out.status == super::Status::Fail && sha_required == Some(true) {
                    out.note = format!(
                        "{} The organization requires actions to be pinned to a full-length commit SHA, so a workflow that uses an action listed here will fail to start until that action is pinned, rather than run a moved tag.",
                        out.note
                    )
                    .trim()
                    .to_string();
                }
                out
            },
        },
        Check {
            id: "ACT-005",
            title: "Workflow token defaults to read and write",
            severity: Severity::Medium,
            category: Category::Actions,
            why: "Every job that does not declare `permissions:` gets a `GITHUB_TOKEN` that can push code, publish releases and edit issues. A compromised action or an injection in any workflow then has write access to the repository.",
            fix: "Settings → Actions → General → Workflow permissions: select \"Read repository contents and packages permissions\". Then grant write scopes per job with a `permissions:` block where needed. Set it at the organization level to cover every repository.",
            refs: &[DOC_TOKEN],
            run: |c| {
                c.each_repo("GitHub Actions is disabled everywhere.", |r| {
                    if !actions_enabled(r) {
                        return V::Skip;
                    }
                    match setting(r, |r| &r.actions_workflow, "default_workflow_permissions").as_ref().and_then(|v| v.as_str()) {
                        Some("write") => V::Fail("default `GITHUB_TOKEN` permission is read and write".into()),
                        Some("read") => V::Pass,
                        // A value Shipshape does not know is not a pass.
                        Some(_) | None => V::Unknown,
                    }
                })
            },
        },
        Check {
            id: "ACT-006",
            title: "Workflows can approve pull requests",
            severity: Severity::Medium,
            category: Category::Actions,
            why: "A workflow can approve a pull request with its own token. Combined with a required-review rule, that lets anyone who can run a workflow satisfy the review requirement without a human.",
            fix: "Settings → Actions → General: untick Allow GitHub Actions to create and approve pull requests.",
            refs: &[DOC_POLICY],
            run: |c| {
                c.each_repo("GitHub Actions is disabled everywhere.", |r| {
                    if !actions_enabled(r) {
                        return V::Skip;
                    }
                    match setting(r, |r| &r.actions_workflow, "can_approve_pull_request_reviews").and_then(|v| v.as_bool()) {
                        Some(true) => V::Fail("Actions may create and approve pull requests".into()),
                        Some(false) => V::Pass,
                        None => V::Unknown,
                    }
                })
            },
        },
        Check {
            id: "ACT-007",
            title: "Any action from any publisher is allowed to run",
            severity: Severity::Medium,
            category: Category::Actions,
            why: "With no allow-list, a workflow change can pull in any action on GitHub, including typosquats and abandoned ones. An allow-list makes adding a new third-party dependency a deliberate decision. A list that contains `*` (or `*/*`) allows every action again, even with a few `!` exclusions after it.",
            fix: "Settings → Actions → General → Actions permissions: choose the option that allows only your own and selected actions and reusable workflows, then allow GitHub-authored actions plus the specific third-party ones you use, by owner (`octo-org/*`) or by action. Remove any `*` entry from the list. Set it at the organization level.",
            refs: &[DOC_POLICY, DOC_ORG_ACTIONS],
            run: allowed_actions,
        },
        Check {
            id: "ACT-008",
            title: "Workflow grants `write-all` permissions",
            severity: Severity::Medium,
            category: Category::Actions,
            why: "`permissions: write-all` gives the job's token every write scope, whatever the repository default is. Any action in that job can push code, publish packages and change releases.",
            fix: "Replace `write-all` with the specific scopes the job needs, for example `contents: read` plus `pull-requests: write`.",
            refs: &[DOC_TOKEN],
            run: |c| workflow_check(c, |_, _, a| if a.write_all { vec![(0, "`permissions: write-all`".to_string())] } else { vec![] }),
        },
        Check {
            id: "ACT-009",
            title: "Workflows rely on a writable default token (no `permissions:` block)",
            severity: Severity::Low,
            category: Category::Actions,
            why: "These workflows do not declare `permissions:` for every job, and their repository's default token is read and write, so jobs in them run with more access than they need.",
            fix: "Add a top-level `permissions:` block to each workflow (start with `contents: read`) and widen it per job. Workflows in repositories whose default token is already read-only are not listed.",
            refs: &[DOC_TOKEN],
            run: |c| {
                c.each_repo("No repositories have workflow files.", |r| {
                    if !actions_enabled(r) {
                        return V::Skip;
                    }
                    let Some(files) = c.workflows(r) else {
                        return V::Unknown;
                    };
                    let missing: Vec<&str> = files.iter().filter(|(_, a)| !a.has_permissions).map(|(p, _)| p.rsplit('/').next().unwrap_or(p)).collect();
                    if files.is_empty() {
                        return V::Skip;
                    }
                    if missing.is_empty() {
                        return V::Pass;
                    }
                    let default = setting(r, |r| &r.actions_workflow, "default_workflow_permissions");
                    match default.as_ref().and_then(|v| v.as_str()) {
                        Some("read") => V::Pass,
                        Some("write") => V::Fail(format!("no `permissions:` in {}", missing.join(", "))),
                        // Whether these workflows get a read-only token by default is not known.
                        Some(_) | None => V::Unknown,
                    }
                })
            },
        },
        Check {
            id: "ACT-010",
            title: "Organization secrets available to every repository",
            severity: Severity::Low,
            category: Category::Actions,
            why: "A secret with visibility `all` can be read by workflows in every repository, including ones created later. Anyone who can change a workflow in any repository can exfiltrate it.",
            fix: "Organization settings → Secrets and variables → Actions: change each listed secret to Selected repositories.",
            refs: &[DOC_SECRETS],
            run: |c| match &c.snap.org_secrets {
                None => Outcome::unknown("Organization secrets need the `admin:org` scope to list. Names only; values are never readable."),
                Some(list) => {
                    let items = list
                        .iter()
                        .filter(|s| s.visibility == "all")
                        .map(|s| Item { name: s.name.clone(), url: String::new(), detail: "visible to all repositories".into(), repo: String::new(), ..Default::default() })
                        .collect();
                    Outcome::from_items(items, list.len(), 0, "The organization has no Actions secrets.")
                }
            },
        },
        Check {
            id: "ACT-011",
            title: "Actions secrets unchanged for more than a year",
            severity: Severity::Low,
            category: Category::Actions,
            why: "A long-lived credential has had a long time to leak through logs, forks, laptops and former team members, and nobody would know. Age is the only signal available: GitHub never reveals secret values.",
            fix: "Rotate the listed secrets at their providers and update them here. Better, replace static cloud keys with OIDC federation so there is no long-lived secret to rotate.",
            refs: &[DOC_SECRETS, "https://docs.github.com/en/actions/security-for-github-actions/security-hardening-your-deployments/about-security-hardening-with-openid-connect"],
            run: |c| {
                let mut out = c.each_repo("No repositories have Actions secrets.", |r| match &r.secrets {
                    None if !actions_enabled(r) => V::Skip,
                    None => V::Unknown,
                    Some(list) if list.is_empty() => V::Skip,
                    Some(list) => {
                        let (mut stale, unreadable) = stale_secrets(c, list);
                        if !stale.is_empty() {
                            V::Fail(stale_detail(&mut stale, list.len(), unreadable))
                        } else if unreadable > 0 {
                            // A date that does not parse is not a recent one.
                            V::Unknown
                        } else {
                            V::Pass
                        }
                    }
                });
                let before = out.status;
                match &c.snap.org_secrets {
                    Some(list) => {
                        // One row for the organization, as for each repository, so the
                        // share that passed is counted in the same unit.
                        let (mut stale, unreadable) = stale_secrets(c, list);
                        let unread = stale.is_empty() && unreadable > 0;
                        if !stale.is_empty() {
                            out.items.push(Item {
                                name: "Organization secrets".into(),
                                url: String::new(),
                                detail: stale_detail(&mut stale, list.len(), unreadable),
                                repo: String::new(),
                                ..Default::default()
                            });
                        }
                        if unread {
                            out.unknown += 1;
                        } else if !list.is_empty() {
                            out.assessed += 1;
                        }
                        if !out.items.is_empty() {
                            out.status = super::Status::Fail;
                            out.note.clear();
                        } else if unread {
                            let gap = "Organization secrets have dates Shipshape could not read.";
                            if out.status == super::Status::NotApplicable {
                                out.status = super::Status::Unknown;
                                out.note = gap.into();
                            } else if out.status != super::Status::Unknown {
                                out.note = format!("{} {gap}", out.note).trim().to_string();
                            }
                        } else if before == super::Status::NotApplicable && !list.is_empty() {
                            out.status = super::Status::Pass;
                            out.note.clear();
                        }
                    }
                    None => {
                        out.unknown += 1;
                        if out.status == super::Status::NotApplicable {
                            out.status = super::Status::Unknown;
                            out.note = "No repository has Actions secrets, and organization-level secrets could not be listed (needs the `admin:org` scope).".into();
                        } else if out.status != super::Status::Unknown {
                            out.note = format!("{} Organization-level secrets could not be listed (needs the `admin:org` scope), so only repository secrets were checked.", out.note)
                                .trim()
                                .to_string();
                        }
                    }
                }
                out
            },
        },
        Check {
            id: "ACT-012",
            title: "Production environments without deployment protection",
            severity: Severity::Low,
            category: Category::Actions,
            why: "An environment holds the deployment secrets. Without required reviewers or a branch restriction, a workflow on any branch can name the environment and deploy to production or read its secrets.",
            fix: "Settings → Environments → the environment: restrict Deployment branches and tags to the default branch, and add Required reviewers where a human approval fits your release process.",
            refs: &[DOC_ENV],
            run: |c| {
                c.each_repo("No repositories define a production environment.", |r| match &r.environments {
                    None => V::Unknown,
                    Some(envs) => {
                        let prod: Vec<_> = envs.iter().filter(|e| is_production(&e.name)).collect();
                        if prod.is_empty() {
                            return V::Skip;
                        }
                        let open: Vec<String> = prod.iter().filter(|e| !e.required_reviewers && !e.branch_policy).map(|e| format!("`{}`", super::repos::plain_name(&e.name))).collect();
                        if open.is_empty() {
                            V::Pass
                        } else {
                            V::Fail(format!("{}: no required reviewers and no branch restriction", open.join(", ")))
                        }
                    }
                })
            },
        },
        Check {
            id: "ACT-013",
            title: "Organization Actions defaults give workflows broad access",
            severity: Severity::Medium,
            category: Category::Actions,
            why: "Organization-level Actions settings are the starting point for every repository, including ones created later. A read-and-write default token, letting workflows approve pull requests, or allowing any action from any publisher (including through a `*` in the list of allowed actions) means each new repository starts with those risks until someone changes its settings.",
            fix: "Organization settings → Actions → General: under Workflow permissions choose Read repository contents and packages permissions and untick Allow GitHub Actions to create and approve pull requests; under Policies allow only actions from your organization and selected publishers, and keep `*` out of the list of allowed actions. Loosen individual repositories only where a workflow needs it.",
            refs: &[DOC_ORG_ACTIONS, DOC_TOKEN],
            run: org_defaults,
        },
        Check {
            id: "ACT-014",
            title: "Private repositories give workflows from forks secrets or a write token",
            severity: Severity::High,
            category: Category::Actions,
            why: "On private and internal repositories GitHub can run workflows for pull requests from forks, and two further settings hand those runs the repository's secrets and variables or a `GITHUB_TOKEN` that can write. Anyone who can fork the repository and open a pull request can then run code that reads the secrets or pushes to the repository, with no bug in any workflow needed. It is the same exposure as a pwn request (ACT-001), switched on as a setting.",
            fix: "Settings → Actions → General → Fork pull request workflows in private repositories: untick Send write tokens to workflows from pull requests and Send secrets and variables to workflows from pull requests, and keep Require approval for fork pull request workflows ticked. Make the same change in Organization settings → Actions → General so new repositories start that way.",
            refs: &[DOC_POLICY, DOC_ORG_ACTIONS],
            run: fork_pr_private,
        },
        Check {
            id: "ACT-015",
            title: "Workflows from first-time contributors run without a maintainer's approval",
            severity: Severity::Low,
            category: Category::Actions,
            why: "On these public repositories, a pull request from someone who has never contributed to the repository starts its workflows without anyone approving it, unless their GitHub account is brand new. A stranger's first pull request can then use your Actions minutes, any self-hosted runner, and whatever the workflows do on `pull_request`. Approval is a speed bump against drive-by runs, not a secrets boundary: workflows from forks get no secrets either way.",
            fix: "Settings → Actions → General → Approval for running fork pull request workflows from contributors: choose Require approval for first-time contributors, or Require approval for all external contributors if the repository uses self-hosted runners. Set the organization default the same way under Organization settings → Actions → General.",
            refs: &[DOC_POLICY, DOC_RUNNERS],
            run: fork_pr_approval,
        },
        Check {
            id: "ACT-016",
            title: "Organization runner groups let public repositories use self-hosted runners",
            severity: Severity::High,
            category: Category::Actions,
            why: "A runner group decides which repositories can send jobs to the self-hosted runners in it. When a group with organization runners allows public repositories, anyone who opens a pull request against one of those repositories may get their code run on your machines, which often keep state between jobs and sit inside your network. Runners registered at the enterprise level and shared through an inherited group are not in the organization's runner list, so an inherited group that public repositories may use is reported as not assessed rather than passed: check its runners in the enterprise settings.",
            fix: "Organization settings → Actions → Runner groups → the group: turn off access for public repositories, or limit Repository access to selected private repositories. If public repositories need self-hosted runners, give them a separate group of ephemeral, isolated runners, limit that group to selected workflows on GitHub Enterprise Cloud, and require approval for workflows from all external contributors.",
            refs: &[DOC_RUNNER_GROUPS, DOC_RUNNERS],
            run: runner_groups,
        },
        Check {
            id: "ACT-017",
            title: "Workflows use an action version that a published advisory lists as affected",
            severity: Severity::High,
            category: Category::Actions,
            why: "GitHub's Advisory Database lists action versions with known problems, from leaking secrets into logs to tags that were briefly pointed at malicious code. Many of those incidents were short and the tags are clean again today, but the advisory still lists the version as affected and names the release that fixes it. An action runs with the job's token and secrets, so this check is High whatever the advisory's own rating; each item shows that rating. Dependabot alerts already cover actions referenced by a version tag in repositories that have them on, and those items are marked; this check also covers actions pinned to a commit (matched through the release tag that points at it), repositories with Dependabot alerts off, and every severity. Like GitHub, Shipshape reads a short tag with zeros added: `@v4` is matched as 4.0.0, so it is listed when an advisory covers 4.0.0 even though `v4` usually points at a later, fixed release today. The tag also moves the other way: when an advisory covers only later releases in its series (such as `>= 4.1.0`), `@v4` may point at one of them now. For those uses Shipshape reads the action's tags and judges the full release that points at the same commit as `v4` at scan time (the item says which release and when, and is not marked as raised by Dependabot, which reads `@v4` as 4.0.0); if the tags could not be read, the action has no tag of that name, or no full release shares that commit, the use is listed under Coverage as not matched rather than passed. A version that cannot be matched is listed under Coverage, not passed. Only the `uses:` lines of your own workflows are read, not the actions those actions use.",
            fix: "Move each listed action to the first patched version its advisory names, or later, and pin that release by its full commit SHA with the version in a comment. For an item read from a short tag such as `@v4`, or a short tag listed under Coverage, pin the full release (the first patched version or later, for example `v4.1.3`) or its commit SHA. Where the advisory names no patched version (a range such as `= 1` for a tag that was briefly replaced), move to a specific later release tag or to a commit SHA you have reviewed, not the moving tag. Read the advisory: some ask you to rotate secrets that a job could read during the affected window. The Actions inventory section links every advisory.",
            refs: &[DOC_ADVISORIES, DOC_HARDEN],
            run: advisory_hits,
        },
        Check {
            id: "ACT-018",
            title: "Workflows use an action from an archived repository",
            severity: Severity::Low,
            category: Category::Actions,
            why: "An archived repository is read-only: its owner has stopped maintaining it, so a security problem found in the action later will not be fixed there. GitHub's own `actions/create-release`, `actions/upload-release-asset` and `actions/setup-ruby` are archived and still common. An action whose repository was not found or has been renamed is not judged.",
            fix: "Replace each listed action with a maintained one; the archived repository's README usually names a successor (`ruby/setup-ruby` for `actions/setup-ruby`, the `gh release` command for releases). If you need to keep it, fork it into your organization, pin the fork to a commit and maintain it there.",
            refs: &[DOC_ARCHIVED],
            run: archived_actions,
        },
        Check {
            id: "ACT-019",
            title: "Privileged workflow unpacks another run's artifacts where later steps run",
            severity: Severity::High,
            category: Category::Actions,
            why: "Handing work over through an artifact is the usual fix for a pwn request (ACT-001): an unprivileged run builds the pull request, and a workflow started by `workflow_run`, `pull_request_target` or `issue_comment` picks up the result with the repository's secrets. But the artifact was still made by the pull request's code. Unpacked into the workspace, it can overwrite files that a later step, or a later command of the same step, runs (a script, a `Makefile`, `package.json`, `.npmrc` or a local action) or, in the workspace root, the configuration an action reads. That step then runs the contributor's code with the secrets. A `branches:` filter on `workflow_run` does not keep forks out: it matches the head branch, whose name a fork picks. An item also says when the release of the download action in use has a known flaw: some releases can write files outside the folder they unpack into, and some take artifacts from runs in forks. A release that takes artifacts from forks is listed whatever starts the workflow, and so is an `allow_forks` set from an expression, whose value Shipshape does not work out. Shipshape reads the workflow text only: it does not see a download made from code such as `actions/github-script`, and it lists a download even when the later step only reads the files as data.",
            fix: "Download to `${{ runner.temp }}/artifacts`, as GitHub's `workflow_run` example does, not into the workspace. Treat what is in it as data: read the values you need and check them (a pull request number is a number) instead of running, sourcing or building files from it. Use `actions/download-artifact` 4.1.3 or later, pinned to a full release such as `v4.1.8` or to its commit SHA, not 4.0.0 to 4.1.2. A bare `@v4` runs a fixed release today, but GitHub's advisory matching reads it as 4.0.0, so ACT-017 and Dependabot list it. Upgrade `dawidd6/action-download-artifact` to v6 or later and do not set `allow_forks: true`. Where only artifacts from this repository's own branches are needed, limit the job: on `workflow_run`, `if: github.event.workflow_run.head_repository.full_name == github.repository`.",
            refs: &[DOC_WORKFLOW_RUN, DOC_PWN, DOC_ARTIFACT_POISONING, GHSA_DOWNLOAD_ARTIFACT, GHSA_DAWIDD6],
            run: artifact_poisoning,
        },
    ]
}

/// What a check says when the organization-level data it needs is missing: read and refused,
/// or not in an older snapshot.
fn supply_unread(c: &Ctx, area: &str, what: &str) -> String {
    match super::recorded_gap(c.snap, area, "") {
        Some(_) => format!("{what} could not be read (see Coverage)."),
        None => format!("{what} is not in this snapshot, which was {}. Scan again to assess it (see Coverage).", super::OLDER_SHIPSHAPE),
    }
}

/// One `uses:` of an action: (file name, line, path, ref, pinned).
type ActionUse<'a> = (&'a str, usize, &'a str, &'a str, bool);

/// Each `uses:` of an action in a repository's workflows. None when the workflows could not be
/// read; empty when there are none.
fn action_uses<'a>(c: &'a Ctx, r: &Repo) -> Option<Vec<ActionUse<'a>>> {
    let files = c.workflows(r)?;
    Some(
        files
            .iter()
            .flat_map(|(path, a)| {
                let short = path.rsplit('/').next().unwrap_or(path);
                a.uses.iter().filter_map(move |(line, u)| match u {
                    Uses::Action { name, reference, pinned, .. } => Some((short, *line, name.as_str(), reference.as_str(), *pinned)),
                    _ => None,
                })
            })
            .collect(),
    )
}

/// Up to six pieces of evidence, then how many more.
fn evidence(hits: &[String]) -> String {
    let more = if hits.len() > 6 { format!(" · and {} more", hits.len() - 6) } else { String::new() };
    format!("{}{more}", hits.iter().take(6).cloned().collect::<Vec<_>>().join(" · "))
}

/// ACT-017: uses of an action version that a published advisory lists as affected.
fn advisory_hits(c: &Ctx) -> Outcome {
    use crate::actions_supply::{padded, plain, severity, Verdict};
    let mut out = c.each_repo("No repositories with Actions enabled have workflow files.", |r| {
        if !actions_enabled(r) {
            return V::Skip;
        }
        let Some(uses) = action_uses(c, r) else { return V::Unknown };
        if c.workflows(r).is_some_and(|f| f.is_empty()) {
            return V::Skip;
        }
        let (mut hits, mut unknown) = (Vec::new(), 0);
        for (file, line, name, reference, pinned) in uses {
            match c.supply.judge(name, reference, pinned) {
                Verdict::Clear => {}
                Verdict::Unknown(_) => unknown += 1,
                Verdict::Affected { advisories, tag } => {
                    let shown = if pinned { reference.get(..12).unwrap_or(reference) } else { reference };
                    // A short tag is read as X.0.0, as GitHub does; say so, since `@v4` usually runs a later 4.x.
                    let version = tag.as_deref().unwrap_or(reference);
                    let read_as = padded(version).map(|p| format!(", read as {p} as GitHub does")).unwrap_or_default();
                    // Dependabot raises version tags as written, not commit pins and not the release a
                    // short tag was resolved to, where its alerts are on.
                    let dependabot =
                        if !pinned && tag.is_none() && r.vulnerability_alerts == Some(true) { ", also raised by Dependabot" } else { "" };
                    let tag = match &tag {
                        // A moving short tag judged by the release it pointed at when its tags were read.
                        Some(t) if !pinned => {
                            let read_at = c.supply.action_repo(name).and_then(|r| r.tags_read_at.as_deref());
                            // Only a real `YYYY-MM-DD` day is shown; the snapshot may have been edited.
                            let when = read_at.filter(|at| crate::dates::parse_days(at).is_some()).and_then(|at| at.get(..10));
                            let when = when.map(|d| format!(" on {d}")).unwrap_or_default();
                            format!(" (pointed at release `{}` when its tags were read{when})", plain(t))
                        }
                        Some(t) => format!(" (release `{}`{read_as})", plain(t)),
                        None if !read_as.is_empty() => format!(" ({})", &read_as[2..]),
                        None => String::new(),
                    };
                    for a in advisories {
                        let patched = a
                            .first_patched
                            .as_deref()
                            .map(|p| format!("first patched `{}`", plain(p)))
                            .unwrap_or("no patched version".into());
                        hits.push(format!(
                            "{file}:{line} `{}@{}`{tag}: {} ({} severity) lists `{}` as affected, {patched}{dependabot}",
                            plain_name(name),
                            plain_name(shown),
                            plain(&a.ghsa_id),
                            severity(a),
                            plain(&a.range)
                        ));
                    }
                }
            }
        }
        match (hits.is_empty(), unknown) {
            (false, 0) => V::Fail(evidence(&hits)),
            (false, n) => V::Fail(format!("{} · {} could not be matched (see Coverage)", evidence(&hits), plural(n, "use", "uses"))),
            (true, 0) => V::Pass,
            (true, _) => V::Unknown,
        }
    });
    if c.snap.action_advisories.is_none() && out.unknown > 0 {
        out.note = supply_unread(c, super::AREA_ACTION_ADVISORIES, "GitHub's advisory database for actions");
    } else if out.unknown > 0 {
        let text = "Some uses of an action with an advisory could not be matched against its affected versions: a branch, a pre-release tag, a short tag such as `@v1` that can point at a later release the advisory lists and whose current release could not be told, a commit no release tag points at, a commit or short tag whose release tags were not read (past the lookup limit, or the lookup failed), an advisory range that could not be read, or workflows that could not be read. See Coverage.";
        out.note = if out.status == super::Status::Unknown { text.into() } else { format!("{} {text}", out.note).trim().to_string() };
    }
    out
}

/// ACT-018: uses of an action whose repository is archived.
fn archived_actions(c: &Ctx) -> Outcome {
    let mut out = c.each_repo("No repositories with Actions enabled have workflow files.", |r| {
        if !actions_enabled(r) {
            return V::Skip;
        }
        let Some(uses) = action_uses(c, r) else { return V::Unknown };
        if c.workflows(r).is_some_and(|f| f.is_empty()) {
            return V::Skip;
        }
        let (mut hits, mut unknown) = (Vec::new(), 0);
        for (file, line, name, reference, _) in uses {
            match c.supply.archived(name) {
                Some(true) => hits.push(format!("{file}:{line} `{}@{}`", plain_name(name), plain_name(reference))),
                Some(false) => {}
                None => unknown += 1,
            }
        }
        match (hits.is_empty(), unknown) {
            (false, 0) => V::Fail(evidence(&hits)),
            (false, n) => V::Fail(format!(
                "{} · for {} it could not be read whether the repository is archived (see Coverage)",
                evidence(&hits),
                plural(n, "other use", "other uses")
            )),
            (true, 0) => V::Pass,
            (true, _) => V::Unknown,
        }
    });
    if c.snap.action_repos.is_none() && out.unknown > 0 {
        out.note = supply_unread(c, super::AREA_ACTION_REPOS, "Whether the actions' repositories are archived");
    } else if out.unknown > 0 && out.status == super::Status::Unknown {
        out.note = "Whether some actions' repositories are archived could not be read (see Coverage): a repository was not found, has been renamed, was past the lookup limit, or the lookup failed.".into();
    }
    out
}

/// ACT-019.
fn artifact_poisoning(c: &Ctx) -> Outcome {
    workflow_check(c, |_, _, a| {
        let forks = |why: ForkArtifacts| {
            match why {
            ForkArtifacts::Allowed => "`allow_forks: true` lets `dawidd6/action-download-artifact` take the artifact from a run in a fork",
            ForkArtifacts::DefaultOn => {
                "`dawidd6/action-download-artifact` before v4 takes artifacts from runs in forks unless `allow_forks: false` is set"
            }
            ForkArtifacts::NoInput => {
                "`dawidd6/action-download-artifact` before v2.28.0 takes artifacts from runs in forks and has no `allow_forks` input to stop it"
            }
            ForkArtifacts::Unread => {
                "`allow_forks` is not a plain `true` or `false` (an expression, say), and Shipshape does not work out its value, so `dawidd6/action-download-artifact` may take the artifact from a run in a fork"
            }
        }
        };
        let triggers: Vec<String> = a.privileged_triggers.iter().map(|t| format!("`{t}`")).collect();
        let fork_lines: std::collections::HashMap<usize, ForkArtifacts> = a.fork_artifacts.iter().copied().collect();
        let mut hits: Vec<(usize, String)> = a
            .artifact_downloads
            .iter()
            .map(|d| {
                let tool = match d.source {
                    ArtifactSource::DownloadArtifact => "`actions/download-artifact`",
                    ArtifactSource::Dawidd6 => "`dawidd6/action-download-artifact`",
                    ArtifactSource::GhRunDownload => "`gh run download`",
                };
                let runner = if d.same_step {
                    format!("the command at line {} in the same step", d.runs_at)
                } else {
                    format!("the step at line {}", d.runs_at)
                };
                let mut what = if d.temp {
                    format!("unpacks another run's artifacts outside the workspace with {tool} in a workflow triggered by {}, but this release (4.0.0 to 4.1.2) can write outside that folder (CVE-2024-42471), so it can overwrite files {runner} runs", triggers.join(" / "))
                } else {
                    format!("unpacks another run's artifacts into the workspace with {tool} in a workflow triggered by {}; they can overwrite files {runner} runs", triggers.join(" / "))
                };
                if d.zip_slip && !d.temp {
                    what += ", and this release (4.0.0 to 4.1.2) can also write outside its `path` (CVE-2024-42471)";
                }
                if d.literal_env {
                    what += "; `$RUNNER_TEMP` is not expanded in `with:`, so the path is a folder in the workspace";
                }
                if let Some(why) = fork_lines.get(&d.line) {
                    what = format!("{what}; {}", forks(*why));
                } else if d.version_unknown {
                    what += "; which release of it runs is not known here, so neither is whether it also takes artifacts from forks";
                }
                (d.line, what)
            })
            .collect();
        let listed: std::collections::HashSet<usize> = hits.iter().map(|h| h.0).collect();
        hits.extend(a.fork_artifacts.iter().filter(|(l, _)| !listed.contains(l)).map(|(l, why)| (*l, forks(*why).to_string())));
        hits.sort_by_key(|h| h.0);
        hits
    })
}

/// Secrets unchanged for more than a year, as `(age in days, name)`, and how
/// many have an `updated_at` that does not parse.
fn stale_secrets<'a>(c: &Ctx, list: &'a [Secret]) -> (Vec<(i64, &'a str)>, usize) {
    let (mut stale, mut unreadable) = (Vec::new(), 0);
    for s in list {
        match c.age(&s.updated_at) {
            Some(d) if d > 365 => stale.push((d, s.name.as_str())),
            Some(_) => {}
            None => unreadable += 1,
        }
    }
    (stale, unreadable)
}

/// `2 of 3 unchanged for over a year: `A` (3 years), `B` (2 years)`, oldest first.
fn stale_detail(stale: &mut [(i64, &str)], total: usize, unreadable: usize) -> String {
    stale.sort_by_key(|s| std::cmp::Reverse(s.0));
    let names: Vec<String> = stale.iter().take(5).map(|(d, n)| format!("`{}` ({})", plain_name(n), human_age(*d))).collect();
    let more = if stale.len() > 5 { " …" } else { "" };
    let unread = if unreadable > 0 { format!(" ({unreadable} more with an unreadable date)") } else { String::new() };
    format!("{} of {total} unchanged for over a year: {}{more}{unread}", stale.len(), names.join(", "))
}

#[cfg(test)]
mod unknown_value_tests {
    use crate::checks::{self, Finding, Status};
    use crate::demo::snapshot;
    use crate::model::{Secret, Snapshot};
    use serde_json::json;

    fn finding(snap: &Snapshot, id: &str) -> Finding {
        checks::run(snap).findings.into_iter().find(|f| f.id == id).unwrap()
    }

    fn with_workflow_setting(key: &str, value: &str) -> Snapshot {
        let mut snap = snapshot();
        for r in snap.repos.iter_mut().filter(|r| r.actions_workflow.is_some()) {
            r.actions_workflow.as_mut().unwrap()[key] = json!(value);
        }
        snap
    }

    #[test]
    fn act005_unrecognised_token_default_is_unknown() {
        for odd in ["WRITE", ""] {
            assert_eq!(finding(&with_workflow_setting("default_workflow_permissions", odd), "ACT-005").status, Status::Unknown, "{odd:?}");
        }
        assert_eq!(finding(&with_workflow_setting("default_workflow_permissions", "read"), "ACT-005").status, Status::Pass);
        assert_eq!(finding(&with_workflow_setting("default_workflow_permissions", "write"), "ACT-005").status, Status::Fail);
    }

    #[test]
    fn act007_unrecognised_allowed_actions_is_unknown() {
        let set = |value: &str| {
            let mut snap = snapshot();
            for r in snap.repos.iter_mut().filter(|r| r.actions_permissions.is_some()) {
                r.actions_permissions.as_mut().unwrap()["allowed_actions"] = json!(value);
            }
            finding(&snap, "ACT-007").status
        };
        assert_eq!(set("bogus"), Status::Unknown);
        assert_eq!(set("local_only"), Status::Pass);
        // `selected` is judged by each repository's list: the demo's billing list holds a `*`.
        assert_eq!(set("selected"), Status::Fail);
        assert_eq!(set("all"), Status::Fail);
    }

    #[test]
    fn act009_unrecognised_token_default_does_not_fail() {
        let f = finding(&with_workflow_setting("default_workflow_permissions", "bogus"), "ACT-009");
        assert!(f.items.is_empty(), "{:?}", f.items);
        // web-app and api lack `permissions:`; infra and billing declare it.
        assert_eq!(f.status, Status::Unknown);
        assert_eq!(f.unknown, 2);
        assert_eq!(finding(&snapshot(), "ACT-009").status, Status::Fail);
    }

    #[test]
    fn act011_unparseable_secret_date_is_unknown() {
        let mut snap = snapshot();
        let web = snap.repos.iter_mut().find(|r| r.name == "web-app").unwrap();
        web.secrets.as_mut().unwrap()[0].updated_at = String::new();
        let f = finding(&snap, "ACT-011");
        assert!(!f.items.iter().any(|i| i.name == "web-app"), "{:?}", f.items);
        // web-app could not be read; billing passed; organization secrets are unreadable in the demo.
        assert_eq!((f.assessed, f.unknown), (1, 2));
        assert_ne!(f.status, Status::Pass);

        // An old secret alongside the unreadable one still fails, and says so.
        let web = snap.repos.iter_mut().find(|r| r.name == "web-app").unwrap();
        web.secrets.as_mut().unwrap()[1].updated_at = "2024-01-01T00:00:00Z".into();
        let f = finding(&snap, "ACT-011");
        assert_eq!(f.status, Status::Fail);
        let item = f.items.iter().find(|i| i.name == "web-app").unwrap();
        assert!(item.detail.starts_with("1 of 2 unchanged for over a year: `SENTRY_TOKEN`"), "{}", item.detail);
        assert!(item.detail.ends_with("(1 more with an unreadable date)"), "{}", item.detail);
    }

    #[test]
    fn act011_unparseable_organization_secret_date_is_unknown() {
        let mut snap = snapshot();
        for r in &mut snap.repos {
            r.secrets = Some(vec![]);
        }
        snap.org_secrets = Some(vec![Secret { name: "DEPLOY_KEY".into(), updated_at: "garbage".into(), ..Default::default() }]);
        let f = finding(&snap, "ACT-011");
        assert_eq!(f.status, Status::Unknown);
        assert_eq!((f.assessed, f.unknown), (0, 1));
        assert!(f.note.contains("could not read"), "{}", f.note);
    }
}

#[cfg(test)]
mod untrusted_checkout_tests {
    use crate::checks::{self, Finding, Severity, Status};
    use crate::demo::snapshot;
    use crate::model::Snapshot;

    fn act001(workflow: &str) -> Finding {
        let mut snap = snapshot();
        let web = snap.repos.iter_mut().find(|r| r.name == "web-app").unwrap();
        web.workflows.as_mut().unwrap()[0].text = workflow.into();
        checks::run(&snap).findings.into_iter().find(|f| f.id == "ACT-001").unwrap()
    }

    #[test]
    fn act001_says_when_a_deleted_fork_gets_past_the_guard() {
        let text = "on:\n  pull_request_target:\n    types: [labeled]\njobs:\n  t:\n    if: github.event.pull_request.head.repo.fork == false\n    steps:\n      - run: gh pr checkout 1\n  open:\n    steps:\n      - run: gh pr checkout 1\n";
        let f = act001(text);
        assert_eq!(f.status, Status::Fail);
        let what = "checks out pull request code in a workflow triggered by `pull_request_target`, which GitHub blocks here unless a policy allows it";
        assert_eq!(
            f.items[0].detail,
            format!("preview.yml:8 {what}; its fork check may let a deleted fork through · preview.yml:11 {what}")
        );
        // The guard the fix text gives is one the check accepts.
        let safe = "github.event.pull_request.head.repo.full_name == github.repository";
        assert!(f.fix.contains(&format!("`if: {safe}`")), "{}", f.fix);
        let fixed = text
            .replace("github.event.pull_request.head.repo.fork == false", safe)
            .replace("  open:\n", &format!("  open:\n    if: {safe}\n"));
        assert_eq!(act001(&fixed).status, Status::Pass);
    }

    const REFUSED: &str =
        "jobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";

    type Change = fn(&mut Snapshot, usize);

    /// ACT-001 for `REFUSED` under `on:`, with the web-app repository and the snapshot changed first.
    fn refused(on: &str, change: impl Fn(&mut Snapshot, usize)) -> Finding {
        let mut snap = snapshot();
        let web = snap.repos.iter().position(|r| r.name == "web-app").unwrap();
        snap.repos[web].files.as_mut().unwrap().actions_lock = Some(false);
        snap.repos[web].workflows.as_mut().unwrap()[0].text = format!("on: {on}\n{REFUSED}");
        change(&mut snap, web);
        checks::run(&snap).findings.into_iter().find(|f| f.id == "ACT-001").unwrap()
    }

    #[test]
    fn act001_counts_out_what_checkout_refuses() {
        let f = refused("pull_request_target", |_, _| {});
        assert_eq!(f.status, Status::Pass, "{:?}", f.items);
        assert!(f.note.starts_with("1 checkout was not counted, because `actions/checkout` refuses fork code"), "{}", f.note);
        assert!(!f.note.contains("2 December"), "nothing is listed: {}", f.note);

        // A checkout that is not refused stays, and only it is listed.
        let f =
            refused("pull_request_target", |s, web| s.repos[web].workflows.as_mut().unwrap()[0].text += "      - run: gh pr checkout 1\n");
        assert_eq!(f.status, Status::Fail);
        assert!(f.items[0].detail.starts_with("preview.yml:8 ") && !f.items[0].detail.contains('·'), "{}", f.items[0].detail);
        assert!(f.note.contains("1 checkout was not counted"), "{}", f.note);
    }

    #[test]
    fn act001_reports_where_the_refusal_is_not_certain() {
        let cases: [(&str, &str, Change); 5] = [
            ("a lockfile", "pull_request_target", |s, web| s.repos[web].files.as_mut().unwrap().actions_lock = Some(true)),
            ("a lockfile not looked for", "pull_request_target", |s, web| s.repos[web].files.as_mut().unwrap().actions_lock = None),
            ("files not read", "pull_request_target", |s, web| s.repos[web].files = None),
            ("Enterprise Server", "pull_request_target", |s, _| s.api_url = "https://ghe.example.com/api/v3".into()),
            ("another trigger", "[pull_request_target, issue_comment]", |_, _| {}),
        ];
        for (name, on, change) in cases {
            let f = refused(on, change);
            assert_eq!(f.status, Status::Fail, "{name}");
            assert!(!f.note.contains("not counted"), "{name}: {}", f.note);
        }
    }

    #[test]
    fn act001_judges_a_locked_checkout_by_its_locked_commit() {
        // `REFUSED` uses actions/checkout@v4 in preview.yml.
        fn lock(commit: Option<&'static str>, workflow: &'static str) -> impl Fn(&mut Snapshot, usize) {
            move |s: &mut Snapshot, web: usize| {
                let files = s.repos[web].files.as_mut().unwrap();
                files.actions_lock = Some(true);
                let mut lock = crate::model::ActionsLock::default();
                lock.workflows.insert(workflow.to_string(), commit.map(|_| "actions/checkout@v4".to_string()).into_iter().collect());
                if let Some(c) = commit {
                    lock.commits.insert("actions/checkout@v4".into(), c.into());
                }
                files.lockfile = Some(lock);
            }
        }
        let preview = ".github/workflows/preview.yml";
        // v7.0.1, a release that refuses fork code, and a commit Shipshape does not know.
        let refusing = "3d3c42e5aac5ba805825da76410c181273ba90b1";
        let unknown = "dddddddddddddddddddddddddddddddddddddddd";
        let f = refused("pull_request_target", lock(Some(refusing), preview));
        assert_eq!(f.status, Status::Pass, "{:?}", f.items);
        assert!(f.note.contains("1 checkout was not counted"), "{}", f.note);
        // `@v4` is a release that refuses, but the lockfile runs another commit.
        assert_eq!(refused("pull_request_target", lock(Some(unknown), preview)).status, Status::Fail);
        // Onboarded without a lock for it: not known what runs.
        assert_eq!(refused("pull_request_target", lock(None, preview)).status, Status::Fail);
        // Not onboarded: it runs what `uses:` names.
        let f = refused("pull_request_target", lock(Some(unknown), ".github/workflows/other.yml"));
        assert_eq!(f.status, Status::Pass, "{:?}", f.items);
        // Not onboarded, but called by a workflow that is: what it runs then is not documented.
        let caller = |calls: &'static str| {
            let onboard = lock(Some(refusing), ".github/workflows/caller.yml");
            move |s: &mut Snapshot, web: usize| {
                onboard(s, web);
                let text = format!("on: push\njobs:\n  call:\n    uses: {calls} # reusable\n");
                s.repos[web]
                    .workflows
                    .as_mut()
                    .unwrap()
                    .push(crate::model::WorkflowFile { path: ".github/workflows/caller.yml".into(), text });
            }
        };
        assert_eq!(refused("pull_request_target", caller("'./.github/workflows/preview.yml'")).status, Status::Fail);
        let f = refused("pull_request_target", caller("./.github/workflows/other.yml"));
        assert_eq!(f.status, Status::Pass, "it calls another workflow: {:?}", f.items);
    }

    #[test]
    fn act001_says_when_github_blocks_the_trigger_by_default() {
        let locked = |s: &mut Snapshot, web: usize| s.repos[web].files.as_mut().unwrap().actions_lock = None;
        let f = refused("pull_request_target", locked);
        assert_eq!((f.status, f.severity), (Status::Fail, Severity::High));
        assert!(f.note.contains("Since 2 December 2026 GitHub blocks") && f.note.contains("does not read"), "{}", f.note);
        assert!(f.items[0].detail.contains("blocks here unless a policy allows it"), "{}", f.items[0].detail);

        let others: [(&str, &str, Change); 4] = [
            ("private", "pull_request_target", |s, web| s.repos[web].visibility = "private".into()),
            ("Enterprise Server", "pull_request_target", |s, _| s.api_url = "https://ghe.example.com/api/v3".into()),
            ("workflow_run", "workflow_run", |_, _| {}),
            ("a second trigger", "[pull_request_target, workflow_run]", |_, _| {}),
        ];
        for (name, on, change) in others {
            let f = refused(on, |s, web| {
                locked(s, web);
                change(s, web);
            });
            assert_eq!(f.status, Status::Fail, "{name}");
            assert!(!f.note.contains("2 December") && !f.items[0].detail.contains("blocks"), "{name}: {}", f.note);
        }
    }

    #[test]
    fn demo_opts_out_of_the_refusal() {
        let mut snap = snapshot();
        snap.repos.iter_mut().for_each(|r| r.files.as_mut().into_iter().for_each(|f| f.actions_lock = Some(false)));
        let f = checks::run(&snap).findings.into_iter().find(|f| f.id == "ACT-001").unwrap();
        assert_eq!(f.status, Status::Fail);
        assert!(!f.note.contains("not counted"), "{}", f.note);
    }
}

#[cfg(test)]
mod name_tests {
    #[test]
    fn production_names() {
        for yes in ["production", "Prod", "prod-eu", "aws_production", "live"] {
            assert!(super::is_production(yes), "{yes}");
        }
        for no in ["nonprod", "non-prod", "pre-prod", "product-docs", "staging", "preproduction"] {
            assert!(!super::is_production(no), "{no}");
        }
    }
}

#[cfg(test)]
mod org_policy_tests {
    use crate::checks::{run, Finding, Status};
    use crate::demo::snapshot;
    use crate::model::Snapshot;
    use serde_json::json;

    fn finding(snap: &Snapshot, id: &str) -> Finding {
        run(snap).findings.into_iter().find(|f| f.id == id).expect("check exists")
    }

    fn strict(snap: &mut Snapshot) {
        snap.org_actions_permissions = Some(json!({"enabled_repositories": "all", "allowed_actions": "selected"}));
        snap.org_selected_actions = Some(crate::model::SelectedActions {
            github_owned_allowed: Some(true),
            verified_allowed: Some(false),
            patterns_allowed: Some(vec!["octo-org/*".into()]),
        });
        snap.org_actions_workflow = Some(json!({"default_workflow_permissions": "read", "can_approve_pull_request_reviews": false}));
    }

    #[test]
    fn demo_defaults_fail_with_every_reason() {
        let f = finding(&snapshot(), "ACT-013");
        assert_eq!(f.status, Status::Fail);
        assert!(f.note.contains("read and write"), "{}", f.note);
        assert!(f.note.contains("approve pull requests"), "{}", f.note);
        assert!(f.note.contains("any action"), "{}", f.note);
        assert!(!f.note.contains("Not read"), "{}", f.note);
    }

    #[test]
    fn missing_policy_is_unknown() {
        let mut snap = snapshot();
        snap.org_actions_permissions = None;
        snap.org_actions_workflow = None;
        assert_eq!(finding(&snap, "ACT-013").status, Status::Unknown);
    }

    #[test]
    fn strict_defaults_pass() {
        let mut snap = snapshot();
        strict(&mut snap);
        assert_eq!(finding(&snap, "ACT-013").status, Status::Pass);
        snap.org_actions_permissions = Some(json!({"enabled_repositories": "selected", "allowed_actions": "local_only"}));
        assert_eq!(finding(&snap, "ACT-013").status, Status::Pass);
    }

    #[test]
    fn unrecognised_value_is_unknown_not_pass() {
        let mut snap = snapshot();
        strict(&mut snap);
        snap.org_actions_workflow = Some(json!({"default_workflow_permissions": "bogus", "can_approve_pull_request_reviews": false}));
        let f = finding(&snap, "ACT-013");
        assert_eq!(f.status, Status::Unknown);
        assert!(f.note.contains("does not know: the default token permission"), "{}", f.note);
        assert!(!f.note.contains("admin:org"), "{}", f.note);
        strict(&mut snap);
        snap.org_actions_workflow = Some(json!({"default_workflow_permissions": "read", "can_approve_pull_request_reviews": "no"}));
        assert_eq!(finding(&snap, "ACT-013").status, Status::Unknown);
        strict(&mut snap);
        snap.org_actions_permissions = Some(json!({"enabled_repositories": "all", "allowed_actions": "everything"}));
        assert_eq!(finding(&snap, "ACT-013").status, Status::Unknown);
    }

    #[test]
    fn evidence_fails_even_when_part_is_unread() {
        let mut snap = snapshot();
        snap.org_actions_workflow = None;
        snap.org_actions_permissions = Some(json!({"enabled_repositories": "all", "allowed_actions": "all"}));
        let f = finding(&snap, "ACT-013");
        assert_eq!(f.status, Status::Fail);
        assert!(f.note.contains("any action"), "{}", f.note);
        assert!(f.note.contains("Not read"), "{}", f.note);
        assert_eq!(f.unknown, 1, "a partial read must stay visible to --fail-on-unknown");
    }

    #[test]
    fn a_full_read_that_fails_has_nothing_unknown() {
        let mut snap = snapshot();
        snap.org_actions_permissions = Some(json!({"enabled_repositories": "all", "allowed_actions": "all"}));
        snap.org_actions_workflow = Some(json!({"default_workflow_permissions": "read", "can_approve_pull_request_reviews": false}));
        let f = finding(&snap, "ACT-013");
        assert_eq!(f.status, Status::Fail);
        assert!(!f.note.contains("Not read"), "{}", f.note);
        assert_eq!(f.unknown, 0, "{}", f.note);
    }

    #[test]
    fn actions_disabled_org_wide_is_not_applicable() {
        let mut snap = snapshot();
        snap.org_actions_permissions = Some(json!({"enabled_repositories": "none"}));
        let f = finding(&snap, "ACT-013");
        assert_eq!(f.status, Status::NotApplicable);
        assert!(f.note.contains("disabled"), "{}", f.note);
    }

    #[test]
    fn sha_pinning_note_on_act_004() {
        let mut snap = snapshot();
        let without = finding(&snap, "ACT-004");
        assert_eq!(without.status, Status::Fail);
        assert!(!without.note.contains("full-length commit SHA"), "{}", without.note);

        snap.org_actions_permissions.as_mut().expect("demo has a policy")["sha_pinning_required"] = json!(true);
        let with = finding(&snap, "ACT-004");
        assert_eq!(with.status, Status::Fail);
        assert_eq!(with.items.len(), without.items.len());
        assert!(with.note.contains("full-length commit SHA"), "{}", with.note);

        snap.org_actions_permissions.as_mut().expect("demo has a policy")["sha_pinning_required"] = json!(false);
        assert!(!finding(&snap, "ACT-004").note.contains("full-length commit SHA"));
    }
}

#[cfg(test)]
mod fork_pr_tests {
    use crate::checks::{run, Finding, Status, AREA_FORK_PRIVATE, AREA_ORG_FORK_APPROVAL, AREA_ORG_FORK_PRIVATE};
    use crate::demo::snapshot;
    use crate::model::{Gap, Repo, Snapshot};
    use serde_json::{json, Value};

    fn finding(snap: &Snapshot, id: &str) -> Finding {
        run(snap).findings.into_iter().find(|f| f.id == id).expect("check exists")
    }

    /// A gap as the collector records a refused request.
    fn gap(area: &str, repo: &str, scopes: &str) -> Gap {
        Gap {
            area: area.into(),
            repo: repo.into(),
            status: 403,
            message: "Must have admin rights".into(),
            needed_scopes: scopes.into(),
            ..Default::default()
        }
    }

    /// The demo with only one repository left and no organization-level fork
    /// settings, refused as GitHub refuses a token without `admin:org`.
    fn only(name: &str) -> Snapshot {
        let mut snap = snapshot();
        snap.repos.retain(|r| r.name == name);
        snap.org_fork_pr_private = None;
        snap.org_fork_pr_approval = None;
        snap.gaps.push(gap(AREA_ORG_FORK_PRIVATE, "", "admin:org"));
        snap.gaps.push(gap(AREA_ORG_FORK_APPROVAL, "", "admin:org"));
        snap
    }

    fn private_with(v: Option<Value>) -> Snapshot {
        let mut snap = only("api");
        snap.repos[0].fork_pr_private = v;
        snap
    }

    fn settings(run: bool, write: bool, secrets: bool, approval: bool) -> Option<Value> {
        Some(json!({
            "run_workflows_from_fork_pull_requests": run,
            "send_write_tokens_to_workflows": write,
            "send_secrets_and_variables": secrets,
            "require_approval_for_fork_pr_workflows": approval,
        }))
    }

    #[test]
    fn act014_cases() {
        let f = finding(&private_with(settings(true, false, true, true)), "ACT-014");
        assert_eq!(f.status, Status::Fail);
        assert_eq!(f.items[0].detail, "workflows from forks get secrets and variables");
        assert!(f.note.contains("`admin:org`"), "{}", f.note);

        let f = finding(&private_with(settings(true, true, false, false)), "ACT-014");
        assert_eq!(f.items[0].detail, "workflows from forks get a write token; no approval is required first");

        assert_eq!(finding(&private_with(settings(false, true, true, false)), "ACT-014").status, Status::Pass);
        assert_eq!(finding(&private_with(settings(true, false, false, false)), "ACT-014").status, Status::Pass);
        assert_eq!(finding(&private_with(None), "ACT-014").status, Status::Unknown);
        assert_eq!(
            finding(&private_with(Some(json!({"run_workflows_from_fork_pull_requests": "yes"}))), "ACT-014").status,
            Status::Unknown
        );
        assert_eq!(finding(&private_with(Some(json!({"send_secrets_and_variables": true}))), "ACT-014").status, Status::Unknown);
        assert_eq!(
            finding(
                &private_with(Some(json!({"run_workflows_from_fork_pull_requests": true, "send_secrets_and_variables": false}))),
                "ACT-014"
            )
            .status,
            Status::Unknown,
            "one send setting unread is not a pass"
        );

        // A public repository is not in scope.
        let f = finding(&only("web-app"), "ACT-014");
        assert_eq!(f.status, Status::NotApplicable);
        assert!(!f.note.contains("admin:org"), "{}", f.note);

        // Actions switched off: nothing runs.
        let mut snap = private_with(settings(true, true, true, false));
        snap.repos[0].actions_permissions = Some(json!({"enabled": false}));
        assert_eq!(finding(&snap, "ACT-014").status, Status::NotApplicable);

        // The organization turning fork workflows off caps every private repository.
        let mut snap = private_with(settings(true, true, true, false));
        snap.org_fork_pr_private = settings(false, false, false, true);
        let f = finding(&snap, "ACT-014");
        assert_eq!(f.status, Status::Pass);
        assert!(!f.note.contains("admin:org"), "{}", f.note);
    }

    #[test]
    fn act014_demo_fails_on_api_only() {
        let f = finding(&snapshot(), "ACT-014");
        assert_eq!(f.status, Status::Fail);
        assert_eq!((f.assessed, f.unknown), (4, 0));
        let names: Vec<_> = f.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["api"]);
        assert_eq!(f.items[0].detail, "workflows from forks get secrets and variables and a write token; no approval is required first");
        assert!(!f.note.contains("Forking"), "{}", f.note);
    }

    #[test]
    fn act014_note_when_private_forking_is_off() {
        let mut snap = snapshot();
        snap.org["members_can_fork_private_repositories"] = json!(false);
        let f = finding(&snap, "ACT-014");
        assert_eq!(f.status, Status::Fail);
        assert!(f.note.contains("Forking of private repositories is turned off"), "{}", f.note);
    }

    fn public_with(policy: Option<&str>) -> Snapshot {
        let mut snap = only("web-app");
        snap.repos[0].fork_pr_approval = policy.map(|p| json!({ "approval_policy": p }));
        snap
    }

    #[test]
    fn act015_cases() {
        let f = finding(&public_with(Some("first_time_contributors_new_to_github")), "ACT-015");
        assert_eq!(f.status, Status::Fail);
        assert_eq!(f.items[0].detail, "only accounts new to GitHub need approval");
        // The organization default was not read: counted, but the repository still fails.
        assert_eq!((f.assessed, f.unknown), (1, 1));

        for good in ["first_time_contributors", "all_external_contributors"] {
            let mut snap = public_with(Some(good));
            // One repository read and the organization default unread is too little to call clear.
            assert_eq!(finding(&snap, "ACT-015").status, Status::Unknown, "{good}");
            snap.org_fork_pr_approval = Some(json!({"approval_policy": "first_time_contributors"}));
            assert_eq!(finding(&snap, "ACT-015").status, Status::Pass, "{good}");
        }
        assert_eq!(finding(&public_with(Some("bogus")), "ACT-015").status, Status::Unknown);
        assert_eq!(finding(&public_with(None), "ACT-015").status, Status::Unknown);

        // The demo: web-app and the organization default both fail.
        let f = finding(&snapshot(), "ACT-015");
        assert_eq!(f.status, Status::Fail);
        let names: Vec<_> = f.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["web-app", "Organization default"]);
        assert_eq!(f.items[1].detail, "new public repositories start with approval only for accounts new to GitHub");
        assert_eq!((f.assessed, f.unknown), (2, 0));

        // No public repositories (private ones are skipped) and no organization default.
        let mut snap = only("api");
        snap.repos[0].fork_pr_approval = Some(json!({"approval_policy": "first_time_contributors_new_to_github"}));
        let f = finding(&snap, "ACT-015");
        assert_eq!(f.status, Status::Unknown);
        assert!(f.note.contains("No public repository with Actions enabled could be checked"), "{}", f.note);

        snap.org_fork_pr_approval = Some(json!({"approval_policy": "all_external_contributors"}));
        let f = finding(&snap, "ACT-015");
        assert_eq!(f.status, Status::Pass);
        assert_eq!((f.assessed, f.unknown), (1, 0));

        snap.org_fork_pr_approval = Some(json!({"approval_policy": "something_new"}));
        assert_eq!(finding(&snap, "ACT-015").status, Status::Unknown);
    }

    #[test]
    fn unjudged_values_are_not_blamed_on_the_token() {
        // ACT-014: read, but not a boolean. GitHub answered, so there is no Coverage gap.
        let f = finding(
            &private_with(Some(
                json!({"run_workflows_from_fork_pull_requests": true, "send_secrets_and_variables": "true", "send_write_tokens_to_workflows": false}),
            )),
            "ACT-014",
        );
        assert_eq!(f.status, Status::Unknown);
        assert!(!f.note.contains("could not be read with this token"), "{}", f.note);
        assert!(f.note.contains("1 repository returned a value Shipshape does not know"), "{}", f.note);

        // Not read at all keeps the token note.
        let mut snap = private_with(None);
        snap.gaps.push(gap(AREA_FORK_PRIVATE, "api", ""));
        let f = finding(&snap, "ACT-014");
        assert!(f.note.contains("could not be read with this token"), "{}", f.note);
        assert!(!f.note.contains("does not know"), "{}", f.note);

        // An organization value that was read but is not a boolean is said so, not blamed on admin:org.
        let mut snap = private_with(settings(true, true, false, true));
        snap.org_fork_pr_private = Some(json!({"run_workflows_from_fork_pull_requests": "no"}));
        let f = finding(&snap, "ACT-014");
        assert_eq!(f.status, Status::Fail);
        assert!(f.note.contains("organization-level setting was read but holds a value"), "{}", f.note);
        assert!(!f.note.contains("admin:org"), "{}", f.note);

        // ACT-015: a policy that is not a string.
        let mut snap = only("web-app");
        snap.repos[0].fork_pr_approval = Some(json!({"approval_policy": 3}));
        snap.org_fork_pr_approval = Some(json!({"approval_policy": "all_external_contributors"}));
        let f = finding(&snap, "ACT-015");
        assert_eq!(f.status, Status::Unknown);
        assert!(f.note.contains("1 repository returned a value Shipshape does not know"), "{}", f.note);

        // A repository that was not read at all gets no such sentence.
        let f = finding(&public_with(None), "ACT-015");
        assert!(!f.note.contains("returned a value"), "{}", f.note);
    }

    #[test]
    fn act015_has_nothing_to_judge_with_actions_off_everywhere() {
        let mut snap = snapshot();
        snap.org_actions_permissions = Some(json!({"enabled_repositories": "none"}));
        for r in &mut snap.repos {
            r.actions_permissions = Some(json!({"enabled": false}));
        }
        assert_eq!(snap.org_fork_pr_approval.as_ref().unwrap()["approval_policy"], "first_time_contributors_new_to_github");
        let f = finding(&snap, "ACT-015");
        assert_eq!(f.status, Status::NotApplicable, "{:?}", f.items.iter().map(|i| &i.name).collect::<Vec<_>>());
        assert_eq!((f.assessed, f.unknown), (0, 0));
        assert_eq!(f.note, "GitHub Actions is disabled for every repository in the organization.");
        assert_eq!(finding(&snap, "ACT-014").status, Status::NotApplicable);
    }

    #[test]
    fn act014_hidden_private_repositories_are_unknown_not_absent() {
        let mut snap = only("web-app");
        snap.org["total_private_repos"] = json!(5);
        let f = finding(&snap, "ACT-014");
        assert_eq!(f.status, Status::Unknown, "{}", f.note);
        assert_eq!(f.unknown, 1);
        assert!(!f.note.contains("No private or internal repositories"), "{}", f.note);
        assert!(f.note.contains("the organization's 5 private or internal repositories"), "{}", f.note);

        // The organization setting turns fork workflows off for all of them, seen or not.
        snap.org_fork_pr_private = settings(false, false, false, false);
        assert_eq!(finding(&snap, "ACT-014").status, Status::Pass);

        // The collector's row for a token that cannot list private repositories.
        let mut snap = only("web-app");
        snap.gaps.push(gap("Private repositories", "", "repo"));
        let f = finding(&snap, "ACT-014");
        assert_eq!(f.status, Status::Unknown);
        assert!(f.note.contains("if it has any"), "{}", f.note);

        // Known to have none, or not said: nothing hidden to report.
        let mut snap = only("web-app");
        snap.org["total_private_repos"] = json!(0);
        assert_eq!(finding(&snap, "ACT-014").status, Status::NotApplicable);
        snap.org.as_object_mut().unwrap().remove("total_private_repos");
        assert_eq!(finding(&snap, "ACT-014").status, Status::NotApplicable);
        // Nor does the Coverage row for a list that could not be confirmed.
        snap.viewer.scopes = None;
        crate::checks::add_derived_gaps(&mut snap);
        assert_eq!(crate::checks::hidden_repos(&snap), Some(crate::checks::Hidden::Unverified));
        assert_eq!(finding(&snap, "ACT-014").status, Status::NotApplicable);
    }

    #[test]
    fn old_repo_json_has_no_fork_settings() {
        let r: Repo = serde_json::from_value(json!({"name": "x", "visibility": "private"})).unwrap();
        assert!(r.fork_pr_private.is_none() && r.fork_pr_approval.is_none());
        let s: Snapshot = serde_json::from_value(json!({"repos": []})).unwrap();
        assert!(s.org_fork_pr_private.is_none() && s.org_fork_pr_approval.is_none());
    }
}

#[cfg(test)]
mod runner_group_tests {
    use crate::checks::{self, run, Finding, Status, AREA_RUNNER_GROUPS, AREA_RUNNER_GROUP_REPOS, NOT_IN_SNAPSHOT};
    use crate::demo::snapshot;
    use crate::model::{Gap, Runner, RunnerGroup, Snapshot};
    use serde_json::json;

    fn finding(snap: &Snapshot, id: &str) -> Finding {
        run(snap).findings.into_iter().find(|f| f.id == id).expect("check exists")
    }

    /// The demo's `build-farm` group, which holds its one organization runner.
    fn farm(snap: &mut Snapshot) -> &mut RunnerGroup {
        snap.runner_groups.as_mut().unwrap().iter_mut().find(|g| g.name == "build-farm").unwrap()
    }

    fn refused(area: &str, message: &str) -> Gap {
        Gap {
            area: area.into(),
            repo: String::new(),
            status: 403,
            message: message.into(),
            needed_scopes: "admin:org".into(),
            ..Default::default()
        }
    }

    #[test]
    fn demo_group_open_to_all_repositories_fails() {
        let f = finding(&snapshot(), "ACT-016");
        assert_eq!(f.status, Status::Fail);
        assert_eq!((f.assessed, f.unknown), (1, 0));
        assert_eq!(f.items.len(), 1);
        assert_eq!(f.items[0].name, "build-farm");
        assert_eq!(f.items[0].detail, "1 persistent runner; open to every repository, including 1 public repository");
        assert!(f.items[0].repo.is_empty(), "an organization-level row");
        // ACT-003 points at ACT-016 instead of asking for a manual check.
        let act3 = finding(&snapshot(), "ACT-003");
        assert!(act3.note.contains("ACT-016"), "{}", act3.note);
        assert!(!act3.note.contains("Settings → Actions → Runner groups"), "{}", act3.note);
    }

    #[test]
    fn group_closed_to_public_repositories_passes() {
        let mut snap = snapshot();
        farm(&mut snap).allows_public_repositories = Some(false);
        let f = finding(&snap, "ACT-016");
        assert_eq!(f.status, Status::Pass);
        assert_eq!((f.assessed, f.unknown), (1, 0));

        // Private visibility keeps public repositories out whatever the other setting says.
        let mut snap = snapshot();
        farm(&mut snap).visibility = "private".into();
        assert_eq!(finding(&snap, "ACT-016").status, Status::Pass);

        // Open to all repositories, but the organization has no public one.
        let mut snap = snapshot();
        snap.repos.retain(|r| !r.is_public());
        assert_eq!(finding(&snap, "ACT-016").status, Status::Pass);
    }

    #[test]
    fn selected_group_fails_only_with_a_public_repository() {
        let mut snap = snapshot();
        let g = farm(&mut snap);
        g.visibility = "selected".into();
        g.restricted_to_workflows = true;
        g.public_repositories = Some(vec!["web-app".into()]);
        snap.org_runners.as_mut().unwrap().push(Runner {
            name: "build-02".into(),
            runner_group_id: Some(2),
            ephemeral: Some(true),
            ..Default::default()
        });
        let f = finding(&snap, "ACT-016");
        assert_eq!(f.status, Status::Fail);
        assert_eq!(
            f.items[0].detail,
            "2 runners (1 ephemeral, 1 persistent); selected repositories include public ones: `web-app`; limited to selected workflows"
        );

        farm(&mut snap).public_repositories = Some(vec![]);
        let f = finding(&snap, "ACT-016");
        assert_eq!(f.status, Status::Pass, "every selected repository is private");
        assert_eq!((f.assessed, f.unknown), (1, 0));
    }

    #[test]
    fn unread_selected_repositories_are_unknown() {
        let mut snap = snapshot();
        farm(&mut snap).visibility = "selected".into();
        snap.gaps.push(refused(AREA_RUNNER_GROUP_REPOS, "runner group \"build-farm\": Must have admin rights"));
        let f = finding(&snap, "ACT-016");
        assert_eq!(f.status, Status::Unknown);
        assert_eq!((f.assessed, f.unknown), (0, 1));
        assert!(f.note.contains("repositories selected for runner group `build-farm` could not be read"), "{}", f.note);
        assert!(!f.note.contains("could not be read with this token"), "{}", f.note);
    }

    #[test]
    fn unread_groups_or_runners_are_unknown() {
        // Groups refused: the runners exist, so which repositories can use them is unknown.
        let mut snap = snapshot();
        snap.runner_groups = None;
        snap.gaps.push(refused(AREA_RUNNER_GROUPS, "Must have admin rights"));
        let f = finding(&snap, "ACT-016");
        assert_eq!(f.status, Status::Unknown);
        assert!(f.note.contains("runner group list could not be read (it needs the `admin:org` scope)"), "{}", f.note);
        assert!(checks::derived_gaps(&snap).iter().all(|g| g.area != AREA_RUNNER_GROUPS), "the recorded gap stands");
        // ACT-003 keeps the manual pointer as the fallback.
        let act3 = finding(&snap, "ACT-003");
        assert!(act3.note.contains("Settings → Actions → Runner groups"), "{}", act3.note);

        // The runner list itself refused: mirrored, as ACT-003 has nothing to go on either.
        let mut snap = snapshot();
        snap.org_runners = None;
        snap.gaps.push(refused("Organization self-hosted runners", "Must have admin rights"));
        let f = finding(&snap, "ACT-016");
        assert_eq!(f.status, Status::Unknown);
        assert!(f.note.contains("self-hosted runner list could not be read (it needs the `admin:org` scope)"), "{}", f.note);

        // GitHub did not say whether public repositories may use the group.
        let mut snap = snapshot();
        farm(&mut snap).allows_public_repositories = None;
        let f = finding(&snap, "ACT-016");
        assert_eq!(f.status, Status::Unknown);
        assert!(f.note.contains("did not say whether public repositories may use runner group `build-farm`"), "{}", f.note);

        // A visibility Shipshape does not know is not a pass.
        let mut snap = snapshot();
        farm(&mut snap).visibility = "everyone".into();
        assert_eq!(finding(&snap, "ACT-016").status, Status::Unknown);

        // A runner that names no group is not assessed, but the rest still fails.
        let mut snap = snapshot();
        snap.org_runners.as_mut().unwrap().push(Runner { name: "loose".into(), ..Default::default() });
        let f = finding(&snap, "ACT-016");
        assert_eq!(f.status, Status::Fail);
        assert_eq!((f.assessed, f.unknown), (1, 1));
        assert!(f.note.contains("1 organization runner could not be matched to a listed runner group"), "{}", f.note);
    }

    #[test]
    fn no_organization_runners_is_not_applicable() {
        let mut snap = snapshot();
        snap.org_runners = Some(vec![]);
        let f = finding(&snap, "ACT-016");
        assert_eq!(f.status, Status::NotApplicable);
        assert_eq!((f.assessed, f.unknown), (0, 0));
        assert!(!f.note.contains("enterprise"), "{}", f.note);
        // Without runners the groups are not needed: no Unknown and no Coverage row.
        snap.runner_groups = None;
        assert_eq!(finding(&snap, "ACT-016").status, Status::NotApplicable);
        assert!(checks::derived_gaps(&snap).iter().all(|g| g.area != AREA_RUNNER_GROUPS));
        // An enterprise group open to public repositories is not assessed: its runners are not listed here.
        let mut snap = snapshot();
        snap.org_runners = Some(vec![]);
        farm(&mut snap).inherited = true;
        let f = finding(&snap, "ACT-016");
        assert_eq!(f.status, Status::Unknown);
        assert_eq!((f.assessed, f.unknown), (0, 1));
        assert!(f.note.contains("runner group `build-farm` inherited from the enterprise allows public repositories"), "{}", f.note);
        // An enterprise group closed to public repositories, or with no public repository to take, changes nothing.
        farm(&mut snap).allows_public_repositories = Some(false);
        assert_eq!(finding(&snap, "ACT-016").status, Status::NotApplicable);
        let mut snap = snapshot();
        snap.org_runners = Some(vec![]);
        farm(&mut snap).inherited = true;
        snap.repos.retain(|r| !r.is_public());
        assert_eq!(finding(&snap, "ACT-016").status, Status::NotApplicable);
    }

    /// The groups and runners of the repro: the default group with one organization runner,
    /// and an enterprise group whose own setting is off but whose inherited one admits public repositories.
    fn with_enterprise_farm(runners: Vec<Runner>) -> Snapshot {
        let mut snap = snapshot();
        snap.runner_groups = serde_json::from_value(json!([
            {"id": 1, "name": "Default", "visibility": "all", "default": true, "allows_public_repositories": false},
            {"id": 9, "name": "enterprise-farm", "visibility": "all", "inherited": true, "allows_public_repositories": false, "inherited_allows_public_repositories": true}
        ]))
        .unwrap();
        snap.org_runners = Some(runners);
        snap
    }

    #[test]
    fn an_inherited_group_open_to_public_repositories_is_not_a_pass() {
        let build = Runner { name: "build-01".into(), runner_group_id: Some(1), ephemeral: Some(false), ..Default::default() };
        let f = finding(&with_enterprise_farm(vec![build]), "ACT-016");
        assert_eq!(f.status, Status::Unknown, "{}", f.note);
        assert_eq!((f.assessed, f.unknown), (1, 1));
        assert!(f.note.contains("runner group `enterprise-farm` inherited from the enterprise allows public repositories"), "{}", f.note);
        // Said once, as the reason, not again as a trailing note.
        assert_eq!(f.note.matches("inherited from the enterprise").count(), 1, "{}", f.note);

        let f = finding(&with_enterprise_farm(vec![]), "ACT-016");
        assert_eq!(f.status, Status::Unknown, "not 'no runners': {}", f.note);
        assert_eq!((f.assessed, f.unknown), (0, 1));
        assert!(f.note.contains("`enterprise-farm`"), "{}", f.note);

        // A sure failure in another group still fails the check.
        let mut snap = with_enterprise_farm(vec![]);
        snap.runner_groups.as_mut().unwrap()[0].allows_public_repositories = Some(true);
        snap.org_runners =
            Some(vec![Runner { name: "build-01".into(), runner_group_id: Some(1), ephemeral: Some(false), ..Default::default() }]);
        let f = finding(&snap, "ACT-016");
        assert_eq!(f.status, Status::Fail);
        assert_eq!((f.assessed, f.unknown), (1, 1));
    }

    #[test]
    fn workflow_restrictions_are_said_to_need_enterprise_cloud() {
        let act016 = checks::all().into_iter().find(|c| c.id == "ACT-016").unwrap();
        assert!(act016.fix.contains("limit that group to selected workflows on GitHub Enterprise Cloud"), "{}", act016.fix);
    }

    #[test]
    fn inherited_setting_counts_for_an_inherited_group() {
        let mut snap = snapshot();
        let g = farm(&mut snap);
        g.inherited = true;
        g.allows_public_repositories = Some(false);
        g.inherited_allows_public_repositories = Some(true);
        assert_eq!(finding(&snap, "ACT-016").status, Status::Fail);
        // Not inherited: the enterprise value does not apply.
        farm(&mut snap).inherited = false;
        assert_eq!(finding(&snap, "ACT-016").status, Status::Pass);
    }

    #[test]
    fn group_names_cannot_break_code_spans() {
        let mut snap = snapshot();
        let g = farm(&mut snap);
        g.allows_public_repositories = None;
        g.name = "a`b\u{202e}c".into();
        let f = finding(&snap, "ACT-016");
        assert!(f.note.contains("runner group `a b c`"), "{}", f.note);
        assert!(f.note.chars().all(|c| crate::terminal_safe(&c)), "{:?}", f.note);
    }

    #[test]
    fn older_snapshot_has_no_runner_groups() {
        let s: Snapshot = serde_json::from_value(json!({
            "org_runners": [{"name": "build-01", "os": "linux", "status": "online"}], "repos": []
        }))
        .unwrap();
        assert!(s.runner_groups.is_none());
        let r = &s.org_runners.as_ref().unwrap()[0];
        assert!(r.runner_group_id.is_none() && r.ephemeral.is_none());
        let rows = checks::derived_gaps(&s);
        let row = rows.iter().find(|g| g.area == AREA_RUNNER_GROUPS).expect("a Coverage row");
        assert_eq!(row.message, NOT_IN_SNAPSHOT);
        let f = finding(&s, "ACT-016");
        assert_eq!(f.status, Status::Unknown);
        assert!(f.note.contains("older version of Shipshape"), "{}", f.note);
        assert!(!f.note.contains("admin:org"), "{}", f.note);
    }
}

#[cfg(test)]
mod allow_list_tests {
    use super::PATTERNS_PUBLIC_ONLY;
    use crate::checks::{add_derived_gaps, run, Finding, Status, AREA_ORG_SELECTED_ACTIONS, AREA_SELECTED_ACTIONS};
    use crate::demo::snapshot;
    use crate::model::{Gap, Repo, SelectedActions, Snapshot};
    use serde_json::json;

    fn finding(snap: &Snapshot, id: &str) -> Finding {
        run(snap).findings.into_iter().find(|f| f.id == id).expect("check exists")
    }

    fn list(patterns: &[&str]) -> Option<SelectedActions> {
        Some(SelectedActions {
            github_owned_allowed: Some(true),
            verified_allowed: Some(false),
            patterns_allowed: Some(patterns.iter().map(|p| p.to_string()).collect()),
        })
    }

    /// The demo cut down to one repository whose policy is `selected` with this list.
    fn repo_with(name: &str, sel: Option<SelectedActions>) -> Snapshot {
        let mut snap = snapshot();
        snap.repos.retain(|r| r.name == name);
        snap.repos[0].actions_permissions = Some(json!({"enabled": true, "allowed_actions": "selected"}));
        snap.repos[0].selected_actions = sel;
        snap
    }

    /// The demo with the organization policy `selected`, this list, and strict token defaults.
    fn org_with(sel: Option<SelectedActions>) -> Snapshot {
        let mut snap = snapshot();
        snap.org_actions_permissions = Some(json!({"enabled_repositories": "all", "allowed_actions": "selected"}));
        snap.org_actions_workflow = Some(json!({"default_workflow_permissions": "read", "can_approve_pull_request_reviews": false}));
        snap.org_selected_actions = sel;
        snap
    }

    fn refused(area: &str, repo: &str, scopes: &str) -> Gap {
        Gap {
            area: area.into(),
            repo: repo.into(),
            status: 403,
            message: "Must have admin rights".into(),
            needed_scopes: scopes.into(),
            ..Default::default()
        }
    }

    #[test]
    fn act007_star_fails() {
        for all in ["*", "*/*", "*/*@*", " * "] {
            let f = finding(&repo_with("infra", list(&["octo-org/*", all])), "ACT-007");
            assert_eq!(f.status, Status::Fail, "{all:?}");
            let want = format!("the list of allowed actions contains `{}`, which allows every action and reusable workflow", all.trim());
            assert_eq!(f.items[0].detail, want);
            // infra is private: the REST reference's public-only remark is passed on.
            assert!(f.note.contains(PATTERNS_PUBLIC_ONLY), "{}", f.note);
        }
    }

    #[test]
    fn act007_star_with_exclusions_still_fails() {
        let f = finding(&repo_with("infra", list(&["*", "!x/y@*"])), "ACT-007");
        assert_eq!(f.status, Status::Fail);
        assert_eq!(
            f.items[0].detail,
            "the list of allowed actions contains `*`, which allows every action and reusable workflow except what its 1 `!` exclusion blocks"
        );
        let f = finding(&repo_with("infra", list(&["!x/y@*", "*", "!z/*"])), "ACT-007");
        assert!(f.items[0].detail.ends_with("except what its 2 `!` exclusions block"), "{}", f.items[0].detail);
    }

    #[test]
    fn act007_owner_patterns_pass() {
        for patterns in [&["octo-org/*"][..], &["octo-org/*", "octo-org/action@v2", "*/octocat**@*"][..], &[][..]] {
            let f = finding(&repo_with("infra", list(patterns)), "ACT-007");
            assert_eq!(f.status, Status::Pass, "{patterns:?}");
            assert!(f.note.is_empty(), "{}", f.note);
        }
        // Verified creators widen the list: said, not failed.
        let mut sel = list(&["octo-org/*"]);
        sel.as_mut().unwrap().verified_allowed = Some(true);
        let f = finding(&repo_with("infra", sel), "ACT-007");
        assert_eq!(f.status, Status::Pass);
        assert!(
            f.note
                .contains("1 repository with a list of allowed actions also allows every action from GitHub Marketplace verified creators"),
            "{}",
            f.note
        );
    }

    #[test]
    fn act007_star_on_a_public_repository_has_no_visibility_remark() {
        let f = finding(&repo_with("web-app", list(&["*"])), "ACT-007");
        assert_eq!(f.status, Status::Fail);
        assert!(!f.note.contains("public repositories"), "{}", f.note);
    }

    #[test]
    fn act007_unread_list_is_unknown() {
        let mut snap = repo_with("infra", None);
        snap.gaps.push(refused(AREA_SELECTED_ACTIONS, "infra", "repo"));
        let f = finding(&snap, "ACT-007");
        assert_eq!(f.status, Status::Unknown);
        assert_eq!(f.unknown, 1);
        assert!(f.note.contains("could not be read with this token"), "{}", f.note);
        assert!(!f.note.contains("older version"), "{}", f.note);

        // Answered, but without a list of patterns: not judged, and not blamed on the token.
        let f = finding(&repo_with("infra", Some(SelectedActions::default())), "ACT-007");
        assert_eq!(f.status, Status::Unknown);
        assert!(f.note.contains("returned a value Shipshape does not know"), "{}", f.note);
    }

    #[test]
    fn act007_old_snapshot_without_the_list() {
        // An older Shipshape read the policy but not the list, and recorded no gap.
        let r: Repo = serde_json::from_value(json!({"name": "infra", "deep": true, "visibility": "private",
            "actions_permissions": {"enabled": true, "allowed_actions": "selected"}}))
        .unwrap();
        assert!(r.selected_actions.is_none());
        let s: Snapshot = serde_json::from_value(json!({"org_actions_permissions": {"allowed_actions": "selected"}})).unwrap();
        assert!(s.org_selected_actions.is_none());

        let mut snap = repo_with("infra", None);
        let f = finding(&snap, "ACT-007");
        assert_eq!(f.status, Status::Unknown);
        assert!(f.note.contains("1 repository has no list of allowed actions in this snapshot"), "{}", f.note);
        add_derived_gaps(&mut snap);
        assert!(snap.gaps.iter().any(|g| g.area == AREA_SELECTED_ACTIONS && g.repo == "infra"), "{:?}", snap.gaps);

        // Not `selected`: there is no list to miss.
        let mut snap = repo_with("infra", None);
        snap.repos[0].actions_permissions = Some(json!({"enabled": true, "allowed_actions": "local_only"}));
        add_derived_gaps(&mut snap);
        assert!(!snap.gaps.iter().any(|g| g.area == AREA_SELECTED_ACTIONS), "{:?}", snap.gaps);
    }

    #[test]
    fn act007_judges_the_repository_list_not_the_organization_list() {
        // The repository's own `*` fails it, whatever the organization's list says.
        let mut snap = repo_with("infra", list(&["*"]));
        snap.org_actions_permissions = Some(json!({"enabled_repositories": "all", "allowed_actions": "selected"}));
        snap.org_selected_actions = list(&["octo-org/*"]);
        assert_eq!(finding(&snap, "ACT-007").status, Status::Fail);
        // A narrow repository list passes under an organization list with `*`; ACT-013 reports that one.
        let mut snap = repo_with("infra", list(&["octo-org/*"]));
        snap.org_actions_permissions = Some(json!({"enabled_repositories": "all", "allowed_actions": "selected"}));
        snap.org_selected_actions = list(&["*"]);
        assert_eq!(finding(&snap, "ACT-007").status, Status::Pass);
        // An unread repository list does not borrow the organization's.
        let mut snap = repo_with("infra", None);
        snap.org_actions_permissions = Some(json!({"enabled_repositories": "all", "allowed_actions": "selected"}));
        snap.org_selected_actions = list(&["octo-org/*"]);
        assert_eq!(finding(&snap, "ACT-007").status, Status::Unknown);
    }

    #[test]
    fn act007_demo_fails_billing_for_its_star() {
        let f = finding(&snapshot(), "ACT-007");
        let billing = f.items.iter().find(|i| i.name == "billing").expect("billing is listed");
        assert!(billing.detail.contains("contains `*`"), "{}", billing.detail);
        assert!(!f.items.iter().any(|i| i.name == "infra"), "infra's list names one owner");
    }

    #[test]
    fn act013_star_fails() {
        let f = finding(&org_with(list(&["*", "!untrusted-org/*"])), "ACT-013");
        assert_eq!(f.status, Status::Fail);
        assert!(
            f.note.contains("the list of allowed actions contains `*`, which allows every action and reusable workflow except what its 1 `!` exclusion blocks"),
            "{}",
            f.note
        );
        assert!(f.note.contains(PATTERNS_PUBLIC_ONLY), "{}", f.note);
        assert_eq!(f.unknown, 0);
    }

    #[test]
    fn act013_owner_patterns_pass() {
        let f = finding(&org_with(list(&["octo-org/*"])), "ACT-013");
        assert_eq!(f.status, Status::Pass);
        assert!(f.note.is_empty(), "{}", f.note);
        let mut sel = list(&["octo-org/*"]);
        sel.as_mut().unwrap().verified_allowed = Some(true);
        let f = finding(&org_with(sel), "ACT-013");
        assert_eq!(f.status, Status::Pass);
        assert!(f.note.contains("GitHub Marketplace verified creators"), "{}", f.note);
    }

    #[test]
    fn act013_unread_list_is_unknown() {
        let mut snap = org_with(None);
        snap.gaps.push(refused(AREA_ORG_SELECTED_ACTIONS, "", "admin:org"));
        let f = finding(&snap, "ACT-013");
        assert_eq!(f.status, Status::Unknown);
        assert_eq!(
            f.note,
            "The organization allows only selected actions, but the list of them could not be read (it needs the `admin:org` scope)."
        );

        // An older snapshot: no gap recorded, so the cause is the older version, and Coverage says so.
        let mut snap = org_with(None);
        let f = finding(&snap, "ACT-013");
        assert_eq!(f.status, Status::Unknown);
        assert!(f.note.contains("is not in this snapshot, which was most likely written by an older version of Shipshape"), "{}", f.note);
        add_derived_gaps(&mut snap);
        assert!(snap.gaps.iter().any(|g| g.area == AREA_ORG_SELECTED_ACTIONS && g.repo.is_empty()), "{:?}", snap.gaps);

        // A failure elsewhere still fails, and the unread list stays counted.
        let mut snap = org_with(None);
        snap.org_actions_workflow = Some(json!({"default_workflow_permissions": "write", "can_approve_pull_request_reviews": false}));
        let f = finding(&snap, "ACT-013");
        assert_eq!(f.status, Status::Fail);
        assert_eq!(f.unknown, 1);

        let f = finding(&org_with(Some(SelectedActions::default())), "ACT-013");
        assert_eq!(f.status, Status::Unknown);
        assert!(f.note.contains("does not know: the list of allowed actions"), "{}", f.note);
    }
}

#[cfg(test)]
mod artifact_poisoning_tests {
    use crate::checks::{self, Finding, Severity, Status};
    use crate::demo::snapshot;

    fn act019(workflow: &str) -> Finding {
        let mut snap = snapshot();
        for r in &mut snap.repos {
            if let Some(files) = r.workflows.as_mut() {
                files.retain(|f| !f.path.ends_with("publish-preview.yml"));
            }
        }
        let web = snap.repos.iter_mut().find(|r| r.name == "web-app").unwrap();
        web.workflows.as_mut().unwrap()[0].text = workflow.into();
        checks::run(&snap).findings.into_iter().find(|f| f.id == "ACT-019").unwrap()
    }

    #[test]
    fn act019_demo_lists_the_unsafe_handover_only() {
        let f = checks::run(&snapshot()).findings.into_iter().find(|f| f.id == "ACT-019").unwrap();
        assert_eq!((f.status, f.severity), (Status::Fail, Severity::High));
        let names: Vec<&str> = f.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["web-app"], "infra downloads under runner.temp");
        assert_eq!(
            f.items[0].detail,
            "publish-preview.yml:13 unpacks another run's artifacts into the workspace with `actions/download-artifact` in a workflow triggered by `workflow_run`; they can overwrite files the step at line 18 runs"
        );
        for r in ["GHSA-cxww-7g56-2vh6", "GHSA-5xr6-xhww-33m4", "actions-artifact-poisoning-critical", "#workflow_run"] {
            assert!(f.refs.iter().any(|u| u.contains(r) && u.starts_with("https://")), "{r}");
        }
    }

    #[test]
    fn act019_fix_text_guard_is_accepted() {
        let guard = "github.event.workflow_run.head_repository.full_name == github.repository";
        let step =
            "      - uses: dawidd6/action-download-artifact@v6\n        with:\n          run_id: ${{ github.event.workflow_run.id }}\n";
        let f = act019(&format!("on: workflow_run\njobs:\n  a:\n    steps:\n{step}      - run: make\n"));
        assert_eq!(f.status, Status::Fail);
        assert!(f.fix.contains(&format!("`if: {guard}`")), "{}", f.fix);
        let fixed = act019(&format!("on: workflow_run\njobs:\n  a:\n    if: {guard}\n    steps:\n{step}      - run: make\n"));
        assert_eq!(fixed.status, Status::Pass, "{:?}", fixed.items);
    }

    #[test]
    fn act019_names_fork_artifacts_on_any_trigger_and_merges_them_with_downloads() {
        let push = act019("on: push\njobs:\n  a:\n    steps:\n      - uses: dawidd6/action-download-artifact@v3\n");
        assert_eq!(
            push.items[0].detail,
            "preview.yml:5 `dawidd6/action-download-artifact` before v4 takes artifacts from runs in forks unless `allow_forks: false` is set"
        );
        let both = act019(
            "on: workflow_run\njobs:\n  a:\n    steps:\n      - uses: dawidd6/action-download-artifact@v2.27.0\n      - run: make\n",
        );
        assert_eq!(both.items[0].detail.matches("preview.yml:5").count(), 1, "{}", both.items[0].detail);
        assert!(both.items[0]
            .detail
            .ends_with("before v2.28.0 takes artifacts from runs in forks and has no `allow_forks` input to stop it"));
        let sha = act019("on: workflow_run\njobs:\n  a:\n    steps:\n      - uses: dawidd6/action-download-artifact@bf251b5aa9c2f7eeb574a96ee720e24f801b7c11\n      - run: make\n");
        assert!(sha.items[0]
            .detail
            .ends_with("which release of it runs is not known here, so neither is whether it also takes artifacts from forks"));
        assert!(act019("on: push\njobs:\n  a:\n    steps:\n      - uses: dawidd6/action-download-artifact@bf251b5aa9c2f7eeb574a96ee720e24f801b7c11\n").status == Status::Pass);
    }

    #[test]
    fn act019_names_a_command_in_the_same_step_and_an_unread_allow_forks() {
        let same = act019(
            "on: workflow_run\njobs:\n  a:\n    steps:\n      - run: |\n          gh run download 1 -n tool\n          ./tool/run.sh\n",
        );
        assert_eq!(same.status, Status::Fail);
        assert!(
            same.items[0].detail.ends_with("they can overwrite files the command at line 7 in the same step runs"),
            "{}",
            same.items[0].detail
        );
        let expr = act019("on: push\njobs:\n  a:\n    steps:\n      - uses: dawidd6/action-download-artifact@v6\n        with:\n          allow_forks: ${{ inputs.forks }}\n");
        assert_eq!(expr.status, Status::Fail, "an expression is not read as false");
        assert!(expr.items[0].detail.contains("is not a plain `true` or `false`"), "{}", expr.items[0].detail);
    }

    #[test]
    fn act019_zip_slip_note() {
        let text = "on: workflow_run\njobs:\n  a:\n    steps:\n      - uses: actions/download-artifact@v4.1.2\n        with:\n          path: ${{ runner.temp }}/a\n          run-id: ${{ github.event.workflow_run.id }}\n          github-token: ${{ github.token }}\n      - uses: some-org/publish@v1\n";
        let f = act019(text);
        assert!(f.items[0].detail.contains("outside the workspace"), "{}", f.items[0].detail);
        assert!(f.items[0].detail.contains("CVE-2024-42471"), "{}", f.items[0].detail);
        assert_eq!(act019(&text.replace("@v4.1.2", "@v4")).status, Status::Pass);
    }

    /// ACT-017 reads a bare `@v4` as 4.0.0, so ACT-019 must not recommend one: the two checks
    /// would give opposite advice for the same line.
    #[test]
    fn act019_fix_does_not_recommend_a_short_tag_that_act017_lists() {
        let check = checks::all().into_iter().find(|c| c.id == "ACT-019").unwrap();
        for short in ["download-artifact@v4`", "download-artifact@v4 ", "download-artifact@v4)"] {
            assert!(!check.fix.contains(short), "{}", check.fix);
        }
        assert!(check.fix.contains("full release") && check.fix.contains("ACT-017"), "{}", check.fix);
    }
}

#[cfg(test)]
mod short_tag_tests {
    use crate::checks::{self, Finding, Status, AREA_ACTION_VERSIONS};
    use crate::demo::snapshot;
    use crate::model::{ShortTagRelease, Snapshot, WorkflowFile};
    use serde_json::json;

    /// The demo with one workflow left, in `infra`, that uses `vendor_fictional/tool@{reference}`,
    /// and one fictional advisory for that action with `range`. No Action versions rows yet.
    fn one_use(reference: &str, range: &str) -> Snapshot {
        let mut snap = snapshot();
        for r in &mut snap.repos {
            r.workflows = Some(vec![]);
        }
        let infra = snap.repos.iter_mut().find(|r| r.name == "infra").unwrap();
        let text =
            format!("on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: vendor_fictional/tool@{reference}\n");
        infra.workflows = Some(vec![WorkflowFile { path: ".github/workflows/ci.yml".into(), text }]);
        snap.action_advisories = serde_json::from_value(json!([
            {"ghsa_id": "GHSA-demo-0000-0009", "severity": "high", "package": "vendor_fictional/tool", "range": range, "first_patched": null}
        ]))
        .unwrap();
        snap.action_repos = serde_json::from_value(json!([{"name": "vendor_fictional/tool", "archived": false}])).unwrap();
        snap.gaps.retain(|g| g.area != AREA_ACTION_VERSIONS);
        checks::add_derived_gaps(&mut snap);
        snap
    }

    fn act017(snap: &Snapshot) -> Finding {
        checks::run(snap).findings.into_iter().find(|f| f.id == "ACT-017").unwrap()
    }

    /// The moving tag is not matched: ACT-017 cannot assess the one use, and Coverage says why.
    fn assert_not_matched(snap: &Snapshot, reference: &str, series: &str) {
        let f = act017(snap);
        assert_eq!(f.status, Status::Unknown, "{}", f.note);
        assert_eq!((f.assessed, f.unknown), (0, 1));
        assert!(f.note.contains("a short tag such as `@v1`"), "{}", f.note);
        let rows = checks::unmatched_versions(snap);
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!((rows[0].area.as_str(), rows[0].repo.as_str()), (AREA_ACTION_VERSIONS, "infra"));
        let want = format!(
            "vendor_fictional/tool@{reference}: `@{reference}` moves to later {series} releases, some of which GHSA-demo-0000-0009 lists as affected"
        );
        assert!(rows[0].message.contains(&want), "{}", rows[0].message);
    }

    #[test]
    fn a_major_tag_below_an_advisory_range_is_not_matched() {
        assert_not_matched(&one_use("v1", ">= 1.1.0"), "v1", "1.x");
    }

    #[test]
    fn a_minor_tag_around_an_advisory_range_is_not_matched() {
        assert_not_matched(&one_use("v1.2", ">= 1.2.3, < 1.2.9"), "v1.2", "1.2.x");
    }

    #[test]
    fn a_major_tag_with_one_later_affected_release_is_not_matched() {
        assert_not_matched(&one_use("v1", "= 1.4.0"), "v1", "1.x");
    }

    #[test]
    fn short_tags_outside_or_at_the_start_of_a_range_keep_their_verdicts() {
        // 1.0.0, as GitHub reads `@v1`, is in the range: listed, as before.
        assert_eq!(act017(&one_use("v1", "< 1.4.1")).status, Status::Fail);
        // No 1.x release is in the range, or no 1.2.x one: clear.
        for (reference, range) in [("v1", ">= 2.0.0"), ("v1", "< 1.0.0"), ("v1.2", ">= 1.3.0"), ("v1.2", "<= 1.1.9")] {
            let snap = one_use(reference, range);
            assert_eq!(act017(&snap).status, Status::Pass, "{reference} {range}");
            assert!(checks::unmatched_versions(&snap).is_empty(), "{reference} {range}");
        }
        // A full version does not move.
        assert_eq!(act017(&one_use("v1.0.0", ">= 1.1.0")).status, Status::Pass);
    }

    /// The short tag resolved by the collector: judged by the release it pointed at, and said so.
    /// `release` None is no full release on the tag's commit, and `"-"` no tag of that name.
    fn resolved(reference: &str, range: &str, release: Option<&str>) -> Snapshot {
        let mut snap = one_use(reference, range);
        let repo = &mut snap.action_repos.as_mut().unwrap()[0];
        let found = match release {
            Some("-") => ShortTagRelease::NoTag,
            Some(t) => ShortTagRelease::Release(t.into()),
            None => ShortTagRelease::NoRelease,
        };
        repo.short_tags = Some([(reference.to_string(), found)].into());
        repo.tags_read_at = Some("2026-12-01T09:30:00Z".into());
        snap.gaps.retain(|g| g.area != AREA_ACTION_VERSIONS);
        checks::add_derived_gaps(&mut snap);
        snap
    }

    #[test]
    fn a_resolved_short_tag_is_listed_or_passed_by_its_release() {
        let mut snap = resolved("v1", ">= 1.1.0, < 1.4.1", Some("v1.3.2"));
        // Dependabot reads `@v1` as 1.0.0, outside the range, so it does not raise this use.
        snap.repos.iter_mut().find(|r| r.name == "infra").unwrap().vulnerability_alerts = Some(true);
        let f = act017(&snap);
        assert_eq!(f.status, Status::Fail, "{}", f.note);
        let detail = &f.items[0].detail;
        assert!(
            detail.starts_with("ci.yml:6 `vendor_fictional/tool@v1` (pointed at release `v1.3.2` when its tags were read on 2026-12-01): GHSA-demo-0000-0009 (high severity) lists `>= 1.1.0, < 1.4.1` as affected"),
            "{detail}"
        );
        assert!(!detail.contains("Dependabot"), "{detail}");
        // Read as written, `@v1` is 1.0.0 in `< 1.4.1`: Dependabot raises it too, and the item says so.
        let mut as_written = one_use("v1", "< 1.4.1");
        as_written.repos.iter_mut().find(|r| r.name == "infra").unwrap().vulnerability_alerts = Some(true);
        assert!(act017(&as_written).items[0].detail.ends_with(", also raised by Dependabot"));
        assert!(checks::unmatched_versions(&snap).is_empty());

        let fixed = resolved("v1", ">= 1.1.0, < 1.4.1", Some("v1.4.1"));
        assert_eq!(act017(&fixed).status, Status::Pass);
        assert!(checks::unmatched_versions(&fixed).is_empty());

        // No full release shares the tag's commit: still not matched, with the reason.
        let unresolved = resolved("v1", ">= 1.1.0", None);
        assert_eq!(act017(&unresolved).status, Status::Unknown);
        let rows = checks::unmatched_versions(&unresolved);
        assert!(rows[0].message.contains("and no 1.x release tag points at the commit that `v1` points at"), "{}", rows[0].message);

        // No tag of that name (a branch, or another case): not matched, and the row says so.
        let branch = resolved("v1", ">= 1.1.0", Some("-"));
        assert_eq!(act017(&branch).status, Status::Unknown);
        let rows = checks::unmatched_versions(&branch);
        assert!(rows[0].message.contains(", and the action has no tag named `v1` (it may be a branch)"), "{}", rows[0].message);

        // A read time that is not a real day is left out, not shown.
        let mut odd = resolved("v1", ">= 1.1.0, < 1.4.1", Some("v1.3.2"));
        odd.action_repos.as_mut().unwrap()[0].tags_read_at = Some("2026-13-45T00:00:00Z".into());
        let detail = act017(&odd).items[0].detail.clone();
        assert!(detail.contains("(pointed at release `v1.3.2` when its tags were read): "), "{detail}");
    }
}

#[cfg(test)]
mod lockfile_tests {
    use crate::checks::{self, Finding, Status};
    use crate::demo::snapshot;
    use crate::model::Snapshot;
    use crate::workflows::Uses;

    fn act004(snap: &Snapshot) -> Finding {
        checks::run(snap).findings.into_iter().find(|f| f.id == "ACT-004").unwrap()
    }

    #[test]
    fn a_repository_with_a_lockfile_says_its_listed_actions_may_be_locked() {
        // The demo's `api` has a lockfile that was read; the others were not looked at for one.
        let mut before = act004(&snapshot());
        assert_eq!(before.status, Status::Fail);
        before.items.retain(|i| i.repo != "api");
        assert!(before.items.iter().all(|i| !i.detail.contains("lockfile")));
        let mut snap = snapshot();
        for r in &mut snap.repos {
            if let Some(f) = r.files.as_mut() {
                f.actions_lock = Some(true);
                f.lockfile = None;
            }
        }
        let mut after = act004(&snap);
        after.items.retain(|i| i.repo != "api");
        assert_eq!(after.status, Status::Fail, "the lockfile is not read, so nothing is cleared");
        assert_eq!(after.items.len(), before.items.len());
        for (b, a) in before.items.iter().zip(&after.items) {
            assert_eq!(a.hits, b.hits, "SARIF locations and fingerprints stay as they were");
            assert!(a.detail.starts_with(&b.detail), "{}", a.detail);
            assert!(
                a.detail.contains("workflow dependency lockfile (`.github/workflows/actions.lock`) that could not be read (see Coverage)"),
                "{}",
                a.detail
            );
        }
        // An older snapshot: the lockfile was found but not kept, and Coverage says so.
        let gaps = crate::checks::derived_gaps(&snap);
        assert!(gaps.iter().any(|g| g.area == crate::checks::AREA_LOCKFILE && g.repo == "web-app"), "{gaps:?}");
        // Only a docker image or a reusable workflow call listed: a lockfile does not lock those.
        let web = snap.repos.iter_mut().find(|r| r.name == "web-app").unwrap();
        web.workflows = Some(vec![crate::model::WorkflowFile {
            path: ".github/workflows/x.yml".into(),
            text: "on: push\njobs:\n  a:\n    uses: vendor_fictional/flows/.github/workflows/build.yml@main\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: docker://alpine:3\n".into(),
        }]);
        let f = act004(&snap);
        let item = f.items.iter().find(|i| i.repo == "web-app").expect("still listed");
        assert!(!item.detail.contains("lockfile"), "{}", item.detail);
        let check = checks::all().into_iter().find(|c| c.id == "ACT-004").unwrap();
        assert!(check.fix.contains("`gh actions-lock`; locked actions need no SHA in the workflow file"), "{}", check.fix);
    }

    #[test]
    fn a_read_lockfile_clears_the_actions_it_locks_for_their_workflow() {
        // The demo's `api` locks the CI workflow's actions: only its container image is listed.
        let f = act004(&snapshot());
        let api = f.items.iter().find(|i| i.repo == "api").expect("api listed");
        assert_eq!(api.hits.len(), 1, "{:?}", api.hits);
        assert!(api.hits[0].what.contains("docker://"), "{:?}", api.hits);
        assert!(api.detail.ends_with(" · 1 use not listed: the workflow dependency lockfile locks it"), "{}", api.detail);
        assert!(f.note.contains("1 use of third-party actions by tag or branch in 1 repository was not listed"), "{}", f.note);
        assert!(f.note.contains("because the repository's workflow dependency lockfile"), "{}", f.note);
        let web = f.items.iter().find(|i| i.repo == "web-app").unwrap();
        assert!(web.hits.iter().any(|h| h.what.contains("setup-pnpm")), "web-app has no lockfile: {:?}", web.hits);

        // Locked in two repositories: each has its own lockfile.
        let mut snap = snapshot();
        let lock = snap.repos.iter().find(|r| r.name == "api").unwrap().files.as_ref().unwrap().lockfile.clone().unwrap();
        let web = snap.repos.iter_mut().find(|r| r.name == "web-app").unwrap();
        let pins: Vec<(String, String)> = web
            .workflows
            .iter()
            .flatten()
            .flat_map(|w| crate::workflows::analyze(&w.text).uses.into_iter().map(move |(_, u)| (w.path.clone(), u)))
            .filter_map(|(path, u)| match u {
                Uses::Action { name, reference, pinned: false, .. } if name.contains("setup-pnpm") => {
                    Some((path, format!("{}@{reference}", name.to_ascii_lowercase())))
                }
                _ => None,
            })
            .collect();
        assert!(!pins.is_empty());
        let mut web_lock = lock.clone();
        web_lock.workflows.clear();
        web_lock.commits.clear();
        for (path, pin) in pins {
            web_lock.workflows.entry(path).or_default().push(pin.clone());
            web_lock.commits.insert(pin, "8e2f4a6c0b1d3e5f7a9c2b4d6e8f0a1c3e5b7d9f".into());
        }
        let files = web.files.as_mut().unwrap();
        files.actions_lock = Some(true);
        files.lockfile = Some(web_lock);
        let f = act004(&snap);
        assert!(f.note.contains("in 2 repositories were not listed, because each repository's workflow dependency lockfile"), "{}", f.note);

        // Locked for another workflow, or under another ref, is not locked for this one.
        for (workflow, pin) in [
            (".github/workflows/release.yml", "some-vendor_fictional/setup-pnpm@v4"),
            (".github/workflows/ci.yml", "some-vendor_fictional/setup-pnpm@v3"),
        ] {
            let mut snap = snapshot();
            let api = snap.repos.iter_mut().find(|r| r.name == "api").unwrap();
            let lock = api.files.as_mut().unwrap().lockfile.as_mut().unwrap();
            lock.workflows = [(workflow.to_string(), vec![pin.to_string()])].into();
            lock.commits = [(pin.to_string(), "8e2f4a6c0b1d3e5f7a9c2b4d6e8f0a1c3e5b7d9f".to_string())].into();
            let f = act004(&snap);
            let api = f.items.iter().find(|i| i.repo == "api").unwrap();
            assert_eq!(api.hits.len(), 2, "{workflow} {pin}: {:?}", api.hits);
            assert!(!f.note.contains("not listed"), "{}", f.note);
        }
    }

    #[test]
    fn environment_names_cannot_break_code_spans() {
        let mut snap = snapshot();
        let web = snap.repos.iter_mut().find(|r| r.name == "web-app").unwrap();
        web.environments.as_mut().unwrap()[0].name = "production`<b>x</b>`".into();
        let f = checks::run(&snap).findings.into_iter().find(|f| f.id == "ACT-012").unwrap();
        let item = f.items.iter().find(|i| i.repo == "web-app").unwrap();
        assert!(item.detail.starts_with("`production <b>x</b>`:"), "{}", item.detail);
        assert_eq!(item.detail.matches('`').count(), 2, "{}", item.detail);
    }

    #[test]
    fn checkout_refusal_dates_match_the_releases() {
        let check = checks::all().into_iter().find(|c| c.id == "ACT-001").unwrap();
        assert!(check.why.contains("Since June 2026 (v7, backported to v2 to v6 in July 2026)"), "{}", check.why);
    }
}
