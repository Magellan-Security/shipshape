//! Default-branch protection and repository hygiene.

use serde_json::Value;

use super::{Category, Check, Ctx, Outcome, Severity, V};
use crate::dates::human_age;
use crate::model::{Protection, Repo};

const DOC_BP: &str = "https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches";
const DOC_RULESETS: &str =
    "https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets";
const DOC_CODEOWNERS: &str =
    "https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners";
const DOC_ARCHIVE: &str = "https://docs.github.com/en/repositories/archiving-a-github-repository/archiving-repositories";

/// Rule types that restrict what can land on the branch. Others (naming
/// patterns, `creation`) do not protect an existing default branch.
pub const RESTRICTING: &[&str] = &[
    "pull_request",
    "required_status_checks",
    "non_fast_forward",
    "deletion",
    "update",
    "merge_queue",
    "required_signatures",
    "required_linear_history",
    "required_deployments",
    "code_scanning",
    "workflows",
];

/// The distinct, sorted ids of the rulesets behind the restricting rules. None when a restricting
/// rule does not say which ruleset it comes from; empty when no rule restricts.
pub fn ruleset_ids(rules: &[Value]) -> Option<Vec<u64>> {
    let mut ids = Vec::new();
    for rule in rules.iter().filter(|r| RESTRICTING.contains(&r["type"].as_str().unwrap_or(""))) {
        ids.push(rule["ruleset_id"].as_u64()?);
    }
    ids.sort_unstable();
    ids.dedup();
    Some(ids)
}

/// Why repository admins or organization owners can skip a ruleset's rules at any time, one
/// entry per ruleset that allows it, and whether any contributing ruleset's bypass list is unknown.
/// A bypass found in one ruleset counts even when another ruleset's list could not be read.
fn admin_bypass(r: &Repo, rules: &[Value]) -> (Vec<String>, bool) {
    let Some((ids, known)) = ruleset_ids(rules).zip(r.ruleset_bypass.as_deref()) else { return (Vec::new(), true) };
    let mut out = Vec::new();
    let mut unread = false;
    for id in ids {
        // A snapshot can list a ruleset twice: every entry counts, so an empty one
        // cannot hide a bypass in another.
        let entries: Vec<_> = known.iter().filter(|k| k.id == id).collect();
        if entries.is_empty() || entries.iter().any(|k| k.actors.is_none()) {
            unread = true;
        }
        // Sanitised before the emptiness test, so a name of only backticks or
        // control characters falls back to the id instead of an empty code span.
        let name = entries.iter().map(|k| plain_name(&k.name)).find(|n| !n.is_empty()).unwrap_or_default();
        let mut who: Vec<&str> = Vec::new();
        for actor in entries.iter().filter_map(|k| k.actors.as_deref()).flatten() {
            // GitHub's documented default, as the collector reads it.
            let mode = if actor.bypass_mode.is_empty() { "always" } else { actor.bypass_mode.as_str() };
            if !matches!(mode, "always" | "exempt") {
                continue;
            }
            let label = match (actor.actor_type.as_str(), actor.actor_id) {
                ("OrganizationAdmin", _) => "organization owners",
                ("RepositoryRole", Some(5)) => "repository admins",
                ("RepositoryRole", Some(2)) => "everyone with the maintain role",
                ("RepositoryRole", Some(4)) => "everyone with the write role",
                _ => continue,
            };
            if !who.contains(&label) {
                who.push(label);
            }
        }
        if !who.is_empty() {
            let name = if name.is_empty() { format!("ruleset {id}") } else { format!("ruleset `{name}`") };
            out.push(format!("{name}: {} can always bypass it", who.join(" and ")));
        }
    }
    (out, unread)
}

/// A name from GitHub made safe to put in a code span: backticks would end the
/// span, and control or bidirectional characters would reach the CSV and the terminal.
pub(super) fn plain_name(name: &str) -> String {
    name.chars().map(|c| if c == '`' || !crate::terminal_safe(&c) { ' ' } else { c }).collect::<String>().trim().to_string()
}

/// What is enforced on a default branch, combining classic branch protection
/// with ruleset rules. For each control, either mechanism is enough.
#[derive(Debug, Default, PartialEq)]
pub struct Effective {
    pub protected: bool,
    pub pull_request: bool,
    pub approvals: u64,
    pub dismiss_stale: bool,
    /// Someone other than the last pusher must approve.
    pub last_push_approval: bool,
    /// A code owner must approve: classic protection or a ruleset pull request rule.
    pub code_owner_review: bool,
    pub status_checks: bool,
    /// Some(true) when force pushes are blocked by classic protection or a ruleset; None when classic
    /// protection exists but its setting could not be read and no ruleset blocks them.
    pub blocks_force_push: Option<bool>,
    /// Some(true) when deletion is blocked by classic protection or a ruleset; None when classic
    /// protection exists but its setting could not be read and no ruleset blocks it.
    pub blocks_deletion: Option<bool>,
    /// Some(false) when classic protection lets administrators bypass it. None when
    /// there is no classic protection, or when its `enforce_admins` value is not a boolean.
    pub applies_to_admins: Option<bool>,
    /// True when classic branch protection is present (read).
    pub classic: bool,
    /// True when a ruleset contributes any of the protection.
    pub from_rulesets: bool,
    /// Why repository admins or organization owners can skip ruleset rules at any time, one entry per
    /// ruleset, e.g. "ruleset `protect-main`: repository admins can always bypass it". Empty when no
    /// contributing ruleset whose bypass list was read allows it.
    pub ruleset_admin_bypass: Vec<String>,
    /// True when a ruleset contributes protection but its bypass list could not be read.
    pub ruleset_bypass_unread: bool,
}

/// None when protection could not be read, or the repository has no commits.
pub fn effective(r: &Repo) -> Option<Effective> {
    if r.empty {
        return None;
    }
    // Both mechanisms must have been read: judging from half the picture can
    // report a missing control that the unread half provides.
    let rules = r.rules.as_deref()?;
    if r.protection_state == Protection::Unknown {
        return None;
    }
    // Protection exists but was not stored: judging without it would call the
    // branch unprotected.
    if r.protection_state == Protection::Protected && r.protection.is_none() {
        return None;
    }
    // Nothing blocks force pushes or deletion until classic protection or a ruleset does.
    let mut e = Effective { blocks_force_push: Some(false), blocks_deletion: Some(false), ..Default::default() };
    // None when the value is missing or not a boolean: unknown, not a default.
    let flag = |v: &Value, key: &str| v[key]["enabled"].as_bool();

    if let (Protection::Protected, Some(p)) = (r.protection_state, &r.protection) {
        e.protected = true;
        e.classic = true;
        let reviews = &p["required_pull_request_reviews"];
        if reviews.is_object() {
            e.pull_request = true;
            e.approvals = reviews["required_approving_review_count"].as_u64().unwrap_or(0);
            e.dismiss_stale = reviews["dismiss_stale_reviews"].as_bool().unwrap_or(false);
            e.last_push_approval = reviews["require_last_push_approval"].as_bool().unwrap_or(false);
            e.code_owner_review = reviews["require_code_owner_reviews"].as_bool().unwrap_or(false);
        }
        let checks = &p["required_status_checks"];
        let listed = |key: &str| checks[key].as_array().map(|a| !a.is_empty()).unwrap_or(false);
        e.status_checks = listed("contexts") || listed("checks");
        e.blocks_force_push = flag(p, "allow_force_pushes").map(|allowed| !allowed);
        e.blocks_deletion = flag(p, "allow_deletions").map(|allowed| !allowed);
        e.applies_to_admins = flag(p, "enforce_admins");
    }
    for rule in rules {
        let params = &rule["parameters"];
        let kind = rule["type"].as_str().unwrap_or("");
        if RESTRICTING.contains(&kind) {
            e.protected = true;
            e.from_rulesets = true;
        }
        match kind {
            // A merge queue only takes pull requests.
            "merge_queue" => e.pull_request = true,
            // A required workflow is a status check that must pass.
            "workflows" => e.status_checks |= params["workflows"].as_array().map(|a| !a.is_empty()).unwrap_or(false),
            "pull_request" => {
                e.pull_request = true;
                e.approvals = e.approvals.max(params["required_approving_review_count"].as_u64().unwrap_or(0));
                e.dismiss_stale |= params["dismiss_stale_reviews_on_push"].as_bool().unwrap_or(false);
                e.last_push_approval |= params["require_last_push_approval"].as_bool().unwrap_or(false);
                e.code_owner_review |= params["require_code_owner_review"].as_bool().unwrap_or(false);
            }
            "required_status_checks" => {
                e.status_checks |= params["required_status_checks"].as_array().map(|a| !a.is_empty()).unwrap_or(false);
            }
            // A ruleset decides it even when the classic value is unreadable.
            "non_fast_forward" => e.blocks_force_push = Some(true),
            "deletion" => e.blocks_deletion = Some(true),
            _ => {}
        }
    }
    if e.from_rulesets {
        (e.ruleset_admin_bypass, e.ruleset_bypass_unread) = admin_bypass(r, rules);
    }
    Some(e)
}

/// A check over repositories whose default branch is protected at all:
/// unprotected ones are already reported by BP-001. `test` runs on every
/// protected default branch, and a `V::Fail` detail is prefixed with the branch.
fn protected(c: &Ctx, test: impl Fn(&Effective) -> V) -> Outcome {
    c.each_repo("No repositories have a protected default branch yet (see BP-001).", |r| {
        if r.empty {
            return V::Skip;
        }
        match effective(r) {
            None => V::Unknown,
            Some(e) if !e.protected => V::Skip,
            Some(e) => match test(&e) {
                V::Fail(detail) => V::Fail(format!("`{}`: {detail}", r.default_branch)),
                v => v,
            },
        }
    })
}

pub fn checks() -> Vec<Check> {
    vec![
        Check {
            id: "BP-001",
            title: "Default branch has no protection",
            severity: Severity::High,
            category: Category::Branches,
            why: "Anyone with write access can push straight to the default branch or rewrite its history. Nothing is reviewed and nothing has to pass CI, so one compromised account or one mistake reaches production code directly.",
            fix: "Add a ruleset (Settings → Rules → Rulesets) targeting the default branch that requires a pull request and blocks force pushes and deletion. On GitHub Team and Enterprise an organization-level ruleset covers every repository at once.",
            refs: &[DOC_RULESETS, DOC_BP],
            run: |c| {
                c.each_repo("No repositories with commits to inspect.", |r| {
                    if r.empty {
                        return V::Skip;
                    }
                    match effective(r) {
                        None => V::Unknown,
                        Some(e) if e.protected => V::Pass,
                        Some(_) => V::Fail(format!("`{}` has no branch protection rule and no ruleset", r.default_branch)),
                    }
                })
            },
        },
        Check {
            id: "BP-002",
            title: "Default branch accepts direct pushes (no pull request required)",
            severity: Severity::Medium,
            category: Category::Branches,
            why: "The branch has some protection, but changes can still land without a pull request, so there is no review step and no record of who approved what.",
            fix: "In the branch protection rule or ruleset, turn on Require a pull request before merging.",
            refs: &[DOC_BP],
            run: |c| protected(c, |e| if e.pull_request { V::Pass } else { V::Fail("pull requests are not required".into()) }),
        },
        Check {
            id: "BP-003",
            title: "Pull requests can merge without an approving review",
            severity: Severity::Medium,
            category: Category::Branches,
            why: "A pull request is required, but zero approvals are, so the author can merge their own change unreviewed. One compromised account can still ship code alone.",
            fix: "Set Required approvals to at least 1. For a solo maintainer this is a real tradeoff; required status checks are the fallback.",
            refs: &[DOC_BP],
            run: |c| {
                let mut out = protected(c, |e| match (e.pull_request, e.approvals) {
                    (false, _) => V::Skip,
                    (true, 0) => V::Fail("0 approvals required".into()),
                    (true, _) => V::Pass,
                });
                if out.status == super::Status::NotApplicable {
                    out.note = "No default branch requires a pull request yet (see BP-002).".into();
                }
                out
            },
        },
        Check {
            id: "BP-004",
            title: "Force pushes are allowed on the default branch",
            severity: Severity::Medium,
            category: Category::Branches,
            why: "A force push can silently rewrite or remove commits on the default branch, including reviewed ones, and erase the evidence.",
            fix: "In the branch protection rule, untick Allow force pushes; in a ruleset, add Block force pushes.",
            refs: &[DOC_BP],
            run: |c| {
                protected(c, |e| match e.blocks_force_push {
                    Some(true) => V::Pass,
                    Some(false) => V::Fail("force pushes are allowed".into()),
                    None => V::Unknown,
                })
            },
        },
        Check {
            id: "BP-005",
            title: "Administrators can bypass default-branch protection",
            severity: Severity::Low,
            category: Category::Branches,
            why: "The rules do not apply to everyone: repository administrators, or anyone a ruleset's bypass list lets through at any time (organization owners, or a whole repository role), can push straight to the branch. In small teams most people are admins, which makes the protection advisory.",
            fix: "In the branch protection rule, turn on Do not allow bypassing the above settings. In a ruleset, keep the bypass list short and specific: name the team or app that needs it rather than a role, and choose For pull requests only rather than Always, so each bypass is deliberate and recorded.",
            refs: &[DOC_BP, DOC_RULESETS],
            run: |c| {
                let mut out = c.each_repo("No repositories have a protected default branch yet (see BP-001).", |r| {
                    if r.empty {
                        return V::Skip;
                    }
                    let e = match effective(r) {
                        None => return V::Unknown,
                        Some(e) if !e.protected => return V::Skip,
                        Some(e) => e,
                    };
                    let mut reasons: Vec<String> = Vec::new();
                    let mut unread = false;
                    if e.classic {
                        match e.applies_to_admins {
                            Some(false) => reasons.push("the branch protection rule exempts administrators".into()),
                            Some(true) => {}
                            None => unread = true,
                        }
                    }
                    if e.from_rulesets {
                        if e.ruleset_bypass_unread {
                            unread = true;
                        } else if e.ruleset_admin_bypass.is_empty() && reasons.len() == 1 {
                            reasons[0].push_str(" (ruleset rules still apply to them)");
                        }
                        reasons.extend(e.ruleset_admin_bypass);
                    }
                    // Evidence of a bypass is a failure even when another part is unread.
                    if !reasons.is_empty() {
                        V::Fail(format!("`{}`: {}", r.default_branch, reasons.join("; ")))
                    } else if unread {
                        V::Unknown
                    } else {
                        V::Pass
                    }
                });
                let (old, unread): (Vec<&Repo>, Vec<&Repo>) = c
                    .snap
                    .repos
                    .iter()
                    .filter(|r| r.active() && !r.empty && effective(r).is_some_and(|e| e.ruleset_bypass_unread))
                    .partition(|r| super::not_in_snapshot(c.snap, r).contains(&super::AREA_BYPASS));
                // Only 200 gaps: GitHub answered, but incompletely, so access is not the cause.
                let (incomplete, denied): (Vec<&Repo>, Vec<&Repo>) = unread.into_iter().partition(|r| {
                    let mut gaps = c.snap.gaps.iter().filter(|g| g.area == super::AREA_BYPASS && g.repo == r.name).peekable();
                    gaps.peek().is_some() && gaps.all(|g| g.status == 200)
                });
                let mut notes = Vec::new();
                if !denied.is_empty() {
                    notes.push(format!(
                        "{} protected by rulesets whose bypass lists could not be read. GitHub shows a ruleset's bypass list only to people who can edit it: repository admins for a repository ruleset, organization owners for an organization ruleset, enterprise owners for an enterprise ruleset.",
                        super::plural(denied.len(), "default branch is", "default branches are")
                    ));
                }
                if !incomplete.is_empty() {
                    notes.push(format!(
                        "{} protected by rulesets whose bypass lists were not read because GitHub's answer was incomplete (see Coverage).",
                        super::plural(incomplete.len(), "default branch is", "default branches are")
                    ));
                }
                if !old.is_empty() {
                    notes.push(format!(
                        "{} protected by rulesets whose bypass lists are not in this snapshot, which was most likely written by an older version of Shipshape. Scan again to assess them (see Coverage).",
                        super::plural(old.len(), "default branch is", "default branches are")
                    ));
                }
                if !notes.is_empty() {
                    out.note = notes.join(" ");
                }
                out
            },
        },
        Check {
            id: "BP-006",
            title: "No status checks are required before merging",
            severity: Severity::Low,
            category: Category::Branches,
            why: "Tests, linters and security scans can fail and the change can still be merged, so CI is a suggestion.",
            fix: "Turn on Require status checks to pass before merging and select the checks that must pass.",
            refs: &[DOC_BP],
            run: |c| protected(c, |e| if e.status_checks { V::Pass } else { V::Fail("no required status checks".into()) }),
        },
        Check {
            id: "BP-007",
            title: "Approvals survive new commits",
            severity: Severity::Low,
            category: Category::Branches,
            why: "After a reviewer approves, the author can push different code and merge it under the old approval.",
            fix: "Turn on \"Dismiss stale pull request approvals when new commits are pushed\". \"Require approval of the most recent reviewable push\" is the lighter alternative and also clears this check.",
            refs: &[DOC_BP],
            run: |c| {
                let mut out = protected(c, |e| {
                    if !e.pull_request || e.approvals == 0 {
                        V::Skip
                    } else if !e.dismiss_stale && !e.last_push_approval {
                        V::Fail("stale approvals are not dismissed".into())
                    } else {
                        V::Pass
                    }
                });
                if out.status == super::Status::NotApplicable {
                    out.note = "No default branch requires an approving review yet (see BP-003).".into();
                }
                out
            },
        },
        Check {
            id: "BP-008",
            title: "Deletion is not blocked on the default branch",
            severity: Severity::Info,
            category: Category::Branches,
            why: "GitHub refuses to delete whichever branch is currently the default. But once an admin points the default elsewhere, anyone with write access can delete this branch, which breaks clones, CI and open pull requests until someone restores it.",
            fix: "In the branch protection rule, untick Allow deletions; in a ruleset, add Restrict deletions.",
            refs: &[DOC_BP],
            run: |c| {
                protected(c, |e| match e.blocks_deletion {
                    Some(true) => V::Pass,
                    Some(false) => V::Fail("deletion is allowed".into()),
                    None => V::Unknown,
                })
            },
        },
        Check {
            id: "BP-009",
            title: "No CODEOWNERS file",
            severity: Severity::Info,
            category: Category::Branches,
            why: "Without CODEOWNERS, nobody is automatically asked to review changes to sensitive paths such as workflows, infrastructure code or authentication.",
            fix: "Add `.github/CODEOWNERS` naming an owner for at least `.github/workflows/` and other sensitive paths, then require code owner review on the default branch.",
            refs: &[DOC_CODEOWNERS],
            run: |c| {
                c.each_repo("No repositories with commits to inspect.", |r| {
                    if r.empty {
                        return V::Skip;
                    }
                    match &r.files {
                        None => V::Unknown,
                        Some(f) if f.codeowners => V::Pass,
                        Some(_) => V::Fail("no CODEOWNERS in `.github/`, the root or `docs/`".into()),
                    }
                })
            },
        },
        Check {
            id: "BP-010",
            title: "Code owners are not required to approve changes",
            severity: Severity::Low,
            category: Category::Branches,
            why: "The repository has a CODEOWNERS file, but the default branch does not require a code owner's approval. Code owners are asked to review, yet a pull request can still merge with an approval from anyone else, so changes to the paths they own can go in without them.",
            fix: "In the branch protection rule turn on Require review from Code Owners, or in the ruleset's Require a pull request before merging rule turn on Require review from Code Owners. Make sure every path that matters, `.github/workflows/` first, has an owner in CODEOWNERS.",
            refs: &[DOC_CODEOWNERS, DOC_BP],
            run: |c| {
                c.each_repo("No repository has both a CODEOWNERS file and a required pull request (see BP-002 and BP-009).", |r| {
                    if r.empty {
                        return V::Skip;
                    }
                    let e = effective(r);
                    // Unprotected or no pull request required: BP-001 and BP-002 report those.
                    if e.as_ref().is_some_and(|e| !e.protected || !e.pull_request) {
                        return V::Skip;
                    }
                    match &r.files {
                        None => return V::Unknown,
                        // No CODEOWNERS: BP-009 reports it.
                        Some(f) if !f.codeowners => return V::Skip,
                        Some(_) => {}
                    }
                    match e {
                        None => V::Unknown,
                        Some(e) if e.code_owner_review => V::Pass,
                        Some(_) => V::Fail(format!("`{}`: code owner review is not required", r.default_branch)),
                    }
                })
            },
        },
        Check {
            id: "HYG-001",
            title: "Repositories with no pushes in over a year that are not archived",
            severity: Severity::Low,
            category: Category::Hygiene,
            why: "A dormant repository still has live secrets, deploy keys, webhooks and write access, and its dependencies stop getting patched. Nobody is watching it, which is what makes it useful to an attacker.",
            fix: "Archive repositories that are finished (it makes them read-only and is reversible), or delete them if the code has no value.",
            refs: &[DOC_ARCHIVE],
            run: |c| {
                c.each_repo("No repositories to inspect.", |r| match c.age(&r.pushed_at) {
                    // Already archived: nothing left to do.
                    _ if r.archived => V::Skip,
                    None => V::Skip,
                    Some(age) if age > 365 => V::Fail(format!("last push {} ago", human_age(age))),
                    Some(_) => V::Pass,
                })
            },
        },
        Check {
            id: "HYG-002",
            title: "Public repositories to confirm",
            severity: Severity::Info,
            category: Category::Hygiene,
            why: "Everything in a public repository, including its full history, issues and workflow logs, is readable by anyone. This is a list to confirm, not a fault.",
            fix: "Confirm each listed repository is meant to be public. Make it private if not (archiving does not hide it), and remember that anything already cloned stays out there.",
            refs: &["https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/managing-repository-settings/setting-repository-visibility"],
            run: |c| {
                // Visibility comes with the repository list, so archived and
                // uninspected repositories count too: they are just as readable.
                let items: Vec<super::Item> = c
                    .snap
                    .repos
                    .iter()
                    .filter(|r| r.is_public())
                    .map(|r| {
                        let mut detail = if r.fork { "public fork".to_string() } else { "public".to_string() };
                        if r.archived {
                            detail.push_str(", archived");
                        }
                        super::repo_item(r, detail)
                    })
                    .collect();
                Outcome::from_items(items, c.snap.repos.len(), 0, "The organization has no repositories.")
            },
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn repo(state: Protection, protection: Option<Value>, rules: Option<Vec<Value>>) -> Repo {
        Repo {
            name: "r".into(),
            default_branch: "main".into(),
            deep: true,
            protection_state: state,
            protection,
            rules,
            ..Default::default()
        }
    }

    #[test]
    fn unknown_when_nothing_readable() {
        assert_eq!(effective(&repo(Protection::Unknown, None, None)), None);
        assert_eq!(effective(&repo(Protection::Unknown, None, Some(vec![]))), None);
        // Classic protection unreadable: rulesets alone are half the picture.
        assert_eq!(effective(&repo(Protection::Unknown, None, Some(vec![json!({"type": "deletion"})]))), None);
        assert_eq!(effective(&repo(Protection::Unprotected, None, None)), None);
    }

    #[test]
    fn unprotected() {
        let e = effective(&repo(Protection::Unprotected, None, Some(vec![]))).unwrap();
        assert!(!e.protected && !e.classic);
        assert_eq!(e.blocks_force_push, Some(false));
        assert_eq!(e.blocks_deletion, Some(false));
    }

    #[test]
    fn classic_protection() {
        let p = json!({
            "required_pull_request_reviews": {"required_approving_review_count": 0, "dismiss_stale_reviews": false},
            "enforce_admins": {"enabled": false},
            "allow_force_pushes": {"enabled": false},
            "allow_deletions": {"enabled": true}
        });
        let e = effective(&repo(Protection::Protected, Some(p), Some(vec![]))).unwrap();
        assert!(e.protected && e.classic && e.pull_request && !e.status_checks);
        assert_eq!(e.blocks_force_push, Some(true));
        assert_eq!(e.blocks_deletion, Some(false));
        assert_eq!(e.applies_to_admins, Some(false));
        assert_eq!(e.approvals, 0);
    }

    #[test]
    fn rulesets_alone_protect_and_combine_with_classic() {
        let rules = vec![
            json!({"type": "pull_request", "parameters": {"required_approving_review_count": 2, "dismiss_stale_reviews_on_push": true}}),
            json!({"type": "non_fast_forward"}),
            json!({"type": "deletion"}),
            json!({"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "ci"}]}}),
        ];
        let e = effective(&repo(Protection::Unprotected, None, Some(rules.clone()))).unwrap();
        assert!(e.protected && e.pull_request && e.dismiss_stale && e.status_checks && !e.classic);
        assert_eq!(e.blocks_force_push, Some(true));
        assert_eq!(e.blocks_deletion, Some(true));
        assert_eq!(e.applies_to_admins, None, "no classic protection");
        assert_eq!(e.approvals, 2);

        let classic = json!({"required_pull_request_reviews": {"required_approving_review_count": 1}, "enforce_admins": {"enabled": false}, "allow_force_pushes": {"enabled": true}});
        let both = effective(&repo(Protection::Protected, Some(classic), Some(rules))).unwrap();
        assert_eq!(both.approvals, 2);
        assert_eq!(both.blocks_force_push, Some(true), "a ruleset blocking force pushes wins over classic allowing them");
        assert_eq!(both.applies_to_admins, Some(false));

        let empty_checks = json!({"required_status_checks": {"contexts": [], "checks": []}});
        assert!(!effective(&repo(Protection::Protected, Some(empty_checks), Some(vec![]))).unwrap().status_checks);
    }

    #[test]
    fn malformed_classic_values_are_unknown() {
        let p = json!({"allow_force_pushes": {"enabled": "yes"}, "allow_deletions": null, "enforce_admins": {"enabled": 1}});
        let e = effective(&repo(Protection::Protected, Some(p.clone()), Some(vec![]))).unwrap();
        assert!(e.protected && e.classic);
        assert_eq!(e.blocks_force_push, None, "a non-boolean value is not evidence that force pushes are blocked");
        assert_eq!(e.blocks_deletion, None);
        assert_eq!(e.applies_to_admins, None);

        // The keys missing entirely: not what GitHub returns, so not known.
        let e = effective(&repo(Protection::Protected, Some(json!({})), Some(vec![]))).unwrap();
        assert_eq!((e.blocks_force_push, e.blocks_deletion, e.applies_to_admins), (None, None, None));

        // A ruleset decides it even when the classic value is unreadable.
        let rules = vec![json!({"type": "non_fast_forward"}), json!({"type": "deletion"})];
        let e = effective(&repo(Protection::Protected, Some(p), Some(rules))).unwrap();
        assert_eq!(e.blocks_force_push, Some(true));
        assert_eq!(e.blocks_deletion, Some(true));
    }

    fn finding(r: Repo, id: &str) -> crate::checks::Finding {
        let snap = crate::model::Snapshot { repos: vec![r], ..Default::default() };
        crate::checks::run(&snap).findings.into_iter().find(|f| f.id == id).unwrap()
    }

    #[test]
    fn bp004_bp008_unknown_on_malformed_values() {
        use crate::checks::Status;
        let with = |enabled: Value| {
            let p = json!({"allow_force_pushes": {"enabled": enabled.clone()}, "allow_deletions": {"enabled": enabled}});
            repo(Protection::Protected, Some(p), Some(vec![]))
        };
        for (enabled, status) in
            [(json!("yes"), Status::Unknown), (Value::Null, Status::Unknown), (json!(true), Status::Fail), (json!(false), Status::Pass)]
        {
            assert_eq!(finding(with(enabled.clone()), "BP-004").status, status, "BP-004 with enabled = {enabled}");
            assert_eq!(finding(with(enabled.clone()), "BP-008").status, status, "BP-008 with enabled = {enabled}");
        }
        let f = finding(with(json!(true)), "BP-004");
        assert_eq!(f.items[0].detail, "`main`: force pushes are allowed");
        let f = finding(with(json!(true)), "BP-008");
        assert_eq!(f.items[0].detail, "`main`: deletion is allowed");
    }

    #[test]
    fn protected_without_stored_protection_is_unknown() {
        let r = repo(Protection::Protected, None, Some(vec![]));
        assert_eq!(effective(&r), None);
        assert_eq!(finding(r, "BP-001").status, crate::checks::Status::Unknown);
    }

    #[test]
    fn code_owner_review_from_classic_or_rulesets() {
        let with = json!({"required_pull_request_reviews": {"required_approving_review_count": 1, "require_code_owner_reviews": true}});
        assert!(effective(&repo(Protection::Protected, Some(with), Some(vec![]))).unwrap().code_owner_review);
        let without = json!({"required_pull_request_reviews": {"required_approving_review_count": 1}});
        assert!(!effective(&repo(Protection::Protected, Some(without.clone()), Some(vec![]))).unwrap().code_owner_review);

        let rule = json!({"type": "pull_request", "parameters": {"require_code_owner_review": true}});
        assert!(effective(&repo(Protection::Unprotected, None, Some(vec![rule.clone()]))).unwrap().code_owner_review);
        let off = json!({"type": "pull_request", "parameters": {"require_code_owner_review": false}});
        assert!(!effective(&repo(Protection::Unprotected, None, Some(vec![off]))).unwrap().code_owner_review);

        // Either mechanism is enough.
        assert!(effective(&repo(Protection::Protected, Some(without), Some(vec![rule]))).unwrap().code_owner_review);
    }

    fn bp010(r: Repo) -> crate::checks::Finding {
        let snap = crate::model::Snapshot { repos: vec![r], ..Default::default() };
        crate::checks::run(&snap).findings.into_iter().find(|f| f.id == "BP-010").unwrap()
    }

    #[test]
    fn bp010_needs_codeowners_and_a_required_pull_request() {
        use crate::checks::Status;
        use crate::model::Files;
        let pr = json!({"required_pull_request_reviews": {"required_approving_review_count": 1}});
        let mut r = repo(Protection::Protected, Some(pr), Some(vec![]));
        r.files = Some(Files { codeowners: true, ..Default::default() });

        let f = bp010(r.clone());
        assert_eq!(f.status, Status::Fail);
        assert_eq!(f.items[0].detail, "`main`: code owner review is not required");

        let mut required = r.clone();
        required.protection.as_mut().unwrap()["required_pull_request_reviews"]["require_code_owner_reviews"] = json!(true);
        assert_eq!(bp010(required).status, Status::Pass);

        let mut unread_files = r.clone();
        unread_files.files = None;
        assert_eq!(bp010(unread_files).status, Status::Unknown);

        let mut unread_protection = r.clone();
        unread_protection.protection_state = Protection::Unknown;
        assert_eq!(bp010(unread_protection).status, Status::Unknown);

        let mut no_codeowners = r.clone();
        no_codeowners.files = Some(Files::default());
        assert_eq!(bp010(no_codeowners).status, Status::NotApplicable);

        let mut no_pr = r.clone();
        no_pr.protection = Some(json!({"allow_force_pushes": {"enabled": false}}));
        assert_eq!(bp010(no_pr).status, Status::NotApplicable);

        let mut unprotected = r.clone();
        unprotected.protection_state = Protection::Unprotected;
        unprotected.protection = None;
        assert_eq!(bp010(unprotected).status, Status::NotApplicable);

        // A merge queue alone means changes land through pull requests, but it
        // does not ask code owners to review them.
        let mut merge_queue_only = r;
        merge_queue_only.protection_state = Protection::Unprotected;
        merge_queue_only.protection = None;
        merge_queue_only.rules = Some(vec![json!({"type": "merge_queue", "parameters": {}})]);
        assert_eq!(bp010(merge_queue_only).status, Status::Fail);
    }

    #[test]
    fn ruleset_ids_cases() {
        let rule = |kind: &str, id: Option<u64>| match id {
            Some(id) => json!({"type": kind, "ruleset_id": id}),
            None => json!({"type": kind}),
        };
        assert_eq!(
            ruleset_ids(&[rule("pull_request", Some(9)), rule("deletion", Some(5)), rule("non_fast_forward", Some(5))]),
            Some(vec![5, 9])
        );
        assert_eq!(ruleset_ids(&[rule("pull_request", Some(5)), rule("deletion", None)]), None);
        assert_eq!(ruleset_ids(&[rule("copilot_code_review", None)]), Some(vec![]));
        assert_eq!(ruleset_ids(&[]), Some(vec![]));
    }

    #[test]
    fn bp005_reads_ruleset_bypass_lists() {
        use crate::checks::Status;
        use crate::model::{BypassActor, RulesetBypass};
        let actor =
            |kind: &str, id: Option<u64>, mode: &str| BypassActor { actor_type: kind.into(), actor_id: id, bypass_mode: mode.into() };
        let ruleset = |id: u64, actors: Option<Vec<BypassActor>>| RulesetBypass {
            id,
            name: "protect-main".into(),
            source_type: "Repository".into(),
            actors,
        };
        let rules = || vec![json!({"type": "pull_request", "ruleset_id": 1}), json!({"type": "deletion", "ruleset_id": 1})];
        let with = |actors: Option<Vec<BypassActor>>| {
            let mut r = repo(Protection::Unprotected, None, Some(rules()));
            r.ruleset_bypass = Some(vec![ruleset(1, actors)]);
            r
        };
        let bp005 = |r: Repo| finding(r, "BP-005");

        let f = bp005(with(Some(vec![actor("RepositoryRole", Some(5), "always")])));
        assert_eq!(f.status, Status::Fail);
        assert_eq!(f.items[0].detail, "`main`: ruleset `protect-main`: repository admins can always bypass it");

        assert_eq!(bp005(with(Some(vec![]))).status, Status::Pass);
        let f = bp005(with(None));
        assert_eq!(f.status, Status::Unknown);
        assert!(f.note.contains("1 default branch is protected by rulesets whose bypass lists could not be read"), "{}", f.note);
        // GitHub answered without saying which ruleset: not a permission problem.
        let mut snap = crate::model::Snapshot { repos: vec![with(None)], ..Default::default() };
        snap.gaps.push(crate::model::Gap {
            area: "Ruleset bypass lists".into(),
            repo: snap.repos[0].name.clone(),
            status: 200,
            message: "x".into(),
            needed_scopes: String::new(),
            ..Default::default()
        });
        let f = crate::checks::run(&snap).findings.into_iter().find(|f| f.id == "BP-005").unwrap();
        assert!(f.note.contains("because GitHub's answer was incomplete") && !f.note.contains("people who can edit"), "{}", f.note);
        assert_eq!(bp005(with(Some(vec![actor("RepositoryRole", Some(5), "pull_request")]))).status, Status::Pass);
        assert_eq!(bp005(with(Some(vec![actor("Team", Some(42), "always")]))).status, Status::Pass);
        assert_eq!(bp005(with(Some(vec![actor("RepositoryRole", Some(99), "always")]))).status, Status::Pass, "custom role");

        let f = bp005(with(Some(vec![actor("OrganizationAdmin", None, "exempt"), actor("RepositoryRole", Some(4), "always")])));
        assert_eq!(f.status, Status::Fail);
        assert_eq!(
            f.items[0].detail,
            "`main`: ruleset `protect-main`: organization owners and everyone with the write role can always bypass it"
        );

        let mut unnamed = with(Some(vec![actor("RepositoryRole", Some(2), "always")]));
        unnamed.ruleset_bypass.as_mut().unwrap()[0].name.clear();
        assert_eq!(bp005(unnamed).items[0].detail, "`main`: ruleset 1: everyone with the maintain role can always bypass it");

        // A name that is empty once made safe falls back to the id, not an empty code span.
        let mut blank = with(Some(vec![actor("RepositoryRole", Some(5), "always")]));
        blank.ruleset_bypass.as_mut().unwrap()[0].name = "```\u{1b}\u{202e}".into();
        assert_eq!(bp005(blank).items[0].detail, "`main`: ruleset 1: repository admins can always bypass it");

        // No bypass mode in the snapshot: GitHub's default, `always`.
        let f = bp005(with(Some(vec![actor("RepositoryRole", Some(5), "")])));
        assert_eq!(f.status, Status::Fail);
        assert_eq!(f.items[0].detail, "`main`: ruleset `protect-main`: repository admins can always bypass it");

        // The same ruleset listed twice: an empty or unread entry does not hide a bypass in the other.
        for first in [Some(vec![]), None] {
            let mut twice = with(first);
            twice.ruleset_bypass.as_mut().unwrap().push(ruleset(1, Some(vec![actor("RepositoryRole", Some(5), "always")])));
            assert_eq!(bp005(twice).status, Status::Fail);
        }

        // Classic protection exempting admins is no longer hidden by a ruleset.
        let mut classic = with(Some(vec![]));
        classic.protection_state = Protection::Protected;
        classic.protection = Some(json!({"enforce_admins": {"enabled": false}}));
        let f = bp005(classic.clone());
        assert_eq!(f.status, Status::Fail);
        assert_eq!(f.items[0].detail, "`main`: the branch protection rule exempts administrators (ruleset rules still apply to them)");

        // Evidence of a bypass fails even when the ruleset's list is unread.
        let mut classic_unread = classic.clone();
        classic_unread.ruleset_bypass = None;
        let f = bp005(classic_unread);
        assert_eq!(f.status, Status::Fail);
        assert_eq!(f.items[0].detail, "`main`: the branch protection rule exempts administrators");

        let mut both = classic.clone();
        both.ruleset_bypass = Some(vec![ruleset(1, Some(vec![actor("RepositoryRole", Some(5), "always")]))]);
        assert_eq!(
            bp005(both).items[0].detail,
            "`main`: the branch protection rule exempts administrators; ruleset `protect-main`: repository admins can always bypass it"
        );

        let mut enforced_unread = classic.clone();
        enforced_unread.protection = Some(json!({"enforce_admins": {"enabled": true}}));
        enforced_unread.ruleset_bypass = None;
        assert_eq!(bp005(enforced_unread.clone()).status, Status::Unknown);
        let mut enforced = enforced_unread;
        enforced.ruleset_bypass = Some(vec![ruleset(1, Some(vec![]))]);
        assert_eq!(bp005(enforced).status, Status::Pass);

        let mut missing_one = with(Some(vec![]));
        missing_one.rules.as_mut().unwrap().push(json!({"type": "non_fast_forward", "ruleset_id": 2}));
        assert_eq!(bp005(missing_one).status, Status::Unknown);

        // A bypass in a readable ruleset fails even when another ruleset's list is unread.
        let mut one_hidden = with(Some(vec![actor("RepositoryRole", Some(5), "always")]));
        one_hidden.rules.as_mut().unwrap().push(json!({"type": "non_fast_forward", "ruleset_id": 2}));
        one_hidden.ruleset_bypass.as_mut().unwrap().push(ruleset(2, None));
        let f = bp005(one_hidden);
        assert_eq!(f.status, Status::Fail);
        assert_eq!(f.items[0].detail, "`main`: ruleset `protect-main`: repository admins can always bypass it");
        assert!(f.note.contains("1 default branch is protected by rulesets whose bypass lists could not be read"), "{}", f.note);

        let mut no_ids = with(Some(vec![]));
        no_ids.rules = Some(vec![json!({"type": "pull_request"})]);
        assert_eq!(bp005(no_ids).status, Status::Unknown);

        // Rules that do not restrict the branch need no bypass list.
        let mut other_rules = classic;
        other_rules.protection = Some(json!({"enforce_admins": {"enabled": true}}));
        other_rules.rules = Some(vec![json!({"type": "copilot_code_review"})]);
        other_rules.ruleset_bypass = None;
        assert_eq!(bp005(other_rules).status, Status::Pass);

        let old: Repo = serde_json::from_value(json!({"name": "r", "rules": []})).unwrap();
        assert!(old.ruleset_bypass.is_none());
    }

    #[test]
    fn bp005_in_the_demo() {
        let audit = crate::checks::run(&crate::demo::snapshot());
        let f = audit.findings.iter().find(|f| f.id == "BP-005").unwrap();
        let names: Vec<_> = f.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["web-app", "billing"]);
        assert_eq!(f.unknown, 0);
        assert!(f.note.is_empty(), "{}", f.note);
    }

    #[test]
    fn bp010_in_the_demo() {
        let audit = crate::checks::run(&crate::demo::snapshot());
        let f = audit.findings.iter().find(|f| f.id == "BP-010").unwrap();
        let names: Vec<_> = f.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(
            names,
            ["billing"],
            "billing's ruleset requires a pull request but not code owner review; infra requires no pull request"
        );
    }
}
