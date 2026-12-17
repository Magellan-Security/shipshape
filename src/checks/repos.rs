//! Default-branch protection and repository hygiene.

use serde_json::Value;

use super::{Category, Check, Ctx, Outcome, Severity, V};
use crate::dates::human_age;
use crate::model::{BypassActor, Protection, Repo};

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

/// Why a whole role (repository admins, organization or enterprise owners, ...) can skip a
/// ruleset's rules at any time, one entry per ruleset that allows it; whether any contributing
/// ruleset's bypass list is unknown; and whether enterprise owners are among those who can.
/// A bypass found in one ruleset counts even when another ruleset's list could not be read.
fn admin_bypass(r: &Repo, rules: &[Value]) -> (Vec<String>, bool, bool) {
    let Some((ids, known)) = ruleset_ids(rules).zip(r.ruleset_bypass.as_deref()) else { return (Vec::new(), true, false) };
    let mut out = Vec::new();
    let mut unread = false;
    let mut enterprise = false;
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
        for actor in entries.iter().filter_map(|k| k.actors.as_deref()).flatten().filter(|a| bypasses_any_time(a)) {
            let Some(label) = role_bypass(actor) else { continue };
            enterprise |= label == ENTERPRISE_OWNERS;
            if !who.contains(&label) {
                who.push(label);
            }
        }
        if !who.is_empty() {
            let name = if name.is_empty() { format!("ruleset {id}") } else { format!("ruleset `{name}`") };
            out.push(format!("{name}: {} can always bypass it", who.join(" and ")));
        }
    }
    (out, unread, enterprise)
}

/// Whether a ruleset bypass actor can skip the rules at any time, not only through a pull request.
fn bypasses_any_time(actor: &BypassActor) -> bool {
    // GitHub's documented default, as the collector reads it.
    matches!(actor.bypass_mode.as_str(), "" | "always" | "exempt")
}

const ENTERPRISE_OWNERS: &str = "enterprise owners";

/// The role-wide bypass that BP-005 reports, as it names it; None for a named team, app or key.
fn role_bypass(actor: &BypassActor) -> Option<&'static str> {
    match (actor.actor_type.as_str(), actor.actor_id) {
        ("OrganizationAdmin", _) => Some("organization owners"),
        // GitHub ignores the id for this type.
        ("EnterpriseOwner", _) => Some(ENTERPRISE_OWNERS),
        ("RepositoryRole", Some(5)) => Some("repository admins"),
        ("RepositoryRole", Some(2)) => Some("everyone with the maintain role"),
        ("RepositoryRole", Some(4)) => Some("everyone with the write role"),
        _ => None,
    }
}

/// "a, b and c".
fn and_list(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// Who is exempt from a force-push block on the default branch, by name: one entry per block,
/// and only when every block has someone exempt, since one block without exemptions stops
/// everyone it applies to. Role-wide bypass (administrators, organization or enterprise owners, a
/// whole repository role) is BP-005's and left out. The second value is true when that is unknown
/// because a block's list was not read. `classic_blocks` is None when classic protection exists
/// but its force-push setting could not be read.
fn force_push_exempt(r: &Repo, classic_blocks: Option<bool>, rules: &[Value]) -> (Vec<String>, bool) {
    // Per block: None when its list is unread, Some(None) when nobody is named, else who is.
    let mut blocks: Vec<Option<Option<String>>> = Vec::new();
    match classic_blocks {
        Some(false) => {}
        None => blocks.push(None),
        Some(true) => blocks.push(r.force_push_exempt.as_deref().map(|list| {
            let mut names: Vec<String> = list
                .iter()
                .map(|a| match (a.kind.as_str(), plain_name(&a.name)) {
                    ("User" | "Team" | "App", name) if !name.is_empty() => format!("{} `{name}`", a.kind.to_lowercase()),
                    _ => "an exemption whose account GitHub did not return".into(),
                })
                .collect();
            // GitHub's list is read up to 100; the rest are counted, not named.
            if !names.is_empty() && r.force_push_exempt_more > 0 {
                names.push(format!("{} more", r.force_push_exempt_more));
            }
            (!names.is_empty()).then(|| format!("the branch protection rule exempts {}", and_list(&names)))
        })),
    }
    let mut seen: Vec<u64> = Vec::new();
    for rule in rules.iter().filter(|r| r["type"].as_str() == Some("non_fast_forward")) {
        let Some(id) = rule["ruleset_id"].as_u64() else {
            blocks.push(None);
            continue;
        };
        if seen.contains(&id) {
            continue;
        }
        seen.push(id);
        let entries: Vec<_> = r.ruleset_bypass.as_deref().unwrap_or_default().iter().filter(|k| k.id == id).collect();
        if r.ruleset_bypass.is_none() || entries.is_empty() || entries.iter().any(|k| k.actors.is_none()) {
            blocks.push(None);
            continue;
        }
        let mut who: Vec<String> = Vec::new();
        for actor in entries.iter().filter_map(|k| k.actors.as_deref()).flatten().filter(|a| bypasses_any_time(a)) {
            if role_bypass(actor).is_some() {
                continue;
            }
            let id = actor.actor_id.map(|n| format!(" with ID {n}")).unwrap_or_default();
            let label = match actor.actor_type.as_str() {
                "Team" => format!("the team{id}"),
                "Integration" => format!("the GitHub App{id}"),
                "DeployKey" => "deploy keys".into(),
                // The base roles that can push (2, 4 and 5) are BP-005's. GitHub lists no other base
                // role for bypass lists, so another ID is a custom role; one built on read or triage
                // cannot push at all, so the detail names it as custom for the reader to check.
                "RepositoryRole" => format!("the custom repository role{id}"),
                "EnterpriseRole" => format!("the enterprise role{id}"),
                "User" => format!("the user{id}"),
                other => format!("`{}`{id}", plain_name(other)),
            };
            if !who.contains(&label) {
                who.push(label);
            }
        }
        let name = entries.iter().map(|k| plain_name(&k.name)).find(|n| !n.is_empty());
        let name = name.map(|n| format!("ruleset `{n}`")).unwrap_or_else(|| format!("ruleset {id}"));
        blocks.push(Some((!who.is_empty()).then(|| format!("{name} lets {} bypass it at any time", and_list(&who)))));
    }
    if blocks.iter().any(|b| matches!(b, Some(None))) {
        (Vec::new(), false)
    } else if blocks.iter().any(Option::is_none) {
        (Vec::new(), true)
    } else {
        (blocks.into_iter().flatten().flatten().collect(), false)
    }
}

/// " (and 2 more)" after the first of `n` things; empty for one.
fn and_more(n: usize) -> String {
    if n > 1 {
        format!(" (and {} more)", n - 1)
    } else {
        String::new()
    }
}

/// What GitHub said about the account that ran the scan, for rulesets whose bypass lists it hid
/// (`current_user_can_bypass`, kept as `viewer_bypass`). It describes that one account, not the
/// list, so it is reported in BP-005's note and never makes a repository pass.
///
/// - An organization owner's own token with `repo` that cannot bypass: said as GitHub said it.
///   An owner is an admin of every repository, so the answer does not depend on which
///   repository the ruleset was read through.
///   Where one of them is an organization ruleset and the token has no `admin:org`, the note
///   says so: that is why GitHub hid the list from an owner.
/// - The same, with `admin:org` too, for an enterprise ruleset: organization owners are not on its
///   list. With `admin:org` an owner is shown organization rulesets' lists, so a hidden list there
///   is not the token's doing. Nothing is said about repository admins or any other role.
/// - Any user's token that can bypass at any time: said for the repository it was read through.
fn viewer_bypass_partials(c: &Ctx) -> Vec<String> {
    let viewer = &c.snap.viewer;
    let scope = |want: &str| viewer.scopes.as_deref().is_some_and(|s| s.split(',').any(|x| x.trim() == want));
    let kind = viewer.token_kind.as_deref();
    let owner = viewer.role.as_deref() == Some("admin") && matches!(kind, Some("classic" | "oauth")) && scope("repo");
    let enterprise_known = owner && scope("admin:org");
    let user_token = matches!(kind, Some("classic" | "oauth" | "fine-grained"));
    let label = |id: u64, name: &str| {
        let name = plain_name(name);
        if name.is_empty() {
            format!("ruleset {id}")
        } else {
            format!("ruleset `{name}`")
        }
    };
    let mut seen: Vec<u64> = Vec::new();
    let (mut never, mut never_enterprise, mut can) = (Vec::new(), Vec::new(), Vec::new());
    let mut never_organization = false;
    for r in c.snap.repos.iter().filter(|r| r.active() && !r.empty) {
        if !effective(r).is_some_and(|e| e.ruleset_bypass_unread) {
            continue;
        }
        let (Some(list), Some(ids)) = (r.ruleset_bypass.as_deref(), r.rules.as_deref().and_then(ruleset_ids)) else { continue };
        for id in ids {
            let entries: Vec<_> = list.iter().filter(|k| k.id == id).collect();
            // Only rulesets whose list is hidden, answered for the repository they were read through.
            if entries.is_empty() || entries.iter().any(|k| k.actors.is_some()) || seen.contains(&id) {
                continue;
            }
            let Some(here) = entries.iter().find(|k| k.read_here) else { continue };
            seen.push(id);
            match here.viewer_bypass.as_deref() {
                Some("never") if owner => {
                    never.push(label(id, &here.name));
                    never_organization |= here.source_type == "Organization";
                    if enterprise_known && here.source_type == "Enterprise" {
                        never_enterprise.push(label(id, &here.name));
                    }
                }
                Some("always" | "exempt") if user_token => {
                    let repo = plain_name(&r.name);
                    can.push(if repo.is_empty() {
                        label(id, &here.name)
                    } else {
                        format!("{} on repository `{repo}`", label(id, &here.name))
                    })
                }
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    if let Some(first) = never.first() {
        let (list, on) = if never.len() == 1 { ("the list itself", "it") } else { ("the lists themselves", "them") };
        let mut sentence = format!(
            "GitHub answered that the account that ran this scan, an organization owner, cannot bypass {first}{}. GitHub does not show {list}, so who else is on {on} is not known.",
            and_more(never.len())
        );
        if never_organization && !scope("admin:org") {
            sentence.push_str(" The token has no `admin:org` scope, which a classic or OAuth token needs before GitHub shows an organization ruleset's bypass list (see Coverage).");
        }
        out.push(sentence);
    }
    if let Some(first) = never_enterprise.first() {
        out.push(if never_enterprise.len() == 1 {
            format!("So organization owners are not on the bypass list of {first}, an enterprise ruleset. Repository admins, the maintain and write roles, enterprise owners and enterprise roles, teams, apps and deploy keys, among others, may be.")
        } else {
            format!(
                "So organization owners are not on the bypass lists of the enterprise rulesets among them ({first}{}). Repository admins, the maintain and write roles, enterprise owners and enterprise roles, teams, apps and deploy keys, among others, may be.",
                and_more(never_enterprise.len())
            )
        });
    }
    if let Some(first) = can.first() {
        out.push(format!(
            "GitHub answered that the account that ran this scan can bypass {first}{} at any time, but not which bypass list entry allows it. Check it by hand (repository Settings, Rules, Rulesets).",
            and_more(can.len())
        ));
    }
    out
}

/// A name from GitHub made safe to put in a code span: backticks would end the
/// span, and control or bidirectional characters would reach the CSV and the terminal.
pub(crate) fn plain_name(name: &str) -> String {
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
    /// Why a whole role (repository admins, organization or enterprise owners, ...) can skip ruleset rules at any time, one entry per
    /// ruleset, e.g. "ruleset `protect-main`: repository admins can always bypass it". Empty when no
    /// contributing ruleset whose bypass list was read allows it.
    pub ruleset_admin_bypass: Vec<String>,
    /// True when a ruleset contributes protection but its bypass list could not be read.
    pub ruleset_bypass_unread: bool,
    /// True when one of `ruleset_admin_bypass` is an enterprise owner entry.
    pub ruleset_enterprise_owner_bypass: bool,
    /// Force pushes are blocked, but every block exempts someone by name, one entry per block,
    /// e.g. "the branch protection rule exempts user `kai`". Role-wide bypass is BP-005's.
    pub force_push_exempt: Vec<String>,
    /// Force pushes are blocked, and whether anyone is exempt from that is not known.
    pub force_push_exempt_unread: bool,
    /// `force_push_exempt_unread` because the classic rule's list is not in the snapshot.
    pub classic_exempt_unread: bool,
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
        (e.ruleset_admin_bypass, e.ruleset_bypass_unread, e.ruleset_enterprise_owner_bypass) = admin_bypass(r, rules);
    }
    if e.blocks_force_push == Some(true) {
        let classic_blocks =
            if e.classic { r.protection.as_ref().and_then(|p| flag(p, "allow_force_pushes")).map(|allowed| !allowed) } else { Some(false) };
        (e.force_push_exempt, e.force_push_exempt_unread) = force_push_exempt(r, classic_blocks, rules);
        e.classic_exempt_unread = e.force_push_exempt_unread && classic_blocks == Some(true) && r.force_push_exempt.is_none();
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
                V::Fail(detail) => V::Fail(format!("`{}`: {detail}", plain_name(&r.default_branch))),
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
                        Some(_) => V::Fail(format!("`{}` has no branch protection rule and no ruleset", plain_name(&r.default_branch))),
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
            fix: "In the branch protection rule, untick Allow force pushes; in a ruleset, add Block force pushes. If people, teams or apps are exempt (Allow force pushes → Specify who can force push in the branch protection rule, or the ruleset's bypass list), remove the ones that do not need it: each of them can still rewrite the branch.",
            refs: &[DOC_BP, DOC_RULESETS],
            run: |c| {
                let mut out = protected(c, |e| match e.blocks_force_push {
                    Some(true) if !e.force_push_exempt.is_empty() => {
                        V::Fail(format!("force pushes are blocked, but {}", e.force_push_exempt.join("; ")))
                    }
                    Some(true) if e.force_push_exempt_unread => V::Unknown,
                    Some(true) => V::Pass,
                    Some(false) => V::Fail("force pushes are allowed".into()),
                    None => V::Unknown,
                });
                // Not in the snapshot and no gap recorded, for the classic rule's list or a blocking
                // ruleset's bypass list: an older Shipshape wrote it.
                let (mut old, mut incomplete) = (0, 0);
                for r in c.snap.repos.iter().filter(|r| r.active() && !r.empty && effective(r).is_some_and(|e| e.force_push_exempt_unread)) {
                    let missing = super::not_in_snapshot(c.snap, r);
                    if missing.contains(&super::AREA_FORCE_PUSH_EXEMPT) || missing.contains(&super::AREA_BYPASS) {
                        old += 1;
                        continue;
                    }
                    // GitHub answered, but incompletely (200) or with GraphQL errors (422): the
                    // Coverage hint says to check by hand, so the note must not blame the token.
                    let mut gaps = c
                        .snap
                        .gaps
                        .iter()
                        .filter(|g| g.repo == r.name && [super::AREA_FORCE_PUSH_EXEMPT, super::AREA_BYPASS].contains(&g.area.as_str()))
                        .peekable();
                    if gaps.peek().is_some()
                        && gaps.all(|g| g.status == 200 || (g.status == 422 && g.area == super::AREA_FORCE_PUSH_EXEMPT))
                    {
                        incomplete += 1;
                    }
                }
                if incomplete > 0 {
                    let text = format!(
                        "{} force pushes, but who is exempt was not read because GitHub's answer was incomplete or had errors. Check them by hand (see Coverage).",
                        super::plural(incomplete, "default branch blocks", "default branches block")
                    );
                    out.note = if out.status == super::Status::Unknown && out.assessed == 0 && out.unknown == incomplete + old {
                        text
                    } else {
                        format!("{} {text}", out.note).trim().to_string()
                    };
                }
                super::add_not_in_snapshot_note(&mut out, old, "list of who is exempt from the force-push block");
                out
            },
        },
        Check {
            id: "BP-005",
            title: "Administrators can bypass default-branch protection",
            severity: Severity::Low,
            category: Category::Branches,
            why: "The rules do not apply to everyone: repository administrators, or anyone a ruleset's bypass list lets through at any time (organization owners, enterprise owners, or a whole repository role), can push straight to the branch. In small teams most people are admins, which makes the protection advisory.",
            fix: "In the branch protection rule, turn on Do not allow bypassing the above settings. In a ruleset, keep the bypass list short and specific: name the team or app that needs it rather than a role, and choose For pull requests only rather than Always, so each bypass is deliberate and recorded. An enterprise ruleset is edited in the enterprise's settings, not the organization's.",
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
                    let enterprise = e.from_rulesets && e.ruleset_enterprise_owner_bypass;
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
                        let mut detail = format!("`{}`: {}", plain_name(&r.default_branch), reasons.join("; "));
                        if enterprise {
                            detail.push_str(" (GitHub documents that enterprise owners have no access to an organization's repositories by default, but can gain it by joining the organization)");
                        }
                        V::Fail(detail)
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
                        "{} protected by rulesets whose bypass lists could not be read. GitHub shows a ruleset's bypass list only to people who can edit that ruleset (for example repository admins for a repository ruleset, organization owners for an organization ruleset and enterprise owners for an enterprise ruleset), and only when the token allows it.",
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
                notes.extend(viewer_bypass_partials(c));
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
                        Some(_) => V::Fail(format!("`{}`: code owner review is not required", plain_name(&r.default_branch))),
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
                // A repository GitHub gives no push date for (null) has had none since it was
                // created; a date that does not parse is not a recent one.
                let last_push = |r: &Repo| if r.pushed_at.trim().is_empty() { c.age(&r.created_at) } else { c.age(&r.pushed_at) };
                c.each_repo("No repositories to inspect.", |r| match last_push(r) {
                    // Already archived: nothing left to do.
                    _ if r.archived => V::Skip,
                    None => V::Unknown,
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
            Repo { force_push_exempt: Some(vec![]), ..repo(Protection::Protected, Some(p), Some(vec![])) }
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

    fn bp004(r: Repo) -> (crate::checks::Status, String) {
        let f = finding(r, "BP-004");
        (f.status, f.items.first().map(|i| i.detail.clone()).unwrap_or_default())
    }

    fn actor(kind: &str, name: &str) -> crate::model::ForcePushActor {
        crate::model::ForcePushActor { kind: kind.into(), name: name.into() }
    }

    /// Classic protection that blocks force pushes, with the given exemption list.
    fn classic_blocking(exempt: Option<Vec<crate::model::ForcePushActor>>, rules: Vec<Value>) -> Repo {
        let p = json!({"allow_force_pushes": {"enabled": false}});
        Repo { force_push_exempt: exempt, ..repo(Protection::Protected, Some(p), Some(rules)) }
    }

    fn ruleset(id: u64, actors: Option<Value>) -> crate::model::RulesetBypass {
        let mut v = json!({"id": id, "name": "protect-main", "source_type": "Repository"});
        if let Some(a) = actors {
            v["actors"] = a;
        }
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn bp004_fails_on_classic_force_push_exemptions() {
        use crate::checks::Status;
        assert_eq!(bp004(classic_blocking(Some(vec![]), vec![])), (Status::Pass, String::new()));
        let exempt = vec![actor("User", "kai"), actor("Team", "release`\u{202e}"), actor("App", "deployer"), actor("", "")];
        assert_eq!(
            bp004(classic_blocking(Some(exempt), vec![])),
            (
                Status::Fail,
                "`main`: force pushes are blocked, but the branch protection rule exempts user `kai`, team `release`, app `deployer` and an exemption whose account GitHub did not return".into()
            )
        );
        // A list cut at GitHub's first page says how many more there are.
        let cut = Repo { force_push_exempt_more: 129, ..classic_blocking(Some(vec![actor("User", "kai")]), vec![]) };
        assert_eq!(bp004(cut).1, "`main`: force pushes are blocked, but the branch protection rule exempts user `kai` and 129 more");
        // Not read: unknown, never a pass.
        assert_eq!(bp004(classic_blocking(None, vec![])).0, Status::Unknown);
        // Classic protection that allows force pushes to everyone needs no list.
        let allows = repo(Protection::Protected, Some(json!({"allow_force_pushes": {"enabled": true}})), Some(vec![]));
        assert_eq!(bp004(allows), (Status::Fail, "`main`: force pushes are allowed".into()));
    }

    #[test]
    fn bp004_reads_the_bypass_lists_of_rulesets_that_block_force_pushes() {
        use crate::checks::Status;
        let rules = vec![json!({"type": "non_fast_forward", "ruleset_id": 7})];
        let with = |list: Option<Vec<crate::model::RulesetBypass>>| Repo {
            ruleset_bypass: list,
            ..repo(Protection::Unprotected, None, Some(rules.clone()))
        };
        assert_eq!(bp004(with(Some(vec![ruleset(7, Some(json!([])))]))).0, Status::Pass);
        let team = json!([{"actor_type": "Team", "actor_id": 12, "bypass_mode": "always"}, {"actor_type": "Integration", "actor_id": 3, "bypass_mode": "exempt"},
            {"actor_type": "DeployKey", "actor_id": null, "bypass_mode": "always"}, {"actor_type": "Integration", "actor_id": 9, "bypass_mode": "pull_request"}]);
        assert_eq!(
            bp004(with(Some(vec![ruleset(7, Some(team))]))),
            (
                Status::Fail,
                "`main`: force pushes are blocked, but ruleset `protect-main` lets the team with ID 12, the GitHub App with ID 3 and deploy keys bypass it at any time".into()
            )
        );
        // Role-wide bypass is BP-005's, and a pull-request-only bypass is not a force push.
        let custom = json!([{"actor_type": "RepositoryRole", "actor_id": 9001, "bypass_mode": "always"}]);
        assert_eq!(
            bp004(with(Some(vec![ruleset(7, Some(custom))]))).1,
            "`main`: force pushes are blocked, but ruleset `protect-main` lets the custom repository role with ID 9001 bypass it at any time"
        );
        let roles = json!([{"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "always"}, {"actor_type": "OrganizationAdmin", "actor_id": 1},
            {"actor_type": "Team", "actor_id": 12, "bypass_mode": "pull_request"}]);
        assert_eq!(bp004(with(Some(vec![ruleset(7, Some(roles))]))).0, Status::Pass);
        // The list hidden, missing, or not in the snapshot: unknown.
        assert_eq!(bp004(with(Some(vec![ruleset(7, None)]))).0, Status::Unknown);
        assert_eq!(bp004(with(Some(vec![]))).0, Status::Unknown);
        assert_eq!(bp004(with(None)).0, Status::Unknown);
        let no_id =
            Repo { ruleset_bypass: Some(vec![]), ..repo(Protection::Unprotected, None, Some(vec![json!({"type": "non_fast_forward"})])) };
        assert_eq!(bp004(no_id).0, Status::Unknown);
    }

    #[test]
    fn bp004_passes_when_one_block_exempts_nobody() {
        use crate::checks::Status;
        let rules = vec![json!({"type": "non_fast_forward", "ruleset_id": 7})];
        let team = json!([{"actor_type": "Team", "actor_id": 12, "bypass_mode": "always"}]);
        let both = |exempt: Option<Vec<crate::model::ForcePushActor>>, actors: Option<Value>| Repo {
            ruleset_bypass: Some(vec![ruleset(7, actors)]),
            ..classic_blocking(exempt, rules.clone())
        };
        // Either block alone stops everyone it does not name.
        assert_eq!(bp004(both(Some(vec![actor("User", "kai")]), Some(json!([])))).0, Status::Pass);
        assert_eq!(bp004(both(Some(vec![]), Some(team.clone()))).0, Status::Pass);
        assert_eq!(bp004(both(None, Some(json!([])))).0, Status::Pass, "the ruleset settles it");
        assert_eq!(bp004(both(Some(vec![]), None)).0, Status::Pass, "the classic rule settles it");
        // Both name someone: both are listed.
        let (status, detail) = bp004(both(Some(vec![actor("User", "kai")]), Some(team.clone())));
        assert_eq!(status, Status::Fail);
        assert!(detail.contains("exempts user `kai`; ruleset `protect-main` lets the team with ID 12"), "{detail}");
        // One names someone and the other is unread: unknown.
        assert_eq!(bp004(both(None, Some(team))).0, Status::Unknown);
        // A classic setting that cannot be read is unknown unless the ruleset exempts nobody.
        let unreadable = |actors: Value| Repo {
            ruleset_bypass: Some(vec![ruleset(7, Some(actors))]),
            ..repo(Protection::Protected, Some(json!({"allow_force_pushes": {"enabled": "yes"}})), Some(rules.clone()))
        };
        assert_eq!(bp004(unreadable(json!([]))).0, Status::Pass);
        assert_eq!(bp004(unreadable(json!([{"actor_type": "Team", "actor_id": 12}]))).0, Status::Unknown);
    }

    #[test]
    fn bp004_unknown_from_an_older_snapshot_is_listed_under_coverage() {
        use crate::checks::Status;
        let mut snap = crate::model::Snapshot { repos: vec![classic_blocking(None, vec![])], ..Default::default() };
        let f = crate::checks::run(&snap).findings.into_iter().find(|f| f.id == "BP-004").unwrap();
        assert_eq!(f.status, Status::Unknown);
        assert!(f.note.contains("no list of who is exempt from the force-push block in this snapshot"), "{}", f.note);
        crate::checks::add_derived_gaps(&mut snap);
        assert!(snap.gaps.iter().any(|g| g.area == crate::checks::AREA_FORCE_PUSH_EXEMPT && g.repo == "r"), "{:?}", snap.gaps);

        // A recorded gap explains it instead.
        let gap =
            crate::model::Gap { area: crate::checks::AREA_FORCE_PUSH_EXEMPT.into(), repo: "r".into(), status: 403, ..Default::default() };
        let snap = crate::model::Snapshot { repos: vec![classic_blocking(None, vec![])], gaps: vec![gap], ..Default::default() };
        let f = crate::checks::run(&snap).findings.into_iter().find(|f| f.id == "BP-004").unwrap();
        assert_eq!(f.status, Status::Unknown);
        assert!(!f.note.contains("in this snapshot"), "{}", f.note);
        assert!(!crate::checks::derived_gaps(&snap).iter().any(|g| g.area == crate::checks::AREA_FORCE_PUSH_EXEMPT));
        assert!(f.note.contains("could not be read with this token"), "a refusal keeps the generic note: {}", f.note);
    }

    #[test]
    fn bp004_unknown_from_an_incomplete_answer_does_not_blame_the_token() {
        use crate::checks::Status;
        let gap = |area: &str, status: u16| crate::model::Gap { area: area.into(), repo: "r".into(), status, ..Default::default() };
        let bp4 = |gaps: Vec<crate::model::Gap>| {
            let snap = crate::model::Snapshot { repos: vec![classic_blocking(None, vec![])], gaps, ..Default::default() };
            crate::checks::run(&snap).findings.into_iter().find(|f| f.id == "BP-004").unwrap()
        };
        for status in [200, 422] {
            let f = bp4(vec![gap(crate::checks::AREA_FORCE_PUSH_EXEMPT, status)]);
            assert_eq!(f.status, Status::Unknown);
            assert!(!f.note.contains("with this token"), "{status}: {}", f.note);
            assert!(f.note.contains("1 default branch blocks force pushes, but who is exempt was not read"), "{status}: {}", f.note);
        }
        // A refused ruleset bypass list beside it: the token may be the cause after all.
        let f = bp4(vec![gap(crate::checks::AREA_FORCE_PUSH_EXEMPT, 200), gap(crate::checks::AREA_BYPASS, 403)]);
        assert!(!f.note.contains("who is exempt was not read"), "{}", f.note);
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
            ..Default::default()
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
    fn bp005_counts_enterprise_owners_and_bp004_leaves_them_to_it() {
        use crate::checks::Status;
        let rules = || vec![json!({"type": "non_fast_forward", "ruleset_id": 7}), json!({"type": "pull_request", "ruleset_id": 7})];
        let with = |lists: Vec<crate::model::RulesetBypass>| Repo {
            ruleset_bypass: Some(lists),
            ..repo(Protection::Unprotected, None, Some(rules()))
        };
        let owners = |mode: &str| json!([{"actor_type": "EnterpriseOwner", "actor_id": null, "bypass_mode": mode}]);
        const ACCESS: &str = " (GitHub documents that enterprise owners have no access to an organization's repositories by default, but can gain it by joining the organization)";
        for mode in ["always", "exempt"] {
            let f = finding(with(vec![ruleset(7, Some(owners(mode)))]), "BP-005");
            assert_eq!(f.status, Status::Fail, "{mode}");
            assert_eq!(f.items[0].detail, format!("`main`: ruleset `protect-main`: enterprise owners can always bypass it{ACCESS}"));
            // Role-wide bypass is BP-005's: the force-push block exempts nobody by name.
            assert_eq!(bp004(with(vec![ruleset(7, Some(owners(mode)))])).0, Status::Pass, "{mode}");
        }
        // For pull requests only: each bypass goes through a pull request, so it is not reported.
        assert_eq!(finding(with(vec![ruleset(7, Some(owners("pull_request")))]), "BP-005").status, Status::Pass);
        // Several roles and rulesets: the access sentence comes once, at the end.
        let both = json!([{"actor_type": "OrganizationAdmin", "actor_id": 1}, {"actor_type": "EnterpriseOwner", "actor_id": 99}]);
        let mut second = ruleset(8, Some(owners("always")));
        second.name = "enterprise-baseline".into();
        let mut r = with(vec![ruleset(7, Some(both)), second]);
        r.rules.as_mut().unwrap().push(json!({"type": "deletion", "ruleset_id": 8}));
        let detail = finding(r, "BP-005").items.remove(0).detail;
        assert_eq!(
            detail,
            format!("`main`: ruleset `protect-main`: organization owners and enterprise owners can always bypass it; ruleset `enterprise-baseline`: enterprise owners can always bypass it{ACCESS}")
        );
        // A ruleset named after the role does not bring the sentence with it.
        let mut named = ruleset(7, Some(json!([{"actor_type": "RepositoryRole", "actor_id": 5}])));
        named.name = "enterprise owners can always bypass it".into();
        let detail = finding(with(vec![named]), "BP-005").items.remove(0).detail;
        assert!(detail.ends_with("repository admins can always bypass it"), "{detail}");

        // BP-004 names the other new kinds by id only.
        let named = json!([{"actor_type": "EnterpriseRole", "actor_id": 3}, {"actor_type": "User", "actor_id": 42, "bypass_mode": "exempt"},
            {"actor_type": "EnterpriseOwner", "actor_id": null}]);
        assert_eq!(
            bp004(with(vec![ruleset(7, Some(named))])),
            (Status::Fail, "`main`: force pushes are blocked, but ruleset `protect-main` lets the enterprise role with ID 3 and the user with ID 42 bypass it at any time".into())
        );
    }

    /// Two repositories behind one ruleset whose bypass list GitHub hid, read through `api`, and
    /// what GitHub said about the account that ran the scan.
    fn hidden_list(
        role: Option<&str>,
        scopes: Option<&str>,
        kind: Option<&str>,
        source: &str,
        answer: Option<&str>,
    ) -> crate::model::Snapshot {
        let mut snap = crate::model::Snapshot::default();
        snap.viewer.role = role.map(str::to_string);
        snap.viewer.scopes = scopes.map(str::to_string);
        snap.viewer.token_kind = kind.map(str::to_string);
        for (name, here) in [("api", true), ("web", false)] {
            let mut list = ruleset(7, None);
            list.source_type = source.into();
            list.viewer_bypass = answer.map(str::to_string);
            list.read_here = here;
            snap.repos.push(Repo {
                name: name.into(),
                ruleset_bypass: Some(vec![list]),
                ..repo(Protection::Unprotected, None, Some(vec![json!({"type": "pull_request", "ruleset_id": 7})]))
            });
        }
        snap
    }

    fn bp005_of(snap: &crate::model::Snapshot) -> crate::checks::Finding {
        crate::checks::run(snap).findings.into_iter().find(|f| f.id == "BP-005").unwrap()
    }

    const NEVER: &str = "GitHub answered that the account that ran this scan, an organization owner, cannot bypass ruleset `protect-main`. GitHub does not show the list itself, so who else is on it is not known.";
    const NO_ADMIN_ORG: &str = "The token has no `admin:org` scope, which a classic or OAuth token needs before GitHub shows an organization ruleset's bypass list (see Coverage).";
    const NOT_OWNERS: &str = "So organization owners are not on the bypass list of ruleset `protect-main`, an enterprise ruleset. Repository admins, the maintain and write roles, enterprise owners and enterprise roles, teams, apps and deploy keys, among others, may be.";

    #[test]
    fn bp005_repeats_githubs_answer_for_an_owner_without_passing_anything() {
        use crate::checks::Status;
        let owner = |scopes: Option<&str>, kind: Option<&str>| hidden_list(Some("admin"), scopes, kind, "Organization", Some("never"));
        let baseline = bp005_of(&hidden_list(Some("admin"), Some("read:org, repo"), Some("classic"), "Organization", None));
        assert!(!baseline.note.contains("GitHub answered"), "{}", baseline.note);
        for kind in ["classic", "oauth"] {
            let f = bp005_of(&owner(Some("read:org, repo"), Some(kind)));
            assert_eq!(f.note.matches(NEVER).count(), 1, "named once for both repositories: {}", f.note);
            assert!(f.note.starts_with("2 default branches are protected by rulesets whose bypass lists could not be read."), "{}", f.note);
            assert!(!f.note.contains("So organization owners"), "an organization ruleset, without admin:org: {}", f.note);
            assert_eq!(f.note.matches(NO_ADMIN_ORG).count(), 1, "{}", f.note);
            // Never a pass: both repositories stay not assessed.
            assert_eq!((f.status, f.assessed, f.unknown), (Status::Unknown, baseline.assessed, baseline.unknown));
            assert_eq!(f.unknown, 2);
            assert!(f.items.is_empty());
        }
        // Only an owner's own token with `repo`: anything else, and GitHub's answer may be the token's.
        for (role, scopes, kind) in [
            (Some("admin"), Some(""), Some("classic")),
            (Some("admin"), None, Some("classic")),
            (Some("admin"), Some("read:org"), Some("oauth")),
            (Some("admin"), Some("read:org, public_repo"), Some("classic")),
            (Some("member"), Some("read:org, repo"), Some("classic")),
            (None, Some("read:org, repo"), Some("classic")),
            (Some("admin"), Some("read:org, repo"), Some("fine-grained")),
            (Some("admin"), Some("read:org, repo"), Some("app-user")),
            (Some("admin"), Some("read:org, repo"), Some("installation")),
            (Some("admin"), Some("read:org, repo"), Some("actions")),
            (Some("admin"), Some("read:org, repo"), None),
        ] {
            let f = bp005_of(&hidden_list(role, scopes, kind, "Organization", Some("never")));
            assert!(!f.note.contains("GitHub answered"), "{role:?} {scopes:?} {kind:?}: {}", f.note);
            assert_eq!(f.status, Status::Unknown);
        }
        // pull_requests_only or no answer: nothing is said.
        for answer in [Some("pull_requests_only"), None] {
            let f = bp005_of(&hidden_list(Some("admin"), Some("read:org, repo"), Some("classic"), "Organization", answer));
            assert!(!f.note.contains("GitHub answered"), "{answer:?}: {}", f.note);
        }
    }

    #[test]
    fn bp005_rules_out_organization_owners_only_on_an_enterprise_ruleset_read_with_admin_org() {
        let with =
            |scopes: &str, source: &str| bp005_of(&hidden_list(Some("admin"), Some(scopes), Some("classic"), source, Some("never"))).note;
        let note = with("admin:org, repo", "Enterprise");
        assert!(note.contains(&format!("{NEVER} {NOT_OWNERS}")), "{note}");
        assert!(!note.contains(NO_ADMIN_ORG), "{note}");
        for (scopes, source) in [
            ("read:org, repo", "Enterprise"),
            ("admin:org, repo", "Organization"),
            ("admin:org, repo", "Repository"),
            ("admin:org, repo", ""),
            ("admin:org_hook, repo", "Organization"),
        ] {
            let note = with(scopes, source);
            assert!(note.contains(NEVER), "{scopes} {source}: {note}");
            assert!(!note.contains("So organization owners"), "{scopes} {source}: {note}");
            // The token is named only for an organization ruleset read without `admin:org`.
            let named = scopes.split(", ").all(|s| s != "admin:org") && source == "Organization";
            assert_eq!(note.contains(NO_ADMIN_ORG), named, "{scopes} {source}: {note}");
        }
        // Repository admins are never said to be off the list.
        assert!(!note.to_lowercase().contains("repository admins are not") && !note.contains("nor repository admins"), "{note}");
        // An answer that the owner can bypass is not turned into a claim about the list.
        let can = bp005_of(&hidden_list(Some("admin"), Some("admin:org, repo"), Some("classic"), "Enterprise", Some("always"))).note;
        assert!(!can.contains("So organization owners") && !can.contains("cannot bypass"), "{can}");
    }

    #[test]
    fn bp005_says_when_the_account_can_bypass_a_hidden_list_on_the_repository_it_was_read_through() {
        use crate::checks::Status;
        const CAN: &str = "GitHub answered that the account that ran this scan can bypass ruleset `protect-main` on repository `api` at any time, but not which bypass list entry allows it. Check it by hand (repository Settings, Rules, Rulesets).";
        for (role, kind) in [(Some("member"), "fine-grained"), (Some("admin"), "classic"), (None, "oauth")] {
            for answer in ["always", "exempt"] {
                let f = bp005_of(&hidden_list(role, Some("repo"), Some(kind), "Repository", Some(answer)));
                assert_eq!(f.note.matches(CAN).count(), 1, "{role:?} {kind} {answer}: {}", f.note);
                assert!(!f.note.contains("`web`"), "only where GitHub was asked: {}", f.note);
                assert_eq!((f.status, f.unknown), (Status::Unknown, 2));
            }
        }
        for kind in [Some("installation"), Some("app-user"), Some("actions"), None] {
            let f = bp005_of(&hidden_list(Some("member"), None, kind, "Repository", Some("always")));
            assert!(!f.note.contains("GitHub answered"), "{kind:?}: {}", f.note);
        }
        let f = bp005_of(&hidden_list(Some("member"), None, Some("fine-grained"), "Repository", Some("pull_requests_only")));
        assert!(!f.note.contains("GitHub answered"), "{}", f.note);
        // Read through `web` instead: the sentence names `web`.
        let mut snap = hidden_list(Some("member"), None, Some("fine-grained"), "Repository", Some("always"));
        snap.repos[0].ruleset_bypass.as_mut().unwrap()[0].read_here = false;
        snap.repos[1].ruleset_bypass.as_mut().unwrap()[0].read_here = true;
        assert!(bp005_of(&snap).note.contains("`protect-main` on repository `web` at any time"));
        // A list that was read is BP-005's evidence; the answer about the account adds nothing.
        let mut read = hidden_list(Some("member"), None, Some("fine-grained"), "Repository", Some("always"));
        for r in &mut read.repos {
            r.ruleset_bypass.as_mut().unwrap()[0].actors = Some(vec![]);
        }
        let f = bp005_of(&read);
        assert_eq!((f.status, f.note.as_str()), (Status::Pass, ""));
        // A repository name with nothing printable left: the repository clause is left out.
        let mut snap = hidden_list(Some("member"), None, Some("fine-grained"), "Repository", Some("always"));
        snap.repos[0].name = "\u{202e}``".into();
        let note = bp005_of(&snap).note;
        assert!(note.contains("can bypass ruleset `protect-main` at any time, but not which"), "{note}");
        assert!(!note.contains("on repository"), "{note}");
    }

    #[test]
    fn bp005_partial_notes_need_this_versions_fields_and_safe_names() {
        // An older snapshot has neither field: nothing is said.
        let mut old = hidden_list(Some("admin"), Some("admin:org, repo"), Some("classic"), "Enterprise", None);
        for r in &mut old.repos {
            r.ruleset_bypass =
                Some(vec![serde_json::from_value(json!({"id": 7, "name": "protect-main", "source_type": "Enterprise"})).unwrap()]);
        }
        assert!(!bp005_of(&old).note.contains("GitHub answered"));
        // A ruleset answered "never" but read before `read_here` existed: nothing either.
        for r in &mut old.repos {
            r.ruleset_bypass.as_mut().unwrap()[0].viewer_bypass = Some("never".into());
        }
        assert!(!bp005_of(&old).note.contains("GitHub answered"));
        // Names that would break a code span fall back to the id.
        for name in ["```", "\u{1b}\u{7}", " ` "] {
            let mut snap = hidden_list(Some("admin"), Some("repo"), Some("classic"), "Organization", Some("never"));
            for r in &mut snap.repos {
                r.ruleset_bypass.as_mut().unwrap()[0].name = name.into();
            }
            let note = bp005_of(&snap).note;
            assert!(note.contains("cannot bypass ruleset 7. GitHub does not show"), "{name:?}: {note}");
            assert!(note.chars().all(|c| crate::terminal_safe(&c)), "{note:?}");
        }
        // Several rulesets: the first is named and the rest counted.
        let mut snap = hidden_list(Some("admin"), Some("repo"), Some("classic"), "Organization", Some("never"));
        let mut more = snap.repos[0].ruleset_bypass.as_ref().unwrap()[0].clone();
        for id in [8, 9] {
            more.id = id;
            snap.repos[0].ruleset_bypass.as_mut().unwrap().push(more.clone());
            snap.repos[0].rules.as_mut().unwrap().push(json!({"type": "deletion", "ruleset_id": id}));
        }
        let note = bp005_of(&snap).note;
        assert!(note.contains("cannot bypass ruleset `protect-main` (and 2 more). GitHub does not show the lists themselves, so who else is on them is not known."), "{note}");
    }

    #[test]
    fn bp005_in_the_demo() {
        let audit = crate::checks::run(&crate::demo::snapshot());
        let f = audit.findings.iter().find(|f| f.id == "BP-005").unwrap();
        let names: Vec<_> = f.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["web-app", "billing"]);
        assert_eq!(f.unknown, 0);
        // billing's organization ruleset hides its list; the owner's token without `admin:org`
        // only learns that it cannot bypass it, which says nothing about organization owners.
        assert!(f.note.contains("1 default branch is protected by rulesets whose bypass lists could not be read."), "{}", f.note);
        assert!(
            f.note.ends_with("GitHub answered that the account that ran this scan, an organization owner, cannot bypass ruleset `org-baseline`. GitHub does not show the list itself, so who else is on it is not known. The token has no `admin:org` scope, which a classic or OAuth token needs before GitHub shows an organization ruleset's bypass list (see Coverage)."),
            "{}",
            f.note
        );
        assert!(!f.note.contains("So organization owners are not"), "{}", f.note);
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

#[cfg(test)]
mod name_and_date_tests {
    use crate::checks::{self, Finding, Status};
    use crate::demo::snapshot;
    use crate::model::Snapshot;

    fn finding(snap: &Snapshot, id: &str) -> Finding {
        checks::run(snap).findings.into_iter().find(|f| f.id == id).unwrap()
    }

    #[test]
    fn a_backtick_in_the_default_branch_cannot_leave_the_code_span() {
        let mut snap = snapshot();
        for r in &mut snap.repos {
            r.default_branch = "main`<b>x</b>`".into();
        }
        for (id, repo) in [("BP-001", "api"), ("BP-002", "infra"), ("BP-004", "web-app"), ("BP-005", "web-app"), ("BP-010", "billing")] {
            let f = finding(&snap, id);
            let item = f.items.iter().find(|i| i.repo == repo).unwrap_or_else(|| panic!("{id} lists {repo}"));
            assert!(item.detail.starts_with("`main <b>x</b>`"), "{id}: {}", item.detail);
            assert_eq!(item.detail.matches('`').count() % 2, 0, "{id}: {}", item.detail);
            assert!(!item.detail.contains("main`"), "{id}: {}", item.detail);
        }
    }

    #[test]
    fn no_push_date_falls_back_to_the_creation_date_and_never_skips() {
        let hyg = |snap: &Snapshot| finding(snap, "HYG-001");
        let before = hyg(&snapshot());
        // No push date: created in 2023 and never pushed, so dormant.
        let mut snap = snapshot();
        snap.repos.iter_mut().find(|r| r.name == "api").unwrap().pushed_at = String::new();
        let f = hyg(&snap);
        assert_eq!(f.assessed, before.assessed);
        assert!(f.items.iter().any(|i| i.repo == "api"), "{:?}", f.items);
        // Neither date readable: unknown, not left out of the count.
        let api = snap.repos.iter_mut().find(|r| r.name == "api").unwrap();
        api.created_at = String::new();
        let f = hyg(&snap);
        assert_eq!((f.assessed, f.unknown), (before.assessed - 1, 1));
        // A push date that does not parse is unknown too.
        let mut snap = snapshot();
        snap.repos.iter_mut().find(|r| r.name == "api").unwrap().pushed_at = "yesterday".into();
        assert_eq!(hyg(&snap).unknown, 1);
        let mut alone = snap.clone();
        alone.repos.retain(|r| r.name == "api");
        assert_eq!(hyg(&alone).status, Status::Unknown);
    }
}
