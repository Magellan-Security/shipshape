//! What the organization's audit log says: recent security-relevant changes (ORG-007) and
//! owners with no recorded action (IAM-012). GitHub offers the audit log API only on GitHub
//! Enterprise Cloud (and Enterprise Server), to organization owners; on Free and Team both
//! checks do not apply, and say why.

use std::collections::{BTreeMap, HashSet};

use super::{access::web_base, Ctx, Item, Outcome, Status};
use crate::model::{Repo, Snapshot};

pub(crate) const AREA_AUDIT_LOG: &str = "Audit log";
pub(crate) const AREA_OWNER_ACTIVITY: &str = "Owner activity (audit log)";

/// ORG-007 looks this many days back, IAM-012 this many. GitHub keeps web events for 180 days
/// and Git events for 7.
pub(crate) const EVENT_DAYS: i64 = 30;
pub(crate) const OWNER_DAYS: i64 = 90;
/// At most this many owners are looked up in a scan, one request each.
pub(crate) const OWNER_LIMIT: usize = 25;
/// Events read per action: one page.
pub(crate) const EVENTS_PER_ACTION: usize = 100;

pub(crate) const DOC_AUDIT_LOG: &str = "https://docs.github.com/en/enterprise-cloud@latest/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/reviewing-the-audit-log-for-your-organization";
pub(crate) const DOC_AUDIT_EVENTS: &str = "https://docs.github.com/en/enterprise-cloud@latest/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/audit-log-events-for-your-organization";

/// What an event is about, and where its name is in GitHub's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Target {
    /// The organization itself.
    Org,
    /// A person: the `user` field.
    User,
    /// A repository: the `repo` field. Events without one are dropped.
    Repo,
    /// A repository when there is one, else the organization.
    RepoOrOrg,
    /// An app, by the first of these fields that is set.
    App(&'static [&'static str]),
}

pub(crate) struct AuditAction {
    /// GitHub's name for the action, from "Audit log events for your organization".
    pub action: &'static str,
    /// What the report calls it.
    pub label: &'static str,
    pub target: Target,
}

const fn a(action: &'static str, label: &'static str, target: Target) -> AuditAction {
    AuditAction { action, label, target }
}

/// The actions ORG-007 asks for, one query each (GitHub documents repeated `actor:` and `repo:`
/// as "or", not repeated `action:`). Names are from GitHub's list of organization audit log
/// events (`DOC_AUDIT_EVENTS`); one GitHub renames would silently return nothing, so keep this
/// list in step with that page. Changes made through code security configurations, ruleset
/// edits and Actions policy values are not interpreted: their fields are not documented.
pub(crate) const AUDIT_ACTIONS: &[AuditAction] = &[
    a("org.disable_two_factor_requirement", "Two-factor requirement turned off", Target::Org),
    a("org.update_member", "Role changed between owner and member", Target::User),
    a("org.add_member", "Joined the organization, an owner now", Target::User),
    a("org.disable_saml", "SAML single sign-on turned off", Target::Org),
    a("org.update_saml_provider_settings", "SAML single sign-on settings changed", Target::Org),
    a("ip_allow_list.disable", "IP allow list turned off", Target::Org),
    a("ip_allow_list.disable_for_installed_apps", "IP allow list turned off for installed GitHub Apps", Target::Org),
    a("ip_allow_list_entry.create", "IP allow list entry added", Target::Org),
    a("org.disable_oauth_app_restrictions", "OAuth app access restrictions turned off", Target::Org),
    a("org.oauth_app_access_approved", "OAuth app approved", Target::App(&["oauth_application_name"])),
    a("repo.access", "Repository visibility changed", Target::Repo),
    a("repo.transfer_outgoing", "Repository transferred out", Target::Repo),
    a("protected_branch.destroy", "Branch protection rule deleted", Target::Repo),
    a("repository_ruleset.destroy", "Ruleset deleted", Target::RepoOrOrg),
    a("secret_scanning.disable", "Secret scanning turned off for the organization", Target::Org),
    a("org.secret_scanning_push_protection_disable", "Push protection turned off for the organization", Target::Org),
    a("repository_secret_scanning.disable", "Secret scanning turned off", Target::Repo),
    a("repository_secret_scanning_push_protection.disable", "Push protection turned off", Target::Repo),
    // Also logged for a person's own SSH key, which has no repository: those are dropped.
    a("public_key.create", "Deploy key added", Target::Repo),
    a("hook.create", "Webhook added", Target::RepoOrOrg),
    a("integration_installation.create", "GitHub App installed", Target::App(&["integration", "name"])),
    a("org.update_actions_settings", "Actions policy changed", Target::Org),
    a("org.set_default_workflow_permissions", "Default workflow token permissions changed", Target::Org),
    a("org.set_workflow_permission_can_approve_pr", "Setting for workflows approving pull requests changed", Target::Org),
    a("org.set_fork_pr_workflows_policy", "Fork pull request workflow policy changed", Target::Org),
];

/// Whether `s` can be a login in the audit log: a GitHub login, optionally with a managed user
/// account's `_shortcode` (3 to 8 letters and digits) and a bot's `[bot]`, at most 39
/// characters before `[bot]`. A login that passes is safe to put in a search phrase and a link.
pub(crate) fn is_audit_login(s: &str) -> bool {
    let s = s.strip_suffix("[bot]").unwrap_or(s);
    if s.len() > 39 {
        return false;
    }
    match s.rsplit_once('_') {
        Some((base, code)) => {
            crate::advice::is_github_login(base) && (3..=8).contains(&code.len()) && code.chars().all(|c| c.is_ascii_alphanumeric())
        }
        None => crate::advice::is_github_login(s),
    }
}

/// Whether the collector should not ask: the plan has no audit log API, so no request can
/// succeed. The checks are not applicable there (`super::enterprise_cloud_only`).
pub(crate) fn audit_log_unavailable(snap: &Snapshot) -> bool {
    super::no_enterprise_cloud(snap).is_some()
}

/// Whether the snapshot should hold what the audit log says, and does not, with no recorded
/// reason: a snapshot written before Shipshape read it.
pub(crate) fn missing(snap: &Snapshot) -> [(&'static str, bool); 2] {
    let wanted = !audit_log_unavailable(snap);
    // A refused audit log stops the owner lookups too; its row says why for both.
    let refused = super::recorded_gap(snap, AREA_AUDIT_LOG, "").is_some();
    [(AREA_AUDIT_LOG, wanted && snap.audit_log.is_none()), (AREA_OWNER_ACTIVITY, wanted && !refused && snap.owner_activity.is_none())]
}

/// The outcome when `area` was not read: unknown, with the reason. (A plan without the API
/// never gets here: `run` makes both checks not applicable first.)
fn not_read(c: &Ctx, area: &str, what: &str) -> Outcome {
    let gap = super::recorded_gap(c.snap, area, "").or_else(|| super::recorded_gap(c.snap, AREA_AUDIT_LOG, ""));
    Outcome::unknown(match gap {
        Some(g) if g.status == 0 => format!("{} (see Coverage).", g.message.trim_end_matches('.')),
        Some(_) => format!(
            "{} could not be read (see Coverage). GitHub offers the audit log API only on GitHub Enterprise Cloud, to organization owners.",
            capitalised(what)
        ),
        None => format!(
            "{} is not in this snapshot, which was {}. Scan again to assess it (see Coverage).",
            capitalised(what),
            super::OLDER_SHIPSHAPE
        ),
    })
}

fn capitalised(s: &str) -> String {
    let mut chars = s.chars();
    chars.next().map(|f| f.to_uppercase().chain(chars).collect()).unwrap_or_default()
}

/// Logins of the owners in lowercase (GitHub logins are case-insensitive), when the owner list
/// was read.
fn owners(snap: &Snapshot) -> Option<HashSet<String>> {
    snap.viewer.role.as_ref()?;
    let owners: HashSet<String> =
        snap.members.as_ref()?.iter().filter(|m| m.role == "admin").map(|m| m.login.to_ascii_lowercase()).collect();
    (!owners.is_empty()).then_some(owners)
}

/// A link to a person: their page as GitHub gave it in the member list, else one built from a
/// checked login, else none. Logins are compared without regard to case, as GitHub does.
fn person_url(c: &Ctx, web: &str, login: &str) -> String {
    match c.snap.members.iter().flatten().find(|m| m.login.eq_ignore_ascii_case(login)) {
        Some(m) => m.html_url.clone(),
        None if is_audit_login(login) => format!("{web}/{login}"),
        None => String::new(),
    }
}

struct Group<'a> {
    count: usize,
    latest: &'a str,
    actor: &'a str,
}

/// ORG-007: the changes in the window, one item per kind of change and target.
pub(super) fn recent_changes(c: &Ctx) -> Outcome {
    let Some(log) = &c.snap.audit_log else {
        return not_read(c, AREA_AUDIT_LOG, "the audit log");
    };
    let mut groups: BTreeMap<(usize, &str), Group> = BTreeMap::new();
    for e in &log.events {
        let Some(i) = AUDIT_ACTIONS.iter().position(|a| a.action == e.action) else { continue };
        let g = groups.entry((i, e.target.as_str())).or_insert(Group { count: 0, latest: "", actor: "" });
        g.count += 1;
        // Dates are `YYYY-MM-DD`, so they sort as text.
        if g.actor.is_empty() || e.date.as_str() > g.latest {
            g.latest = &e.date;
            g.actor = &e.actor;
        }
    }
    let owners = owners(c.snap);
    let web = web_base(c);
    let mut items = Vec::new();
    for ((i, target), g) in &groups {
        let action = &AUDIT_ACTIONS[*i];
        let repo: Option<&Repo> = match action.target {
            Target::Repo | Target::RepoOrOrg => c.snap.repos.iter().find(|r| r.name.eq_ignore_ascii_case(target)),
            _ => None,
        };
        let mut said = Vec::new();
        match action.action {
            "org.disable_two_factor_requirement" => match c.org_bool("two_factor_requirement_enabled") {
                Some(true) => said.push("required again now".to_string()),
                Some(false) => said.push("still not required (see IAM-001)".to_string()),
                None => {}
            },
            "org.update_member" => match &owners {
                Some(o) if o.contains(&target.to_ascii_lowercase()) => said.push("an owner now".into()),
                Some(_) => said.push("not an owner now".into()),
                None => {}
            },
            // Listed only when it matters now: public, or gone from the list.
            "repo.access" => match repo {
                Some(r) if r.is_public() => said.push("public now".into()),
                Some(_) => continue,
                None => said.push("not in this scan (archived, renamed, deleted, or not visible to this token)".into()),
            },
            "integration_installation.create" => {
                if c.snap.installations.iter().flatten().any(|inst| inst.app_slug == *target && inst.repository_selection == "all") {
                    said.push("installed on all repositories".into());
                }
            }
            "org.update_actions_settings" => said.push("see ACT-007 for the current policy".into()),
            "org.set_default_workflow_permissions" => said.push("see ACT-005 for the current setting".into()),
            "org.set_workflow_permission_can_approve_pr" => said.push("see ACT-006 for the current setting".into()),
            "org.set_fork_pr_workflows_policy" => said.push("see ACT-014 and ACT-015 for the current settings".into()),
            _ => {}
        }
        let date = if g.latest.is_empty() { "date not given" } else { g.latest };
        let name =
            if target.is_empty() { format!("{} · {date}", action.label) } else { format!("{} · {target} · {date}", action.label) };
        let times = if g.count == 1 { "once".to_string() } else { format!("{} times", g.count) };
        let mut detail = format!("{times} since {}, latest by {}", log.since, g.actor);
        for s in said {
            detail.push_str("; ");
            detail.push_str(&s);
        }
        let url = match (repo, action.target) {
            (Some(r), _) => r.html_url.clone(),
            (None, Target::User) => person_url(c, &web, target),
            _ => String::new(),
        };
        items.push(Item { name, url, detail, repo: repo.map(|r| r.name.clone()).unwrap_or_default(), ..Default::default() });
    }
    let unread = log.unread.len().min(AUDIT_ACTIONS.len());
    let read = AUDIT_ACTIONS.len() - unread;
    let mut out = Outcome::from_items(items, read, unread, "");
    if out.status == Status::Unknown {
        return out;
    }
    let mut note = if out.status == Status::Pass {
        format!("None of the {read} kinds of change Shipshape looks for appear in the audit log since {}.", log.since)
    } else {
        format!("Changes since {} that turn off a protection or add a way in. Each is a prompt to confirm with the person named, not a sign that anything is wrong.", log.since)
    };
    let truncated: Vec<&str> = AUDIT_ACTIONS.iter().filter(|a| log.truncated.iter().any(|t| t == a.action)).map(|a| a.label).collect();
    if !truncated.is_empty() {
        note.push_str(&format!(
            " More than {EVENTS_PER_ACTION} events of these kinds, so only the latest {EVENTS_PER_ACTION} of each are counted: {}.",
            truncated.join("; ")
        ));
    }
    let unread_labels: Vec<&str> = AUDIT_ACTIONS.iter().filter(|a| log.unread.iter().any(|u| u == a.action)).map(|a| a.label).collect();
    if !unread_labels.is_empty() {
        note.push_str(&format!(" Not read (see Coverage): {}.", unread_labels.join("; ")));
    }
    note.push_str(" Changes made through code security configurations are not interpreted.");
    out.note = note;
    out
}

/// IAM-012: owners with no event in the audit log in the window.
pub(super) fn quiet_owners(c: &Ctx) -> Outcome {
    let Some(act) = &c.snap.owner_activity else {
        return not_read(c, AREA_OWNER_ACTIVITY, "owner activity in the audit log");
    };
    let web = web_base(c);
    let items: Vec<Item> = act
        .inactive
        .iter()
        .map(|login| {
            let mut detail = format!("no recorded action since {}", act.since);
            if login.eq_ignore_ascii_case(&c.snap.viewer.login) {
                detail.push_str("; this is the account running this scan");
            }
            Item { name: login.clone(), url: person_url(c, &web, login), detail, ..Default::default() }
        })
        .collect();
    let mut out = Outcome::from_items(items, act.checked, act.unread.len(), "");
    if out.status == Status::Unknown {
        return out;
    }
    out.note = format!(
        "Shipshape looked for any action by each owner in the organization's audit log since {}. The audit log records changes, not everyday use: it has no entry for browsing, signing in or opening issues, records single sign-on only where SAML is set up on the organization, keeps Git events for 7 days, and records API requests only when the enterprise turns that on. This is not GitHub's definition of a dormant user, which is an enterprise report with no organization API.",
        act.since
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::{run, Finding};
    use crate::model::{AuditEvent, AuditLog, Gap, Installation};
    use serde_json::json;

    fn ev(action: &str, actor: &str, date: &str, target: &str) -> AuditEvent {
        AuditEvent { action: action.into(), actor: actor.into(), date: date.into(), target: target.into() }
    }

    /// The demo organization on Enterprise Cloud, with an audit log read.
    fn enterprise(events: Vec<AuditEvent>) -> Snapshot {
        let mut snap = crate::demo::snapshot();
        snap.org["plan"] = json!("enterprise");
        snap.audit_log = Some(AuditLog { since: "2026-10-02".into(), events, ..Default::default() });
        snap
    }

    fn finding<'a>(audit: &'a crate::checks::Audit, id: &str) -> &'a Finding {
        audit.findings.iter().find(|f| f.id == id).unwrap()
    }

    #[test]
    fn audit_logins() {
        for ok in ["octocat", "owner_fict", "a-b_c0de", "ci-bot[bot]", "kai_ab12cd34"] {
            assert!(is_audit_login(ok), "{ok}");
        }
        for bad in ["a b", "", "-a", "a--b", "a_bc", "a_abcdefghi", "a_b-c", "<script>", "a/b", &"a".repeat(40), "x_y_z12"] {
            assert!(!is_audit_login(bad), "{bad}");
        }
    }

    #[test]
    fn changes_are_grouped_and_checked_against_the_settings_now() {
        let mut snap = enterprise(vec![
            ev("protected_branch.destroy", "kai_fictional", "2026-10-03", "api"),
            ev("protected_branch.destroy", "sam_fictional", "2026-10-20", "api"),
            ev("org.disable_two_factor_requirement", "robin_fictional", "2026-10-11", ""),
            ev("repo.access", "lee_fictional", "2026-10-12", "web-app"),
            ev("repo.access", "lee_fictional", "2026-10-12", "infra"),
            ev("repo.access", "lee_fictional", "2026-10-13", "gone"),
            ev("org.update_member", "robin_fictional", "2026-10-14", "noor_fictional"),
            // Logins are case-insensitive: this is the owner sam_fictional.
            ev("org.update_member", "robin_fictional", "2026-10-15", "SAM_FICTIONAL"),
            ev("integration_installation.create", "kai_fictional", "2026-10-15", "deploy-bot_fictional"),
            ev("org.set_default_workflow_permissions", "(not a login)", "2026-10-16", ""),
        ]);
        snap.installations =
            Some(vec![Installation { app_slug: "deploy-bot_fictional".into(), repository_selection: "all".into(), ..Default::default() }]);
        let audit = run(&snap);
        let f = finding(&audit, "ORG-007");
        assert_eq!(f.status, Status::Fail);
        let items: Vec<(&str, &str)> = f.items.iter().map(|i| (i.name.as_str(), i.detail.as_str())).collect();
        assert_eq!(
            items,
            [
                (
                    "Two-factor requirement turned off · 2026-10-11",
                    "once since 2026-10-02, latest by robin_fictional; still not required (see IAM-001)"
                ),
                (
                    "Role changed between owner and member · SAM_FICTIONAL · 2026-10-15",
                    "once since 2026-10-02, latest by robin_fictional; an owner now"
                ),
                (
                    "Role changed between owner and member · noor_fictional · 2026-10-14",
                    "once since 2026-10-02, latest by robin_fictional; not an owner now"
                ),
                (
                    "Repository visibility changed · gone · 2026-10-13",
                    "once since 2026-10-02, latest by lee_fictional; not in this scan (archived, renamed, deleted, or not visible to this token)"
                ),
                ("Repository visibility changed · web-app · 2026-10-12", "once since 2026-10-02, latest by lee_fictional; public now"),
                ("Branch protection rule deleted · api · 2026-10-20", "2 times since 2026-10-02, latest by sam_fictional"),
                (
                    "GitHub App installed · deploy-bot_fictional · 2026-10-15",
                    "once since 2026-10-02, latest by kai_fictional; installed on all repositories"
                ),
                (
                    "Default workflow token permissions changed · 2026-10-16",
                    "once since 2026-10-02, latest by (not a login); see ACT-005 for the current setting"
                ),
            ],
            "infra is private now, so its visibility change is left out"
        );
        let api = f.items.iter().find(|i| i.name.contains("· api ·")).unwrap();
        assert_eq!((api.repo.as_str(), api.url.as_str()), ("api", "https://github.example/acme_fictional/api"));
        let person = f.items.iter().find(|i| i.name.contains("noor_fictional")).unwrap();
        assert_eq!(person.url, "https://github.example/noor_fictional");
        let owner = f.items.iter().find(|i| i.name.contains("SAM_FICTIONAL")).unwrap();
        assert_eq!(owner.url, "https://github.example/sam_fictional", "the member's own page, found without regard to case");
        assert!(f.note.contains("prompt to confirm") && f.note.contains("code security configurations"), "{}", f.note);
        assert!(f.upgrade.is_none());
    }

    #[test]
    fn nothing_found_partly_read_and_cut_off() {
        let mut snap = enterprise(vec![]);
        let audit = run(&snap);
        let f = finding(&audit, "ORG-007");
        assert_eq!((f.status, f.unknown), (Status::Pass, 0));
        assert!(f.note.starts_with(&format!("None of the {} kinds of change", AUDIT_ACTIONS.len())), "{}", f.note);

        let log = snap.audit_log.as_mut().unwrap();
        log.unread = vec!["hook.create".into()];
        log.truncated = vec!["public_key.create".into()];
        let audit = run(&snap);
        let f = finding(&audit, "ORG-007");
        assert_eq!((f.status, f.unknown), (Status::Pass, 1));
        assert!(f.partly_clear(), "a partly read log is never clear");
        assert!(f.note.contains("Not read (see Coverage): Webhook added."), "{}", f.note);
        assert!(f.note.contains("only the latest 100 of each are counted: Deploy key added."), "{}", f.note);

        // Most actions unread: not a pass.
        snap.audit_log.as_mut().unwrap().unread = AUDIT_ACTIONS.iter().skip(5).map(|a| a.action.to_string()).collect();
        assert_eq!(finding(&run(&snap), "ORG-007").status, Status::Unknown);
    }

    #[test]
    fn free_and_team_do_not_apply_and_say_why() {
        // The demo organization is on Team.
        let audit = run(&crate::demo::snapshot());
        let f = finding(&audit, "ORG-007");
        assert_eq!(f.status, Status::NotApplicable);
        assert!(f.note.contains("only on GitHub Enterprise Cloud") && f.note.contains("`team` plan"), "{}", f.note);
        let u = f.upgrade.as_ref().expect("tagged on the finding");
        assert_eq!(u.needs, "Needs GitHub Enterprise Cloud");
        assert!(u.detail.contains("web interface"), "{}", u.detail);
        let mut free = crate::demo::snapshot();
        free.org["plan"] = json!("free");
        assert_eq!(finding(&run(&free), "ORG-007").status, Status::NotApplicable);
        // Enterprise Server has no plans: not read is unknown there.
        let mut ghes = crate::demo::snapshot();
        ghes.api_url = "https://ghe.example.com/api/v3".into();
        let audit = run(&ghes);
        let f = finding(&audit, "ORG-007");
        assert_eq!(f.status, Status::Unknown);
        assert!(f.upgrade.is_none());
    }

    #[test]
    fn not_read_is_unknown_with_the_reason() {
        let mut snap = enterprise(vec![]);
        snap.audit_log = None;
        // An older snapshot: no gap recorded, so Coverage gets one.
        let f = finding(&run(&snap), "ORG-007").clone();
        assert_eq!(f.status, Status::Unknown);
        assert!(f.note.contains(crate::checks::OLDER_SHIPSHAPE), "{}", f.note);
        let derived = crate::checks::derived_gaps(&snap);
        assert!(derived.iter().any(|g| g.area == AREA_AUDIT_LOG && g.message == crate::checks::NOT_IN_SNAPSHOT), "{derived:?}");
        // On Team, nothing is missing.
        let mut team = snap.clone();
        team.org["plan"] = json!("team");
        assert!(!crate::checks::derived_gaps(&team).iter().any(|g| g.area == AREA_AUDIT_LOG));

        snap.gaps.push(Gap {
            area: AREA_AUDIT_LOG.into(),
            message: "Only organization owners can read the audit log, and this scan did not run as one.".into(),
            ..Default::default()
        });
        let f = finding(&run(&snap), "ORG-007").clone();
        assert_eq!(f.note, "Only organization owners can read the audit log, and this scan did not run as one (see Coverage).");
        assert!(crate::checks::derived_gaps(&snap).iter().all(|g| g.area != AREA_AUDIT_LOG));

        *snap.gaps.last_mut().unwrap() =
            Gap { area: AREA_AUDIT_LOG.into(), status: 404, message: "Not Found".into(), ..Default::default() };
        let f = finding(&run(&snap), "ORG-007").clone();
        assert_eq!(f.status, Status::Unknown);
        assert!(f.note.starts_with("The audit log could not be read (see Coverage)."), "{}", f.note);
    }

    fn with_owners(inactive: &[&str], checked: usize, unread: &[&str]) -> Snapshot {
        let mut snap = enterprise(vec![]);
        snap.owner_activity = Some(crate::model::OwnerActivity {
            since: "2026-08-03".into(),
            checked,
            inactive: inactive.iter().map(|s| s.to_string()).collect(),
            unread: unread.iter().map(|s| s.to_string()).collect(),
        });
        snap
    }

    #[test]
    fn owners_with_no_recorded_action_are_listed_with_what_that_can_mean() {
        // The scan's own login in another case is still the account running it.
        let mut snap = with_owners(&["robin_fictional", "kai_fictional"], 4, &[]);
        snap.viewer.login = "Robin_Fictional".into();
        let audit = run(&snap);
        let f = finding(&audit, "IAM-012");
        assert_eq!(f.status, Status::Fail);
        let items: Vec<(&str, &str, &str)> = f.items.iter().map(|i| (i.name.as_str(), i.detail.as_str(), i.url.as_str())).collect();
        assert_eq!(
            items,
            [
                (
                    "robin_fictional",
                    "no recorded action since 2026-08-03; this is the account running this scan",
                    "https://github.example/robin_fictional"
                ),
                ("kai_fictional", "no recorded action since 2026-08-03", "https://github.example/kai_fictional"),
            ]
        );
        assert!(f.note.contains("not GitHub's definition of a dormant user") && f.note.contains("Git events for 7 days"), "{}", f.note);

        let f = finding(&run(&with_owners(&[], 4, &[])), "IAM-012").clone();
        assert_eq!((f.status, f.unknown), (Status::Pass, 0));
        let f = finding(&run(&with_owners(&[], 3, &["sam_fictional"])), "IAM-012").clone();
        assert!(f.partly_clear(), "an owner not looked up is not clear");
        let f = finding(&run(&with_owners(&[], 1, &["a", "b"])), "IAM-012").clone();
        assert_eq!(f.status, Status::Unknown);
    }

    #[test]
    fn more_owners_than_are_looked_up() {
        // 55 owners: 25 looked up (OWNER_LIMIT), 30 left unread.
        let unread: Vec<String> = (0..30).map(|i| format!("owner{i}_fictional")).collect();
        let unread: Vec<&str> = unread.iter().map(String::as_str).collect();
        // An inactive owner among those looked up: a failure, marked partly assessed.
        let f = finding(&run(&with_owners(&["kai_fictional"], OWNER_LIMIT, &unread)), "IAM-012").clone();
        assert_eq!((f.status, f.items.len(), f.unknown), (Status::Fail, 1, 30));
        assert!(f.partly_assessed());
        // None found: more left unread than looked up is too little to call clear.
        let f = finding(&run(&with_owners(&[], OWNER_LIMIT, &unread)), "IAM-012").clone();
        assert_eq!((f.status, f.unknown), (Status::Unknown, 30));
        // Fewer left unread than looked up (fewer than 50 owners): a pass, marked partly assessed.
        let f = finding(&run(&with_owners(&[], OWNER_LIMIT, &unread[..24])), "IAM-012").clone();
        assert!(f.partly_clear(), "{:?} {}", f.status, f.unknown);
        // Exactly 50: as many unread as looked up, so unknown.
        let f = finding(&run(&with_owners(&[], OWNER_LIMIT, &unread[..25])), "IAM-012").clone();
        assert_eq!(f.status, Status::Unknown);
    }

    #[test]
    fn owner_activity_not_read() {
        // The demo is on Team: not applicable, tagged.
        let audit = run(&crate::demo::snapshot());
        let f = finding(&audit, "IAM-012");
        assert_eq!(f.status, Status::NotApplicable);
        assert_eq!(f.upgrade.as_ref().map(|u| u.needs.as_str()), Some("Needs GitHub Enterprise Cloud"));
        // An older snapshot.
        let mut snap = with_owners(&[], 1, &[]);
        snap.owner_activity = None;
        let f = finding(&run(&snap), "IAM-012").clone();
        assert!(f.status == Status::Unknown && f.note.contains(crate::checks::OLDER_SHIPSHAPE), "{}", f.note);
        assert!(crate::checks::derived_gaps(&snap).iter().any(|g| g.area == AREA_OWNER_ACTIVITY));
        // A refused audit log stops the owner lookups; its row is the reason, and no second row is added.
        snap.audit_log = None;
        snap.gaps.push(Gap { area: AREA_AUDIT_LOG.into(), status: 403, message: "Forbidden".into(), ..Default::default() });
        let f = finding(&run(&snap), "IAM-012").clone();
        assert!(f.note.starts_with("Owner activity in the audit log could not be read (see Coverage)."), "{}", f.note);
        assert!(crate::checks::derived_gaps(&snap).iter().all(|g| g.area != AREA_OWNER_ACTIVITY && g.area != AREA_AUDIT_LOG));
    }

    #[test]
    fn hostile_values_are_escaped_in_the_report() {
        let mut snap = enterprise(vec![
            ev("integration_installation.create", "kai_fictional", "2026-10-15", "<img src=x onerror=alert(1)>"),
            ev("org.update_member", "kai_fictional", "2026-10-15", "\"><script>alert(1)</script>"),
            ev("hook.create", "kai_fictional", "2026-10-15", "javascript:alert(1)"),
        ]);
        snap.owner_activity = Some(crate::model::OwnerActivity { checked: 1, inactive: vec!["<b>x</b>".into()], ..Default::default() });
        let audit = run(&snap);
        let f = finding(&audit, "ORG-007");
        assert!(f.items.iter().all(|i| i.url.is_empty()), "no link from a name that is not a login or a known repository");
        let html = crate::report::render(&snap, &audit, &crate::report::Meta::default());
        assert_eq!(html.matches("<script>").count(), 1, "only the report's own script");
        assert!(!html.contains("<img src=x") && !html.contains("href=\"javascript:") && !html.contains("<b>x</b>"));
        assert!(finding(&audit, "IAM-012").items.iter().all(|i| i.url.is_empty()));
    }
}
