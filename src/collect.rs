//! Reads an organization through the GitHub API into a `Snapshot`.
//!
//! Every call here is a read. Anything that cannot be read becomes a `Gap`,
//! which the report lists under "Coverage" instead of guessing.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use anyhow::{bail, Result};
use serde_json::{json, Value};

use crate::checks::{AREA_BYPASSED_CLOSED, AREA_ORG_RUNNERS, AREA_RUNNER_GROUPS, AREA_RUNNER_GROUP_REPOS};
use crate::dates;
use crate::github::{GitHub, Resp};
use crate::model::*;

pub struct Options {
    /// Only collect these repositories (empty means all).
    pub only: Vec<String>,
    pub include_archived: bool,
    pub workers: usize,
    pub quiet: bool,
}

const ALERT_LIMIT: usize = 5000;
/// The rules that apply to one branch are read up to this many.
const BRANCH_RULES_LIMIT: usize = 1000;
/// At most this many action repositories are looked up per scan for ACT-018 (50 to a GraphQL
/// query), and this many actions have their release tags read for ACT-017 (for commit pins and
/// moving short tags); the most used first. The rest are listed under Coverage as not read.
const ACTION_REPO_LIMIT: usize = 1000;
const ACTION_TAG_LIMIT: usize = 100;

const FILES_QUERY: &str = r#"query($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) {
    isEmpty
    workflows: object(expression: "HEAD:.github/workflows") {
      ... on Tree { entries { name type object { ... on Blob { text isTruncated } } } }
    }
    co1: object(expression: "HEAD:.github/CODEOWNERS") { id }
    co2: object(expression: "HEAD:CODEOWNERS") { id }
    co3: object(expression: "HEAD:docs/CODEOWNERS") { id }
    sec1: object(expression: "HEAD:SECURITY.md") { id }
    sec2: object(expression: "HEAD:.github/SECURITY.md") { id }
    sec3: object(expression: "HEAD:docs/SECURITY.md") { id }
    dep1: object(expression: "HEAD:.github/dependabot.yml") { id }
    dep2: object(expression: "HEAD:.github/dependabot.yaml") { id }
    ren1: object(expression: "HEAD:renovate.json") { id }
    ren2: object(expression: "HEAD:renovate.jsonc") { id }
    ren3: object(expression: "HEAD:renovate.json5") { id }
    ren4: object(expression: "HEAD:.github/renovate.json") { id }
    ren5: object(expression: "HEAD:.github/renovate.jsonc") { id }
    ren6: object(expression: "HEAD:.github/renovate.json5") { id }
    ren7: object(expression: "HEAD:.renovaterc") { id }
    ren8: object(expression: "HEAD:.renovaterc.json") { id }
    ren9: object(expression: "HEAD:.renovaterc.jsonc") { id }
    ren10: object(expression: "HEAD:.renovaterc.json5") { id }
  }
}"#;

/// Who the classic protection rule on a branch exempts from its force-push block. GitHub's REST
/// answer has only `allow_force_pushes`, which stays false when the rule names exceptions.
const FORCE_PUSH_QUERY: &str = r#"query($owner: String!, $name: String!, $ref: String!) {
  repository(owner: $owner, name: $name) {
    ref(qualifiedName: $ref) {
      branchProtectionRule {
        allowsForcePushes
        bypassForcePushAllowances(first: 100) {
          totalCount
          nodes { actor { __typename ... on User { login } ... on Team { slug } ... on App { slug } } }
        }
      }
    }
  }
}"#;

/// One page of the organization's linked single sign-on identities. Only whether an identity has
/// SAML attributes (`__typename`) and the member's login are asked for: no name ID, emails or
/// attributes, and nothing about the identity provider itself.
const SAML_QUERY: &str = r#"query($login: String!, $after: String) {
  organization(login: $login) {
    samlIdentityProvider {
      externalIdentities(first: 100, after: $after, membersOnly: true) {
        pageInfo { hasNextPage endCursor }
        nodes { samlIdentity { __typename } user { login } }
      }
    }
  }
}"#;

/// Whether the organization's own IP allow list is on; no entries are asked for.
const IP_ALLOW_LIST_QUERY: &str = r#"query($login: String!) { organization(login: $login) { ipAllowListEnabledSetting } }"#;

/// How many owners the organization's enterprise account has; no logins are asked for.
const ENTERPRISE_OWNERS_QUERY: &str =
    r#"query($login: String!) { organization(login: $login) { enterpriseOwners(first: 1) { totalCount } } }"#;

struct Collector<'a> {
    gh: &'a GitHub,
    org: &'a str,
    gaps: Mutex<Vec<Gap>>,
}

impl Collector<'_> {
    fn gap(&self, repo: &str, area: &str, resp: &Resp) {
        // A 2xx that is recorded as a gap failed a check on its content; say so rather than
        // leave an empty reason beside a status that reads as success.
        let message = if resp.message.is_empty() && resp.ok() {
            "GitHub's answer did not have what Shipshape needed".to_string()
        } else {
            resp.message.clone()
        };
        self.gaps.lock().unwrap().push(Gap {
            area: area.to_string(),
            repo: repo.to_string(),
            status: resp.status,
            message,
            needed_scopes: resp.needed_scopes.clone(),
            needed_permissions: resp.needed_permissions.clone(),
        });
    }

    fn list(&self, repo: &str, area: &str, path: &str, key: Option<&str>) -> Option<Vec<Value>> {
        self.list_from(repo, area, self.gh.paginate(path, key, ALERT_LIMIT))
    }

    /// What [`Collector::list`] makes of a paginated answer.
    fn list_from(&self, repo: &str, area: &str, resp: Resp) -> Option<Vec<Value>> {
        if resp.ok() && resp.truncated {
            // A cut-off list would read as a complete one. Treat it as unread.
            let mut cut = resp.clone();
            cut.status = 0;
            cut.message = format!("more than {ALERT_LIMIT} entries; the list was not read in full");
            self.gap(repo, area, &cut);
            None
        } else if resp.ok() {
            resp.data.as_array().cloned()
        } else {
            self.gap(repo, area, &resp);
            None
        }
    }

    fn object(&self, repo: &str, area: &str, path: &str) -> Option<Value> {
        let resp = self.gh.get(path);
        if resp.ok() {
            Some(resp.data)
        } else {
            self.gap(repo, area, &resp);
            None
        }
    }

    /// A gap for an answer that came back but could not be used.
    fn unread(&self, area: &str, status: u16, message: &str) {
        self.gaps.lock().unwrap().push(Gap { area: area.into(), status, message: message.into(), ..Default::default() });
    }

    fn org_path(&self, rest: &str) -> String {
        format!("orgs/{}/{rest}", self.org)
    }

    /// The list of allowed actions behind an Actions policy of `selected`. GitHub serves
    /// the list only for that policy, so nothing is asked for otherwise: one call for
    /// the organization and one per repository set to `selected`.
    fn selected_actions(&self, repo: &str, area: &str, path: &str, policy: Option<&Value>) -> Option<SelectedActions> {
        if policy.and_then(|p| p.get("allowed_actions")).and_then(Value::as_str) != Some("selected") {
            return None;
        }
        self.object(repo, area, path).map(|v| selected_actions(&v))
    }
}

/// Organization-level areas that older versions read but no check uses. Organization
/// rulesets on a default branch still arrive through each repository's branch rules.
/// `report` drops organization-level gaps with these names from every snapshot it loads,
/// so a new organization-level area must not reuse one of them, or its gaps would vanish.
pub const RETIRED_AREAS: &[&str] = &["Organization rulesets", "Teams"];

/// Remove the gaps for retired areas from a snapshot written by an older version.
pub fn drop_retired_gaps(snap: &mut Snapshot) {
    snap.gaps.retain(|g| !(g.repo.is_empty() && RETIRED_AREAS.contains(&g.area.as_str())));
}

/// The organization roles that give access to every repository or CI/CD administration, and
/// who holds each one. GitHub shows these to organization owners (a classic token needs
/// `admin:org`); an organization without the feature gets a 422, recorded like any refusal.
fn org_roles(c: &Collector) -> Option<Vec<OrgRole>> {
    use crate::checks::{role_kind, RoleKind, AREA_ORG_ROLES, AREA_ORG_ROLE_ASSIGNMENTS};
    let v = c.object("", AREA_ORG_ROLES, &c.org_path("organization-roles"))?;
    let listed = v["roles"].as_array().filter(|r| v["total_count"].as_u64().is_none_or(|n| n as usize <= r.len()));
    let Some(listed) = listed else {
        // A list that is missing or shorter than its own count would read as complete.
        c.gaps.lock().unwrap().push(Gap {
            area: AREA_ORG_ROLES.into(),
            repo: String::new(),
            status: 200,
            message: "GitHub's answer did not hold the full list of organization roles.".into(),
            needed_scopes: String::new(),
            ..Default::default()
        });
        return None;
    };
    let mut out = Vec::new();
    for r in listed {
        let mut role = org_role(r);
        if role_kind(&role) == RoleKind::Other {
            continue;
        }
        let Some(id) = r["id"].as_u64() else {
            c.gaps.lock().unwrap().push(Gap {
                area: AREA_ORG_ROLE_ASSIGNMENTS.into(),
                repo: String::new(),
                status: 200,
                message: "GitHub returned an organization role without its id, so who holds it could not be read.".into(),
                needed_scopes: String::new(),
                ..Default::default()
            });
            out.push(role);
            continue;
        };
        let path = |what: &str| c.org_path(&format!("organization-roles/{id}/{what}"));
        role.users = c.list("", AREA_ORG_ROLE_ASSIGNMENTS, &path("users"), None).map(|v| v.iter().map(role_user).collect());
        role.teams = c.list("", AREA_ORG_ROLE_ASSIGNMENTS, &path("teams"), None).map(|v| v.iter().map(role_team).collect());
        out.push(role);
    }
    Some(out)
}

/// The tokens and SSH keys members have authorized for SAML single sign-on. Nothing is asked
/// for where GitHub has no such list: GitHub Enterprise Server, and the Free and Team plans.
/// `list` reads every page of a REST path (adding `per_page=100`). Which members have a linked
/// identity is not asked again here: IAM-013 and IAM-014 use what [`org_identity`] read.
fn sso_access(c: &Collector, snap: &Snapshot, list: &mut dyn FnMut(&str) -> Resp) -> SsoAccess {
    use crate::checks::{sso_skip, AREA_SSO_CREDENTIALS};
    if let Some(skip) = sso_skip(c.gh.api_url(), snap.org.get("plan").and_then(Value::as_str)) {
        return SsoAccess { skipped: Some(skip), ..Default::default() };
    }
    let resp = list(&c.org_path("credential-authorizations"));
    let mut out = SsoAccess::default();
    let Some(list) = c.list_from("", AREA_SSO_CREDENTIALS, resp) else { return out };
    // A last page of exactly 100 may be a list GitHub did not link onward from.
    if !list.is_empty() && list.len() % 100 == 0 {
        c.unread(
            AREA_SSO_CREDENTIALS,
            0,
            &format!(
                "GitHub listed exactly {} authorizations; the list may continue past what GitHub linked, so it was not read as complete",
                list.len()
            ),
        );
        return out;
    }
    let mut kept = Vec::new();
    for v in &list {
        match sso_credential(v) {
            Listed::Kept(k) => kept.push(k),
            Listed::Dropped => {}
            Listed::Unrecognised => out.unrecognised += 1,
        }
    }
    out.credentials = Some(kept);
    out
}

/// What one entry of GitHub's list of SAML single sign-on authorizations is to Shipshape.
#[derive(Debug, PartialEq)]
enum Listed {
    Kept(SsoCredential),
    /// An OAuth app or GitHub App token: no check reads them.
    Dropped,
    /// A credential type Shipshape does not know, or an entry without its login or id.
    Unrecognised,
}

/// One authorization, keeping only ids, the login, scopes, dates and an SSH key's fingerprint.
/// The token's last eight characters, its note and the key's title are never kept.
fn sso_credential(v: &Value) -> Listed {
    let kind = match v["credential_type"].as_str() {
        Some("personal access token") => "token",
        Some("SSH key") => "ssh_key",
        Some("OAuth app token" | "GitHub app token") => return Listed::Dropped,
        _ => return Listed::Unrecognised,
    };
    let (Some(login), Some(credential_id)) = (v["login"].as_str().filter(|l| !l.is_empty()), v["credential_id"].as_u64()) else {
        return Listed::Unrecognised;
    };
    // Present and null means "none"; left out means GitHub did not say.
    let dated = |key: &str| match v.get(key) {
        Some(Value::String(at)) => (Some(at.clone()), Some(false)),
        Some(Value::Null) => (None, Some(true)),
        _ => (None, None),
    };
    let (last_used, no_use_recorded) = dated("credential_accessed_at");
    let (expires_at, no_expiry) = if kind == "token" { dated("authorized_credential_expires_at") } else { (None, None) };
    // GitHub calls it a "unique string to distinguish the credential": kept only when short and plain.
    let fingerprint = v["fingerprint"]
        .as_str()
        .filter(|f| kind == "ssh_key" && !f.is_empty() && f.len() <= 128 && f.chars().all(|ch| ch.is_ascii_graphic() && ch != '`'))
        .map(str::to_string);
    Listed::Kept(SsoCredential {
        login: login.to_string(),
        credential_id,
        key_id: v["authorized_credential_id"].as_u64(),
        kind: kind.into(),
        scopes: v["scopes"].as_array().map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default(),
        authorized_at: s(v, "credential_authorized_at"),
        last_used,
        no_use_recorded,
        expires_at,
        no_expiry,
        fingerprint,
    })
}

/// A role's name, base role and source, without its holders.
fn org_role(v: &Value) -> OrgRole {
    OrgRole { name: s(v, "name"), base_role: s(v, "base_role"), source: s(v, "source"), users: None, teams: None }
}

fn role_user(v: &Value) -> RoleUser {
    RoleUser {
        login: s(v, "login"),
        assignment: s(v, "assignment"),
        inherited_from: v["inherited_from"]
            .as_array()
            .map(|a| a.iter().map(|t| s(t, "slug")).filter(|t| !t.is_empty()).collect())
            .unwrap_or_default(),
    }
}

fn role_team(v: &Value) -> RoleTeam {
    RoleTeam { slug: s(v, "slug"), assignment: s(v, "assignment"), parent: s(&v["parent"], "slug") }
}

/// Organization settings, people, integrations and policy. Each read that fails becomes a gap.
fn org_settings(c: &Collector, snap: &mut Snapshot) {
    // People
    let admins = c.list("", "Organization owners", &c.org_path("members?role=admin"), None);
    let regular = c.list("", "Organization members", &c.org_path("members?role=member"), None);
    if let (Some(a), Some(m)) = (&admins, &regular) {
        let to_member = |v: &Value, role: &str| Member { login: s(v, "login"), html_url: s(v, "html_url"), role: role.into() };
        let mut all: Vec<Member> = a.iter().map(|v| to_member(v, "admin")).collect();
        all.extend(m.iter().map(|v| to_member(v, "member")));
        snap.members = Some(all);
    }
    snap.org_roles = org_roles(c);
    let logins = |v: Vec<Value>| v.iter().map(|m| s(m, "login")).collect::<Vec<_>>();
    snap.two_factor_disabled =
        c.list("", "Members without two-factor authentication", &c.org_path("members?filter=2fa_disabled"), None).map(logins);
    snap.two_factor_insecure =
        c.list("", "Members with an insecure two-factor method", &c.org_path("members?filter=2fa_insecure"), None).map(logins);
    snap.outside_collaborators = c
        .list("", "Outside collaborators", &c.org_path("outside_collaborators"), None)
        .map(|v| v.iter().map(|m| Member { login: s(m, "login"), html_url: s(m, "html_url"), role: String::new() }).collect());
    snap.outside_two_factor_disabled = c
        .list("", "Outside collaborators without two-factor authentication", &c.org_path("outside_collaborators?filter=2fa_disabled"), None)
        .map(logins);
    // On github.com an invitation expires after 7 days and moves to the failed list.
    let invitation = |i: &Value, failed: bool| Invitation {
        invitee: if s(i, "login").is_empty() { s(i, "email") } else { s(i, "login") },
        role: s(i, "role"),
        created_at: s(i, "created_at"),
        inviter: i.get("inviter").map(|u| s(u, "login")).unwrap_or_default(),
        failed,
    };
    let pending = c.list("", "Pending invitations", &c.org_path("invitations"), None);
    let failed = c.list("", "Failed invitations", &c.org_path("failed_invitations"), None);
    // Keep what was read: pending invitations are still worth reporting when
    // the failed list is refused. The checks are told that half is missing.
    if let Some(p) = pending {
        snap.failed_invitations_unread = failed.is_none();
        snap.invitations =
            Some(p.iter().map(|i| invitation(i, false)).chain(failed.iter().flatten().map(|i| invitation(i, true))).collect());
    }

    // Integrations
    snap.installations = c
        .list("", "Installed GitHub Apps", &c.org_path("installations"), Some("installations"))
        .map(|v| v.iter().map(installation).collect());
    snap.org_hooks = c.list("", "Organization webhooks", &c.org_path("hooks"), None).map(|v| v.iter().map(hook).collect());

    // Actions
    snap.org_actions_permissions = c.object("", "Organization Actions policy", &c.org_path("actions/permissions"));
    snap.org_actions_workflow = c.object("", "Organization workflow token defaults", &c.org_path("actions/permissions/workflow"));
    snap.org_selected_actions = c.selected_actions(
        "",
        crate::checks::AREA_ORG_SELECTED_ACTIONS,
        &c.org_path("actions/permissions/selected-actions"),
        snap.org_actions_permissions.as_ref(),
    );
    snap.org_secrets =
        c.list("", "Organization Actions secrets", &c.org_path("actions/secrets"), Some("secrets")).map(|v| v.iter().map(secret).collect());
    snap.org_runners =
        c.list("", AREA_ORG_RUNNERS, &c.org_path("actions/runners"), Some("runners")).map(|v| v.iter().map(runner).collect());
    snap.runner_groups = c
        .list("", AREA_RUNNER_GROUPS, &c.org_path("actions/runner-groups"), Some("runner_groups"))
        .map(|v| v.iter().map(runner_group).collect());
    if let (Some(groups), Some(runners)) = (snap.runner_groups.as_mut(), snap.org_runners.as_deref()) {
        for g in groups.iter_mut().filter(|g| needs_repository_list(g, runners)) {
            let path = c.org_path(&format!("actions/runner-groups/{}/repositories", g.id));
            let resp = c.gh.paginate(&path, Some("repositories"), ALERT_LIMIT);
            if resp.ok() && !resp.truncated {
                g.public_repositories = resp.data.as_array().map(|list| public_unarchived(list));
                continue;
            }
            // The group is named in the message, so each unread list keeps its own Coverage row.
            let mut named = resp.clone();
            named.message = if resp.ok() {
                // A cut-off list would read as a complete one. Treat it as unread.
                named.status = 0;
                format!("runner group \"{}\": more than {ALERT_LIMIT} repositories; the list was not read in full", g.name)
            } else {
                format!("runner group \"{}\": {}", g.name, resp.message)
            };
            c.gap("", AREA_RUNNER_GROUP_REPOS, &named);
        }
    }
    snap.org_fork_pr_private = c.object(
        "",
        "Organization fork pull request settings (private repositories)",
        &c.org_path("actions/permissions/fork-pr-workflows-private-repos"),
    );
    snap.org_fork_pr_approval =
        c.object("", "Organization fork pull request approval policy", &c.org_path("actions/permissions/fork-pr-contributor-approval"));

    // Policy
    snap.code_security_defaults =
        c.list("", "Code security configuration defaults", &c.org_path("code-security/configurations/defaults"), None);

    // What the organization pays for decides which fixes are open to it.
    let product_use = |product: &str, area: &str| {
        let v =
            c.object("", area, &c.org_path(&format!("settings/billing/advanced-security?advanced_security_product={product}&per_page=1")))?;
        // Without the count the answer says nothing; do not read it as zero.
        Some(ProductUse {
            repositories: v["total_count"].as_u64()?,
            committers: v["total_advanced_security_committers"].as_u64().unwrap_or(0),
        })
    };
    snap.secret_protection = product_use("secret_protection", "Use of GitHub Secret Protection (billing)");
    snap.code_security = product_use("code_security", "Use of GitHub Code Security (billing)");

    org_identity(c, snap);
    snap.sso = Some(sso_access(c, snap, &mut |path| c.gh.paginate(path, None, ALERT_LIMIT)));
}

/// Single sign-on, the IP allow list and the enterprise account, over GraphQL: three separate
/// queries, since one refused field turns a whole answer into an error. Single sign-on is read
/// on github.com only (a GHE.com tenant uses Enterprise Managed Users), and not on a Free or Team
/// plan, which cannot have it; GitHub Enterprise Server sets these for the whole instance, so
/// nothing is asked there.
fn org_identity(c: &Collector, snap: &mut Snapshot) {
    use crate::checks::{AREA_ENTERPRISE_OWNERS, AREA_IP_ALLOW_LIST};
    let api = c.gh.api_url();
    let dotcom = crate::github::is_dotcom(api);
    if !dotcom && !crate::github::is_ghe_com(api) {
        return;
    }
    if dotcom && !crate::checks::plan_without_saml(snap) {
        let (saml, gap) = read_saml(|after| c.gh.graphql(SAML_QUERY, json!({ "login": c.org, "after": after })));
        snap.saml = saml;
        if let Some((area, resp)) = gap {
            c.gap("", area, &resp);
        }
    }
    let ip = c.gh.graphql(IP_ALLOW_LIST_QUERY, json!({ "login": c.org }));
    snap.ip_allow_list = graphql_field(c, AREA_IP_ALLOW_LIST, ip, ip_allow_list);
    let owners = c.gh.graphql(ENTERPRISE_OWNERS_QUERY, json!({ "login": c.org }));
    snap.enterprise_owners = graphql_field(c, AREA_ENTERPRISE_OWNERS, owners, enterprise_owners);
}

/// What `parse` makes of a GraphQL answer; a refusal, or an answer without the field, is a gap.
fn graphql_field<T>(c: &Collector, area: &str, resp: Resp, parse: fn(&Value) -> Option<T>) -> Option<T> {
    if !resp.ok() {
        c.gap("", area, &resp);
        return None;
    }
    let out = parse(&resp.data);
    if out.is_none() {
        let mut said = resp;
        said.message = "GitHub's answer did not have the setting.".into();
        c.gap("", area, &said);
    }
    out
}

fn ip_allow_list(data: &Value) -> Option<IpAllowList> {
    match data["data"]["organization"]["ipAllowListEnabledSetting"].as_str()? {
        "ENABLED" => Some(IpAllowList { enabled: true }),
        "DISABLED" => Some(IpAllowList { enabled: false }),
        _ => None,
    }
}

fn enterprise_owners(data: &Value) -> Option<u64> {
    data["data"]["organization"]["enterpriseOwners"]["totalCount"].as_u64()
}

/// Single sign-on as GitHub shows it to this token, page by page: `fetch` sends the query for the
/// page after a cursor (None for the first). Returns what was read and the gap to record. A list
/// of linked identities that could not be read in full is not kept: a short list would list
/// linked members as unlinked. As in `github::paginate_pages`, an empty page that says there is
/// another, a cursor already read, more than `ALERT_LIMIT` identities or more than
/// `ALERT_LIMIT / 100 + 2` pages stop the reading, so a misbehaving server cannot keep the scan
/// sending queries until the GraphQL rate limit runs out.
fn read_saml(mut fetch: impl FnMut(Option<&str>) -> Resp) -> (Option<Saml>, Option<(&'static str, Resp)>) {
    use crate::checks::{AREA_SAML, AREA_SAML_IDENTITIES};
    let unread_list = |resp: Resp| (Some(Saml { provider: true, linked: None }), Some((AREA_SAML_IDENTITIES, resp)));
    let said = |status: u16, message: &str| {
        let mut resp = Resp::failed(message.into());
        resp.status = status;
        resp
    };
    let mut linked: Vec<String> = Vec::new();
    let mut cursors: HashSet<String> = HashSet::new();
    let mut after: Option<String> = None;
    let mut read = 0usize;
    let max_pages = ALERT_LIMIT.div_ceil(100) + 2;
    let mut pages = 0usize;
    loop {
        pages += 1;
        let first = after.is_none();
        let resp = fetch(after.as_deref());
        if !resp.ok() {
            return if first { (None, Some((AREA_SAML, resp))) } else { unread_list(resp) };
        }
        let org = &resp.data["data"]["organization"];
        if !org.is_object() {
            let resp = said(200, "GitHub's answer did not include the organization.");
            return if first { (None, Some((AREA_SAML, resp))) } else { unread_list(resp) };
        }
        let provider = &org["samlIdentityProvider"];
        if provider.is_null() {
            if first {
                return (Some(Saml { provider: false, linked: None }), None);
            }
            return unread_list(said(200, "The identity provider was missing from a later page of identities."));
        }
        let page = &provider["externalIdentities"];
        let Some(nodes) = page["nodes"].as_array() else {
            return unread_list(said(200, "GitHub's answer did not hold the list of identities."));
        };
        let more = page["pageInfo"]["hasNextPage"].as_bool();
        if nodes.is_empty() && more == Some(true) {
            return unread_list(said(200, "An empty page of identities said there were more; the list was not read in full."));
        }
        read += nodes.len();
        // Only an identity with SAML attributes is linked; a SCIM-only identity is not.
        linked.extend(
            nodes
                .iter()
                .filter(|n| n["samlIdentity"].is_object())
                .filter_map(|n| n["user"]["login"].as_str())
                .filter(|l| !l.is_empty())
                .map(str::to_string),
        );
        match (more, page["pageInfo"]["endCursor"].as_str()) {
            (Some(false), _) => return (Some(Saml { provider: true, linked: Some(linked) }), None),
            (Some(true), _) if read >= ALERT_LIMIT => {
                return unread_list(said(0, &format!("more than {ALERT_LIMIT} identities; the list was not read in full")))
            }
            (Some(true), _) if pages >= max_pages => {
                return unread_list(said(0, &format!("more than {max_pages} pages of identities; the list was not read in full")))
            }
            (Some(true), Some(cursor)) if cursors.insert(cursor.to_string()) => after = Some(cursor.to_string()),
            (Some(true), Some(_)) => {
                return unread_list(said(0, "pagination did not advance: the next page's cursor was one already read"))
            }
            _ => return unread_list(said(200, "GitHub's answer did not say whether there are more identities.")),
        }
    }
}

pub fn collect(gh: &GitHub, org: &str, opts: &Options) -> Result<Snapshot> {
    let c = Collector { gh, org, gaps: Mutex::new(Vec::new()) };
    let say = |msg: &str| {
        if !opts.quiet {
            eprintln!("  {msg}");
        }
    };

    if org.is_empty() || !org.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-') {
        bail!("`{org}` is not a valid organization login");
    }
    let org_resp = gh.get(&format!("orgs/{org}"));
    if !org_resp.ok() {
        if let Some(why) = not_the_api(gh.api_url(), &org_resp) {
            bail!("{why}");
        }
        match org_resp.status {
            401 => bail!("GitHub rejected the token (401). Check {}.", crate::github::token_sources(gh.api_url())),
            // GET /orgs/{login} is a 404 for a personal account too: ask whether it is one.
            404 => bail!("{}", org_not_found(org, &gh.get(&format!("users/{org}")))),
            0 => bail!("could not reach {}: {}", gh.api_url(), org_resp.message),
            code => bail!("could not read organization `{org}`: HTTP {code} {}", org_resp.message),
        }
    }
    if org_resp.data.get("type").and_then(Value::as_str) == Some("User") {
        bail!("`{org}` is a user account. Shipshape audits organizations.");
    }
    // The first answer carries the token's scopes. Say now, not only at the end, that
    // private repositories will be missing; also with --quiet, since it changes what the
    // scan covers.
    if let Some(warning) = crate::advice::repo_scope_warning(gh.scopes().as_deref(), gh.token_kind(), gh.api_url()) {
        eprintln!("{}", warning.replace('`', ""));
    }

    let mut snap = Snapshot {
        schema: SCHEMA,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        collected_at: dates::iso(dates::now_secs()),
        scoped_to: opts.only.clone(),
        api_url: gh.api_url().to_string(),
        org: trim_org(&org_resp.data),
        ..Default::default()
    };

    say("organization settings, people and integrations");
    let user = gh.get("user");
    if user.ok() {
        snap.viewer.login = s(&user.data, "login");
        let membership = gh.get(&c.org_path(&format!("memberships/{}", snap.viewer.login)));
        // A pending invitation carries a role too, but grants nothing yet.
        if membership.ok() && s(&membership.data, "state") == "active" {
            snap.viewer.role = Some(s(&membership.data, "role"));
        }
    }

    org_settings(&c, &mut snap);

    say("open security alerts");
    snap.dependabot_alerts = c.list("", "Dependabot alerts", &c.org_path("dependabot/alerts?state=open"), None).map(|v| {
        v.iter()
            .map(|a| {
                let adv = &a["security_advisory"];
                let pkg = a["dependency"]["package"]["name"].as_str().unwrap_or("");
                Alert {
                    repo: s(&a["repository"], "name"),
                    severity: s(adv, "severity"),
                    title: format!("{pkg}: {}", s(adv, "summary")),
                    created_at: s(a, "created_at"),
                    html_url: s(a, "html_url"),
                    ..Default::default()
                }
            })
            .collect()
    });
    // hide_secret keeps the secret values out of the response entirely. The
    // list leaves out generic patterns (private keys, connection strings,
    // passwords) unless they are asked for by name, so ask a second time.
    const GENERIC: &str = "http_basic_authentication_header,http_bearer_authentication_header,mongodb_connection_string,mysql_connection_url,openssh_private_key,pgp_private_key,postgres_connection_string,rsa_private_key,ec_private_key,generic_private_key,password";
    let provider = c.list("", "Secret scanning alerts", &c.org_path("secret-scanning/alerts?state=open&hide_secret=true"), None);
    snap.secret_alerts = provider.and_then(|first| {
        let generic = c.list(
            "",
            "Secret scanning alerts (generic patterns)",
            &c.org_path(&format!("secret-scanning/alerts?state=open&hide_secret=true&secret_type={GENERIC}")),
            None,
        )?;
        let mut all: Vec<Alert> = first.iter().map(secret_alert).collect();
        for alert in generic.iter().map(secret_alert) {
            if !all.iter().any(|known| known.html_url == alert.html_url) {
                all.push(alert);
            }
        }
        Some(all)
    });
    // Bypassing push protection as "used in tests" or "a false positive" opens no alert: GitHub
    // records one already closed, which state=open does not list.
    snap.bypassed_closed = c
        .list(
            "",
            AREA_BYPASSED_CLOSED,
            &c.org_path("secret-scanning/alerts?state=resolved&is_bypassed=true&resolution=used_in_tests,false_positive&hide_secret=true"),
            None,
        )
        .map(|v| v.iter().filter_map(bypassed_closed).collect());
    snap.code_alerts = c.list("", "Code scanning alerts", &c.org_path("code-scanning/alerts?state=open"), None).map(|v| {
        v.iter()
            .map(|a| {
                let rule = &a["rule"];
                // Tools that set no security severity still mark real problems as errors.
                let sev = match (rule["security_severity_level"].as_str(), rule["severity"].as_str()) {
                    (Some(level), _) => level,
                    (None, Some("error")) => "high",
                    _ => "",
                };
                Alert {
                    repo: s(&a["repository"], "name"),
                    severity: sev.to_string(),
                    title: if s(rule, "description").is_empty() { s(rule, "id") } else { s(rule, "description") },
                    created_at: s(a, "created_at"),
                    html_url: s(a, "html_url"),
                    ..Default::default()
                }
            })
            .collect()
    });

    // Repositories
    let listed = gh.paginate(&c.org_path("repos?type=all"), None, 100_000);
    if !listed.ok() {
        bail!("could not list repositories: HTTP {} {}", listed.status, listed.message);
    }
    if listed.truncated {
        bail!("`{org}` has more than 100,000 repositories; use --repo to scope the scan");
    }
    let items: Vec<Value> = listed.data.as_array().cloned().unwrap_or_default();
    let wanted = |name: &str| opts.only.is_empty() || opts.only.iter().any(|o| o.eq_ignore_ascii_case(name));
    // With --repo, organization-wide alert lists are narrowed to the same repositories.
    for list in [&mut snap.dependabot_alerts, &mut snap.secret_alerts, &mut snap.code_alerts].into_iter().flatten() {
        list.retain(|a| wanted(&a.repo));
    }
    if let Some(list) = &mut snap.bypassed_closed {
        list.retain(|a| wanted(&a.repo));
    }
    for name in &opts.only {
        if !items.iter().any(|i| s(i, "name").eq_ignore_ascii_case(name)) {
            bail!("repository `{name}` was not found in `{org}`");
        }
    }
    let deep: Vec<bool> = items
        .iter()
        .map(|i| {
            // An archived repository is inspected when asked for, by flag or by name.
            let archived_ok = opts.include_archived || !opts.only.is_empty() || !b(i, "archived").unwrap_or(false);
            wanted(&s(i, "name")) && archived_ok && !b(i, "disabled").unwrap_or(false)
        })
        .collect();
    let total = deep.iter().filter(|d| **d).count();
    say(&format!("{} repositories ({} to inspect)", items.len(), total));

    let slots: Vec<Mutex<Option<Repo>>> = items.iter().map(|_| Mutex::new(None)).collect();
    let next = AtomicUsize::new(0);
    let done = AtomicUsize::new(0);
    let workers = opts.workers.clamp(1, 16);
    let tty = std::io::IsTerminal::is_terminal(&std::io::stderr());
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= items.len() {
                    break;
                }
                let mut repo = base_repo(&items[i]);
                if deep[i] {
                    c.repo(&mut repo);
                    let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                    if !opts.quiet {
                        if let Some(l) = progress_line(n, total, tty) {
                            eprint!("{l}");
                            let _ = std::io::stderr().flush();
                        }
                    }
                }
                *slots[i].lock().unwrap() = Some(repo);
            });
        }
    });
    if !opts.quiet && total > 0 && tty {
        eprintln!();
    }
    // Repositories left out with --repo stay in the list, uninspected, so checks
    // that depend on another repository (an organization-wide `.github`) can tell.
    snap.repos = slots.into_iter().filter_map(|m| m.into_inner().unwrap()).collect();
    snap.repos.sort_by_key(|r| r.name.to_lowercase());
    c.ruleset_bypass(&mut snap.repos, workers, &say);
    actions_supply(&c, &mut snap, &say);
    audit_log(&c, &mut snap, &opts.only, &say, &|path: &str| gh.get(path));

    snap.viewer.scopes = gh.scopes();
    snap.viewer.token_kind = gh.token_kind().map(str::to_string);
    // A classic token without `repo` is shown public repositories only, and
    // GitHub does not say so: the list just comes back shorter.
    // An empty list is left alone: it does not say what kind of token this is.
    if crate::advice::lacks_repo_scope(snap.viewer.scopes.as_deref()) {
        c.gaps.lock().unwrap().push(Gap {
            area: "Private repositories".into(),
            repo: String::new(),
            status: 403,
            message: "The token does not have the `repo` scope, so any private or internal repositories are not visible to it and would be missing from this report.".into(),
            needed_scopes: "repo".into(),
            ..Default::default()
        });
    }
    let mut gaps = c.gaps.into_inner().unwrap();
    gaps.sort_by(|a, b| (&a.area, &a.repo).cmp(&(&b.area, &b.repo)));
    snap.gaps = gaps;
    Ok(snap)
}

fn base_repo(v: &Value) -> Repo {
    Repo {
        name: s(v, "name"),
        full_name: s(v, "full_name"),
        html_url: s(v, "html_url"),
        visibility: if s(v, "visibility").is_empty() {
            if b(v, "private").unwrap_or(true) {
                "private".into()
            } else {
                "public".into()
            }
        } else {
            s(v, "visibility")
        },
        archived: b(v, "archived").unwrap_or(false),
        disabled: b(v, "disabled").unwrap_or(false),
        fork: b(v, "fork").unwrap_or(false),
        default_branch: s(v, "default_branch"),
        description: s(v, "description"),
        language: s(v, "language"),
        created_at: s(v, "created_at"),
        pushed_at: s(v, "pushed_at"),
        viewer_admin: v["permissions"]["admin"].as_bool().unwrap_or(false),
        ..Default::default()
    }
}

/// Which of the files asked for in `FILES_QUERY` exist, from its `repository` node.
fn files_from(node: &Value) -> Files {
    let workflows = node["workflows"]["entries"].as_array();
    let has = |keys: &[&str]| keys.iter().any(|k| node[*k].is_object());
    Files {
        codeowners: has(&["co1", "co2", "co3"]),
        security_md: has(&["sec1", "sec2", "sec3"]),
        dependabot_yml: has(&["dep1", "dep2"]),
        renovate: Some(has(&["ren1", "ren2", "ren3", "ren4", "ren5", "ren6", "ren7", "ren8", "ren9", "ren10"])),
        actions_lock: Some(workflows.is_some_and(|w| w.iter().any(|e| s(e, "name").eq_ignore_ascii_case("actions.lock")))),
        lockfile: None,
    }
}

/// The workflow dependency lockfile in a `FILES_QUERY` answer: None when there is none, and why
/// not when it could not be read. Only what [`crate::lockfile::parse`] keeps is kept.
fn lockfile_from(node: &Value) -> Option<Result<ActionsLock, &'static str>> {
    let entries = node["workflows"]["entries"].as_array()?;
    let found: Vec<&Value> = entries.iter().filter(|e| s(e, "name").eq_ignore_ascii_case("actions.lock")).collect();
    let file = found.iter().find(|e| s(e, "name") == "actions.lock" && s(e, "type") == "blob");
    match file {
        _ if found.is_empty() => None,
        None => Some(Err("what is there is not a file named exactly `actions.lock`")),
        Some(e) if e["object"]["isTruncated"].as_bool() != Some(false) => Some(Err("GitHub did not return it whole")),
        Some(e) => Some(e["object"]["text"].as_str().ok_or("GitHub did not return it as text").and_then(crate::lockfile::parse)),
    }
}

impl Collector<'_> {
    /// Reads the bypass list of every ruleset behind a default branch's rules, once per ruleset.
    fn ruleset_bypass(&self, repos: &mut [Repo], workers: usize, say: &dyn Fn(&str)) {
        const AREA: &str = "Ruleset bypass lists";
        let mut wanted: Vec<(usize, Vec<u64>)> = Vec::new();
        for (i, r) in repos.iter().enumerate() {
            let Some(rules) = r.rules.as_deref().filter(|_| r.active()) else { continue };
            match crate::checks::repos::ruleset_ids(rules) {
                Some(ids) if !ids.is_empty() => wanted.push((i, ids)),
                Some(_) => {}
                None => self.gaps.lock().unwrap().push(Gap {
                    area: AREA.into(),
                    repo: r.name.clone(),
                    status: 200,
                    message: "GitHub did not say which rulesets these branch rules come from, so their bypass lists were not read.".into(),
                    needed_scopes: String::new(),
                    ..Default::default()
                }),
            }
        }
        // Each ruleset once, through the first repository it applies to.
        let mut distinct: Vec<(u64, String)> = Vec::new();
        for (i, ids) in &wanted {
            for id in ids {
                if !distinct.iter().any(|(known, _)| known == id) {
                    distinct.push((*id, repos[*i].full_name.clone()));
                }
            }
        }
        if distinct.is_empty() {
            return;
        }
        say("ruleset bypass lists");
        let fetched: Vec<Mutex<Option<Resp>>> = distinct.iter().map(|_| Mutex::new(None)).collect();
        let next = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..workers.clamp(1, 16).min(distinct.len()) {
                scope.spawn(|| loop {
                    let n = next.fetch_add(1, Ordering::Relaxed);
                    let Some((id, full_name)) = distinct.get(n) else { break };
                    *fetched[n].lock().unwrap() = Some(self.gh.get(&format!("repos/{full_name}/rulesets/{id}")));
                });
            }
        });
        let fetched: Vec<Resp> = fetched.into_iter().map(|m| m.into_inner().unwrap().expect("every ruleset is fetched")).collect();
        self.place_rulesets(repos, wanted, &distinct, &fetched);
    }

    /// Gives each repository the rulesets behind its default branch, from the answers read once
    /// per ruleset (`distinct[n]` was read through repository `distinct[n].1`, answered by
    /// `fetched[n]`), and records what could not be read.
    fn place_rulesets(&self, repos: &mut [Repo], wanted: Vec<(usize, Vec<u64>)>, distinct: &[(u64, String)], fetched: &[Resp]) {
        const AREA: &str = "Ruleset bypass lists";
        for (i, ids) in wanted {
            let r = &mut repos[i];
            let mut list = Vec::new();
            let mut failed = None;
            let mut mismatched = false;
            for id in &ids {
                let n = distinct.iter().position(|(known, _)| known == id).expect("every id is listed");
                let resp = &fetched[n];
                if !resp.ok() {
                    failed.get_or_insert(resp);
                    continue;
                }
                let mut parsed = parse_ruleset(&resp.data);
                // What GitHub said about the account running the scan holds for the repository
                // it was asked through; other repositories that share the ruleset may differ.
                parsed.read_here = distinct[n].1 == r.full_name;
                if parsed.id == *id {
                    list.push(parsed);
                } else {
                    mismatched = true;
                }
            }
            if let Some(resp) = failed {
                self.gap(&r.name, AREA, resp);
            }
            if mismatched {
                self.gaps.lock().unwrap().push(Gap {
                    area: AREA.into(),
                    repo: r.name.clone(),
                    status: 200,
                    message: "GitHub answered with a different ruleset than the one asked for, so its bypass list was not read.".into(),
                    needed_scopes: String::new(),
                    ..Default::default()
                });
            }
            // One gap per kind of ruleset, so each gets its own advice in the report.
            let kind = |source: &str| match source {
                "Organization" => "Organization",
                "Enterprise" => "Enterprise",
                _ => "Repository",
            };
            let hidden = |want: &str| list.iter().any(|b| b.actors.is_none() && kind(&b.source_type) == want);
            for (want, message, scopes) in [
                (
                    "Repository",
                    "GitHub returned a repository ruleset without its bypass list; it shows that list only to repository admins.",
                    "",
                ),
                (
                    "Organization",
                    "GitHub returned an organization ruleset without its bypass list; it shows that list only to organization owners.",
                    "admin:org",
                ),
                (
                    "Enterprise",
                    "GitHub returned an enterprise ruleset without its bypass list; it shows that list only to enterprise owners.",
                    "",
                ),
            ] {
                if hidden(want) {
                    self.gaps.lock().unwrap().push(Gap {
                        area: AREA.into(),
                        repo: r.name.clone(),
                        status: 403,
                        message: message.into(),
                        needed_scopes: scopes.into(),
                        ..Default::default()
                    });
                }
            }
            // Rulesets that could not be read are missing from the list, which keeps them unknown.
            r.ruleset_bypass = Some(list);
        }
    }

    /// Everything read per repository.
    fn repo(&self, r: &mut Repo) {
        let name = r.name.clone();
        let base = format!("repos/{}", r.full_name);
        r.deep = true;

        if let Some(detail) = self.object(&name, "Repository settings", &base) {
            r.security = detail.get("security_and_analysis").filter(|v| !v.is_null()).cloned();
            r.viewer_admin = detail["permissions"]["admin"].as_bool().unwrap_or(r.viewer_admin);
        }

        // Files: workflows, CODEOWNERS, SECURITY.md, dependabot.yml, Renovate configuration
        let (owner, short) = r.full_name.split_once('/').unwrap_or((self.org, &r.name));
        let files = self.gh.graphql(FILES_QUERY, json!({ "owner": owner, "name": short }));
        let node = &files.data["data"]["repository"];
        if files.ok() && node.is_object() {
            r.empty = node["isEmpty"].as_bool().unwrap_or(false);
            let mut found = files_from(node);
            match lockfile_from(node) {
                Some(Ok(lock)) => found.lockfile = Some(lock),
                Some(Err(why)) => self.gaps.lock().unwrap().push(Gap {
                    area: crate::checks::AREA_LOCKFILE.into(),
                    repo: name.clone(),
                    status: 200,
                    message: crate::checks::lockfile_unread(why),
                    ..Default::default()
                }),
                None => {}
            }
            r.files = Some(found);
            let entries = node["workflows"]["entries"].as_array().cloned().unwrap_or_default();
            let files: Vec<&Value> = entries
                .iter()
                .filter(|e| {
                    let n = s(e, "name");
                    s(e, "type") == "blob" && (n.ends_with(".yml") || n.ends_with(".yaml"))
                })
                .collect();
            // A file GitHub cut short or would not return as text cannot be judged.
            let unreadable = files
                .iter()
                .filter(|e| {
                    // JSON-style (flow) workflow files are valid YAML that a line reader gets wrong.
                    e["object"]["text"].as_str().is_none_or(|t| t.trim_start_matches('\u{feff}').trim_start().starts_with('{'))
                        || e["object"]["isTruncated"].as_bool() == Some(true)
                })
                .count();
            if unreadable > 0 {
                self.gaps.lock().unwrap().push(Gap {
                    area: "Workflow files".into(),
                    repo: name.clone(),
                    status: 200,
                    message: format!(
                        "{unreadable} workflow file(s) were too large, not text or written as JSON, so this repository's workflows were not analysed."
                    ),
                    needed_scopes: String::new(),
                    ..Default::default()
                });
            } else {
                r.workflows = Some(
                    files
                        .iter()
                        .map(|e| WorkflowFile { path: format!(".github/workflows/{}", s(e, "name")), text: s(&e["object"], "text") })
                        .collect(),
                );
            }
        } else {
            self.gap(&name, "Repository files (workflows, CODEOWNERS, SECURITY.md, Dependabot, Renovate)", &files);
        }

        // Default-branch protection: classic rules, then rulesets.
        if r.empty || r.default_branch.is_empty() {
            r.protection_state = Protection::Unknown;
        } else {
            let branch = encode_segment(&r.default_branch);
            let p = self.gh.get(&format!("{base}/branches/{branch}/protection"));
            if p.ok() {
                r.protection_state = Protection::Protected;
                // The exemptions matter only where the rule blocks force pushes.
                if p.data["allow_force_pushes"]["enabled"].as_bool() == Some(false) {
                    let vars = json!({ "owner": owner, "name": short, "ref": format!("refs/heads/{}", r.default_branch) });
                    let resp = self.gh.graphql(FORCE_PUSH_QUERY, vars);
                    r.force_push_exempt = if resp.ok() {
                        match force_push_exempt(&resp.data) {
                            Ok((list, more)) => {
                                r.force_push_exempt_more = more;
                                Some(list)
                            }
                            Err(why) => {
                                self.gaps.lock().unwrap().push(Gap {
                                    area: crate::checks::AREA_FORCE_PUSH_EXEMPT.into(),
                                    repo: name.clone(),
                                    status: 200,
                                    message: why.into(),
                                    ..Default::default()
                                });
                                None
                            }
                        }
                    } else {
                        self.gap(&name, crate::checks::AREA_FORCE_PUSH_EXEMPT, &resp);
                        None
                    };
                }
                r.protection = Some(p.data);
            } else if p.status == 404 && p.message.contains("not protected") {
                r.protection_state = Protection::Unprotected;
            } else if p.status == 403 && p.message.contains("Upgrade") {
                // Private repositories on the Free plan cannot have protection at all.
                r.protection_state = Protection::Unprotected;
            } else {
                self.gap(&name, "Branch protection", &p);
            }
            match branch_rules(self.gh.paginate(&format!("{base}/rules/branches/{branch}"), None, BRANCH_RULES_LIMIT)) {
                Ok(rules) => r.rules = Some(rules),
                Err(why) => self.gap(&name, "Repository rulesets", &why),
            }
        }

        r.deploy_keys = self.list(&name, "Deploy keys", &format!("{base}/keys"), None).map(|v| {
            v.iter()
                .map(|k| DeployKey {
                    id: k["id"].as_u64().unwrap_or(0),
                    title: s(k, "title"),
                    read_only: b(k, "read_only").unwrap_or(false),
                    created_at: s(k, "created_at"),
                    last_used: k["last_used"].as_str().map(str::to_string),
                })
                .collect()
        });
        r.hooks = self.list(&name, "Repository webhooks", &format!("{base}/hooks"), None).map(|v| v.iter().map(hook).collect());
        r.outside_collaborators = self
            .list(&name, "Repository collaborators", &format!("{base}/collaborators?affiliation=outside"), None)
            .map(|v| v.iter().map(|u| Collaborator { login: s(u, "login"), role: s(u, "role_name") }).collect());

        // 204 means enabled; 404 "Vulnerability alerts are disabled." means disabled.
        // A bare 404 is what a caller without admin access gets, which says nothing.
        r.vulnerability_alerts = match alerts_setting(self.gh.get(&format!("{base}/vulnerability-alerts"))) {
            Ok(on) => Some(on),
            Err(why) => {
                self.gap(&name, "Dependabot alert setting", &why);
                None
            }
        };
        if r.is_public() {
            r.private_vulnerability_reporting = match reporting_setting(self.gh.get(&format!("{base}/private-vulnerability-reporting"))) {
                Ok(on) => Some(on),
                Err(why) => {
                    self.gap(&name, "Private vulnerability reporting", &why);
                    None
                }
            };
        }
        let cs = self.gh.get(&format!("{base}/code-scanning/default-setup"));
        r.code_scanning_default_setup = if cs.ok() {
            Some(s(&cs.data, "state"))
        } else if cs.status == 403 && (cs.message.contains("Security must be enabled") || cs.message.contains("not enabled")) {
            // GitHub Code Security is not enabled on this repository, so code scanning cannot run.
            // The response does not say whether the organization has bought it.
            Some("unavailable".into())
        } else {
            self.gap(&name, "Code scanning setup", &cs);
            None
        };

        // Actions
        r.actions_permissions = self.object(&name, "Repository Actions policy", &format!("{base}/actions/permissions"));
        let enabled = r.actions_permissions.as_ref().and_then(|p| b(p, "enabled")).unwrap_or(true);
        if enabled {
            r.actions_workflow = self.object(&name, "Workflow token defaults", &format!("{base}/actions/permissions/workflow"));
            r.selected_actions = self.selected_actions(
                &name,
                crate::checks::AREA_SELECTED_ACTIONS,
                &format!("{base}/actions/permissions/selected-actions"),
                r.actions_permissions.as_ref(),
            );
            r.secrets = self
                .list(&name, "Repository Actions secrets", &format!("{base}/actions/secrets"), Some("secrets"))
                .map(|v| v.iter().map(secret).collect());
            r.runners = self
                .list(&name, "Repository self-hosted runners", &format!("{base}/actions/runners"), Some("runners"))
                .map(|v| v.iter().map(runner).collect());
            // GitHub answers 422 for the approval policy on a private repository, and
            // the private-repository settings do not apply to a public one.
            if r.is_public() {
                r.fork_pr_approval = self.object(
                    &name,
                    "Fork pull request approval policy",
                    &format!("{base}/actions/permissions/fork-pr-contributor-approval"),
                );
            } else {
                r.fork_pr_private = self.object(
                    &name,
                    "Fork pull request settings",
                    &format!("{base}/actions/permissions/fork-pr-workflows-private-repos"),
                );
            }
        }
        r.environments = self.list(&name, "Deployment environments", &format!("{base}/environments"), Some("environments")).map(|v| {
            v.iter()
                .map(|e| {
                    let rules = e["protection_rules"].as_array().cloned().unwrap_or_default();
                    let has = |t: &str| rules.iter().any(|r| s(r, "type") == t);
                    Environment {
                        name: s(e, "name"),
                        required_reviewers: has("required_reviewers"),
                        wait_timer: has("wait_timer"),
                        branch_policy: e["deployment_branch_policy"].is_object() || has("branch_policy"),
                        admins_can_bypass: b(e, "can_admins_bypass").unwrap_or(true),
                    }
                })
                .collect()
        });
    }
}

/// The message for a first answer that did not come from GitHub's API: a web page (the API URL
/// is a site, such as `https://github.com` or an Enterprise Server without `/api/v3`) or a
/// redirect, which Shipshape does not follow. None for an answer that looks like the API's.
fn not_the_api(api_url: &str, resp: &Resp) -> Option<String> {
    let web_page = resp.message == crate::github::NOT_JSON;
    let redirected = (300..400).contains(&resp.status);
    (web_page || redirected).then(|| {
        let what = if redirected { format!(" (it redirected the request, HTTP {})", resp.status) } else { String::new() };
        format!("{api_url} did not answer like the GitHub API{what}; for GitHub Enterprise Server use https://HOST/api/v3")
    })
}

/// The message for an organization login GitHub does not know as an organization, from the
/// answer to `GET /users/{login}`: a personal account gets its own message.
fn org_not_found(org: &str, user: &Resp) -> String {
    if user.ok() && user.data.get("type").and_then(Value::as_str) == Some("User") {
        format!("`{org}` is a user account. Shipshape audits organizations.")
    } else {
        format!("organization `{org}` was not found, or the token cannot see it")
    }
}

/// The rules that apply to the default branch, from GitHub's answer. A list cut off at
/// [`BRANCH_RULES_LIMIT`] is not read: a missing rule could be the one that protects it.
fn branch_rules(resp: Resp) -> Result<Vec<Value>, Box<Resp>> {
    if resp.ok() && resp.truncated {
        let mut cut = resp;
        cut.status = 0;
        cut.message = format!("more than {BRANCH_RULES_LIMIT} rules; the list was not read in full");
        Err(Box::new(cut))
    } else if resp.ok() {
        resp.data.as_array().cloned().ok_or_else(|| Box::new(resp))
    } else if resp.status == 403 && resp.message.contains("Upgrade") {
        // Private repositories on the Free plan cannot have rulesets.
        Ok(Vec::new())
    } else {
        Err(Box::new(resp))
    }
}

/// A 2xx answer whose content did not say what was asked, with a reason for Coverage.
fn unsaid(mut resp: Resp, what: &str) -> Box<Resp> {
    if resp.ok() && resp.message.is_empty() {
        resp.message = format!("GitHub's answer did not say whether {what} (HTTP {})", resp.status);
    }
    Box::new(resp)
}

/// Whether Dependabot alerts are on: 204 means on; 404 "Vulnerability alerts are disabled."
/// means off. A bare 404 is what a caller without admin access gets, which says nothing.
fn alerts_setting(resp: Resp) -> Result<bool, Box<Resp>> {
    match resp.status {
        204 => Ok(true),
        404 if resp.message.to_ascii_lowercase().contains("disabled") => Ok(false),
        _ => Err(unsaid(resp, "Dependabot alerts are on (204) or off (404)")),
    }
}

/// Whether private vulnerability reporting is on, from `{"enabled": bool}`.
fn reporting_setting(resp: Resp) -> Result<bool, Box<Resp>> {
    match b(&resp.data, "enabled") {
        Some(on) if resp.ok() => Ok(on),
        _ => Err(unsaid(resp, "private vulnerability reporting is on")),
    }
}

/// Whether an owner and repository name can be put in a request as they are.
fn repo_name_ok(owner: &str, name: &str) -> bool {
    let ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && s != "."
            && s != ".."
            && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    ok(owner) && ok(name)
}

/// One advisory as Shipshape keeps it: one entry per affected package, summary cut to 200
/// characters. Withdrawn advisories and ids without GitHub's shape are left out.
fn action_advisories(v: &Value) -> Vec<ActionAdvisory> {
    let id = s(v, "ghsa_id");
    if !v["withdrawn_at"].is_null() || !crate::actions_supply::ghsa_ok(&id) {
        return Vec::new();
    }
    let vulns = v["vulnerabilities"].as_array().map(Vec::as_slice).unwrap_or_default();
    vulns
        .iter()
        .filter(|x| x["package"]["ecosystem"].as_str().is_none_or(|e| e == "actions"))
        .map(|x| ActionAdvisory {
            ghsa_id: id.clone(),
            cve_id: v["cve_id"].as_str().map(str::to_string),
            severity: s(v, "severity"),
            summary: s(v, "summary").chars().take(200).collect(),
            package: s(&x["package"], "name"),
            range: s(x, "vulnerable_version_range"),
            first_patched: x["first_patched_version"].as_str().map(str::to_string),
        })
        .collect()
}

/// One repository in a batched query: `(nameWithOwner, isArchived)`, or why it was not read.
type ArchivedAnswer = Result<(String, Option<bool>), &'static str>;

/// Each alias `a0`..`a{n-1}` of a batched repository query: its `nameWithOwner` and `isArchived`,
/// or why it was not read. A repository that does not resolve, or that this token may not read
/// (an SSO-protected organization), comes back null beside an error whose path names its alias,
/// and only that alias is unread. None when the whole batch is unread: a failed request, or an
/// error without a path.
fn archived_answers(status: u16, data: &Value, n: usize) -> Option<Vec<ArchivedAnswer>> {
    let errors = data["errors"].as_array().map(Vec::as_slice).unwrap_or_default();
    let per_alias = status == 422 && data["data"].is_object() && errors.iter().all(|e| e["path"].is_array());
    if !(200..300).contains(&status) && !per_alias {
        return None;
    }
    let answer = |k: usize| {
        let alias = format!("a{k}");
        let node = &data["data"][&alias];
        match errors.iter().find(|e| e["path"][0].as_str() == Some(&alias)) {
            Some(e) if e["type"].as_str() != Some("NOT_FOUND") => Err("GitHub returned an error for this repository"),
            _ if node.is_null() => Err("not found, or not visible to this token"),
            _ => Ok((s(node, "nameWithOwner"), b(node, "isArchived"))),
        }
    };
    Some((0..n).map(answer).collect())
}

/// ACT-017 and ACT-018: the published advisories for actions, whether each action's repository
/// is archived, and for an action with an advisory that a workflow pins to a commit, which
/// release tag points at that commit; for one used by a short tag whose verdict turns on where
/// the tag points now (`Supply::moves`), which full release shares the tag's commit. Reads only
/// public data; no permission is needed.
fn actions_supply(c: &Collector, snap: &mut Snapshot, say: &dyn Fn(&str)) {
    use crate::actions_supply::repo_of;
    use crate::checks::{AREA_ACTION_ADVISORIES, AREA_ACTION_REPOS};
    let mut uses: Vec<(String, String, bool)> = Vec::new();
    for f in snap.repos.iter().filter(|r| r.active()).flat_map(|r| r.workflows.iter().flatten()) {
        for (_, u) in crate::workflows::analyze(&f.text).uses {
            if let crate::workflows::Uses::Action { name, reference, pinned, .. } = u {
                uses.push((name, reference, pinned));
            }
        }
    }
    if uses.is_empty() {
        return;
    }
    say("actions: published advisories and archived repositories");
    let note = |area: &str, status: u16, message: String| {
        c.gaps.lock().unwrap().push(Gap { area: area.into(), status, message, ..Default::default() });
    };
    snap.action_advisories = c.list("", AREA_ACTION_ADVISORIES, "advisories?ecosystem=actions", None).and_then(|list| {
        if list.is_empty() && !crate::github::is_dotcom(c.gh.api_url()) {
            // Enterprise Server holds only the advisories synced from GitHub.com: empty is not "none".
            note(AREA_ACTION_ADVISORIES, 200, "This server returned no advisories for actions. GitHub Enterprise Server only has the advisories synced from GitHub.com, so this does not mean there are none.".into());
            return None;
        }
        // An advisory names an action by its whole path or its repository (`names`).
        let used: HashSet<String> = uses.iter().flat_map(|(name, ..)| [name.to_ascii_lowercase(), repo_of(name)]).collect();
        Some(list.iter().flat_map(action_advisories).filter(|a| used.contains(&a.package.to_ascii_lowercase())).collect())
    });

    let mut counts: HashMap<String, usize> = HashMap::new();
    for (name, ..) in &uses {
        *counts.entry(repo_of(name)).or_default() += 1;
    }
    let mut repos: Vec<&String> = counts.keys().collect();
    repos.sort();
    let mut out: Vec<ActionRepo> = repos.iter().map(|name| ActionRepo { name: name.to_string(), ..Default::default() }).collect();
    let mut valid: Vec<usize> = (0..out.len())
        .filter(|i| {
            let ok = out[*i].name.split_once('/').is_some_and(|(o, n)| repo_name_ok(o, n));
            if !ok {
                out[*i].note = "not a repository name Shipshape can look up".into();
                note(AREA_ACTION_REPOS, 200, format!("`{}`: {}, so whether it is archived is unknown.", out[*i].name, out[*i].note));
            }
            ok
        })
        .collect();
    // The most used first; the sort is stable, so ties stay in name order.
    valid.sort_by_key(|i| std::cmp::Reverse(counts[&out[*i].name]));
    if valid.len() > ACTION_REPO_LIMIT {
        let skipped = valid.split_off(ACTION_REPO_LIMIT);
        for i in &skipped {
            out[*i].note = format!("not looked up: Shipshape looks up at most {ACTION_REPO_LIMIT} action repositories in a scan");
        }
        note(AREA_ACTION_REPOS, 0, format!("{} of the {} action repositories in use were not looked up (at most {ACTION_REPO_LIMIT} in a scan, the most used first), so whether they are archived is unknown.", skipped.len(), out.len()));
    }
    for batch in valid.chunks(50) {
        let (mut fields, mut params, mut vars) = (Vec::new(), Vec::new(), serde_json::Map::new());
        for (k, i) in batch.iter().enumerate() {
            let (owner, name) = out[*i].name.split_once('/').expect("checked above");
            params.push(format!("$o{k}: String!, $n{k}: String!"));
            fields.push(format!("a{k}: repository(owner: $o{k}, name: $n{k}) {{ isArchived nameWithOwner }}"));
            vars.insert(format!("o{k}"), json!(owner));
            vars.insert(format!("n{k}"), json!(name));
        }
        let resp = c.gh.graphql(&format!("query({}) {{ {} }}", params.join(", "), fields.join(" ")), Value::Object(vars));
        let Some(answers) = archived_answers(resp.status, &resp.data, batch.len()) else {
            c.gap("", AREA_ACTION_REPOS, &resp);
            continue;
        };
        for (i, answer) in batch.iter().zip(answers) {
            let r = &mut out[*i];
            match answer {
                Ok((actual, archived)) if actual.eq_ignore_ascii_case(&r.name) => r.archived = archived,
                Ok((actual, _)) => {
                    let shown =
                        !actual.is_empty() && actual.chars().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '/'));
                    r.note = if shown { format!("renamed to {actual}") } else { "renamed".into() };
                }
                Err(why) => r.note = why.into(),
            }
            if r.archived.is_none() {
                if r.note.is_empty() {
                    r.note = "GitHub did not say whether it is archived".into();
                }
                note(AREA_ACTION_REPOS, 200, format!("`{}`: {}, so whether it is archived is unknown.", r.name, r.note));
            }
        }
    }

    // Commit pins of an action with an advisory, and short tags that may point at an affected
    // release: one read of the action's tags answers both.
    let pins = advised_pins(&uses, snap.action_advisories.as_deref().unwrap_or_default());
    let shorts = moving_short_tags(&uses, snap);
    release_tags(c, &mut out, &valid, &pins, &shorts);
    snap.action_repos = Some(out);
    c.gaps.lock().unwrap().extend(crate::checks::unmatched_versions(snap));
}

/// What the audit log calls an actor or a person that does not look like a login.
const NOT_A_LOGIN: &str = "(not a login)";

/// `YYYY-MM-DD` of a day number (days since 1970-01-01). Callers pass days near today, or a
/// date from GitHub that `audit_event` has bounded first.
fn day(days: i64) -> String {
    dates::iso(days.saturating_mul(86_400))[..10].to_string()
}

/// The latest time an audit log date may have: 9999-12-31T23:59:59Z, the last one `day` writes
/// in four digits. Anything outside 0 to this is not a date Shipshape keeps.
const LAST_AUDIT_SECS: f64 = 253_402_300_799.0;

/// Whether a refused audit log query would be refused for every other one too: GitHub turned
/// the token, role or plan away, or the rate limit is used up. A server error (5xx) or a
/// network failure (status 0) is about that one request.
fn audit_refused(resp: &Resp) -> bool {
    matches!(resp.status, 401 | 403 | 404) || resp.message.to_ascii_lowercase().contains("rate limit")
}

/// Reads the security-relevant changes of the last `EVENT_DAYS` days from the organization's
/// audit log for ORG-007: one `GET` per action in `AUDIT_ACTIONS`, one page each, then whether
/// each owner has any event in the last `OWNER_DAYS` days for IAM-012: one `GET` per owner, at
/// most `OWNER_LIMIT`. GitHub offers the API on GitHub Enterprise Cloud (and Enterprise
/// Server) to organization owners only, so nothing is sent on github.com's Free and Team plans
/// or for a scan that runs as a member, and a refused first query stops the rest. `fetch`
/// sends one `GET`; tests pass recorded answers.
fn audit_log(c: &Collector, snap: &mut Snapshot, only: &[String], say: &dyn Fn(&str), fetch: &dyn Fn(&str) -> Resp) {
    use crate::checks::audit::{audit_log_unavailable, AREA_AUDIT_LOG, AUDIT_ACTIONS, EVENTS_PER_ACTION, EVENT_DAYS};
    if audit_log_unavailable(snap) {
        return;
    }
    if snap.viewer.role.as_deref().is_some_and(|r| r != "admin") {
        let message = "Only organization owners can read the audit log, and this scan did not run as one.".to_string();
        c.gaps.lock().unwrap().push(Gap { area: AREA_AUDIT_LOG.into(), message, ..Default::default() });
        return;
    }
    say("audit log: security-relevant changes");
    let today = dates::parse_days(&snap.collected_at).unwrap_or_else(|| dates::now_secs() / 86_400);
    let (since, until) = (day(today - EVENT_DAYS), day(today));
    let owners: Option<HashSet<String>> =
        snap.members.as_ref().map(|m| m.iter().filter(|m| m.role == "admin").map(|m| m.login.to_ascii_lowercase()).collect());
    let wanted = |repo: &str| only.is_empty() || only.iter().any(|o| o.eq_ignore_ascii_case(repo));
    let mut log = AuditLog { since: since.clone(), ..Default::default() };
    let mut first = true;
    for (i, action) in AUDIT_ACTIONS.iter().enumerate() {
        // Only joins by people who are owners now are kept, which needs the owner list.
        if action.action == "org.add_member" && owners.is_none() {
            log.unread.push(action.action.into());
            continue;
        }
        let phrase = crate::advice::percent_encode(&format!("action:{} created:>={since}", action.action));
        let resp = fetch(&c.org_path(&format!("audit-log?include=web&per_page={EVENTS_PER_ACTION}&phrase={phrase}")));
        let Some(list) = resp.data.as_array().filter(|_| resp.ok()) else {
            let mut gap = resp.clone();
            if resp.ok() {
                gap.status = 200;
                gap.message = "the answer was not a list of audit log events".into();
            }
            if first && audit_refused(&resp) {
                // The same token and role would be refused every other query too, the owner
                // lookups included; this one row says why for both checks. A server error or
                // a malformed answer is about this query only, and the next one is sent.
                c.gap("", AREA_AUDIT_LOG, &audit_refusal(gap, snap));
                return;
            }
            if gap.message.to_ascii_lowercase().contains("rate limit") {
                // The rest would be refused the same way: one row for all of them. A join
                // left unread for lack of the owner list is not counted as one held back.
                let rest = &AUDIT_ACTIONS[i..];
                let held = rest[1..].iter().filter(|a| !(a.action == "org.add_member" && owners.is_none())).count();
                let kinds = if held == 1 { "kind" } else { "kinds" };
                gap.message = format!("`{}` and the {held} {kinds} of change after it: {}", action.action, gap.message);
                c.gap("", AREA_AUDIT_LOG, &gap);
                log.unread.extend(rest.iter().map(|a| a.action.to_string()));
                break;
            }
            gap.message = format!("`{}`: {}", action.action, gap.message);
            c.gap("", AREA_AUDIT_LOG, &gap);
            log.unread.push(action.action.into());
            continue;
        };
        first = false;
        if list.len() >= EVENTS_PER_ACTION && resp.has_next() {
            log.truncated.push(action.action.into());
        }
        for e in list.iter().filter_map(|v| audit_event(v, action, c.org, &since, &until)) {
            let kept = match action.target {
                crate::checks::audit::Target::User if action.action == "org.add_member" => {
                    owners.as_ref().is_some_and(|o| o.contains(&e.target.to_ascii_lowercase()))
                }
                // With --repo, changes to other repositories are left out; one with no usable name stays.
                crate::checks::audit::Target::Repo | crate::checks::audit::Target::RepoOrOrg => {
                    e.target.is_empty() || e.target.starts_with('(') || wanted(&e.target)
                }
                _ => true,
            };
            if kept {
                log.events.push(e);
            }
        }
    }
    snap.audit_log = Some(log);
    snap.owner_activity = owner_activity(c, snap, today, fetch);
}

/// IAM-012: whether each owner has any event in the audit log since `OWNER_DAYS` days ago, one
/// `GET` of one event each. Only logins that pass `is_audit_login` go into a search phrase.
fn owner_activity(c: &Collector, snap: &Snapshot, today: i64, fetch: &dyn Fn(&str) -> Resp) -> Option<OwnerActivity> {
    use crate::checks::audit::{is_audit_login, AREA_OWNER_ACTIVITY, OWNER_DAYS, OWNER_LIMIT};
    let note = |status: u16, message: String| {
        c.gaps.lock().unwrap().push(Gap { area: AREA_OWNER_ACTIVITY.into(), status, message, ..Default::default() });
    };
    let Some(members) = snap.members.as_ref().filter(|_| snap.viewer.role.is_some()) else {
        note(0, "The list of owners could not be read, so no owner was looked up in the audit log.".into());
        return None;
    };
    let since = day(today - OWNER_DAYS);
    let mut act = OwnerActivity { since: since.clone(), ..Default::default() };
    let owners: Vec<&str> = members.iter().filter(|m| m.role == "admin").map(|m| m.login.as_str()).collect();
    let (mut sent, mut over_limit, mut not_login) = (0, 0, 0);
    for (i, login) in owners.iter().enumerate() {
        if sent == OWNER_LIMIT {
            over_limit += 1;
            act.unread.push(login.to_string());
            continue;
        }
        if !is_audit_login(login) {
            not_login += 1;
            act.unread.push(login.to_string());
            continue;
        }
        sent += 1;
        let phrase = crate::advice::percent_encode(&format!("actor:{login} created:>={since}"));
        let resp = fetch(&c.org_path(&format!("audit-log?include=all&per_page=1&phrase={phrase}")));
        match resp.data.as_array().filter(|_| resp.ok()) {
            Some(list) => {
                act.checked += 1;
                if list.is_empty() {
                    act.inactive.push(login.to_string());
                }
            }
            // Refused before any owner was answered for: the rest would be too.
            None if act.checked == 0 && audit_refused(&resp) => {
                c.gap("", AREA_OWNER_ACTIVITY, &audit_refusal(resp, snap));
                return None;
            }
            None if resp.message.to_ascii_lowercase().contains("rate limit") => {
                let rest = &owners[i..];
                note(resp.status, format!("{} owners were not looked up: {}", rest.len(), resp.message));
                act.unread.extend(rest.iter().map(|l| l.to_string()));
                break;
            }
            None => {
                let mut gap = resp.clone();
                gap.message =
                    format!("`{login}`: {}", if resp.ok() { "the answer was not a list of audit log events" } else { &resp.message });
                c.gap("", AREA_OWNER_ACTIVITY, &gap);
                act.unread.push(login.to_string());
            }
        }
    }
    if over_limit > 0 {
        note(
            0,
            format!("{over_limit} of the {} owners were not looked up: Shipshape looks up at most {OWNER_LIMIT} in a scan.", owners.len()),
        );
    }
    if not_login > 0 {
        let were = if not_login == 1 { "was" } else { "were" };
        let why = "their login does not have a shape Shipshape puts in an audit log search";
        note(0, format!("{not_login} of the {} owners {were} not looked up: {why}.", owners.len()));
    }
    Some(act)
}

/// The Coverage row for a refused audit log read: GitHub's answer, with what the API needs.
fn audit_refusal(mut resp: Resp, snap: &Snapshot) -> Resp {
    if resp.message.to_ascii_lowercase().contains("rate limit") {
        return resp;
    }
    let plan = snap.org.get("plan").and_then(Value::as_str);
    let needs = "Only organization owners can read the audit log; a classic token needs the `read:audit_log` scope, a fine-grained token or GitHub App Administration (organization): read.";
    // Where the API is known to exist: Enterprise Cloud, or a server that is not github.com.
    let has_api = !crate::github::is_dotcom(&snap.api_url) || plan == Some("enterprise");
    resp.message = if has_api {
        format!("{} {needs}", resp.message.trim_end_matches('.')).trim().to_string()
    } else {
        format!("The audit log API needs GitHub Enterprise Cloud and an organization owner; if this organization is on Enterprise Cloud, the token needs `read:audit_log` (classic) or Administration (organization): read. GitHub answered: {}", resp.message)
    };
    // What GitHub's reference lists for the endpoint, when GitHub's answer did not name it. Not
    // where the plan is unknown: on Free or Team no scope or permission helps, and a fine-grained
    // token there most likely already has Administration (organization): read.
    if has_api && matches!(resp.status, 401 | 403 | 404) {
        if resp.needed_scopes.is_empty() {
            resp.needed_scopes = "read:audit_log".into();
        }
        if resp.needed_permissions.is_empty() {
            resp.needed_permissions = "organization_administration=read".into();
        }
    }
    resp
}

/// One audit log event as ORG-007 keeps it, or None when it is not the action asked for, falls
/// outside `since..=until`, or is a person's own SSH key. Only four fields are read; every
/// other one (keys, fingerprints, tokens, locations, IP addresses, old and new values) is left.
fn audit_event(v: &Value, action: &crate::checks::audit::AuditAction, org: &str, since: &str, until: &str) -> Option<AuditEvent> {
    use crate::checks::audit::{is_audit_login, Target};
    if v.get("action").and_then(Value::as_str) != Some(action.action) {
        return None;
    }
    // Unix time, in milliseconds in GitHub's examples; seconds are told apart by size. A value
    // that is not a time from 1970 to 9999 is hostile or broken: its date is left out.
    let date = ["created_at", "@timestamp"].iter().find_map(|k| v.get(*k).and_then(Value::as_f64)).and_then(|t| {
        let secs = if t > 1e11 { t / 1000.0 } else { t };
        (secs.is_finite() && (0.0..=LAST_AUDIT_SECS).contains(&secs)).then(|| day((secs as i64).div_euclid(86_400)))
    });
    if date.as_deref().is_some_and(|d| d < since || d > until) {
        return None;
    }
    let field = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
    let login = |s: &str| if is_audit_login(s) { s.to_string() } else { NOT_A_LOGIN.to_string() };
    let repo = || {
        let full = field("repo");
        let name = match full.split_once('/') {
            Some((owner, rest)) if owner.eq_ignore_ascii_case(org) => rest,
            _ => full,
        };
        let ok = !name.is_empty()
            && name.len() <= 140
            && name.chars().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '/'));
        if ok {
            name.to_string()
        } else {
            "(not a repository name)".to_string()
        }
    };
    let target = match action.target {
        Target::Org => String::new(),
        Target::User => login(field("user")),
        // A person's own SSH key is logged with no repository: not a deploy key.
        Target::Repo if field("repo").is_empty() && action.action == "public_key.create" => return None,
        Target::Repo if field("repo").is_empty() => "(repository not given)".to_string(),
        Target::RepoOrOrg if field("repo").is_empty() => String::new(),
        Target::Repo | Target::RepoOrOrg => repo(),
        Target::App(keys) => {
            let name = keys.iter().map(|k| field(k)).find(|s| !s.trim().is_empty()).unwrap_or("");
            crate::checks::repos::plain_name(name).chars().take(100).collect()
        }
    };
    Some(AuditEvent { action: action.action.to_string(), actor: login(field("actor")), date: date.unwrap_or_default(), target })
}

/// Reads the tags of each action in `order` (most used first) that has commit pins or moving
/// short tags to resolve, at most `ACTION_TAG_LIMIT` of them; a failed or cut-short read and
/// the actions past the limit are listed under Coverage, and their tags stay unread.
fn release_tags(
    c: &Collector,
    out: &mut [ActionRepo],
    order: &[usize],
    pins: &HashMap<String, Vec<String>>,
    shorts: &HashMap<String, BTreeSet<String>>,
) {
    let note = |status: u16, message: String| {
        let area = crate::checks::AREA_ACTION_TAGS.into();
        c.gaps.lock().unwrap().push(Gap { area, status, message, ..Default::default() });
    };
    let mut skipped = 0;
    let mut looked_up = 0;
    for &i in order {
        let r = &mut out[i];
        let (pins, shorts) = (pins.get(&r.name), shorts.get(&r.name));
        if (pins.is_none() && shorts.is_none()) || !r.note.is_empty() {
            continue;
        }
        if looked_up == ACTION_TAG_LIMIT {
            skipped += 1;
            continue;
        }
        looked_up += 1;
        let read_at = dates::iso(dates::now_secs());
        // `/tags` gives each tag's commit, also for an annotated tag; `git/matching-refs` would
        // give the tag object instead, and the releases list has no commits and no `v1`.
        let resp = c.gh.paginate(&format!("repos/{}/tags", r.name), None, ALERT_LIMIT);
        if !resp.ok() || resp.truncated {
            let why = if resp.ok() { format!("more than {ALERT_LIMIT} tags") } else { resp.message.clone() };
            note(if resp.ok() { 0 } else { resp.status }, format!("`{}`: {why}", r.name));
            continue;
        }
        let list = resp.data.as_array().map(Vec::as_slice).unwrap_or_default();
        (r.pinned_tags, r.short_tags) = read_tags(list, pins, shorts);
        r.tags_read_at = Some(read_at);
    }
    if skipped > 0 {
        note(0, format!("{skipped} actions with an advisory that a workflow pins to a commit or uses by a short tag were not looked up (release tags are read for at most {ACTION_TAG_LIMIT} actions in a scan, the most used first), so which release those commits and tags are is unknown."));
    }
}

/// A pinned commit and the release tag on it, None when none is (`ActionRepo::pinned_tags`).
type PinMap = BTreeMap<String, Option<String>>;
/// A short tag and what it points at (`ActionRepo::short_tags`).
type ShortMap = BTreeMap<String, crate::model::ShortTagRelease>;

/// What one read of an action's tags (`repos/{repo}/tags`) says: the release tag on each
/// pinned commit, and the full release each short tag points at. None for what was not asked.
fn read_tags(list: &[Value], pins: Option<&Vec<String>>, shorts: Option<&BTreeSet<String>>) -> (Option<PinMap>, Option<ShortMap>) {
    use crate::actions_supply::{release_for_short_tag, tag_for_commit};
    let tags: Vec<(&str, &str)> = list.iter().filter_map(|t| Some((t["name"].as_str()?, t["commit"]["sha"].as_str()?))).collect();
    let pinned = pins.map(|p| p.iter().map(|sha| (sha.clone(), tag_for_commit(&tags, sha).map(str::to_string))).collect());
    let short = shorts.map(|s| s.iter().map(|t| (t.clone(), release_for_short_tag(&tags, t))).collect());
    (pinned, short)
}

/// The short tags that workflows use an action by, by action repository (`repo_of`), whose
/// verdict turns on the release the tag points at now (`Supply::moves`). Only these are looked
/// up, to keep requests few.
fn moving_short_tags(uses: &[(String, String, bool)], snap: &Snapshot) -> HashMap<String, BTreeSet<String>> {
    let supply = crate::actions_supply::Supply::new(snap);
    let mut out: HashMap<String, BTreeSet<String>> = HashMap::new();
    for (name, reference, pinned) in uses {
        if !*pinned && supply.moves(name, reference) {
            out.entry(crate::actions_supply::repo_of(name)).or_default().insert(reference.clone());
        }
    }
    out
}

/// The commits that workflows pin an action with an advisory to, lowercased, by action
/// repository (`repo_of`). One pass over the uses.
fn advised_pins(uses: &[(String, String, bool)], advisories: &[ActionAdvisory]) -> HashMap<String, Vec<String>> {
    use crate::actions_supply::repo_of;
    let advised: HashSet<String> = advisories.iter().map(|a| a.package.to_ascii_lowercase()).collect();
    let mut pins: HashMap<String, Vec<String>> = HashMap::new();
    for (name, reference, pinned) in uses {
        let repo = repo_of(name);
        if *pinned && (advised.contains(&name.to_ascii_lowercase()) || advised.contains(&repo)) {
            pins.entry(repo).or_default().push(reference.to_ascii_lowercase());
        }
    }
    pins
}

/// Keep only the organization fields the checks and the report read. The full
/// object also carries the billing email and plan details, which are not needed.
fn trim_org(org: &Value) -> Value {
    const KEEP: &[&str] = &[
        "login",
        "name",
        "html_url",
        "two_factor_requirement_enabled",
        "default_repository_permission",
        "members_can_invite_outside_collaborators",
        "members_can_create_public_repositories",
        "members_can_change_repo_visibility",
        "members_can_delete_repositories",
        "members_can_fork_private_repositories",
        "members_can_create_public_pages",
        "dependabot_alerts_enabled_for_new_repositories",
        "secret_scanning_enabled_for_new_repositories",
        "secret_scanning_push_protection_enabled_for_new_repositories",
        "total_private_repos",
    ];
    let mut out = serde_json::Map::new();
    // Null when GitHub leaves the count out, so it can be told from a snapshot by an older
    // Shipshape, which did not keep it.
    out.insert("total_private_repos".to_string(), Value::Null);
    for key in KEEP {
        if let Some(v) = org.get(*key) {
            out.insert((*key).to_string(), v.clone());
        }
    }
    // Some settings only exist on some plans; keep the plan's name, nothing else about billing.
    if let Some(plan) = org["plan"]["name"].as_str() {
        out.insert("plan".to_string(), Value::String(plan.to_string()));
    }
    Value::Object(out)
}

fn installation(v: &Value) -> Installation {
    Installation {
        app_slug: s(v, "app_slug"),
        app_id: v["app_id"].as_u64().unwrap_or(0),
        repository_selection: s(v, "repository_selection"),
        permissions: v["permissions"]
            .as_object()
            .map(|m| m.iter().map(|(k, val)| (k.clone(), val.as_str().unwrap_or("").to_string())).collect())
            .unwrap_or_default(),
        created_at: s(v, "created_at"),
        updated_at: s(v, "updated_at"),
        suspended: !v["suspended_at"].is_null(),
    }
}

/// One open secret scanning alert. Fields are copied one by one, so nothing else GitHub sends
/// is kept: not the secret, not who pushed or reviewed it, not any comment or location.
fn secret_alert(a: &Value) -> Alert {
    Alert {
        repo: s(&a["repository"], "name"),
        severity: String::new(),
        title: s(a, "secret_type_display_name"),
        created_at: s(a, "created_at"),
        html_url: s(a, "html_url"),
        bypassed: b(a, "push_protection_bypassed"),
        validity: a["validity"].as_str().map(str::to_string),
        publicly_leaked: b(a, "publicly_leaked"),
        multi_repo: b(a, "multi_repo"),
    }
}

/// A closed alert from a push protection bypass: where, how it was closed and when. Nothing else.
/// The request filters with `is_bypassed=true`, but GitHub Enterprise Server 3.21 and earlier do
/// not document that parameter, so the alert's own `push_protection_bypassed` decides.
fn bypassed_closed(a: &Value) -> Option<BypassedClosed> {
    let resolution = s(a, "resolution");
    let kept = matches!(resolution.as_str(), "used_in_tests" | "false_positive") && b(a, "push_protection_bypassed") == Some(true);
    kept.then(|| BypassedClosed { repo: s(&a["repository"], "name"), resolution, resolved_at: s(a, "resolved_at") })
}

fn hook(v: &Value) -> Hook {
    let config = &v["config"];
    let insecure = match &config["insecure_ssl"] {
        Value::String(x) => x == "1",
        Value::Number(n) => n.as_i64() == Some(1),
        _ => false,
    };
    Hook {
        id: v["id"].as_u64().unwrap_or(0),
        active: b(v, "active").unwrap_or(true),
        events: v["events"].as_array().map(|a| a.iter().filter_map(|e| e.as_str().map(str::to_string)).collect()).unwrap_or_default(),
        target: redact_url(config["url"].as_str().unwrap_or("")),
        insecure_ssl: insecure,
        has_secret: config["secret"].as_str().map(|x| !x.is_empty()).unwrap_or(false),
        last_status: v["last_response"]["code"].as_i64(),
    }
}

/// The actors exempt from the force-push block, from a `FORCE_PUSH_QUERY` answer: kind and name
/// only, and how many more GitHub has than the first page holds. An error says why the answer
/// does not settle it.
fn force_push_exempt(data: &Value) -> Result<(Vec<ForcePushActor>, u64), &'static str> {
    let rule = &data["data"]["repository"]["ref"]["branchProtectionRule"];
    if !rule.is_object() {
        return Err("GitHub returned no branch protection rule for the default branch over GraphQL, so who is exempt from its force-push block is not known.");
    }
    // The REST answer said force pushes are blocked; a rule that allows them is a different answer.
    if rule["allowsForcePushes"].as_bool() != Some(false) {
        return Err(
            "GitHub's two answers about force pushes on the default branch disagree, so who is exempt from the block is not known.",
        );
    }
    let allowances = &rule["bypassForcePushAllowances"];
    let nodes =
        allowances["nodes"].as_array().ok_or("GitHub returned the branch protection rule without its list of who may force push.")?;
    let list: Vec<ForcePushActor> = nodes
        .iter()
        .map(|n| {
            let a = &n["actor"];
            let kind = s(a, "__typename");
            let name = if kind == "User" { s(a, "login") } else { s(a, "slug") };
            match kind.as_str() {
                "User" | "Team" | "App" => ForcePushActor { kind, name },
                // An exemption without its account: hidden from this token, or perhaps deleted.
                _ => ForcePushActor::default(),
            }
        })
        .collect();
    // Only exemptions without an account may be stale ones that let nobody push: not known.
    if !list.is_empty() && list.iter().all(|a| a.kind.is_empty()) {
        return Err("GitHub listed exemptions from the force-push block on the default branch without the accounts they belong to, so whether anyone is exempt is not known.");
    }
    let more = allowances["totalCount"].as_u64().unwrap_or(0).saturating_sub(list.len() as u64);
    Ok((list, more))
}

/// A ruleset's id, name, source and bypass list, and what GitHub said the account running the
/// scan may do with it. Only actor types, ids and modes are kept.
pub(crate) fn parse_ruleset(v: &Value) -> RulesetBypass {
    RulesetBypass {
        id: v["id"].as_u64().unwrap_or(0),
        name: s(v, "name"),
        source_type: s(v, "source_type"),
        // Only GitHub's documented values; anything else is not known.
        viewer_bypass: v["current_user_can_bypass"]
            .as_str()
            .filter(|m| matches!(*m, "always" | "pull_requests_only" | "never" | "exempt"))
            .map(str::to_string),
        read_here: false,
        actors: v["bypass_actors"].as_array().map(|a| {
            a.iter()
                .map(|x| {
                    let mode = s(x, "bypass_mode");
                    BypassActor {
                        actor_type: s(x, "actor_type"),
                        actor_id: x["actor_id"].as_u64(),
                        // GitHub's documented default.
                        bypass_mode: if mode.is_empty() { "always".into() } else { mode },
                    }
                })
                .collect()
        }),
    }
}

/// Keeps the three fields of a selected-actions answer. A list with anything but
/// strings in it is not kept, so it reads as unread rather than shorter than it is.
fn selected_actions(v: &Value) -> SelectedActions {
    SelectedActions {
        github_owned_allowed: b(v, "github_owned_allowed"),
        verified_allowed: b(v, "verified_allowed"),
        patterns_allowed: v["patterns_allowed"]
            .as_array()
            .and_then(|list| list.iter().map(|p| p.as_str().map(str::to_string)).collect::<Option<Vec<_>>>()),
    }
}

fn secret(v: &Value) -> Secret {
    Secret { name: s(v, "name"), created_at: s(v, "created_at"), updated_at: s(v, "updated_at"), visibility: s(v, "visibility") }
}

fn runner(v: &Value) -> Runner {
    Runner {
        name: s(v, "name"),
        os: s(v, "os"),
        status: s(v, "status"),
        runner_group_id: v["runner_group_id"].as_u64(),
        ephemeral: b(v, "ephemeral"),
    }
}

fn runner_group(v: &Value) -> RunnerGroup {
    RunnerGroup {
        id: v["id"].as_u64().unwrap_or(0),
        name: s(v, "name"),
        visibility: s(v, "visibility"),
        default: b(v, "default").unwrap_or(false),
        inherited: b(v, "inherited").unwrap_or(false),
        allows_public_repositories: b(v, "allows_public_repositories"),
        inherited_allows_public_repositories: b(v, "inherited_allows_public_repositories"),
        restricted_to_workflows: b(v, "restricted_to_workflows").unwrap_or(false),
        public_repositories: None,
    }
}

/// ACT-016 needs a group's repository list only when the group holds organization
/// runners, may be used by public repositories and is limited to selected repositories.
/// Groups open to all repositories need no list.
fn needs_repository_list(g: &RunnerGroup, runners: &[Runner]) -> bool {
    g.visibility == "selected" && g.allows_public() == Some(true) && runners.iter().any(|r| r.runner_group_id == Some(g.id))
}

/// Names of the public, unarchived repositories in a list of repository objects.
fn public_unarchived(list: &[Value]) -> Vec<String> {
    list.iter().map(base_repo).filter(|r| r.is_public() && !r.archived && !r.disabled).map(|r| r.name).collect()
}

/// The progress text after `n` of `total` repositories. A terminal gets one line rewritten
/// in place; a log (CI) gets a whole line roughly every tenth of the way (every repository
/// when there are fewer than 20) instead of carriage returns.
pub(crate) fn progress_line(n: usize, total: usize, tty: bool) -> Option<String> {
    if tty {
        return Some(format!("\r  inspecting repositories {n}/{total}   "));
    }
    (n == total || n.is_multiple_of((total / 10).max(1))).then(|| format!("  inspecting repositories {n}/{total}\n"))
}

/// Keep only `scheme://host[:port]` of a webhook URL. Paths and query strings
/// often carry tokens, and userinfo always does.
pub fn redact_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return String::new();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or("");
    // Credentials containing `/`, `?` or `#` would end up on the wrong side of
    // the split above. If what is left does not look like a host, keep nothing.
    let plain = !host.is_empty() && !rest.contains('@') || authority.contains('@');
    let hostlike = host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'));
    if plain && hostlike {
        format!("{}://{}", scheme.to_ascii_lowercase(), host)
    } else {
        format!("{}://[not shown]", scheme.to_ascii_lowercase())
    }
}

/// Percent-encode one URL path segment (branch names may contain `/`, `#`, ...).
fn encode_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for byte in seg.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_web_page_or_a_redirect_is_not_the_api() {
        // A wrong --api-url (https://github.com, an Enterprise Server without /api/v3) answers
        // with a web page; this used to say "could not reach ...: the response was not valid JSON".
        let page = Resp::failed(crate::github::NOT_JSON.into());
        let why = not_the_api("https://github.com", &page).unwrap();
        assert_eq!(why, "https://github.com did not answer like the GitHub API; for GitHub Enterprise Server use https://HOST/api/v3");
        // A 404 web page too, not "organization not found".
        let html_404 = Resp::answer(404, Value::Null, crate::github::NOT_JSON);
        assert!(not_the_api("https://ghe.example.com", &html_404).is_some());
        let moved = Resp::answer(302, Value::Null, "GitHub answered with a redirect (HTTP 302), which Shipshape does not follow");
        assert!(not_the_api("https://ghe.example.com", &moved).unwrap().contains("HTTP 302"));
        // The API's own refusals are left to the usual messages.
        assert!(not_the_api("https://api.github.com", &Resp::answer(404, json!({"message": "Not Found"}), "Not Found")).is_none());
        assert!(not_the_api("https://api.github.com", &Resp::failed("network error: timeout".into())).is_none());
    }

    #[test]
    fn a_personal_account_is_named_as_one() {
        let user = Resp::answer(200, json!({"login": "kai_fictional", "type": "User"}), "");
        assert_eq!(org_not_found("kai_fictional", &user), "`kai_fictional` is a user account. Shipshape audits organizations.");
        for other in [Resp::answer(404, Value::Null, "Not Found"), Resp::answer(200, json!({"type": "Organization"}), "")] {
            assert_eq!(org_not_found("acme_fictional", &other), "organization `acme_fictional` was not found, or the token cannot see it");
        }
    }

    #[test]
    fn a_cut_off_rule_list_is_a_gap_not_a_short_list() {
        let mut cut = Resp::answer(200, json!([{"type": "pull_request"}]), "");
        cut.truncated = true;
        let why = branch_rules(cut).unwrap_err();
        assert_eq!((why.status, why.message.as_str()), (0, "more than 1000 rules; the list was not read in full"));
        assert_eq!(branch_rules(Resp::answer(200, json!([{"type": "deletion"}]), "")).unwrap().len(), 1);
        assert!(branch_rules(Resp::answer(403, Value::Null, "Upgrade to GitHub Pro")).unwrap().is_empty());
        assert_eq!(branch_rules(Resp::answer(404, Value::Null, "Not Found")).unwrap_err().status, 404);
        assert!(branch_rules(Resp::answer(200, json!({"not": "a list"}), "")).is_err());
    }

    #[test]
    fn a_2xx_that_does_not_answer_the_question_says_why() {
        // These used to reach Coverage as status 200 with an empty reason.
        let why = alerts_setting(Resp::answer(200, json!({}), "")).unwrap_err();
        assert_eq!(why.status, 200);
        assert!(why.message.starts_with("GitHub's answer did not say whether Dependabot alerts"), "{}", why.message);
        assert_eq!(alerts_setting(Resp::answer(204, Value::Null, "")).ok(), Some(true));
        assert_eq!(alerts_setting(Resp::answer(404, Value::Null, "Vulnerability alerts are disabled.")).ok(), Some(false));
        // A bare 404 keeps GitHub's own message.
        assert_eq!(alerts_setting(Resp::answer(404, Value::Null, "Not Found")).unwrap_err().message, "Not Found");

        let why = reporting_setting(Resp::answer(200, json!({"other": true}), "")).unwrap_err();
        assert!(why.message.starts_with("GitHub's answer did not say whether private vulnerability reporting"), "{}", why.message);
        assert_eq!(reporting_setting(Resp::answer(200, json!({"enabled": false}), "")).ok(), Some(false));
        assert_eq!(reporting_setting(Resp::answer(403, Value::Null, "Forbidden")).unwrap_err().message, "Forbidden");

        // Any other 2xx recorded as a gap gets a reason too.
        let c = Collector { gh: &GitHub::offline(), org: "acme_fictional", gaps: Mutex::new(Vec::new()) };
        c.gap("api", "Some area", &Resp::answer(200, Value::Null, ""));
        assert!(!c.gaps.lock().unwrap()[0].message.is_empty());
    }

    #[test]
    fn redacts_webhook_urls() {
        assert_eq!(redact_url("https://hooks.example.com/services/T0/B0/secret?token=abc"), "https://hooks.example.com");
        assert_eq!(redact_url("https://user:pa/ss@hooks.example.com/x"), "https://[not shown]");
        assert_eq!(redact_url("https://tok#en@h/"), "https://[not shown]");
        assert_eq!(redact_url("https://user:pass@hooks.example.com:8443/x"), "https://hooks.example.com:8443");
        assert_eq!(redact_url("http://user:pw@ci.internal:8080/hook"), "http://ci.internal:8080");
        assert_eq!(redact_url("not a url"), "");
    }

    #[test]
    fn encodes_branch_names() {
        assert_eq!(encode_segment("release/1.0"), "release%2F1.0");
        assert_eq!(encode_segment("main"), "main");
    }

    #[test]
    fn trim_org_keeps_the_private_repository_count() {
        let org = trim_org(&json!({"login": "a", "total_private_repos": 4, "billing_email": "x@y"}));
        assert_eq!(org["total_private_repos"], 4);
        assert!(org.get("billing_email").is_none(), "{org}");
        // Left out by GitHub: recorded as null, not as zero.
        assert_eq!(trim_org(&json!({"login": "a"})).get("total_private_repos"), Some(&Value::Null));
    }

    #[test]
    fn hook_never_keeps_the_secret_or_path() {
        let h = hook(&json!({"id": 7, "active": true, "events": ["push"],
            "config": {"url": "https://x.example/abc?key=1", "insecure_ssl": "1", "secret": "********"},
            "last_response": {"code": 500}}));
        assert_eq!(h.target, "https://x.example");
        assert!(h.insecure_ssl && h.has_secret);
        assert_eq!(h.last_status, Some(500));
    }

    #[test]
    fn secret_alert_never_keeps_the_secret_names_or_comments() {
        let user = json!({"login": "pusher-login"});
        let raw = json!({"repository": {"name": "web"}, "secret_type_display_name": "Stripe API Key",
            "created_at": "2026-01-01T00:00:00Z", "html_url": "https://github.com/o/web/security/secret-scanning/1",
            "secret": "sk_live_SECRETVALUE", "validity": "active", "publicly_leaked": true, "multi_repo": false,
            "push_protection_bypassed": true, "push_protection_bypassed_at": "2026-01-01T00:00:00Z",
            "push_protection_bypassed_by": user, "push_protection_bypass_request_reviewer": {"login": "reviewer-login"},
            "push_protection_bypass_request_comment": "COMMENT-ONE", "push_protection_bypass_request_reviewer_comment": "COMMENT-TWO",
            "resolution_comment": "COMMENT-THREE", "closure_request_comment": "COMMENT-FOUR", "resolved_by": user,
            "first_location_detected": {"path": "config/LOCATION.env"}});
        let a = secret_alert(&raw);
        assert_eq!(
            (a.validity.as_deref(), a.publicly_leaked, a.multi_repo, a.bypassed),
            (Some("active"), Some(true), Some(false), Some(true))
        );
        let closed =
            bypassed_closed(&json!({"resolution": "used_in_tests", "resolved_at": "2026-02-01T00:00:00Z", "repository": {"name": "web"},
            "push_protection_bypassed": true, "secret": "sk_live_SECRETVALUE", "resolution_comment": "COMMENT-THREE", "push_protection_bypassed_by": user}))
            .unwrap();
        let snap = Snapshot { secret_alerts: Some(vec![a]), bypassed_closed: Some(vec![closed]), ..Default::default() };
        let text = serde_json::to_string(&snap).unwrap();
        for never in ["SECRETVALUE", "pusher-login", "reviewer-login", "COMMENT", "LOCATION"] {
            assert!(!text.contains(never), "{never} kept: {text}");
        }
        // Unknown validity is kept as GitHub said it, and a missing field stays unknown.
        assert_eq!(secret_alert(&json!({"validity": "unknown"})).validity.as_deref(), Some("unknown"));
        assert_eq!(secret_alert(&json!({})).publicly_leaked, None);
        // Only the two resolutions the check is about are kept.
        assert!(bypassed_closed(&json!({"resolution": "revoked", "push_protection_bypassed": true})).is_none());
        // A server that ignores `is_bypassed` (GitHub Enterprise Server 3.21 and earlier) returns
        // alerts a reviewer closed that were never bypassed. They are not kept.
        for bypassed in [json!(false), Value::Null] {
            let a = json!({"resolution": "false_positive", "resolved_at": "2026-02-01T00:00:00Z",
                "repository": {"name": "web"}, "push_protection_bypassed": bypassed});
            assert!(bypassed_closed(&a).is_none(), "{a}");
        }
    }

    #[test]
    fn progress_lines_in_a_log_are_sparse() {
        assert_eq!(progress_line(1, 100, false), None);
        assert_eq!(progress_line(10, 100, false).as_deref(), Some("  inspecting repositories 10/100\n"));
        assert!(progress_line(100, 100, false).is_some());
        assert!(progress_line(1, 3, false).is_some());
        assert_eq!((1..=100).filter_map(|n| progress_line(n, 100, false)).count(), 10);
        assert_eq!((1..=7).filter_map(|n| progress_line(n, 7, false)).count(), 7);
        for (n, total) in [(1, 100), (10, 100), (1, 3), (5, 5)] {
            assert!(progress_line(n, total, true).unwrap().starts_with('\r'));
        }
    }

    #[test]
    fn files_from_reads_dependabot_and_renovate() {
        let f = files_from(&json!({"isEmpty": false, "co2": {"id": "x"}, "ren4": {"id": "y"}}));
        assert!(f.codeowners && !f.security_md && !f.dependabot_yml);
        assert_eq!(f.renovate, Some(true));
        let none = files_from(&json!({}));
        assert!(!none.codeowners && !none.dependabot_yml);
        assert_eq!(none.renovate, Some(false), "read and absent, not unknown");
        assert!(files_from(&json!({"dep2": {"id": "z"}})).dependabot_yml);
        assert_eq!(files_from(&json!({"ren10": null, "ren7": {"id": "w"}})).renovate, Some(true));
        assert_eq!(files_from(&json!({"ren1": null})).renovate, Some(false));
    }

    #[test]
    fn files_from_notes_an_actions_lockfile() {
        let lock = |names: &[&str]| {
            let entries: Vec<Value> = names.iter().map(|n| json!({"name": n, "type": "blob"})).collect();
            files_from(&json!({"workflows": {"entries": entries}})).actions_lock
        };
        assert_eq!(lock(&["ci.yml", "actions.lock"]), Some(true));
        assert_eq!(lock(&["ci.yml", "actions.lock.yml"]), Some(false));
        assert_eq!(files_from(&json!({"workflows": null})).actions_lock, Some(false), "no workflows directory");
        let old: Files = serde_json::from_str(r#"{"codeowners": true}"#).unwrap();
        assert_eq!(old.actions_lock, None, "not looked for");
    }

    #[test]
    fn lockfile_from_reads_the_lockfile_out_of_the_workflows_tree() {
        let sha = "cccccccccccccccccccccccccccccccccccccccc";
        let text = format!("version: v0.0.3\nworkflows:\n  .github/workflows/ci.yml:\n    - vendor_fictional/x@v1\ndependencies:\n  vendor_fictional/x@v1:\n    ref: v1\n    commit: sha1-{sha}\n    owner_id: 1\n    repo_id: 2\n");
        let node = |entries: Value| json!({"workflows": {"entries": entries}});
        let blob = |name: &str, object: Value| json!({"name": name, "type": "blob", "object": object});
        let whole = blob("actions.lock", json!({"text": text, "isTruncated": false}));
        let lock = lockfile_from(&node(json!([whole]))).unwrap().unwrap();
        assert_eq!(lock.lookup(".github/workflows/ci.yml", "vendor_fictional/x", "v1"), crate::lockfile::Locked::Commit(sha));
        assert!(lockfile_from(&node(json!([blob("ci.yml", json!({"text": "on: push"}))]))).is_none());
        assert!(lockfile_from(&json!({"workflows": null})).is_none());
        // Found, but not read: unknown, with a reason for Coverage.
        for (name, entries) in [
            ("cut short", json!([blob("actions.lock", json!({"text": text, "isTruncated": true}))])),
            ("not text", json!([blob("actions.lock", json!({"text": null, "isTruncated": false}))])),
            ("another letter case", json!([blob("Actions.lock", json!({"text": text, "isTruncated": false}))])),
            ("a directory", json!([{"name": "actions.lock", "type": "tree", "object": {}}])),
            ("not a lockfile", json!([blob("actions.lock", json!({"text": "<html>", "isTruncated": false}))])),
        ] {
            let why = lockfile_from(&node(entries)).unwrap().unwrap_err();
            assert!(!why.is_empty() && !why.contains('<'), "{name}: {why}");
        }
    }

    // Q5, Q22: a refused read becomes a Coverage gap with advice to widen the
    // token. Areas no check reads must not be asked for, or that advice changes nothing.
    #[test]
    fn org_settings_reads_only_what_a_check_uses() {
        let gh = GitHub::offline();
        let c = Collector { gh: &gh, org: "acme_fictional", gaps: Mutex::new(Vec::new()) };
        let mut snap = Snapshot::default();
        org_settings(&c, &mut snap);
        assert_eq!(gh.calls(), 0, "nothing is sent");
        let areas: Vec<String> = c.gaps.into_inner().unwrap().into_iter().map(|g| g.area).collect();
        assert!(areas.iter().any(|a| a == "Organization Actions policy"), "{areas:?}");
        assert!(areas.iter().any(|a| a == crate::checks::AREA_ORG_ROLES), "{areas:?}");
        assert!(snap.org_roles.is_none(), "a refused role list is unread, not empty");
        for unused in RETIRED_AREAS {
            assert!(!areas.iter().any(|a| a == unused), "{unused} is still read: {areas:?}");
        }
    }

    /// A recorded page of `GET /orgs/{org}/credential-authorizations`, in GitHub's documented
    /// shape, for a fictional organization. Every value that must never be kept is marked.
    fn recorded_authorizations() -> Value {
        json!([
            {"login": "kai_fictional", "credential_id": 9101, "credential_type": "personal access token",
             "token_last_eight": "LASTEIGHT", "credential_authorized_at": "2025-03-10T09:00:00Z", "scopes": ["repo", "admin:org"],
             "credential_accessed_at": "2026-10-30T08:00:00Z", "authorized_credential_id": 5501,
             "authorized_credential_note": "NOTE-TEXT", "authorized_credential_expires_at": null},
            {"login": "robin_fictional", "credential_id": 9102, "credential_type": "personal access token",
             "token_last_eight": "LASTEIGHT", "credential_authorized_at": "2026-09-01T09:00:00Z", "scopes": [],
             "credential_accessed_at": null, "authorized_credential_id": 5502,
             "authorized_credential_note": "NOTE-TEXT", "authorized_credential_expires_at": "2027-03-01T00:00:00Z"},
            {"login": "lee_fictional", "credential_id": 9103, "credential_type": "SSH key", "fingerprint": "fictional-fp-old-laptop",
             "credential_authorized_at": "2024-10-15T09:00:00Z", "credential_accessed_at": null, "authorized_credential_id": 5503,
             "authorized_credential_title": "TITLE-TEXT"},
            {"login": "sam_fictional", "credential_id": 9104, "credential_type": "OAuth app token", "token_last_eight": "LASTEIGHT",
             "credential_authorized_at": "2026-01-01T00:00:00Z", "credential_accessed_at": null, "authorized_credential_id": 5504},
            {"login": "sam_fictional", "credential_id": 9105, "credential_type": "GitHub app token", "token_last_eight": "LASTEIGHT",
             "credential_authorized_at": "2026-01-01T00:00:00Z", "credential_accessed_at": null, "authorized_credential_id": 5505},
            {"login": "sam_fictional", "credential_id": 9106, "credential_type": "passkey of the future",
             "credential_authorized_at": "2026-01-01T00:00:00Z", "credential_accessed_at": null, "authorized_credential_id": 5506}
        ])
    }

    /// Runs `sso_access` with a recorded answer; returns it, the gaps, and the REST paths asked
    /// for. Nothing is sent: the client is offline and the list is served from the recorded
    /// answer. `sso_access` has no GraphQL to send: the linked identities come from `read_saml`.
    fn sso_with(api_url: &str, plan: Option<&str>, rest: Resp) -> (SsoAccess, Vec<Gap>, Vec<String>) {
        let gh =
            if api_url == "https://api.github.com" { GitHub::offline() } else { GitHub::new("t".into(), api_url).unwrap().quiet(true) };
        let c = Collector { gh: &gh, org: "acme_fictional", gaps: Mutex::new(Vec::new()) };
        let mut snap = Snapshot::default();
        if let Some(p) = plan {
            snap.org = json!({"plan": p});
        }
        let mut paths = Vec::new();
        let mut rest = Some(rest);
        let out = sso_access(&c, &snap, &mut |path| {
            paths.push(path.to_string());
            rest.take().expect("the list is read once")
        });
        assert_eq!(gh.calls(), 0, "nothing reaches the network");
        (out, c.gaps.into_inner().unwrap(), paths)
    }

    const DOTCOM: &str = "https://api.github.com";

    #[test]
    fn sso_authorizations_keep_only_ids_logins_scopes_dates_and_fingerprints() {
        let rest = Resp::answer(200, recorded_authorizations(), "");
        let (out, gaps, paths) = sso_with(DOTCOM, Some("enterprise"), rest);
        assert!(gaps.is_empty(), "{gaps:?}");
        assert_eq!(paths, ["orgs/acme_fictional/credential-authorizations"], "paginate adds per_page; it is not asked for twice");
        assert_eq!(out.unrecognised, 1, "an unknown credential type is unread, not dropped");
        let list = out.credentials.clone().unwrap();
        assert_eq!(
            list.iter().map(|k| (k.login.as_str(), k.kind.as_str())).collect::<Vec<_>>(),
            [("kai_fictional", "token"), ("robin_fictional", "token"), ("lee_fictional", "ssh_key")]
        );
        let classic = &list[0];
        assert_eq!(
            (classic.credential_id, classic.key_id, classic.no_expiry, classic.expires_at.as_deref()),
            (9101, Some(5501), Some(true), None)
        );
        assert_eq!((classic.last_used.as_deref(), classic.no_use_recorded), (Some("2026-10-30T08:00:00Z"), Some(false)));
        assert_eq!(classic.scopes, ["repo", "admin:org"]);
        let expiring = &list[1];
        assert_eq!((expiring.no_expiry, expiring.expires_at.as_deref()), (Some(false), Some("2027-03-01T00:00:00Z")));
        assert_eq!((expiring.last_used.as_deref(), expiring.no_use_recorded), (None, Some(true)));
        let key = &list[2];
        assert_eq!((key.fingerprint.as_deref(), key.no_expiry, key.no_use_recorded), (Some("fictional-fp-old-laptop"), None, Some(true)));
        let snap = Snapshot { sso: Some(out), ..Default::default() };
        let text = serde_json::to_string(&snap).unwrap();
        for never in ["LASTEIGHT", "NOTE-TEXT", "TITLE-TEXT", "token_last_eight", "note", "title", "9104", "9105"] {
            assert!(!text.contains(never), "{never} kept: {text}");
        }
    }

    #[test]
    fn a_left_out_date_is_unsaid_and_a_null_one_is_none() {
        let entry = |extra: Value| {
            let mut v = json!({"login": "kai_fictional", "credential_id": 1, "credential_type": "personal access token",
                "credential_authorized_at": "2026-01-01T00:00:00Z"});
            v.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            match sso_credential(&v) {
                Listed::Kept(k) => k,
                other => panic!("{other:?}"),
            }
        };
        let absent = entry(json!({}));
        assert_eq!((absent.no_expiry, absent.no_use_recorded), (None, None), "GitHub did not say");
        let null = entry(json!({"authorized_credential_expires_at": null, "credential_accessed_at": null}));
        assert_eq!((null.no_expiry, null.no_use_recorded), (Some(true), Some(true)));
        let odd = entry(json!({"authorized_credential_expires_at": 5, "credential_accessed_at": false}));
        assert_eq!((odd.no_expiry, odd.no_use_recorded), (None, None), "not a date and not null: unsaid");
        // An SSH key has no expiry to judge, whatever GitHub sends.
        let mut key =
            json!({"login": "lee_fictional", "credential_id": 2, "credential_type": "SSH key", "authorized_credential_expires_at": null});
        let Listed::Kept(k) = sso_credential(&key) else { panic!() };
        assert_eq!(k.no_expiry, None);
        // A hostile fingerprint is not kept; the key is still listed by its id.
        key["fingerprint"] = json!("fp`<script>");
        let Listed::Kept(k) = sso_credential(&key) else { panic!() };
        assert_eq!(k.fingerprint, None);
        for broken in [
            json!({"credential_type": "SSH key", "credential_id": 3}),
            json!({"credential_type": "SSH key", "login": "x"}),
            json!({"login": "x", "credential_id": 4}),
        ] {
            assert_eq!(sso_credential(&broken), Listed::Unrecognised, "{broken}");
        }
    }

    #[test]
    fn nothing_is_asked_for_off_enterprise_cloud() {
        for (api, plan, want) in [
            (DOTCOM, Some("free"), SsoSkip::Plan),
            (DOTCOM, Some("team"), SsoSkip::Plan),
            ("https://ghe.example.com/api/v3", Some("enterprise"), SsoSkip::Server),
            ("https://ghe.example.com/api/v3", None, SsoSkip::Server),
        ] {
            let (out, gaps, paths) = sso_with(api, plan, Resp::answer(500, Value::Null, ""));
            assert_eq!(out.skipped, Some(want), "{api} {plan:?}");
            assert!(paths.is_empty() && gaps.is_empty(), "{api} {plan:?}: {paths:?}");
        }
        // An unknown plan, and GHE.com, are asked.
        for (api, plan) in [(DOTCOM, None), (DOTCOM, Some("business_plus")), ("https://api.octocorp.ghe.com", Some("enterprise"))] {
            let (out, _, paths) = sso_with(api, plan, Resp::answer(200, json!([]), ""));
            assert_eq!((out.skipped, paths.len()), (None, 1), "{api} {plan:?}");
        }
    }

    #[test]
    fn a_refused_list_is_passed_on_as_github_said_it() {
        let (out, gaps, _) = sso_with(DOTCOM, Some("enterprise"), Resp::answer(403, Value::Null, "Must be an organization owner"));
        assert!(out.credentials.is_none());
        assert_eq!(
            gaps.iter().map(|g| (g.area.as_str(), g.status, g.message.as_str())).collect::<Vec<_>>(),
            [(crate::checks::AREA_SSO_CREDENTIALS, 403, "Must be an organization owner")]
        );
    }

    #[test]
    fn a_list_that_may_be_incomplete_is_a_gap_not_a_short_list() {
        let read = |rest: Resp| sso_with(DOTCOM, Some("enterprise"), rest);
        // Exactly 100 with no link onward: GitHub may not have linked the next page.
        let hundred: Vec<Value> =
            (0..100).map(|i| json!({"login": "kai_fictional", "credential_id": i, "credential_type": "SSH key"})).collect();
        let (out, gaps, _) = read(Resp::answer(200, Value::Array(hundred.clone()), ""));
        assert!(out.credentials.is_none());
        assert!(gaps[0].area == crate::checks::AREA_SSO_CREDENTIALS && gaps[0].message.contains("may continue"), "{gaps:?}");
        let (out, gaps, _) = read(Resp::answer(200, Value::Array(hundred[..99].to_vec()), ""));
        assert_eq!((out.credentials.map(|l| l.len()), gaps.len()), (Some(99), 0));
        // Cut off at the list limit.
        let mut cut = Resp::answer(200, json!([{"login": "kai_fictional", "credential_id": 1, "credential_type": "SSH key"}]), "");
        cut.truncated = true;
        let (out, gaps, _) = read(cut);
        assert!(out.credentials.is_none() && gaps[0].message.contains("not read in full"), "{gaps:?}");
        // GitHub's own answer for an organization without the list is passed on as it is.
        for (status, message) in [(404, "Not Found"), (422, "SAML SSO is not enabled")] {
            let (out, gaps, _) = read(Resp::answer(status, Value::Null, message));
            assert!(out.credentials.is_none());
            assert_eq!((gaps[0].status, gaps[0].message.as_str()), (status, message));
        }
    }

    /// A page of identities as GitHub answers the single sign-on query. Constructed from the
    /// public GraphQL schema; the logins are fictional. Each node also carries fields Shipshape
    /// does not ask for (a name ID, emails, the provider's issuer), to show they are not kept.
    fn identities(nodes: Value, next: Option<&str>) -> Resp {
        let provider = json!({
            "issuer": "https://idp.example/issuer-fictional",
            "ssoUrl": "https://idp.example/sso-fictional",
            "idpCertificate": "MIIC-fictional-certificate",
            "externalIdentities": {
                "pageInfo": {"hasNextPage": next.is_some(), "endCursor": next},
                "nodes": nodes,
            }
        });
        Resp::answer(200, json!({"data": {"organization": {"samlIdentityProvider": provider}}}), "")
    }

    fn identity(login: Option<&str>, saml: bool) -> Value {
        let saml = saml.then(|| json!({"__typename": "ExternalIdentitySamlAttributes", "nameId": "secret-name-id@idp.example", "emails": [{"value": "someone@idp.example"}]}));
        json!({"samlIdentity": saml, "user": login.map(|l| json!({"login": l}))})
    }

    #[test]
    fn single_sign_on_keeps_only_whether_there_is_a_provider_and_who_linked() {
        use crate::checks::{AREA_SAML, AREA_SAML_IDENTITIES};
        // No provider at organization level.
        let none = Resp::answer(200, json!({"data": {"organization": {"samlIdentityProvider": null}}}), "");
        let (saml, gap) = read_saml(|_| none.clone());
        assert_eq!(saml, Some(Saml { provider: false, linked: None }));
        assert!(gap.is_none());

        // Two pages: an identity no member has claimed, and a SCIM identity without SAML attributes.
        let mut asked: Vec<Option<String>> = Vec::new();
        let (saml, gap) = read_saml(|after| {
            asked.push(after.map(str::to_string));
            match after {
                None => identities(json!([identity(Some("ana_fictional"), true), identity(None, true)]), Some("c1")),
                Some(_) => identities(json!([identity(Some("ben_fictional"), false), identity(Some("cy_fictional"), true)]), None),
            }
        });
        assert!(gap.is_none());
        assert_eq!(asked, [None, Some("c1".to_string())]);
        let saml = saml.unwrap();
        assert_eq!(saml, Saml { provider: true, linked: Some(vec!["ana_fictional".into(), "cy_fictional".into()]) });
        let mut snap = Snapshot { saml: Some(saml), ..Default::default() };
        snap.ip_allow_list = ip_allow_list(
            &json!({"data": {"organization": {"ipAllowListEnabledSetting": "ENABLED", "ipAllowListEntries": {"nodes": [{"allowListValue": "192.0.2.0/24"}]}}}}),
        );
        let stored = serde_json::to_string(&snap).unwrap();
        for never in ["issuer", "idp.example", "certificate", "name-id", "nameId", "emails", "192.0.2.0", "ssoUrl"] {
            assert!(!stored.contains(never), "{never} reached the snapshot: {stored}");
        }

        // Refused outright: not read, with a gap in the provider's area.
        let refused = Resp::answer(422, Value::Null, "Resource not accessible by integration");
        let (saml, gap) = read_saml(|_| refused.clone());
        assert_eq!(saml, None);
        assert_eq!(gap.map(|(a, r)| (a, r.status)), Some((AREA_SAML, 422)));

        // Refused on a later page: the provider is known, the list is not.
        let (saml, gap) = read_saml(|after| match after {
            None => identities(json!([identity(Some("ana_fictional"), true)]), Some("c1")),
            Some(_) => refused.clone(),
        });
        assert_eq!(saml, Some(Saml { provider: true, linked: None }));
        assert_eq!(gap.map(|(a, r)| (a, r.status)), Some((AREA_SAML_IDENTITIES, 422)));
    }

    #[test]
    fn identities_that_could_not_be_read_in_full_are_not_kept() {
        use crate::checks::AREA_SAML_IDENTITIES;
        // A cursor GitHub has already given: reading on would loop.
        let (saml, gap) = read_saml(|_| identities(json!([identity(Some("ana_fictional"), true)]), Some("same")));
        assert_eq!(saml, Some(Saml { provider: true, linked: None }));
        let (area, resp) = gap.unwrap();
        assert_eq!((area, resp.status), (AREA_SAML_IDENTITIES, 0));
        assert!(resp.message.contains("did not advance"), "{}", resp.message);

        // More identities than are read.
        let mut pages = 0;
        let (saml, gap) = read_saml(|_| {
            pages += 1;
            let nodes: Vec<Value> = (0..100).map(|i| identity(Some(&format!("u{i}_fictional")), true)).collect();
            identities(Value::Array(nodes), Some(&format!("c{pages}")))
        });
        assert_eq!(pages, ALERT_LIMIT / 100);
        assert_eq!(saml, Some(Saml { provider: true, linked: None }));
        let (area, resp) = gap.unwrap();
        assert_eq!((area, resp.status), (AREA_SAML_IDENTITIES, 0));
        assert!(resp.message.contains("more than 5000"), "{}", resp.message);

        // Empty pages that each say there is another, with a new cursor every time: stopped at
        // the first, not followed until the rate limit runs out.
        let mut pages = 0;
        let (saml, gap) = read_saml(|_| {
            pages += 1;
            assert!(pages <= 20_000, "read_saml did not stop after {pages} empty pages");
            identities(json!([]), Some(&format!("c{pages}")))
        });
        assert_eq!(pages, 1);
        assert_eq!(saml, Some(Saml { provider: true, linked: None }));
        let (area, resp) = gap.unwrap();
        assert_eq!((area, resp.status), (AREA_SAML_IDENTITIES, 200));
        assert!(resp.message.contains("empty page"), "{}", resp.message);
        // Short pages with a new cursor every time: no more pages than a full list needs.
        let mut pages = 0;
        let (saml, gap) = read_saml(|_| {
            pages += 1;
            assert!(pages <= 20_000, "read_saml did not stop after {pages} short pages");
            identities(json!([identity(Some(&format!("u{pages}_fictional")), true)]), Some(&format!("c{pages}")))
        });
        assert_eq!(pages, ALERT_LIMIT / 100 + 2);
        assert_eq!(saml, Some(Saml { provider: true, linked: None }));
        let (area, resp) = gap.unwrap();
        assert_eq!((area, resp.status), (AREA_SAML_IDENTITIES, 0));
        assert!(resp.message.contains("more than"), "{}", resp.message);

        // An answer without its page information, or without the list.
        let bare =
            Resp::answer(200, json!({"data": {"organization": {"samlIdentityProvider": {"externalIdentities": {"nodes": []}}}}}), "");
        assert_eq!(read_saml(|_| bare.clone()).0, Some(Saml { provider: true, linked: None }));
        let no_list = Resp::answer(200, json!({"data": {"organization": {"samlIdentityProvider": {}}}}), "");
        assert_eq!(read_saml(|_| no_list.clone()).0, Some(Saml { provider: true, linked: None }));
    }

    #[test]
    fn ip_allow_list_and_enterprise_owners_keep_a_setting_and_a_count() {
        let ip = |v: Value| ip_allow_list(&json!({"data": {"organization": {"ipAllowListEnabledSetting": v}}}));
        assert_eq!(ip(json!("ENABLED")), Some(IpAllowList { enabled: true }));
        assert_eq!(ip(json!("DISABLED")), Some(IpAllowList { enabled: false }));
        assert_eq!(ip(json!("SOMETHING_NEW")), None, "an unknown value is not read as off");
        assert_eq!(ip(Value::Null), None);
        let owners = |v: Value| enterprise_owners(&json!({"data": {"organization": {"enterpriseOwners": {"totalCount": v}}}}));
        assert_eq!(owners(json!(3)), Some(3));
        assert_eq!(owners(json!(0)), Some(0));
        assert_eq!(owners(json!("3")), None);
    }

    #[test]
    fn identity_settings_are_asked_for_by_host() {
        use crate::checks::{AREA_ENTERPRISE_OWNERS, AREA_IP_ALLOW_LIST, AREA_SAML};
        let on_plan = |api: &str, plan: Option<&str>| {
            let gh = GitHub::offline_at(api);
            let c = Collector { gh: &gh, org: "acme_fictional", gaps: Mutex::new(Vec::new()) };
            let mut snap = Snapshot::default();
            if let Some(plan) = plan {
                snap.org = json!({ "plan": plan });
            }
            org_identity(&c, &mut snap);
            assert_eq!(gh.calls(), 0, "nothing is sent");
            assert!(snap.saml.is_none() && snap.ip_allow_list.is_none() && snap.enterprise_owners.is_none(), "refused is unread");
            c.gaps.into_inner().unwrap().into_iter().map(|g| g.area).collect::<Vec<_>>()
        };
        let areas = |api: &str| on_plan(api, None);
        assert_eq!(areas("https://api.github.com"), [AREA_SAML, AREA_IP_ALLOW_LIST, AREA_ENTERPRISE_OWNERS]);
        assert_eq!(on_plan("https://api.github.com", Some("enterprise")), [AREA_SAML, AREA_IP_ALLOW_LIST, AREA_ENTERPRISE_OWNERS]);
        // Free and Team cannot have SAML single sign-on: not asked, so no Coverage row for it.
        for plan in ["free", "team"] {
            assert_eq!(on_plan("https://api.github.com", Some(plan)), [AREA_IP_ALLOW_LIST, AREA_ENTERPRISE_OWNERS], "{plan}");
        }
        // GHE.com uses Enterprise Managed Users: no organization identity provider to read.
        assert_eq!(areas("https://api.octocorp.ghe.com"), [AREA_IP_ALLOW_LIST, AREA_ENTERPRISE_OWNERS]);
        // GitHub Enterprise Server sets these for the whole instance.
        assert!(areas("https://ghe.example.com/api/v3").is_empty());
        for area in [AREA_SAML, AREA_IP_ALLOW_LIST, AREA_ENTERPRISE_OWNERS] {
            assert!(!RETIRED_AREAS.contains(&area), "{area}");
        }
    }

    #[test]
    fn identity_queries_are_reads_that_ask_for_no_identity_details() {
        for q in [SAML_QUERY, IP_ALLOW_LIST_QUERY, ENTERPRISE_OWNERS_QUERY] {
            assert!(q.trim_start().starts_with("query"), "{q}");
            for field in ["issuer", "ssoUrl", "idpCertificate", "nameId", "emails", "allowListValue", "attributes", "nodes { login"] {
                assert!(!q.contains(field), "{field} is asked for in {q}");
            }
        }
    }

    #[test]
    fn selected_actions_are_read_only_for_a_selected_policy() {
        let gh = GitHub::offline();
        let c = Collector { gh: &gh, org: "acme_fictional", gaps: Mutex::new(Vec::new()) };
        let path = c.org_path("actions/permissions/selected-actions");
        for policy in [None, Some(json!({"allowed_actions": "all"})), Some(json!({"allowed_actions": "local_only"}))] {
            assert!(c.selected_actions("", "Allowed", &path, policy.as_ref()).is_none());
        }
        assert!(c.gaps.lock().unwrap().is_empty(), "nothing is asked for unless the policy is `selected`");
        let selected = json!({"allowed_actions": "selected"});
        assert!(c.selected_actions("web-app", "Allowed", &path, Some(&selected)).is_none());
        let gaps = c.gaps.into_inner().unwrap();
        assert_eq!(gaps.iter().map(|g| (g.area.as_str(), g.repo.as_str())).collect::<Vec<_>>(), [("Allowed", "web-app")]);
    }

    #[test]
    fn selected_actions_keep_only_three_fields() {
        let v = json!({"github_owned_allowed": true, "verified_allowed": false, "patterns_allowed": ["*", "!octo-org/x@*"],
            "url": "https://example.test"});
        let sel = selected_actions(&v);
        assert_eq!((sel.github_owned_allowed, sel.verified_allowed), (Some(true), Some(false)));
        assert_eq!(sel.patterns_allowed.as_deref(), Some(&["*".to_string(), "!octo-org/x@*".to_string()][..]));
        assert!(selected_actions(&json!({"patterns_allowed": ["a/b", 3]})).patterns_allowed.is_none(), "not all strings: unread");
        assert!(selected_actions(&json!({})).patterns_allowed.is_none());
        assert_eq!(selected_actions(&json!({"patterns_allowed": []})).patterns_allowed, Some(vec![]));
    }

    // Q22: a snapshot from an older version still carries those gaps; `report` drops them.
    #[test]
    fn retired_gaps_are_dropped_from_older_snapshots() {
        let gap = |area: &str, repo: &str| Gap { area: area.into(), repo: repo.into(), status: 404, ..Default::default() };
        let mut snap = Snapshot {
            gaps: vec![gap("Organization rulesets", ""), gap("Teams", ""), gap("Organization Actions policy", ""), gap("Teams", "api")],
            ..Default::default()
        };
        drop_retired_gaps(&mut snap);
        let left: Vec<(&str, &str)> = snap.gaps.iter().map(|g| (g.area.as_str(), g.repo.as_str())).collect();
        assert_eq!(left, [("Organization Actions policy", ""), ("Teams", "api")]);
    }

    #[test]
    fn runner_and_runner_group_fields() {
        let r = runner(
            &json!({"id": 3, "name": "b", "os": "linux", "status": "online", "runner_group_id": 7, "ephemeral": true, "labels": []}),
        );
        assert_eq!((r.runner_group_id, r.ephemeral), (Some(7), Some(true)));
        let bare = runner(&json!({"name": "b"}));
        assert_eq!((bare.runner_group_id, bare.ephemeral), (None, None), "left out is not false");

        let g = runner_group(&json!({"id": 7, "name": "farm", "visibility": "selected", "default": false, "inherited": true,
            "allows_public_repositories": false, "inherited_allows_public_repositories": true, "restricted_to_workflows": true,
            "selected_workflows": ["x"], "runners_url": "https://api.github.com/x"}));
        assert_eq!((g.id, g.name.as_str(), g.visibility.as_str()), (7, "farm", "selected"));
        assert!(g.inherited && g.restricted_to_workflows && !g.default);
        assert_eq!(g.allows_public(), Some(true), "the enterprise setting applies to an inherited group");
        assert_eq!(runner_group(&json!({"id": 1, "inherited": false, "inherited_allows_public_repositories": true})).allows_public(), None);
    }

    #[test]
    fn repository_lists_are_read_only_where_act_016_needs_them() {
        let runners = [Runner { runner_group_id: Some(7), ..Default::default() }];
        let group = |visibility: &str, public: Option<bool>| RunnerGroup {
            id: 7,
            visibility: visibility.into(),
            allows_public_repositories: public,
            ..Default::default()
        };
        assert!(needs_repository_list(&group("selected", Some(true)), &runners));
        assert!(!needs_repository_list(&group("all", Some(true)), &runners), "open to all: no list needed");
        assert!(!needs_repository_list(&group("selected", Some(false)), &runners));
        assert!(!needs_repository_list(&group("selected", None), &runners), "unknown either way");
        assert!(!needs_repository_list(&RunnerGroup { id: 8, ..group("selected", Some(true)) }, &runners), "no organization runners in it");

        let list = [
            json!({"name": "site", "private": false, "visibility": "public"}),
            json!({"name": "old", "private": false, "visibility": "public", "archived": true}),
            json!({"name": "api", "private": true, "visibility": "private"}),
            json!({"name": "tools", "private": false}),
        ];
        assert_eq!(public_unarchived(&list), ["site", "tools"]);
    }

    #[test]
    fn role_assignments_keep_logins_slugs_and_how_they_are_held() {
        let u = role_user(&json!({"login": "noor_fictional", "id": 5, "email": "x@example.com", "assignment": "indirect",
            "inherited_from": [{"slug": "platform", "name": "Platform"}, {"name": "no slug"}]}));
        assert_eq!((u.login.as_str(), u.assignment.as_str()), ("noor_fictional", "indirect"));
        assert_eq!(u.inherited_from, ["platform"]);
        assert!(role_user(&json!({"login": "a", "assignment": "direct"})).inherited_from.is_empty());

        let t = role_team(&json!({"slug": "web", "assignment": "indirect", "parent": {"slug": "platform"}}));
        assert_eq!((t.slug.as_str(), t.assignment.as_str(), t.parent.as_str()), ("web", "indirect", "platform"));
        assert_eq!(role_team(&json!({"slug": "web", "assignment": "direct", "parent": null})).parent, "");

        let r = org_role(&json!({"id": 8, "name": "all_repo_admin", "base_role": "admin", "source": "Predefined", "permissions": []}));
        assert_eq!((r.name.as_str(), r.base_role.as_str(), r.source.as_str()), ("all_repo_admin", "admin", "Predefined"));
        assert!(r.users.is_none() && r.teams.is_none(), "holders are unread until listed");
        assert_eq!(org_role(&json!({"name": "x", "base_role": null})).base_role, "");
    }

    #[test]
    fn force_push_exemptions_keep_kind_and_name_only() {
        let answer = |rule: Value| json!({"data": {"repository": {"ref": {"branchProtectionRule": rule}}}});
        let (list, more) =
            force_push_exempt(&answer(json!({"allowsForcePushes": false, "bypassForcePushAllowances": {"totalCount": 4, "nodes": [
                {"actor": {"__typename": "User", "login": "kai_fictional", "email": "kai@example.com", "id": "U_1"}},
                {"actor": {"__typename": "Team", "slug": "release", "name": "Release"}},
                {"actor": {"__typename": "App", "slug": "deployer", "name": "Deployer"}},
                {"actor": null}
            ]}})))
            .unwrap();
        let pairs: Vec<(&str, &str)> = list.iter().map(|a| (a.kind.as_str(), a.name.as_str())).collect();
        assert_eq!(pairs, [("User", "kai_fictional"), ("Team", "release"), ("App", "deployer"), ("", "")]);
        assert_eq!(more, 0);
        assert!(!serde_json::to_string(&list).unwrap().contains("example.com"));

        let empty = answer(json!({"allowsForcePushes": false, "bypassForcePushAllowances": {"totalCount": 0, "nodes": []}}));
        assert_eq!(force_push_exempt(&empty), Ok((vec![], 0)));
        // More than the first page holds: how many more is kept.
        let cut = answer(json!({"allowsForcePushes": false, "bypassForcePushAllowances": {"totalCount": 130, "nodes": [
            {"actor": {"__typename": "User", "login": "kai_fictional"}}
        ]}}));
        assert_eq!(force_push_exempt(&cut).map(|(l, more)| (l.len(), more)), Ok((1, 129)));
        // Only exemptions without an account (perhaps deleted ones): not known, never a failure.
        let ghosts = answer(json!({"allowsForcePushes": false, "bypassForcePushAllowances": {"nodes": [{"actor": null}, {"actor": {}}]}}));
        assert!(force_push_exempt(&ghosts).is_err());
        // No rule, answers that disagree, or no list: not read, never an empty list.
        assert!(force_push_exempt(&answer(Value::Null)).is_err());
        assert!(force_push_exempt(&json!({"data": {"repository": {"ref": null}}})).is_err());
        assert!(force_push_exempt(&answer(json!({"allowsForcePushes": true, "bypassForcePushAllowances": {"nodes": []}}))).is_err());
        assert!(force_push_exempt(&answer(json!({"allowsForcePushes": false}))).is_err());
    }

    #[test]
    fn parse_ruleset_with_and_without_bypass_actors() {
        let v = json!({"id": 7, "name": "n", "source_type": "Organization",
            "bypass_actors": [{"actor_type": "OrganizationAdmin", "actor_id": null, "bypass_mode": "always"}]});
        let r = parse_ruleset(&v);
        assert_eq!((r.id, r.name.as_str(), r.source_type.as_str()), (7, "n", "Organization"));
        let actors = r.actors.unwrap();
        assert_eq!(actors.len(), 1);
        assert_eq!(
            (actors[0].actor_type.as_str(), actors[0].actor_id, actors[0].bypass_mode.as_str()),
            ("OrganizationAdmin", None, "always")
        );

        let hidden = parse_ruleset(&json!({"id": 7, "name": "n", "source_type": "Organization"}));
        assert!(hidden.actors.is_none(), "a missing list is not an empty one");
        assert_eq!(parse_ruleset(&json!({"id": 8, "bypass_actors": []})).actors.unwrap().len(), 0);

        let default_mode = parse_ruleset(&json!({"id": 9, "bypass_actors": [{"actor_type": "RepositoryRole", "actor_id": 5}]}));
        let a = &default_mode.actors.unwrap()[0];
        assert_eq!((a.actor_id, a.bypass_mode.as_str()), (Some(5), "always"));
    }

    #[test]
    fn parse_ruleset_keeps_only_githubs_documented_answers_about_the_viewer() {
        for mode in ["always", "pull_requests_only", "never", "exempt"] {
            let r = parse_ruleset(&json!({"id": 7, "current_user_can_bypass": mode}));
            assert_eq!(r.viewer_bypass.as_deref(), Some(mode));
            assert!(!r.read_here, "set by the collector, not by the answer");
        }
        for other in [json!("sometimes"), json!("Never"), json!(1), Value::Null, json!(["always"])] {
            assert_eq!(parse_ruleset(&json!({"id": 7, "current_user_can_bypass": other})).viewer_bypass, None, "{other}");
        }
        assert_eq!(parse_ruleset(&json!({"id": 7})).viewer_bypass, None);
        // Nothing else from the answer is kept: no logins, names of teams or apps, or links.
        let r = parse_ruleset(&json!({"id": 7, "name": "n", "current_user_can_bypass": "never",
            "_links": {"html": {"href": "https://github.example/x"}}, "bypass_actors": [{"actor_type": "Team", "actor_id": 3, "name": "SECRET-TEAM"}]}));
        let kept = serde_json::to_string(&r).unwrap();
        assert!(!kept.contains("SECRET-TEAM") && !kept.contains("github.example"), "{kept}");
    }

    #[test]
    fn the_viewers_answer_belongs_to_the_repository_the_ruleset_was_read_through() {
        let gh = GitHub::offline();
        let c = Collector { gh: &gh, org: "acme_fictional", gaps: Mutex::new(Vec::new()) };
        let repo = |name: &str| Repo { name: name.into(), full_name: format!("acme_fictional/{name}"), ..Default::default() };
        let mut repos = vec![repo("api"), repo("web"), repo("docs")];
        // Ruleset 7 (hidden list) is read through `web`, ruleset 8 through `api`; `docs` shares 7.
        let distinct = vec![(8, "acme_fictional/api".to_string()), (7, "acme_fictional/web".to_string())];
        let fetched = vec![
            Resp::answer(
                200,
                json!({"id": 8, "name": "repo-rules", "source_type": "Repository", "bypass_actors": [], "current_user_can_bypass": "always"}),
                "",
            ),
            Resp::answer(
                200,
                json!({"id": 7, "name": "org-baseline", "source_type": "Organization", "current_user_can_bypass": "never"}),
                "",
            ),
        ];
        c.place_rulesets(&mut repos, vec![(0, vec![7, 8]), (1, vec![7]), (2, vec![7])], &distinct, &fetched);
        let here = |r: &Repo| r.ruleset_bypass.as_ref().unwrap().iter().map(|k| (k.id, k.read_here)).collect::<Vec<_>>();
        assert_eq!(here(&repos[0]), [(7, false), (8, true)]);
        assert_eq!(here(&repos[1]), [(7, true)]);
        assert_eq!(here(&repos[2]), [(7, false)]);
        assert!(repos.iter().all(|r| r.ruleset_bypass.as_ref().unwrap().iter().all(|k| k.viewer_bypass.is_some())));
        // The hidden organization list is still a Coverage gap in each repository: the answer about
        // the viewer does not stand in for it.
        let gaps = c.gaps.into_inner().unwrap();
        assert_eq!(gaps.iter().filter(|g| g.area == "Ruleset bypass lists" && g.status == 403).count(), 3, "{gaps:?}");
    }

    #[test]
    fn advisories_keep_only_what_the_checks_need() {
        let long = "x".repeat(300);
        let v = json!({"ghsa_id": "GHSA-r79c-pqj3-577x", "cve_id": null, "severity": "high", "summary": long,
            "description": "full text", "withdrawn_at": null, "vulnerabilities": [
                {"package": {"ecosystem": "actions", "name": "super-linter/super-linter"}, "vulnerable_version_range": ">= 6.0.0, < 8.3.1", "first_patched_version": "8.3.1"},
                {"package": {"ecosystem": "actions", "name": "super-linter/super-linter/slim"}, "vulnerable_version_range": ">= 6.0.0, < 8.3.1", "first_patched_version": null}]});
        let list = action_advisories(&v);
        assert_eq!(
            list.iter().map(|a| a.package.as_str()).collect::<Vec<_>>(),
            ["super-linter/super-linter", "super-linter/super-linter/slim"]
        );
        assert_eq!((list[0].summary.len(), list[0].cve_id.as_deref(), list[1].first_patched.as_deref()), (200, None, None));
        assert!(!serde_json::to_string(&list).unwrap().contains("full text"));
        let mut withdrawn = v.clone();
        withdrawn["withdrawn_at"] = json!("2025-01-01T00:00:00Z");
        assert!(action_advisories(&withdrawn).is_empty());
        let mut odd = v;
        odd["ghsa_id"] = json!("GHSA-<b>");
        assert!(action_advisories(&odd).is_empty());
    }

    #[test]
    fn failed_supply_lookups_are_unknown_not_clear() {
        let gh = GitHub::offline();
        let c = Collector { gh: &gh, org: "acme_fictional", gaps: Mutex::new(Vec::new()) };
        let mut snap = crate::demo::snapshot();
        snap.action_advisories = None;
        snap.action_repos = None;
        actions_supply(&c, &mut snap, &|_| {});
        assert_eq!(gh.calls(), 0, "nothing is sent");
        assert!(snap.action_advisories.is_none(), "a refused advisory list is unread, not empty");
        let repos = snap.action_repos.as_ref().unwrap();
        assert!(repos.iter().all(|r| r.archived.is_none()), "{repos:?}");
        snap.gaps = c.gaps.into_inner().unwrap();
        let areas: Vec<&str> = snap.gaps.iter().map(|g| g.area.as_str()).collect();
        assert!(areas.contains(&"Actions advisory database") && areas.contains(&"Action repositories"), "{areas:?}");
        let audit = crate::checks::run(&snap);
        for id in ["ACT-017", "ACT-018"] {
            let f = audit.findings.iter().find(|f| f.id == id).unwrap();
            assert_eq!(f.status, crate::checks::Status::Unknown, "{id}");
            assert!(f.note.contains("could not be read (see Coverage)"), "{id}: {}", f.note);
            assert!(!f.note.contains("older version"), "{id}: {}", f.note);
        }
    }

    #[test]
    fn an_error_on_one_action_repository_leaves_the_rest_of_the_batch_read() {
        let data = json!({"data": {"a0": {"nameWithOwner": "actions/create-release", "isArchived": true}, "a1": null, "a2": null,
            "a3": {"nameWithOwner": "x/y", "isArchived": null}},
            "errors": [{"type": "NOT_FOUND", "path": ["a1"]}, {"type": "FORBIDDEN", "path": ["a2"]}]});
        let got = archived_answers(422, &data, 4).unwrap();
        assert_eq!(got[0], Ok(("actions/create-release".to_string(), Some(true))));
        assert_eq!(got[1], Err("not found, or not visible to this token"));
        assert_eq!(got[2], Err("GitHub returned an error for this repository"));
        assert_eq!(got[3], Ok(("x/y".to_string(), None)), "no answer is not archived=false");
        let pathless = json!({"data": data["data"].clone(), "errors": [{"type": "RATE_LIMITED"}]});
        assert!(archived_answers(422, &pathless, 4).is_none());
        assert!(archived_answers(502, &json!({}), 4).is_none());
    }

    #[test]
    fn advised_pins_are_grouped_by_repository_in_one_pass() {
        let adv = |package: &str| ActionAdvisory { package: package.into(), ..Default::default() };
        let sha = |c: char| c.to_string().repeat(40);
        let uses = vec![
            ("Tj-Actions/Changed-Files".to_string(), sha('A'), true),
            ("tj-actions/changed-files".to_string(), "v40".to_string(), false),
            ("super-linter/super-linter/slim".to_string(), sha('b'), true),
            ("super-linter/super-linter".to_string(), sha('c'), true),
            ("other/action".to_string(), sha('d'), true),
        ];
        let pins = advised_pins(&uses, &[adv("tj-actions/changed-files"), adv("Super-Linter/super-linter/slim")]);
        assert_eq!(pins.len(), 2, "{pins:?}");
        assert_eq!(pins["tj-actions/changed-files"], [sha('a')]);
        // An advisory on a sub-action names that path only, not the repository's other uses.
        assert_eq!(pins["super-linter/super-linter"], [sha('b')]);
    }

    #[test]
    fn action_lookups_stop_at_their_limit_and_say_so() {
        let gh = GitHub::offline();
        let c = Collector { gh: &gh, org: "acme_fictional", gaps: Mutex::new(Vec::new()) };
        let mut snap = crate::demo::snapshot();
        let mut text = "on: push\njobs:\n  a:\n    steps:\n".to_string();
        for i in 0..ACTION_REPO_LIMIT + 5 {
            text += &format!("      - uses: o{i}/a@v1\n");
        }
        // The most used action is looked up even though its name sorts last.
        text += &"      - uses: zz/most-used@v1\n".repeat(3);
        let repo = snap.repos.iter_mut().find(|r| r.active() && r.workflows.is_some()).unwrap();
        repo.workflows = Some(vec![WorkflowFile { path: ".github/workflows/x.yml".into(), text }]);
        actions_supply(&c, &mut snap, &|_| {});
        let repos = snap.action_repos.as_ref().unwrap();
        let skipped: Vec<&ActionRepo> = repos.iter().filter(|r| r.note.starts_with("not looked up")).collect();
        assert!(skipped.len() >= 6, "{}", skipped.len());
        assert!(skipped.iter().all(|r| r.archived.is_none()), "not looked up is unknown, not unarchived");
        assert!(!repos.iter().find(|r| r.name == "zz/most-used").unwrap().note.starts_with("not looked up"));
        let gaps = c.gaps.into_inner().unwrap();
        assert!(gaps.iter().any(|g| g.area == "Action repositories" && g.message.contains("were not looked up")), "{gaps:?}");
    }

    /// A recorded answer of `repos/{repo}/tags` for a fictional action, in GitHub's shape: an
    /// annotated tag is listed with its commit, as for a lightweight one.
    fn recorded_tags() -> Vec<Value> {
        let tag = |name: &str, c: char| {
            let sha = c.to_string().repeat(40);
            json!({"name": name, "commit": {"sha": sha, "url": format!("https://api.github.example/repos/vendor_fictional/tool/commits/{sha}")},
                "zipball_url": "https://api.github.example/zip", "tarball_url": "https://api.github.example/tar", "node_id": "REF_fictional"})
        };
        vec![
            tag("v1.4.1", 'a'),
            tag("v1.4", 'a'),
            tag("v1.3.2", 'b'),
            tag("v1.3", 'b'),
            tag("v1.2", 'd'),
            tag("v1", 'a'),
            json!({"name": "odd"}),
        ]
    }

    #[test]
    fn one_read_of_the_tags_answers_pins_and_short_tags() {
        let list = recorded_tags();
        let pins = vec!["b".repeat(40), "c".repeat(40)];
        let shorts: BTreeSet<String> = ["v1", "v1.2", "v1.3", "v2"].map(String::from).into();
        let (pinned, short) = read_tags(&list, Some(&pins), Some(&shorts));
        let pinned = pinned.unwrap();
        assert_eq!((pinned[&"b".repeat(40)].as_deref(), pinned[&"c".repeat(40)].as_deref()), (Some("v1.3.2"), None));
        let short = short.unwrap();
        use crate::model::ShortTagRelease::{NoRelease, NoTag, Release};
        assert_eq!(short["v1"], Release("v1.4.1".into()));
        assert_eq!(short["v1.3"], Release("v1.3.2".into()));
        assert_eq!(short["v1.2"], NoRelease, "a tag with no full release on its commit");
        assert_eq!(short["v2"], NoTag, "asked about and not found: recorded as such");
        // What was not asked stays unread.
        assert_eq!(read_tags(&list, None, Some(&shorts)).0, None);
        assert_eq!(read_tags(&list, Some(&pins), None).1, None);
    }

    #[test]
    fn only_short_tags_whose_release_decides_are_looked_up() {
        let adv = |package: &str, range: &str| ActionAdvisory {
            ghsa_id: "GHSA-2222-2222-2222".into(),
            package: package.into(),
            range: range.into(),
            ..Default::default()
        };
        let snap = Snapshot {
            action_advisories: Some(vec![adv("vendor_fictional/tool", ">= 1.2.0"), adv("vendor_fictional/other", "< 3.0.0")]),
            ..Default::default()
        };
        let u = |name: &str, r: &str, pinned: bool| (name.to_string(), r.to_string(), pinned);
        let uses = vec![
            u("vendor_fictional/tool", "v1", false),
            u("Vendor_Fictional/Tool/sub", "v1.3", false),
            u("vendor_fictional/tool", "v1.1", false),
            u("vendor_fictional/tool", "v1.4.0", false),
            u("vendor_fictional/tool", &"a".repeat(40), true),
            u("vendor_fictional/other", "v2", false),
            u("unadvised_fictional/tool", "v1", false),
        ];
        let got = moving_short_tags(&uses, &snap);
        // `v1.3` is read as 1.3.0, already in the range; `v1.1` spans no affected release.
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got["vendor_fictional/tool"].iter().collect::<Vec<_>>(), ["v1"]);
        assert!(moving_short_tags(&uses, &Snapshot::default()).is_empty(), "advisories not read: nothing to resolve");
    }

    #[test]
    fn tag_lookups_stop_at_their_limit_and_failures_stay_unread() {
        let gh = GitHub::offline();
        let c = Collector { gh: &gh, org: "acme_fictional", gaps: Mutex::new(Vec::new()) };
        let n = ACTION_TAG_LIMIT + 3;
        let mut out: Vec<ActionRepo> = (0..n).map(|i| ActionRepo { name: format!("o{i}_fictional/a"), ..Default::default() }).collect();
        out.push(ActionRepo { name: "renamed_fictional/a".into(), note: "renamed".into(), ..Default::default() });
        let shorts: HashMap<String, BTreeSet<String>> = out.iter().map(|r| (r.name.clone(), ["v1".to_string()].into())).collect();
        let order: Vec<usize> = (0..out.len()).collect();
        release_tags(&c, &mut out, &order, &HashMap::new(), &shorts);
        assert_eq!(gh.calls(), 0, "nothing is sent");
        assert!(out.iter().all(|r| r.short_tags.is_none() && r.tags_read_at.is_none()), "a failed read is unread, not empty");
        let gaps = c.gaps.into_inner().unwrap();
        assert!(gaps.iter().all(|g| g.area == "Action release tags"));
        assert_eq!(gaps.iter().filter(|g| g.message.contains("rate limit")).count(), ACTION_TAG_LIMIT, "one per lookup tried");
        let cap = gaps.iter().find(|g| g.message.contains("were not looked up")).expect("the limit is said");
        assert!(
            cap.message.starts_with("3 actions with an advisory that a workflow pins to a commit or uses by a short tag"),
            "{}",
            cap.message
        );
        assert!(cap.message.contains(&format!("at most {ACTION_TAG_LIMIT} actions")), "{}", cap.message);
    }

    #[test]
    fn action_repository_names_are_checked_before_a_request() {
        assert!(repo_name_ok("tj-actions", "changed-files") && repo_name_ok("a", "b.c_d"));
        for (o, n) in [("a", ".."), ("", "b"), ("a", "b c"), ("a", "b?x=1"), ("a", "b#c"), ("a\n", "b")] {
            assert!(!repo_name_ok(o, n), "{o}/{n}");
        }
    }
}

#[cfg(test)]
mod audit_log_tests {
    use super::*;
    use crate::checks::audit::{AREA_AUDIT_LOG, AUDIT_ACTIONS};
    use std::cell::RefCell;

    fn owner(login: &str, role: &str) -> Member {
        Member { login: login.into(), html_url: format!("https://github.example/{login}"), role: role.into() }
    }

    /// An organization on Enterprise Cloud scanned by an owner, on 2026-11-01.
    fn enterprise(plan: Option<&str>) -> Snapshot {
        let mut org = json!({"login": "acme_fictional"});
        if let Some(p) = plan {
            org["plan"] = json!(p);
        }
        Snapshot {
            collected_at: "2026-11-01T12:00:00Z".into(),
            api_url: "https://api.github.com".into(),
            org,
            viewer: Viewer { login: "owner_fict".into(), role: Some("admin".into()), ..Default::default() },
            members: Some(vec![owner("owner_fict", "admin"), owner("dev_fict", "member")]),
            ..Default::default()
        }
    }

    /// Runs the reader with `answer` for every request and returns the paths asked for and the gaps.
    fn read(snap: &mut Snapshot, only: &[String], answer: impl Fn(&str) -> Resp) -> (Vec<String>, Vec<Gap>) {
        let gh = GitHub::offline();
        let c = Collector { gh: &gh, org: "acme_fictional", gaps: Mutex::new(Vec::new()) };
        let asked = RefCell::new(Vec::new());
        audit_log(&c, snap, only, &|_| {}, &|path: &str| {
            asked.borrow_mut().push(path.to_string());
            answer(path)
        });
        (asked.into_inner(), c.gaps.into_inner().unwrap())
    }

    /// 2026-10-20 at noon UTC, in milliseconds, as GitHub's examples give `created_at`.
    const OCT_20_MS: i64 = 1_792_497_600_000;

    /// A recorded event in the shape of GitHub's example, with the fields that must never be kept.
    fn event(action: &str, extra: Value) -> Value {
        let mut v = json!({
            "@timestamp": OCT_20_MS, "created_at": OCT_20_MS, "_document_id": "doc-fict", "action": action,
            "actor": "owner_fict", "actor_id": 1, "actor_location": {"country_name": "Fictionland"},
            "user_agent": "agent-fict", "request_id": "req-fict", "hashed_token": "hashed-fict", "token_id": 7,
            "token_scopes": "repo", "key": "ssh-ed25519 AAAAfictionalkey", "openssh_public_key": "ssh-ed25519 AAAAfictional",
            "fingerprint": "SHA256:fictional", "deploy_key_fingerprint": "SHA256:deployfict", "org": "acme_fictional"
        });
        if let (Some(m), Some(e)) = (v.as_object_mut(), extra.as_object()) {
            m.extend(e.clone());
        }
        v
    }

    /// The action a query asks for, or `actor:LOGIN` for an owner lookup.
    fn action_of(path: &str) -> String {
        match path.split("phrase=action%3A").nth(1) {
            Some(phrase) => phrase.split("%20").next().unwrap().to_string(),
            None => format!("actor:{}", path.split("phrase=actor%3A").nth(1).unwrap().split("%20").next().unwrap()),
        }
    }

    #[test]
    fn events_keep_four_fields_and_nothing_secret() {
        let deploy = AUDIT_ACTIONS.iter().find(|a| a.action == "public_key.create").unwrap();
        let v = event("public_key.create", json!({"repo": "acme_fictional/api", "title": "deploy-fict", "read_only": false}));
        let e = audit_event(&v, deploy, "acme_fictional", "2026-10-02", "2026-11-01").unwrap();
        assert_eq!(
            e,
            AuditEvent { action: "public_key.create".into(), actor: "owner_fict".into(), date: "2026-10-20".into(), target: "api".into() }
        );
        let stored = serde_json::to_string(&e).unwrap();
        for never in ["AAAA", "SHA256", "Fictionland", "agent-fict", "req-fict", "hashed-fict", "token", "deploy-fict", "doc-fict"] {
            assert!(!stored.contains(never), "{never} was kept: {stored}");
        }
        // A person's own SSH key has no repository and is not a deploy key.
        assert!(audit_event(&event("public_key.create", json!({})), deploy, "acme_fictional", "2026-10-02", "2026-11-01").is_none());
        // Another action than the one asked for, and a date outside the window, are dropped.
        assert!(audit_event(&event("hook.create", json!({})), deploy, "acme_fictional", "2026-10-02", "2026-11-01").is_none());
        assert!(audit_event(&v, deploy, "acme_fictional", "2026-10-21", "2026-11-01").is_none());
        // Seconds are read as seconds.
        let secs = event("public_key.create", json!({"repo": "acme_fictional/api", "created_at": OCT_20_MS / 1000, "@timestamp": null}));
        assert_eq!(audit_event(&secs, deploy, "acme_fictional", "2026-10-02", "2026-11-01").unwrap().date, "2026-10-20");
        // A time that is not one from 1970 to 9999 neither panics nor gives a date; the event
        // stays, as GitHub's search already limited it to the window, with no date.
        let hook = AUDIT_ACTIONS.iter().find(|a| a.action == "hook.create").unwrap();
        for t in [json!(-1e300), json!(i64::MIN), json!(1e300), json!(u64::MAX), json!(-1), json!(f64::MAX), json!("2026-10-20")] {
            let v = json!({"action": "hook.create", "actor": "kai_fict", "created_at": t, "repo": "acme_fictional/api"});
            let e = audit_event(&v, hook, "acme_fictional", "2026-10-02", "2026-11-01").unwrap();
            assert_eq!((e.date.as_str(), e.target.as_str()), ("", "api"), "{t}");
        }
        assert_eq!(day(i64::MIN).len(), 10, "no overflow on a day far out of range");
    }

    #[test]
    fn actors_and_targets_from_github_are_checked() {
        let member = AUDIT_ACTIONS.iter().find(|a| a.action == "org.update_member").unwrap();
        let app = AUDIT_ACTIONS.iter().find(|a| a.action == "integration_installation.create").unwrap();
        let hook = AUDIT_ACTIONS.iter().find(|a| a.action == "hook.create").unwrap();
        let w = |v: Value, a| audit_event(&v, a, "acme_fictional", "2026-10-02", "2026-11-01").unwrap();
        let e = w(event("org.update_member", json!({"actor": "a b", "user": "dev_fict"})), member);
        assert_eq!((e.actor.as_str(), e.target.as_str()), (NOT_A_LOGIN, "dev_fict"));
        let e = w(event("org.update_member", json!({"actor": "ci-bot_fict[bot]", "user": "<script>"})), member);
        assert_eq!((e.actor.as_str(), e.target.as_str()), ("ci-bot_fict[bot]", NOT_A_LOGIN));
        let e = w(event("integration_installation.create", json!({"integration": "", "name": "Tool`\u{202e} fict"})), app);
        assert_eq!(e.target, "Tool   fict");
        // An organization webhook has no repository; another owner's prefix is kept whole.
        assert_eq!(w(event("hook.create", json!({})), hook).target, "");
        assert_eq!(w(event("hook.create", json!({"repo": "other_fict/x"})), hook).target, "other_fict/x");
        assert_eq!(w(event("hook.create", json!({"repo": "acme_fictional/a b"})), hook).target, "(not a repository name)");
    }

    #[test]
    fn free_and_team_send_nothing_and_a_member_is_told_why() {
        for plan in ["free", "team"] {
            let mut snap = enterprise(Some(plan));
            let (asked, gaps) = read(&mut snap, &[], |_| unreachable!());
            assert!(asked.is_empty() && gaps.is_empty() && snap.audit_log.is_none(), "{plan}");
        }
        for role in ["member", "billing_manager"] {
            let mut snap = enterprise(None);
            snap.viewer.role = Some(role.into());
            let (asked, gaps) = read(&mut snap, &[], |_| unreachable!());
            assert!(asked.is_empty() && snap.audit_log.is_none(), "{role}");
            assert_eq!(gaps.len(), 1);
            assert_eq!((gaps[0].area.as_str(), gaps[0].status), (AREA_AUDIT_LOG, 0));
            assert!(gaps[0].message.starts_with("Only organization owners"), "{}", gaps[0].message);
        }
    }

    #[test]
    fn a_refused_first_query_stops_with_one_gap() {
        let refused = || Resp::answer(404, json!({"message": "Not Found"}), "Not Found");
        let mut snap = enterprise(None);
        let (asked, gaps) = read(&mut snap, &[], |_| refused());
        assert_eq!((asked.len(), gaps.len()), (1, 1));
        assert!(snap.audit_log.is_none());
        assert!(
            gaps[0].message.starts_with("The audit log API needs GitHub Enterprise Cloud and an organization owner"),
            "{}",
            gaps[0].message
        );
        assert_eq!(gaps[0].needed_scopes, "", "no scope is guessed when the plan is not known");
        let mut snap = enterprise(Some("enterprise"));
        let (_, gaps) = read(&mut snap, &[], |_| refused());
        assert_eq!(gaps[0].needed_scopes, "read:audit_log");
        assert!(crate::advice::gap_permissions(&gaps[0]).iter().flatten().any(|(k, a)| k == "organization_administration" && a == "read"));
        // No permission is guessed while the plan is unknown: on Free or Team none would help.
        let mut snap = enterprise(None);
        let (_, gaps) = read(&mut snap, &[], |_| refused());
        assert!(crate::advice::gap_permissions(&gaps[0]).is_empty(), "{gaps:?}");
        // GitHub Enterprise Server has the API: the scope and the permission are named.
        let mut snap = enterprise(None);
        snap.api_url = "https://ghe.example.com/api/v3".into();
        let (_, gaps) = read(&mut snap, &[], |_| refused());
        assert_eq!(gaps[0].needed_scopes, "read:audit_log");
        assert!(gaps[0].message.starts_with("Not Found Only organization owners"), "{}", gaps[0].message);
        // A rate limit is left as GitHub said it, and is still not read.
        let mut snap = enterprise(Some("enterprise"));
        let (_, gaps) = read(&mut snap, &[], |_| Resp::answer(403, Value::Null, "API rate limit exceeded"));
        assert_eq!(gaps[0].message, "API rate limit exceeded");
        assert!(snap.audit_log.is_none());
    }

    #[test]
    fn a_server_error_first_is_not_a_refusal() {
        // A 502 or a network failure is about that request: it is not blamed on permissions,
        // and the next query is sent. A refusal after it still stops the rest.
        for (status, message) in [(502, "Bad Gateway"), (0, "connection reset")] {
            let mut snap = enterprise(Some("enterprise"));
            let (asked, gaps) = read(&mut snap, &[], |path| match action_of(path).as_str() {
                "org.disable_two_factor_requirement" | "actor:owner_fict" => Resp::answer(status, Value::Null, message),
                _ => Resp::answer(200, json!([]), ""),
            });
            assert_eq!(asked.len(), AUDIT_ACTIONS.len() + 1, "{status}");
            assert_eq!(snap.audit_log.unwrap().unread, ["org.disable_two_factor_requirement"]);
            let act = snap.owner_activity.unwrap();
            assert_eq!((act.checked, act.unread.as_slice()), (0, ["owner_fict".to_string()].as_slice()));
            assert_eq!(gaps.len(), 2, "{gaps:?}");
            assert_eq!(gaps[0].message, format!("`org.disable_two_factor_requirement`: {message}"));
            assert!(gaps.iter().all(|g| g.status == status && g.needed_scopes.is_empty() && !g.message.contains("owners can")), "{gaps:?}");
        }
        let mut snap = enterprise(Some("enterprise"));
        let (asked, gaps) = read(&mut snap, &[], |path| match action_of(path).as_str() {
            "org.disable_two_factor_requirement" => Resp::answer(503, Value::Null, "Service Unavailable"),
            _ => Resp::answer(403, json!({"message": "Forbidden"}), "Forbidden"),
        });
        assert_eq!((asked.len(), gaps.len()), (2, 2));
        assert!(snap.audit_log.is_none());
        assert!(gaps[1].message.starts_with("Forbidden Only organization owners"), "{}", gaps[1].message);
    }

    #[test]
    fn one_page_per_action_and_a_full_one_is_marked() {
        let mut snap = enterprise(Some("enterprise"));
        let (asked, gaps) = read(&mut snap, &[], |path| {
            let action = action_of(path);
            let n = if action == "hook.create" { 100 } else { 1 };
            let list: Vec<Value> = (0..n).map(|_| event(&action, json!({"user": "owner_fict", "repo": "acme_fictional/api"}))).collect();
            // Every answer links a next page; only a full one is cut off, and none is followed.
            Resp::answer(200, Value::Array(list), "").with_next("https://api.github.com/next")
        });
        assert_eq!(asked.len(), AUDIT_ACTIONS.len() + 1, "one request per action and per owner, no next page");
        assert!(
            asked[..AUDIT_ACTIONS.len()]
                .iter()
                .all(|p| p.starts_with("orgs/acme_fictional/audit-log?include=web&per_page=100&phrase=action%3A")
                    && p.ends_with("%20created%3A%3E%3D2026-10-02")),
            "{asked:?}"
        );
        assert!(gaps.is_empty(), "{gaps:?}");
        let log = snap.audit_log.unwrap();
        assert_eq!(log.since, "2026-10-02");
        assert_eq!(log.truncated, ["hook.create"]);
        assert_eq!(log.events.iter().filter(|e| e.action == "hook.create").count(), 100);
        assert!(log.events.iter().all(|e| e.date == "2026-10-20"));
    }

    #[test]
    fn later_failures_scope_and_owner_joins() {
        let mut snap = enterprise(Some("enterprise"));
        let only = vec!["API".to_string()];
        let (asked, gaps) = read(&mut snap, &only, |path| match action_of(path).as_str() {
            "hook.create" => Resp::answer(502, Value::Null, "Bad Gateway"),
            "org.add_member" => Resp::answer(
                200,
                json!([event("org.add_member", json!({"user": "owner_fict"})), event("org.add_member", json!({"user": "dev_fict"}))]),
                "",
            ),
            "protected_branch.destroy" => Resp::answer(
                200,
                json!([
                    event("protected_branch.destroy", json!({"repo": "acme_fictional/api"})),
                    event("protected_branch.destroy", json!({"repo": "acme_fictional/web-app"}))
                ]),
                "",
            ),
            "repo.access" => Resp::answer(200, json!({"message": "not a list"}), ""),
            _ => Resp::answer(200, json!([]), ""),
        });
        assert_eq!(asked.len(), AUDIT_ACTIONS.len() + 1);
        let log = snap.audit_log.unwrap();
        assert_eq!(log.unread, ["repo.access", "hook.create"]);
        assert_eq!(gaps.len(), 2);
        assert!(gaps.iter().any(|g| g.message == "`hook.create`: Bad Gateway" && g.status == 502), "{gaps:?}");
        assert!(gaps.iter().any(|g| g.message.starts_with("`repo.access`: the answer was not a list") && g.status == 200), "{gaps:?}");
        let targets: Vec<(&str, &str)> = log.events.iter().map(|e| (e.action.as_str(), e.target.as_str())).collect();
        // Only joins by people who are owners now, and only the scoped repository.
        assert_eq!(targets, [("org.add_member", "owner_fict"), ("protected_branch.destroy", "api")]);

        // Without the owner list, joins are not judged, and not asked for.
        let mut snap = enterprise(Some("enterprise"));
        snap.members = None;
        let (asked, gaps) = read(&mut snap, &[], |_| Resp::answer(200, json!([]), ""));
        assert_eq!(asked.len(), AUDIT_ACTIONS.len() - 1);
        assert_eq!(snap.audit_log.unwrap().unread, ["org.add_member"]);
        assert!(snap.owner_activity.is_none(), "no owner list, no owner lookups");
        assert_eq!((gaps.len(), gaps[0].area.as_str(), gaps[0].status), (1, crate::checks::audit::AREA_OWNER_ACTIVITY, 0));
        // A rate limit then does not count the join it would have skipped as held back.
        let mut snap = enterprise(Some("enterprise"));
        snap.members = None;
        let (_, gaps) = read(&mut snap, &[], |path| match action_of(path).as_str() {
            "org.disable_two_factor_requirement" => Resp::answer(200, json!([]), ""),
            _ => Resp::answer(403, Value::Null, "API rate limit exceeded"),
        });
        assert!(gaps[0].message.starts_with("`org.update_member` and the 22 kinds of change after it"), "{}", gaps[0].message);

        // A rate limit part way through stops the rest, with one row for them.
        let mut snap = enterprise(Some("enterprise"));
        let (asked, gaps) = read(&mut snap, &[], |path| match action_of(path).as_str() {
            "org.disable_two_factor_requirement" => Resp::answer(200, json!([]), ""),
            _ => Resp::answer(403, Value::Null, "API rate limit exceeded until 12:00 UTC (request not sent)"),
        });
        // The owner lookup after it is held back by the same limit.
        assert_eq!((asked.len(), gaps.len()), (3, 2));
        assert_eq!(snap.audit_log.unwrap().unread.len(), AUDIT_ACTIONS.len() - 1);
        assert!(snap.owner_activity.is_none());
        assert!(
            gaps[0].message.starts_with("`org.update_member` and the 23 kinds of change after it: API rate limit"),
            "{}",
            gaps[0].message
        );
    }

    #[test]
    fn owners_are_looked_up_one_event_each_up_to_the_limit() {
        use crate::checks::audit::{AREA_OWNER_ACTIVITY, OWNER_LIMIT};
        let mut snap = enterprise(Some("enterprise"));
        let mut members: Vec<Member> = (0..OWNER_LIMIT + 2).map(|i| owner(&format!("own{i}_fict"), "admin")).collect();
        members.insert(1, owner("a b", "admin"));
        members.push(owner("dev_fict", "member"));
        snap.members = Some(members);
        let (asked, gaps) = read(&mut snap, &[], |path| match action_of(path).as_str() {
            "actor:own0_fict" => Resp::answer(200, json!([event("git.clone", json!({"actor": "own0_fict"}))]), ""),
            "actor:own3_fict" => Resp::answer(502, Value::Null, "Bad Gateway"),
            _ => Resp::answer(200, json!([]), ""),
        });
        let lookups: Vec<&String> = asked.iter().filter(|p| p.contains("phrase=actor%3A")).collect();
        assert_eq!(lookups.len(), OWNER_LIMIT);
        assert_eq!(
            lookups[0],
            "orgs/acme_fictional/audit-log?include=all&per_page=1&phrase=actor%3Aown0_fict%20created%3A%3E%3D2026-08-03"
        );
        let act = snap.owner_activity.unwrap();
        assert_eq!(act.since, "2026-08-03");
        assert_eq!(act.checked, OWNER_LIMIT - 1);
        assert_eq!(act.inactive.len(), OWNER_LIMIT - 2, "own0 is active and own3 was not read");
        assert!(!act.inactive.iter().any(|l| l == "own0_fict" || l == "own3_fict" || l == "dev_fict"));
        assert_eq!(act.unread, ["a b", "own3_fict", "own25_fict", "own26_fict"]);
        let owner_gaps: Vec<&str> = gaps.iter().filter(|g| g.area == AREA_OWNER_ACTIVITY).map(|g| g.message.as_str()).collect();
        assert_eq!(
            owner_gaps,
            [
                "`own3_fict`: Bad Gateway",
                "2 of the 28 owners were not looked up: Shipshape looks up at most 25 in a scan.",
                "1 of the 28 owners was not looked up: their login does not have a shape Shipshape puts in an audit log search.",
            ]
        );

        // A refused first lookup stops the rest, with one row.
        let mut snap = enterprise(Some("enterprise"));
        let (asked, gaps) = read(&mut snap, &[], |path| {
            if path.contains("actor%3A") {
                Resp::answer(403, json!({"message": "Forbidden"}), "Forbidden")
            } else {
                Resp::answer(200, json!([]), "")
            }
        });
        assert_eq!(asked.len(), AUDIT_ACTIONS.len() + 1);
        assert!(snap.audit_log.is_some() && snap.owner_activity.is_none());
        assert_eq!(gaps.len(), 1);
        assert_eq!((gaps[0].area.as_str(), gaps[0].needed_scopes.as_str()), (AREA_OWNER_ACTIVITY, "read:audit_log"));
    }
}
