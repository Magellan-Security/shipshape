//! The snapshot: everything Shipshape learned about an organization.
//!
//! Collection and checking are separate steps. The collector writes a
//! snapshot, the checks read one, so checks can be re-run offline and tested
//! against fixtures. `None` always means "could not be read" (see `gaps`),
//! never "empty".

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const SCHEMA: u32 = 1;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Snapshot {
    pub schema: u32,
    pub tool_version: String,
    pub collected_at: String,
    pub api_url: String,
    /// Repository names the run was limited to with `--repo`. Empty for a full scan.
    pub scoped_to: Vec<String>,
    pub viewer: Viewer,
    /// The organization object as GitHub returns it.
    pub org: Value,
    pub members: Option<Vec<Member>>,
    /// Organization roles that give access to every repository or CI/CD administration, with
    /// who holds them. None when the role list could not be read (organization owners only),
    /// and in snapshots written before this was read.
    pub org_roles: Option<Vec<OrgRole>>,
    /// Logins of members without two-factor authentication.
    pub two_factor_disabled: Option<Vec<String>>,
    /// Logins of members whose only second factor is SMS.
    pub two_factor_insecure: Option<Vec<String>>,
    pub outside_collaborators: Option<Vec<Member>>,
    /// Logins of outside collaborators without two-factor authentication.
    pub outside_two_factor_disabled: Option<Vec<String>>,
    pub invitations: Option<Vec<Invitation>>,
    /// True when pending invitations were read but the failed and expired ones were not.
    pub failed_invitations_unread: bool,
    pub installations: Option<Vec<Installation>>,
    pub org_hooks: Option<Vec<Hook>>,
    pub org_actions_permissions: Option<Value>,
    pub org_actions_workflow: Option<Value>,
    /// The organization's list of allowed actions, read when its policy is `selected` (needs admin:org).
    /// None when the policy is something else, or when the list could not be read (see `gaps`).
    pub org_selected_actions: Option<SelectedActions>,
    /// Organization settings for workflows from fork pull requests on private repositories (needs admin:org).
    pub org_fork_pr_private: Option<Value>,
    /// Organization default approval policy for fork pull requests from outside contributors (needs admin:org).
    pub org_fork_pr_approval: Option<Value>,
    pub org_secrets: Option<Vec<Secret>>,
    pub org_runners: Option<Vec<Runner>>,
    /// Organization runner groups, including ones inherited from an enterprise (needs admin:org).
    /// None when not read, or in snapshots written before they were read.
    pub runner_groups: Option<Vec<RunnerGroup>>,
    /// Published advisories (GitHub's `actions` ecosystem) for actions the workflows use. None
    /// when the advisory database was not read, and in snapshots written before it was.
    pub action_advisories: Option<Vec<ActionAdvisory>>,
    /// The repositories of the actions the workflows use. None when not read, and in older snapshots.
    pub action_repos: Option<Vec<ActionRepo>>,
    /// Code security configurations applied to new repositories by default.
    pub code_security_defaults: Option<Vec<Value>>,
    /// Use of the paid GitHub Secret Protection product, from the billing API.
    pub secret_protection: Option<ProductUse>,
    /// Use of the paid GitHub Code Security product.
    pub code_security: Option<ProductUse>,
    pub dependabot_alerts: Option<Vec<Alert>>,
    pub secret_alerts: Option<Vec<Alert>>,
    /// Closed secret alerts from a push protection bypass, resolved as used in tests or a false
    /// positive. None when not read, and in snapshots written before this was read.
    pub bypassed_closed: Option<Vec<BypassedClosed>>,
    pub code_alerts: Option<Vec<Alert>>,
    /// The tokens and SSH keys members have authorized for SAML single sign-on, which GitHub
    /// lists only on Enterprise Cloud. None in snapshots written before this was read.
    pub sso: Option<SsoAccess>,
    /// Single sign-on at organization level, read on github.com only. None when not read, on
    /// other hosts, and in snapshots written before it was read.
    pub saml: Option<Saml>,
    /// The organization's own IP allow list. None when not read, on GitHub Enterprise Server,
    /// and in older snapshots.
    pub ip_allow_list: Option<IpAllowList>,
    /// How many owners GitHub showed for the organization's enterprise account: a count only,
    /// no logins. None when not read. Above 0 means the organization belongs to an enterprise;
    /// 0 means none was shown, not that there is none.
    pub enterprise_owners: Option<u64>,
    /// Security-relevant changes from the organization's audit log (ORG-007). GitHub offers
    /// the audit log API on GitHub Enterprise Cloud only, to organization owners. None when not
    /// read (see `gaps`), on a plan without it, and in snapshots written before it was read.
    pub audit_log: Option<AuditLog>,
    /// Owners with no event in the audit log (IAM-012). None when not read, as for `audit_log`.
    pub owner_activity: Option<OwnerActivity>,
    pub repos: Vec<Repo>,
    pub gaps: Vec<Gap>,
}

/// Why the SAML single sign-on authorizations were not asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SsoSkip {
    /// The organization is on GitHub Free or Team, which have no SAML single sign-on.
    Plan,
    /// GitHub Enterprise Server, which has no such list.
    Server,
}

/// What GitHub lists about the credentials members have authorized for SAML single sign-on.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SsoAccess {
    /// Set when nothing was asked for, and why.
    pub skipped: Option<SsoSkip>,
    /// Authorized personal access tokens and SSH keys. None when not read (see `gaps`).
    pub credentials: Option<Vec<SsoCredential>>,
    /// Entries GitHub listed that could not be read: a credential type Shipshape does not
    /// know, or an entry without its login or id. They count as not assessed.
    pub unrecognised: usize,
}

/// One authorized personal access token or SSH key. Only ids, the owner's login, scopes, dates
/// and an SSH key's fingerprint are kept: never the token's last characters, its note or the
/// key's title.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SsoCredential {
    pub login: String,
    /// The id of the authorization.
    pub credential_id: u64,
    /// The id of the token or key itself, which stays the same when it is authorized again.
    pub key_id: Option<u64>,
    /// `token` or `ssh_key`.
    pub kind: String,
    /// A classic token's OAuth scopes. Empty for a fine-grained token and an SSH key.
    pub scopes: Vec<String>,
    pub authorized_at: String,
    pub last_used: Option<String>,
    /// True when GitHub said the credential was never used; None when it did not say.
    pub no_use_recorded: Option<bool>,
    pub expires_at: Option<String>,
    /// Tokens only: true when GitHub said the token has no expiry date; None when it did not say.
    pub no_expiry: Option<bool>,
    /// SSH keys only: GitHub's string to tell the key apart.
    pub fingerprint: Option<String>,
}

impl Snapshot {
    /// Whether something read says the organization belongs to an enterprise account: owners
    /// GitHub showed for it, a runner group the enterprise shares, an enterprise organization
    /// role, or an enterprise ruleset on a default branch. Only a positive sign counts; false
    /// means not known, not "no enterprise".
    pub fn in_enterprise(&self) -> bool {
        let enterprise = |v: &str| v.eq_ignore_ascii_case("Enterprise");
        self.enterprise_owners.is_some_and(|n| n > 0)
            || self.runner_groups.iter().flatten().any(|g| g.inherited)
            || self.org_roles.iter().flatten().any(|r| enterprise(&r.source))
            || self.repos.iter().any(|r| {
                r.rules.iter().flatten().any(|rule| rule.get("ruleset_source_type").and_then(Value::as_str).is_some_and(enterprise))
                    || r.ruleset_bypass.iter().flatten().any(|b| enterprise(&b.source_type))
            })
    }
}

/// Single sign-on as an organization's token sees it. Nothing about the identity provider
/// itself (issuer, sign-in URL, certificate) and nothing from a member's identity (name ID,
/// emails, attributes) is kept: only whether there is a provider and who has linked to it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Saml {
    /// GitHub showed an organization-level identity provider. False also covers SAML set on an
    /// enterprise account, Enterprise Managed Users, and a provider not shown to this token.
    pub provider: bool,
    /// Logins of members (owners included) with a linked SAML identity. None when there is no
    /// provider, or when the list could not be read in full.
    pub linked: Option<Vec<String>>,
}

impl Saml {
    /// The linked logins in lower case (GitHub logins are not case-sensitive), when read in full.
    pub fn linked_logins(&self) -> Option<std::collections::HashSet<String>> {
        self.linked.as_ref().map(|l| l.iter().map(|login| login.to_ascii_lowercase()).collect())
    }
}

/// Whether the organization's full member list, concealed members included, was read: GitHub
/// returns concealed members only to someone who is a member, which an App's token never is.
pub fn full_member_list(snap: &Snapshot) -> Option<&[Member]> {
    snap.members.as_deref().filter(|_| snap.viewer.role.is_some())
}

/// Whether the organization's own IP allow list is on. The entries (addresses, names) are not
/// kept, and an enterprise's list or an identity provider's list is not visible here.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpAllowList {
    pub enabled: bool,
}

/// How much of a paid security product the organization is using. GitHub bills
/// these per active committer to the private repositories that have them on.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProductUse {
    /// Repositories the product is switched on for and billed.
    pub repositories: u64,
    pub committers: u64,
}

/// The allow-list behind an Actions policy of `selected`. Only what the checks read is kept.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SelectedActions {
    pub github_owned_allowed: Option<bool>,
    /// Every action from a GitHub Marketplace verified creator is allowed.
    pub verified_allowed: Option<bool>,
    /// Patterns such as `octo-org/*` or `octo-org/action@v2`; `!` excludes. None when GitHub's
    /// answer held no list of strings: not read, which is not the same as an empty list.
    pub patterns_allowed: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Viewer {
    pub login: String,
    /// `admin` (an owner) or `member`; None when not a member.
    pub role: Option<String>,
    /// OAuth scopes of the token. None for fine-grained tokens and Apps.
    pub scopes: Option<String>,
    /// The kind of token, from its prefix (see `github::token_kind`): `classic`,
    /// `fine-grained`, `oauth`, `app-user`, `installation` or `actions` (an installation
    /// token from `GITHUB_TOKEN` or `GH_TOKEN` in a workflow run: probably, not surely, the
    /// workflow's own). Never the token itself. None when the prefix is not a known one,
    /// and in older snapshots.
    pub token_kind: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Member {
    pub login: String,
    pub html_url: String,
    /// `admin` or `member`. Empty for outside collaborators.
    pub role: String,
}

/// An organization role and who holds it. Only the role's name and kind, logins and team slugs are kept.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OrgRole {
    pub name: String,
    /// The repository role it grants on every repository: `read`, `triage`, `write`, `maintain`
    /// or `admin`. Empty when it grants none.
    pub base_role: String,
    /// `Predefined`, `Organization` (a custom role) or `Enterprise`.
    pub source: String,
    /// None when the list could not be read.
    pub users: Option<Vec<RoleUser>>,
    pub teams: Option<Vec<RoleTeam>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RoleUser {
    pub login: String,
    /// `direct`, `indirect` (through a team) or `mixed` (both).
    pub assignment: String,
    /// Slugs of the teams the role comes through.
    pub inherited_from: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RoleTeam {
    pub slug: String,
    /// `direct`, `indirect` (through a parent team) or `mixed` (both).
    pub assignment: String,
    /// Slug of the parent team, which an indirect assignment comes through.
    pub parent: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Invitation {
    pub invitee: String,
    pub role: String,
    pub created_at: String,
    pub inviter: String,
    /// True when the invitation expired or failed and was never accepted.
    pub failed: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Installation {
    pub app_slug: String,
    pub app_id: u64,
    /// `all` or `selected`
    pub repository_selection: String,
    /// Permission name to `read`, `write` or `admin`.
    pub permissions: std::collections::BTreeMap<String, String>,
    pub created_at: String,
    pub updated_at: String,
    pub suspended: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Hook {
    pub id: u64,
    pub active: bool,
    pub events: Vec<String>,
    /// Scheme and host only. Paths and query strings can hold credentials, so they are dropped.
    pub target: String,
    pub insecure_ssl: bool,
    pub has_secret: bool,
    pub last_status: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Secret {
    pub name: String,
    pub created_at: String,
    pub updated_at: String,
    /// Organization secrets only: `all`, `private` or `selected`.
    pub visibility: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Runner {
    pub name: String,
    pub os: String,
    pub status: String,
    /// The runner group it belongs to. None when GitHub left it out, or in older snapshots.
    pub runner_group_id: Option<u64>,
    /// True for a runner that takes one job and is then removed. None when not said.
    pub ephemeral: Option<bool>,
}

/// An organization runner group: who may send jobs to the runners in it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RunnerGroup {
    pub id: u64,
    pub name: String,
    /// `all`, `selected` or `private` (private repositories only).
    pub visibility: String,
    pub default: bool,
    /// Shared with the organization by its enterprise. Enterprise runners are not in `org_runners`.
    pub inherited: bool,
    pub allows_public_repositories: Option<bool>,
    pub inherited_allows_public_repositories: Option<bool>,
    pub restricted_to_workflows: bool,
    /// For a `selected` group that public repositories may use and that holds organization
    /// runners: the public, unarchived repositories among those selected. None when not read.
    pub public_repositories: Option<Vec<String>>,
}

impl RunnerGroup {
    /// Whether public repositories may use the group; None when GitHub did not say.
    pub fn allows_public(&self) -> Option<bool> {
        let inherited = self.inherited.then_some(self.inherited_allows_public_repositories).flatten();
        match (self.allows_public_repositories, inherited) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), _) => Some(false),
            (None, _) => None,
        }
    }
}

/// One affected range of a published advisory for an action. Only these fields are kept; the
/// description is not.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ActionAdvisory {
    pub ghsa_id: String,
    pub cve_id: Option<String>,
    /// `low`, `medium`, `high` or `critical`, as the advisory rates itself.
    pub severity: String,
    /// At most 200 characters.
    pub summary: String,
    /// The action as the advisory names it, e.g. `tj-actions/changed-files`.
    pub package: String,
    /// e.g. `<= 45.0.7` or `>= 6.0.0, < 8.3.1`.
    pub range: String,
    /// None when the advisory names no patched version.
    pub first_patched: Option<String>,
}

/// The repository behind an action that workflows use.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ActionRepo {
    /// `owner/name`, lowercased.
    pub name: String,
    /// None when not read: not found, renamed, or the query failed.
    pub archived: Option<bool>,
    /// Why `archived` is None, when known.
    pub note: String,
    /// For an action with an advisory that a workflow pins to a commit: each pinned commit
    /// (lowercased) and the release tag that points at it, None when no tag does. None when the
    /// tags were not read or not needed.
    pub pinned_tags: Option<std::collections::BTreeMap<String, Option<String>>>,
    /// For an action with an advisory that covers later releases of a short tag's series: each
    /// such short tag as written (`v1`) and what it pointed at when the tags were read. None
    /// when the tags were not read or not needed.
    pub short_tags: Option<std::collections::BTreeMap<String, ShortTagRelease>>,
    /// When the tags behind `pinned_tags` and `short_tags` were read (UTC, RFC 3339). A short
    /// tag can move after that.
    pub tags_read_at: Option<String>,
}

/// What a short tag such as `v1` pointed at when an action's tags were read
/// (`ActionRepo::short_tags`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShortTagRelease {
    /// The full release in its series on the same commit (`v1.4.2`).
    Release(String),
    /// A tag of that name, but no full release in its series points at the same commit.
    NoRelease,
    /// No tag of that name: it may be a branch, or written in another case.
    NoTag,
}

/// What Shipshape read from the audit log for ORG-007: a fixed list of actions, one query each.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditLog {
    /// The first day looked at (`YYYY-MM-DD`).
    pub since: String,
    pub events: Vec<AuditEvent>,
    /// Actions with more events in the window than one page holds; the latest are kept.
    pub truncated: Vec<String>,
    /// Actions whose query failed (see `gaps`), or that could not be judged.
    pub unread: Vec<String>,
}

/// One audit log event. Only these four fields are kept: no ids, keys, fingerprints, IP
/// addresses, locations, user agents, tokens or old and new values.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditEvent {
    /// Shipshape's own name for the action it asked for (`protected_branch.destroy`), never
    /// the string GitHub sent.
    pub action: String,
    /// The login of who did it, or `(not a login)` when GitHub's value does not look like one.
    pub actor: String,
    /// `YYYY-MM-DD`, empty when GitHub gave no time.
    pub date: String,
    /// A repository name (without the organization), a login, an app's name, or empty for the
    /// organization itself.
    pub target: String,
}

/// Owners looked up in the audit log for IAM-012.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OwnerActivity {
    /// The first day looked at (`YYYY-MM-DD`).
    pub since: String,
    /// How many owners were looked up and answered for.
    pub checked: usize,
    /// Owners with no event in the audit log since `since`.
    pub inactive: Vec<String>,
    /// Owners not looked up, or whose query failed (see `gaps`).
    pub unread: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DeployKey {
    pub id: u64,
    pub title: String,
    pub read_only: bool,
    pub created_at: String,
    pub last_used: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Collaborator {
    pub login: String,
    /// `read`, `triage`, `write`, `maintain`, `admin` or a custom role.
    pub role: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Environment {
    pub name: String,
    pub required_reviewers: bool,
    pub wait_timer: bool,
    /// True when deployments are limited to protected or named branches.
    pub branch_policy: bool,
    pub admins_can_bypass: bool,
}

/// One open alert. Secret values are never requested or stored, and neither is who pushed
/// a secret, who reviewed it or any comment.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Alert {
    pub repo: String,
    /// `critical`, `high`, `medium`, `low`; empty for secret alerts.
    pub severity: String,
    pub title: String,
    pub created_at: String,
    pub html_url: String,
    /// Secret alerts only, from here down. None when GitHub did not say, and in older snapshots.
    /// True when the secret was pushed past push protection.
    pub bypassed: Option<bool>,
    /// `active`, `inactive` or `unknown`, as GitHub reports it. GitHub checks validity
    /// only for some token types, so `inactive` and `unknown` do not mean safe.
    pub validity: Option<String>,
    pub publicly_leaked: Option<bool>,
    /// The same secret was also found in other repositories.
    pub multi_repo: Option<bool>,
}

/// A secret pushed past push protection whose alert is now closed as used in tests or a false
/// positive. Only these three fields are kept: no secret, no names, no comments.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BypassedClosed {
    pub repo: String,
    /// `used_in_tests` or `false_positive`.
    pub resolution: String,
    pub resolved_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WorkflowFile {
    pub path: String,
    pub text: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Files {
    pub codeowners: bool,
    pub security_md: bool,
    pub dependabot_yml: bool,
    /// A Renovate configuration file. None in snapshots written before this was read.
    /// `Files::default()` also leaves it None, so SEC-011 reads as Unknown (not Fail)
    /// for a repository without Dependabot: set `Some(false)` in a test that means "no Renovate".
    pub renovate: Option<bool>,
    /// `.github/workflows/actions.lock`, which makes the commits it lists run whatever
    /// `uses:` says. None in snapshots written before this was looked for.
    pub actions_lock: Option<bool>,
    /// What that lockfile locks, when it was read. None where there is none, where it could
    /// not be read (see `gaps`), and in snapshots written before it was read.
    pub lockfile: Option<ActionsLock>,
}

/// A workflow dependency lockfile as read from the default branch: which actions each workflow
/// onboarded to it locks, and the commit each one runs. Only action references and commits are
/// kept: no repository or owner ids and no host names.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ActionsLock {
    /// Workflow path (`.github/workflows/ci.yml`) to the actions it locks, as `owner/repo@ref`
    /// with owner and repository lowercased. An onboarded workflow without actions has an empty list.
    pub workflows: std::collections::BTreeMap<String, Vec<String>>,
    /// `owner/repo@ref` to the commit it runs, in lowercase hex. Only those a workflow lists.
    pub commits: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protection {
    Protected,
    Unprotected,
    #[default]
    Unknown,
}

/// A ruleset behind a default branch's rules, and who may bypass it. Only types, ids and modes are
/// kept: no team, user or app names.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RulesetBypass {
    pub id: u64,
    pub name: String,
    /// `Repository`, `Organization` or `Enterprise` (the last only on GitHub.com with an
    /// enterprise account).
    pub source_type: String,
    /// None when GitHub left the bypass list out (it shows it only to people who can edit the ruleset).
    pub actors: Option<Vec<BypassActor>>,
    /// What GitHub said the account behind the token may do with this ruleset
    /// (`current_user_can_bypass`): `always`, `pull_requests_only`, `never` or `exempt`. None
    /// when GitHub did not say, or said something else, and in older snapshots. It describes
    /// that one account, not the bypass list.
    pub viewer_bypass: Option<String>,
    /// True only on the entry of the repository the ruleset was read through, where
    /// `viewer_bypass` is GitHub's answer for that repository. False in older snapshots.
    pub read_here: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BypassActor {
    /// `OrganizationAdmin`, `RepositoryRole`, `Team`, `Integration`, `DeployKey`, `EnterpriseOwner`,
    /// `EnterpriseRole` or `User`.
    pub actor_type: String,
    pub actor_id: Option<u64>,
    /// `always`, `pull_request` or `exempt`.
    pub bypass_mode: String,
}

/// Someone a classic branch protection rule exempts from its force-push block: the actor's kind
/// and name only.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ForcePushActor {
    /// `User`, `Team` or `App`; empty when GitHub did not say who it is.
    pub kind: String,
    /// The login (user) or slug (team, app); empty when GitHub did not say.
    pub name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Repo {
    pub name: String,
    pub full_name: String,
    pub html_url: String,
    /// `public`, `private` or `internal`
    pub visibility: String,
    pub archived: bool,
    pub disabled: bool,
    pub fork: bool,
    pub empty: bool,
    pub default_branch: String,
    pub description: String,
    pub language: String,
    pub created_at: String,
    pub pushed_at: String,
    /// False when the per-repository collection was skipped (archived, filtered out).
    pub deep: bool,
    pub viewer_admin: bool,
    /// `security_and_analysis` from the repository object; only admins receive it.
    pub security: Option<Value>,
    /// Classic branch protection on the default branch.
    pub protection_state: Protection,
    pub protection: Option<Value>,
    /// Ruleset rules that apply to the default branch (repository and organization rulesets).
    pub rules: Option<Vec<Value>>,
    /// The rulesets behind `rules`, with their bypass lists. None when not read.
    pub ruleset_bypass: Option<Vec<RulesetBypass>>,
    /// Who the classic protection rule exempts from its force-push block. Read only when that
    /// rule blocks force pushes; None when not read.
    pub force_push_exempt: Option<Vec<ForcePushActor>>,
    /// How many more exemptions GitHub reported than `force_push_exempt` lists (it is read up
    /// to 100).
    pub force_push_exempt_more: u64,
    pub deploy_keys: Option<Vec<DeployKey>>,
    pub hooks: Option<Vec<Hook>>,
    pub outside_collaborators: Option<Vec<Collaborator>>,
    /// Dependabot alerts enabled.
    pub vulnerability_alerts: Option<bool>,
    pub private_vulnerability_reporting: Option<bool>,
    /// `configured` or `not-configured`
    pub code_scanning_default_setup: Option<String>,
    pub actions_permissions: Option<Value>,
    pub actions_workflow: Option<Value>,
    /// The repository's list of allowed actions, read when its policy is `selected`.
    pub selected_actions: Option<SelectedActions>,
    /// Private and internal repositories: what workflows from fork pull requests may run and receive.
    pub fork_pr_private: Option<Value>,
    /// Public repositories: which outside contributors need approval before their workflows run.
    pub fork_pr_approval: Option<Value>,
    pub secrets: Option<Vec<Secret>>,
    pub runners: Option<Vec<Runner>>,
    pub environments: Option<Vec<Environment>>,
    pub workflows: Option<Vec<WorkflowFile>>,
    pub files: Option<Files>,
}

impl Repo {
    pub fn is_public(&self) -> bool {
        self.visibility == "public"
    }

    /// In scope for configuration checks: fully collected. Archived
    /// repositories are only collected when asked for.
    pub fn active(&self) -> bool {
        self.deep && !self.disabled
    }
}

/// Something Shipshape tried to read and could not.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Gap {
    /// What was being read, e.g. "Organization webhooks".
    pub area: String,
    /// Repository name, or empty for organization-level data.
    pub repo: String,
    pub status: u16,
    pub message: String,
    pub needed_scopes: String,
    /// Fine-grained permissions that would have allowed the read, from GitHub's
    /// `X-Accepted-GitHub-Permissions` header: sets separated by `; `, each one enough on its
    /// own, as `name=access` pairs separated by `,`. Empty when GitHub did not say, and in
    /// snapshots from versions that did not record it.
    pub needed_permissions: String,
}

pub fn s(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

pub fn b(v: &Value, key: &str) -> Option<bool> {
    v.get(key).and_then(Value::as_bool)
}
