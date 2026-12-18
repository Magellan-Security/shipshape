//! The checks, and how their results roll up into a score.
//!
//! A check is a pure function of a `Snapshot`. It never calls the network.

mod access;
mod actions;
pub(crate) mod audit;
pub mod code;
pub(crate) mod integrations;
pub mod repos;

pub(crate) use access::{role_kind, sso_skip, RoleKind};
pub(crate) use actions::org_actions_off;

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::dates;
use crate::lockfile::{Lock, Locked};
use crate::model::{Gap, Repo, Snapshot, WorkflowFile};
use crate::workflows::{analyze_read, calls_local_workflow, Analysis, Reading, Unread};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub const ALL: [Severity; 5] = [Severity::Critical, Severity::High, Severity::Medium, Severity::Low, Severity::Info];

    pub fn label(self) -> &'static str {
        match self {
            Severity::Critical => "Critical",
            Severity::High => "High",
            Severity::Medium => "Medium",
            Severity::Low => "Low",
            Severity::Info => "Info",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Info => "info",
        }
    }

    /// How much a check of this severity counts toward the score.
    pub fn weight(self) -> f64 {
        match self {
            Severity::Critical => 10.0,
            Severity::High => 6.0,
            Severity::Medium => 3.0,
            Severity::Low => 1.0,
            Severity::Info => 0.0,
        }
    }

    pub fn parse(s: &str) -> Option<Severity> {
        Severity::ALL.into_iter().find(|v| v.key() == s.to_ascii_lowercase())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub enum Category {
    Access,
    Organization,
    Branches,
    CodeSecurity,
    Actions,
    Integrations,
    Hygiene,
}

impl Category {
    pub const ALL: [Category; 7] = [
        Category::Access,
        Category::Organization,
        Category::Branches,
        Category::CodeSecurity,
        Category::Actions,
        Category::Integrations,
        Category::Hygiene,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Category::Access => "Identity & access",
            Category::Organization => "Organization settings",
            Category::Branches => "Branch protection",
            Category::CodeSecurity => "Code security",
            Category::Actions => "Actions & CI/CD",
            Category::Integrations => "Apps, keys & webhooks",
            Category::Hygiene => "Repository hygiene",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Category::Access => "access",
            Category::Organization => "organization",
            Category::Branches => "branches",
            Category::CodeSecurity => "code-security",
            Category::Actions => "actions",
            Category::Integrations => "integrations",
            Category::Hygiene => "hygiene",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Fail,
    Pass,
    /// The data needed was not readable with this token.
    Unknown,
    /// Nothing in the organization for this check to look at.
    NotApplicable,
}

impl Status {
    pub fn key(self) -> &'static str {
        match self {
            Status::Fail => "fail",
            Status::Pass => "pass",
            Status::Unknown => "unknown",
            Status::NotApplicable => "na",
        }
    }
}

/// One affected thing: a repository, a person, an app.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Item {
    pub name: String,
    pub url: String,
    pub detail: String,
    /// Repository this item belongs to, when there is one (drives the per-repository view).
    pub repo: String,
    /// For a workflow check: each place in the repository's workflow files that failed it.
    /// `detail` shows the first few of them as text; this is the full list, for SARIF.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hits: Vec<Hit>,
}

/// One place in a workflow file that fails a check.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Hit {
    /// The file's path in the repository, e.g. `.github/workflows/ci.yml`.
    pub path: String,
    /// 1-based line number; 0 when the finding is about the whole file.
    pub line: usize,
    /// What was found there, as the detail text words it.
    pub what: String,
    /// What the finding is, when `what` also describes its surroundings (which can change
    /// while the finding stays). Empty means `what`. SARIF fingerprints use it.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub key: String,
}

#[derive(Debug, Clone)]
pub struct Outcome {
    pub status: Status,
    pub items: Vec<Item>,
    /// How many things were looked at (the denominator for partial credit).
    pub assessed: usize,
    /// How many things could not be assessed.
    pub unknown: usize,
    pub note: String,
    /// One failing item fails the whole check: no partial credit in the score.
    pub all_or_nothing: bool,
    /// `assessed` counts repositories.
    pub per_repo: bool,
    /// The repositories counted in `unknown` by name, where the check knows them (`each_repo`).
    /// Hidden repositories and unknowns that are not repositories are not named.
    pub unread: Vec<String>,
}

impl Outcome {
    pub fn pass() -> Self {
        Outcome {
            status: Status::Pass,
            items: vec![],
            assessed: 1,
            unknown: 0,
            note: String::new(),
            all_or_nothing: false,
            per_repo: false,
            unread: vec![],
        }
    }

    /// An organization-wide setting that is wrong.
    pub fn fail(detail: impl Into<String>) -> Self {
        Outcome {
            status: Status::Fail,
            items: vec![],
            assessed: 1,
            unknown: 0,
            note: detail.into(),
            all_or_nothing: false,
            per_repo: false,
            unread: vec![],
        }
    }

    pub fn unknown(note: impl Into<String>) -> Self {
        Outcome {
            status: Status::Unknown,
            items: vec![],
            assessed: 0,
            unknown: 1,
            note: note.into(),
            all_or_nothing: false,
            per_repo: false,
            unread: vec![],
        }
    }

    /// From a list of failing items out of `assessed` things looked at.
    pub fn from_items(items: Vec<Item>, assessed: usize, unknown: usize, empty_note: &str) -> Self {
        let status = if !items.is_empty() {
            Status::Fail
        } else if assessed > 0 {
            Status::Pass
        } else if unknown > 0 {
            Status::Unknown
        } else {
            Status::NotApplicable
        };
        let note = match status {
            Status::NotApplicable => empty_note.to_string(),
            Status::Unknown => "The data for this check could not be read with this token. See Coverage.".to_string(),
            _ => String::new(),
        };
        Outcome { status, items, assessed, unknown, note, all_or_nothing: false, per_repo: false, unread: vec![] }
    }

    pub fn from_setting(value: Option<bool>, bad_when: bool, detail: &str) -> Self {
        match value {
            Some(v) if v == bad_when => Outcome::fail(detail),
            Some(_) => Outcome::pass(),
            None => Outcome::unknown("GitHub did not return this setting. It is shown to organization owners."),
        }
    }
}

/// What a per-repository check decided about one repository.
pub enum V {
    Pass,
    Fail(String),
    Unknown,
    /// Not relevant to this repository.
    Skip,
}

pub struct Ctx<'a> {
    pub snap: &'a Snapshot,
    /// Days since the epoch at collection time.
    pub today: i64,
    pub org_login: String,
    analyses: HashMap<String, Vec<(String, Analysis)>>,
    /// How each workflow file of those repositories was read, in the same order.
    readings: HashMap<String, Vec<Reading>>,
    /// The advisories and action repositories, looked up by name.
    pub supply: crate::actions_supply::Supply<'a>,
}

impl<'a> Ctx<'a> {
    pub fn new(snap: &'a Snapshot) -> Self {
        let (mut analyses, mut readings) = (HashMap::new(), HashMap::new());
        for r in &snap.repos {
            let Some(files) = &r.workflows else { continue };
            // Each file is parsed once. One that is not assessed (over the parser's limits, or
            // JSON it does not accept) leaves the repository's workflows unassessed rather than
            // half read: see `derived_gaps`.
            let read: Vec<Reading> = files.iter().map(|f| crate::workflows::read(&f.text)).collect();
            let Some(done) = files.iter().zip(&read).map(|(f, rd)| analyze_file(r, f, rd).map(|a| (f.path.clone(), a))).collect() else {
                continue;
            };
            analyses.insert(r.name.clone(), done);
            readings.insert(r.name.clone(), read);
        }
        Ctx {
            snap,
            today: dates::parse_days(&snap.collected_at).unwrap_or_else(|| dates::now_secs() / 86_400),
            org_login: snap.org.get("login").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            analyses,
            readings,
            supply: crate::actions_supply::Supply::new(snap),
        }
    }

    /// Workflow analyses for a repository; None when its files could not be read.
    pub fn workflows(&self, repo: &Repo) -> Option<&Vec<(String, Analysis)>> {
        self.analyses.get(&repo.name)
    }

    /// How each workflow file of a repository was read, in the order of its files; None when its
    /// workflows are not analysed.
    pub fn readings(&self, repo: &Repo) -> Option<&Vec<Reading>> {
        self.readings.get(&repo.name)
    }

    /// The organization's GitHub plan (`free`, `team`, `enterprise`), when GitHub returned it.
    pub fn plan(&self) -> Option<&str> {
        self.snap.org.get("plan").and_then(|v| v.as_str())
    }

    pub fn org_bool(&self, key: &str) -> Option<bool> {
        self.snap.org.get(key).and_then(|v| v.as_bool())
    }

    pub fn age(&self, ts: &str) -> Option<i64> {
        dates::age_days(ts, self.today)
    }

    /// Run a verdict function over every active repository.
    pub fn each_repo(&self, empty_note: &str, f: impl Fn(&Repo) -> V) -> Outcome {
        let mut items = Vec::new();
        let mut assessed = 0;
        let mut unread = Vec::new();
        for r in self.snap.repos.iter().filter(|r| r.active()) {
            match f(r) {
                V::Pass => assessed += 1,
                V::Fail(detail) => {
                    assessed += 1;
                    items.push(repo_item(r, detail));
                }
                V::Unknown => unread.push(r.name.clone()),
                V::Skip => {}
            }
        }
        let mut out = Outcome::from_items(items, assessed, unread.len(), empty_note);
        out.per_repo = true;
        out.unread = unread;
        out
    }
}

pub fn repo_item(r: &Repo, detail: impl Into<String>) -> Item {
    Item { name: r.name.clone(), url: r.html_url.clone(), detail: detail.into(), repo: r.name.clone(), ..Default::default() }
}

pub fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// What a fix needs that this organization does not have.
#[derive(Debug, Clone, Serialize)]
pub struct Upgrade {
    /// Short label, e.g. "Needs GitHub Enterprise Cloud".
    pub needs: String,
    pub detail: String,
}

enum Needs {
    /// A plan at least this high: `team` or `enterprise`.
    Plan(&'static str),
    SecretProtection,
    CodeSecurity,
    /// Environment protection: Team for a branch restriction on a private
    /// repository, Enterprise Cloud for required reviewers.
    Environments,
    /// Delegated bypass for push protection: GitHub Team or Enterprise Cloud with GitHub
    /// Secret Protection, for public repositories too.
    DelegatedBypass,
}

/// Fixes that depend on the plan or on a paid product: (check, what it needs,
/// only where a private repository is affected, what to do meanwhile).
const REQUIREMENTS: &[(&str, Needs, bool, &str)] = &[
    ("BP-001", Needs::Plan("team"), true, "Branch protection and rulesets on private repositories need GitHub Team or higher. Until then, limit who has write access to these repositories."),
    ("BP-009", Needs::Plan("team"), true, "Code owners on private repositories need GitHub Team or higher."),
    ("SEC-004", Needs::SecretProtection, true, "At no cost today: an owner or security manager can run the free secret risk assessment (organization → Security and quality → Assessments) to see how many secrets are already in these repositories."),
    ("SEC-005", Needs::SecretProtection, true, ""),
    ("SEC-008", Needs::CodeSecurity, true, "A workflow that runs another scanner and fails the build on findings works on any plan, but this finding stays open because its results cannot be uploaded to GitHub code scanning."),
    ("ORG-005", Needs::SecretProtection, false, "Dependabot alerts are free everywhere and can be made the default now. The GitHub recommended configuration also turns on code scanning, which is billed as GitHub Code Security on private repositories; a custom configuration can leave it off."),
    ("IAM-008", Needs::Plan("enterprise"), false, "Limiting these invitations to owners needs GitHub Enterprise Cloud. On this plan, review outside collaborators by hand (see the People section)."),
    ("IAM-011", Needs::Plan("enterprise"), false, "On this plan, require two-factor authentication (IAM-001) and remove people promptly when they leave."),
    ("ORG-001", Needs::Plan("enterprise"), false, "Letting members create private repositories but not public ones needs GitHub Enterprise Cloud. On this plan the alternative is to turn member repository creation off."),
    ("ORG-006", Needs::Plan("enterprise"), false, "Private Pages sites need GitHub Enterprise Cloud. On this plan every Pages site is public, so the alternative is to stop members creating Pages sites."),
    ("ACT-012", Needs::Environments, true, ""),
    ("BP-010", Needs::Plan("team"), true, "Required code owner review on private repositories needs GitHub Team or higher."),
    ("IAM-012", Needs::Plan("enterprise"), false, "On this plan, review the owner list by hand (Organization → People, filtered by role)."),
    ("ORG-007", Needs::Plan("enterprise"), false, "On this plan, an owner can review the audit log in the web interface: Organization settings → Archive → Logs → Audit log."),
    ("IAM-013", Needs::Plan("enterprise"), false, TOKENS_BY_HAND),
    ("IAM-014", Needs::Plan("enterprise"), false, TOKENS_BY_HAND),
    ("SEC-012", Needs::DelegatedBypass, false, "Until then, have someone review each secret pushed past push protection soon after it happens: the repository's secret scanning alerts can be filtered to bypassed ones."),
];

/// What IAM-013 and IAM-014 suggest on a plan without the list they read.
const TOKENS_BY_HAND: &str = "On this plan, an owner can review the fine-grained personal access tokens that can reach the organization under Organization settings → Personal access tokens → Active tokens; classic tokens and SSH keys are not listed there.";

/// What a check's fix needs, as a fixed label for the check catalogue. Unlike
/// `upgrade`, it does not depend on any organization's plan.
pub(crate) fn plan_requirement(id: &str) -> Option<&'static str> {
    let (_, needs, private_only, _) = REQUIREMENTS.iter().find(|(check, ..)| *check == id)?;
    Some(match (needs, private_only) {
        (Needs::Plan("team"), true) => "Needs GitHub Team or higher for private repositories",
        (Needs::Plan("team"), false) => "Needs GitHub Team or higher",
        (Needs::Plan("enterprise"), true) => "Needs GitHub Enterprise Cloud for private repositories",
        (Needs::Plan("enterprise"), false) => "Needs GitHub Enterprise Cloud",
        // An unknown plan name gets no label rather than a guessed one; the test
        // `plan_requirements_cover_the_plan_table_exactly` then fails.
        (Needs::Plan(_), _) => return None,
        // Both are free on public repositories, which is why `upgrade` only fires for others.
        // ORG-005 (not private-only) needs it only for its secret scanning default.
        (Needs::SecretProtection, true) => "Needs GitHub Secret Protection (paid) for private and internal repositories",
        (Needs::SecretProtection, false) => {
            "The secret scanning default needs GitHub Secret Protection (paid) for private and internal repositories"
        }
        (Needs::CodeSecurity, _) => "Needs GitHub Code Security (paid) for private and internal repositories",
        (Needs::Environments, _) => {
            "Needs GitHub Team or higher for environments on private repositories; required reviewers there need GitHub Enterprise Cloud"
        }
        (Needs::DelegatedBypass, _) => "Needs GitHub Team or Enterprise Cloud with GitHub Secret Protection",
    })
}

/// Where each check is documented: the generated catalogue in docs/checks.md, which has
/// one anchor per check (`anchor`). `main` because there are no tagged releases yet.
pub const CHECK_DOCS: &str = "https://github.com/Magellan-Security/shipshape/blob/main/docs/checks.md";

/// A check's anchor in the catalogue. Derived from the ID only, never the title, so a
/// link pasted into a ticket keeps working when a title changes.
pub fn anchor(id: &str) -> String {
    id.to_ascii_lowercase()
}

/// A check's documentation link.
pub fn doc_url(id: &str) -> String {
    format!("{CHECK_DOCS}#{}", anchor(id))
}

/// Checks that were removed, as (ID, what replaced it or why it went). A removed check
/// keeps a stub here, rendered under "Retired checks" in the catalogue, so links to its
/// anchor in old reports, job summaries and tickets still land somewhere that explains it.
/// IDs are never reused.
pub const RETIRED: &[(&str, &str)] = &[];

/// Legacy plan names (`business`, `business_plus`) are left out on purpose:
/// what they include is not documented, so nothing is claimed about them.
fn plan_rank(plan: &str) -> Option<u8> {
    match plan {
        "free" => Some(0),
        "team" => Some(1),
        "enterprise" => Some(2),
        _ => None,
    }
}

/// A classic token with the `repo` scope, which is shown private repositories.
fn classic_repo_scope(snap: &Snapshot) -> bool {
    snap.viewer.scopes.as_deref().is_some_and(|s| !s.trim().is_empty() && s.split(',').any(|x| x.trim() == "repo"))
}

/// The organization's private repository count and how many non-public
/// repositories the token listed, when the token saw fewer than exist.
fn private_repos_hidden(snap: &Snapshot) -> Option<(u64, usize)> {
    let total = private_count(snap)?;
    let seen = snap.repos.iter().filter(|r| !r.is_public()).count();
    (total > seen as u64).then_some((total, seen))
}

/// The message on a Coverage row for data a snapshot does not hold although no
/// error was recorded for it: the case of a snapshot written by an older
/// Shipshape, before the data was collected.
pub const NOT_IN_SNAPSHOT: &str = "Not in this snapshot, and no error was recorded for it. The snapshot was most likely written by an older version of Shipshape that did not read this.";

/// The Coverage area for repositories the token could not see, or may not have seen.
const AREA_PRIVATE: &str = "Private repositories";

/// The message on the "Private repositories" row when nothing says repositories are hidden
/// and nothing confirms that they are not. Which tokens are given the count is only partly
/// documented, so no scope or permission is named.
const NO_PRIVATE_COUNT: &str =
    "GitHub did not give this token the organization's private repository count, so Shipshape cannot confirm that it saw every repository.";

/// The same for a snapshot written before Shipshape kept the count, whatever the token was given.
pub const NO_PRIVATE_COUNT_IN_SNAPSHOT: &str = "This snapshot does not hold the organization's private repository count, most likely because it was written by an older version of Shipshape, so Shipshape cannot confirm that it lists every repository.";

/// Whether a Coverage row only says the repository list could not be confirmed. Status 0
/// tells it from the rows that say repositories are, or are likely to be, hidden.
pub fn is_unconfirmed_list(gap: &Gap) -> bool {
    gap.area == AREA_PRIVATE && gap.status == 0
}

/// Whether a Coverage row says private repositories are, or are likely to be, hidden.
fn private_gap(snap: &Snapshot) -> bool {
    snap.gaps.iter().any(|g| g.area == AREA_PRIVATE && !is_unconfirmed_list(g))
}

/// The organization's private repository count, when GitHub gave it.
fn private_count(snap: &Snapshot) -> Option<u64> {
    snap.org.get("total_private_repos").and_then(|v| v.as_u64())
}

/// The likely cause of data missing with no recorded gap, as the notes word it.
pub(crate) const OLDER_SHIPSHAPE: &str = "most likely written by an older version of Shipshape";

/// Coverage areas, named as the collector names them, for data an older snapshot may lack.
pub(crate) const AREA_RENOVATE: &str = "Renovate configuration";
pub(crate) const AREA_WORKFLOW_FILES: &str = "Workflow files";
pub(crate) const AREA_FORK_PRIVATE: &str = "Fork pull request settings";
pub(crate) const AREA_FORK_APPROVAL: &str = "Fork pull request approval policy";
pub(crate) const AREA_BYPASS: &str = "Ruleset bypass lists";
/// The Coverage messages for a ruleset GitHub returned without its bypass list, one per kind of
/// ruleset. The organization one names the token too, since an owner's classic token without
/// `admin:org` is not shown the list either (`report::gap_said` words it for an owner's scan).
pub(crate) const BYPASS_HIDDEN_REPOSITORY: &str =
    "GitHub returned a repository ruleset without its bypass list; it shows that list only to repository admins.";
pub(crate) const BYPASS_HIDDEN_ORGANIZATION: &str = "GitHub returned an organization ruleset without its bypass list. It shows that list only to organization owners, and to a classic or OAuth token only when it has the admin:org scope.";
pub(crate) const BYPASS_HIDDEN_ENTERPRISE: &str =
    "GitHub returned an enterprise ruleset without its bypass list; it shows that list only to enterprise owners.";
/// Who a classic branch protection rule exempts from its force-push block (BP-004).
pub(crate) const AREA_FORCE_PUSH_EXEMPT: &str = "Force-push exemptions";
pub(crate) const AREA_ORG_FORK_PRIVATE: &str = "Organization fork pull request settings (private repositories)";
pub(crate) const AREA_ORG_FORK_APPROVAL: &str = "Organization fork pull request approval policy";
pub(crate) const AREA_ORG_RUNNERS: &str = "Organization self-hosted runners";
pub(crate) const AREA_RUNNER_GROUPS: &str = "Organization runner groups";
/// Repository lists of `selected` runner groups. One gap per group, named in the message.
pub(crate) const AREA_RUNNER_GROUP_REPOS: &str = "Runner group repository access";
/// The list of organization roles. Who holds each one is read under `AREA_ORG_ROLE_ASSIGNMENTS`.
pub(crate) const AREA_ORG_ROLES: &str = "Organization roles";
pub(crate) const AREA_ORG_ROLE_ASSIGNMENTS: &str = "Organization role assignments";
pub(crate) const AREA_SELECTED_ACTIONS: &str = "Allowed actions list";
pub(crate) const AREA_ORG_SELECTED_ACTIONS: &str = "Organization allowed actions list";
/// `.github/workflows/actions.lock`, read and parsed.
pub(crate) const AREA_LOCKFILE: &str = "Workflow dependency lockfile";
/// Closed secret alerts from a push protection bypass (SEC-013).
pub(crate) const AREA_BYPASSED_CLOSED: &str = "Secret scanning alerts (bypassed and closed)";
/// Repositories whose security settings came back without the delegated bypass key (SEC-012).
pub(crate) const AREA_DELEGATED_BYPASS: &str = "Delegated bypass setting";
/// GitHub's advisory database for actions (ACT-017). No token permission reads it.
pub(crate) const AREA_ACTION_ADVISORIES: &str = "Actions advisory database";
/// Whether each action's repository is archived (ACT-018). One gap per action, named in the message.
pub(crate) const AREA_ACTION_REPOS: &str = "Action repositories";
/// Release tags of an action pinned to a commit or used by a moving short tag, to tell which
/// release the commit or tag is.
pub(crate) const AREA_ACTION_TAGS: &str = "Action release tags";
/// Uses whose version could not be matched against the advisories naming the action.
pub(crate) const AREA_ACTION_VERSIONS: &str = "Action versions";
/// The tokens and SSH keys members have authorized for SAML single sign-on (IAM-013, IAM-014).
pub(crate) const AREA_SSO_CREDENTIALS: &str = "SAML single sign-on authorizations";
/// The organization's own SAML identity provider (IAM-011). github.com only.
pub(crate) const AREA_SAML: &str = "Single sign-on (SAML)";
/// Which members have linked an identity on that provider (IAM-011).
pub(crate) const AREA_SAML_IDENTITIES: &str = "Single sign-on identities of members";
/// Whether the organization's IP allow list is on. Coverage only; no check reads it.
pub(crate) const AREA_IP_ALLOW_LIST: &str = "Organization IP allow list";
/// How many owners the organization's enterprise account has. Coverage only.
pub(crate) const AREA_ENTERPRISE_OWNERS: &str = "Enterprise account owners";

/// The kind of GitHub a snapshot was read from. A snapshot without an API root was written
/// against github.com.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Host {
    DotCom,
    /// A GHE.com (data residency) tenant, where every enterprise uses Enterprise Managed Users.
    GheCom,
    /// GitHub Enterprise Server.
    Server,
}

pub(crate) fn host(snap: &Snapshot) -> Host {
    host_of(&snap.api_url)
}

/// [`host`] from an API root. An empty one is a snapshot written against github.com.
pub(crate) fn host_of(api: &str) -> Host {
    if api.is_empty() || crate::github::is_dotcom(api) {
        Host::DotCom
    } else if crate::github::is_ghe_com(api) {
        Host::GheCom
    } else {
        Host::Server
    }
}

/// The message on the single sign-on Coverage row when github.com showed no identity provider
/// at organization level and the plan does not rule one out.
pub(crate) const NO_ORG_PROVIDER: &str = "No organization-level identity provider was shown. SAML set on the enterprise account and Enterprise Managed Users are not visible to an organization's token; single sign-on may also not be set up.";

/// Whether any inspected workflow uses an action from another repository.
fn uses_actions(snap: &Snapshot) -> bool {
    let ctx = Ctx::new(snap);
    snap.repos
        .iter()
        .filter(|r| r.active())
        .filter_map(|r| ctx.workflows(r))
        .flatten()
        .any(|(_, a)| a.uses.iter().any(|(_, u)| matches!(u, crate::workflows::Uses::Action { .. })))
}

/// Per repository, the uses of an action with an advisory whose version could not be matched,
/// and why, as Coverage rows; the collector records them. Nothing when the advisories
/// themselves were not read.
pub(crate) fn unmatched_versions(snap: &Snapshot) -> Vec<Gap> {
    if snap.action_advisories.is_none() {
        return Vec::new();
    }
    let ctx = Ctx::new(snap);
    let mut out = Vec::new();
    for r in snap.repos.iter().filter(|r| r.active() && actions::actions_enabled(r)) {
        let (mut why, mut seen): (Vec<String>, HashSet<String>) = (Vec::new(), HashSet::new());
        for (_, a) in ctx.workflows(r).into_iter().flatten() {
            for (_, u) in &a.uses {
                let crate::workflows::Uses::Action { name, reference, pinned, .. } = u else { continue };
                if let crate::actions_supply::Verdict::Unknown(reason) = ctx.supply.judge(name, reference, *pinned) {
                    let text = format!("{name}@{}: {reason}", reference.get(..12).unwrap_or(reference));
                    if seen.insert(text.clone()) {
                        why.push(text);
                    }
                }
            }
        }
        if !why.is_empty() {
            let more = if why.len() > 3 { format!("; and {} more", why.len() - 3) } else { String::new() };
            out.push(Gap {
                area: AREA_ACTION_VERSIONS.into(),
                repo: r.name.clone(),
                status: 200,
                message: format!(
                    "These uses of an action with a published advisory could not be matched against its affected versions: {}{more}.",
                    why.iter().take(3).cloned().collect::<Vec<_>>().join("; ")
                ),
                ..Default::default()
            });
        }
    }
    out
}

/// The gap the collector recorded for an area and repository (empty for the
/// organization), leaving out the "not in this snapshot" rows added here.
pub(crate) fn recorded_gap<'a>(snap: &'a Snapshot, area: &str, repo: &str) -> Option<&'a Gap> {
    snap.gaps.iter().find(|g| g.area == area && g.repo == repo && g.message != NOT_IN_SNAPSHOT)
}

/// The areas of an active repository's data that a check needs, that the
/// snapshot does not hold, and that no recorded gap explains.
pub(crate) fn not_in_snapshot(snap: &Snapshot, r: &Repo) -> Vec<&'static str> {
    let mut out = Vec::new();
    if !r.active() {
        return out;
    }
    let actions = actions::actions_enabled(r);
    // SEC-011 only needs Renovate where there is no Dependabot configuration.
    let renovate = !(r.empty || r.fork || r.archived) && r.files.as_ref().is_some_and(|f| !f.dependabot_yml && f.renovate.is_none());
    let effective = repos::effective(r);
    let bypass = r.ruleset_bypass.is_none() && effective.as_ref().is_some_and(|e| e.ruleset_bypass_unread);
    let force_push = r.force_push_exempt.is_none() && effective.as_ref().is_some_and(|e| e.classic_exempt_unread);
    for (area, missing) in [
        (AREA_RENOVATE, renovate),
        (AREA_FORK_PRIVATE, actions && !r.is_public() && r.fork_pr_private.is_none()),
        (AREA_FORK_APPROVAL, actions && r.is_public() && r.fork_pr_approval.is_none()),
        (AREA_BYPASS, bypass),
        (AREA_FORCE_PUSH_EXEMPT, force_push),
        (AREA_SELECTED_ACTIONS, actions && actions::allows_selected(r.actions_permissions.as_ref()) && r.selected_actions.is_none()),
        (AREA_LOCKFILE, actions && r.files.as_ref().is_some_and(|f| f.actions_lock == Some(true) && f.lockfile.is_none())),
    ] {
        if missing && recorded_gap(snap, area, &r.name).is_none() {
            out.push(area);
        }
    }
    out
}

/// The same for the organization-level data.
pub(crate) fn org_not_in_snapshot(snap: &Snapshot) -> Vec<&'static str> {
    // With Actions off for every repository, the Actions settings are not needed.
    let actions = !actions::org_actions_off(snap);
    // ACT-016 needs the runner groups only when there are organization runners to place in them.
    let groups = actions && snap.runner_groups.is_none() && snap.org_runners.as_ref().is_some_and(|r| !r.is_empty());
    let supply = actions && (snap.action_advisories.is_none() || snap.action_repos.is_none()) && uses_actions(snap);
    [
        (AREA_ORG_FORK_PRIVATE, actions && snap.org_fork_pr_private.is_none()),
        (AREA_ORG_FORK_APPROVAL, actions && snap.org_fork_pr_approval.is_none()),
        (
            AREA_ORG_SELECTED_ACTIONS,
            actions && actions::allows_selected(snap.org_actions_permissions.as_ref()) && snap.org_selected_actions.is_none(),
        ),
        (AREA_RUNNER_GROUPS, groups),
        (AREA_ORG_ROLES, snap.org_roles.is_none()),
        // The open alerts were read and this list was not: an older snapshot.
        (AREA_BYPASSED_CLOSED, snap.bypassed_closed.is_none() && snap.secret_alerts.is_some()),
        (AREA_ACTION_ADVISORIES, supply && snap.action_advisories.is_none()),
        (AREA_ACTION_REPOS, supply && snap.action_repos.is_none()),
        (AREA_SSO_CREDENTIALS, snap.sso.is_none() && sso_skip(&snap.api_url, snap.org.get("plan").and_then(|p| p.as_str())).is_none()),
        (AREA_SAML, snap.saml.is_none() && host(snap) == Host::DotCom && no_enterprise_cloud(snap).is_none()),
    ]
    .into_iter()
    .chain(audit::missing(snap))
    .filter(|(area, missing)| *missing && recorded_gap(snap, area, "").is_none())
    .map(|(area, _)| area)
    .collect()
}

/// Says how many of an outcome's unknowns are repositories whose data is not
/// in the snapshot. When every unknown is one, the generic "could not be read
/// with this token" note is wrong, so it is replaced.
pub(crate) fn add_not_in_snapshot_note(out: &mut Outcome, n: usize, what: &str) {
    if n == 0 {
        return;
    }
    let (has, them) = if n == 1 { ("has", "it") } else { ("have", "them") };
    // Said once per note: an earlier sentence may already give the cause.
    let cause = if out.note.contains(OLDER_SHIPSHAPE) { " either".to_string() } else { format!(", which was {OLDER_SHIPSHAPE}") };
    let text = format!(
        "{} {has} no {what} in this snapshot{cause}. Scan again to assess {them} (see Coverage).",
        plural(n, "repository", "repositories")
    );
    if out.status == Status::Unknown && out.assessed == 0 && out.unknown == n {
        out.note = text;
    } else {
        out.note = format!("{} {text}", out.note).trim().to_string();
    }
}

/// What this run knows about private or internal repositories it could not see.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hidden {
    /// The organization's own count says this many were not listed.
    Count(u64),
    /// A "Private repositories" gap (a classic token without `repo`, say) and no count.
    Unknown,
    /// Nothing says repositories are hidden, but without the organization's count nothing
    /// confirms that the list is complete.
    Unverified,
}

impl Hidden {
    /// One plain sentence for the terminal and the job summary. Counts only, no names.
    /// `Unverified` also covers older snapshots, so its sentence does not blame the token.
    pub fn sentence(self) -> String {
        match self {
            Hidden::Count(1) => {
                "1 private or internal repository was not visible to this token, so it is missing from these results.".into()
            }
            Hidden::Count(n) => {
                format!("{n} private or internal repositories were not visible to this token, so they are missing from these results.")
            }
            Hidden::Unknown => {
                "Private or internal repositories may not have been visible to this token; any that exist are missing from these results."
                    .into()
            }
            Hidden::Unverified => {
                "The organization's private repository count was not available, so Shipshape cannot confirm that it saw every repository."
                    .into()
            }
        }
    }
}

/// Whether this run can tell that it saw every repository in the organization: GitHub
/// gave the organization's private repository count and the token listed that many.
/// Without the count, a repository missing from the list may still be there.
pub fn all_repos_visible(snap: &Snapshot) -> bool {
    private_count(snap).is_some() && hidden_repos(snap).is_none()
}

/// Whether some of the organization's repositories were, or may have been, hidden from this token.
/// Unknown is not a pass: a "Private repositories" gap counts even without a count,
/// and so does a classic token without `repo`. With no such sign and no count, the list is
/// unverified, except in two cases: a `--repo` run only covers the repositories it names,
/// and an organization owner has access to every repository, all of which a classic token
/// with `repo` lists (GitHub gives such a token the count only if it also has `admin:org`).
pub fn hidden_repos(snap: &Snapshot) -> Option<Hidden> {
    if let Some((total, seen)) = private_repos_hidden(snap) {
        return Some(Hidden::Count(total - seen as u64));
    }
    let no_repo_scope = snap.viewer.scopes.as_deref().is_some_and(|s| !s.trim().is_empty()) && !classic_repo_scope(snap);
    if no_repo_scope || private_gap(snap) {
        return Some(Hidden::Unknown);
    }
    let owner_sees_all = snap.viewer.role.as_deref() == Some("admin") && classic_repo_scope(snap);
    (private_count(snap).is_none() && snap.scoped_to.is_empty() && !owner_sees_all).then_some(Hidden::Unverified)
}

/// The demo as a token that cannot see its private repositories collects it: only the
/// public repository listed, alerts narrowed to it. `classic`: a classic token without
/// `repo`, with the collector's gap and no count; otherwise a fine-grained token, and the
/// organization's count says 5 are missing. Derived gaps are added, as `scan` adds them.
#[cfg(test)]
pub(crate) fn hidden_private_demo(classic: bool) -> Snapshot {
    let mut snap = crate::demo::snapshot();
    let private = snap.repos.iter().filter(|r| !r.is_public()).count() as u64;
    snap.repos.retain(|r| r.is_public());
    let visible: Vec<String> = snap.repos.iter().map(|r| r.name.clone()).collect();
    for alerts in [&mut snap.dependabot_alerts, &mut snap.secret_alerts, &mut snap.code_alerts].into_iter().flatten() {
        alerts.retain(|a| visible.contains(&a.repo));
    }
    if classic {
        snap.org.as_object_mut().expect("org is an object").remove("total_private_repos");
        snap.viewer.scopes = Some("admin:org_hook, read:org, public_repo".into());
        snap.gaps.push(Gap {
            area: "Private repositories".into(),
            repo: String::new(),
            status: 403,
            message: "The token does not have the `repo` scope.".into(),
            needed_scopes: "repo".into(),
            ..Default::default()
        });
    } else {
        snap.viewer.scopes = None;
        snap.org["total_private_repos"] = serde_json::json!(private);
    }
    add_derived_gaps(&mut snap);
    snap
}

/// The demo as a later scan collects it when web-app, the only repository failing INT-003,
/// INT-004 and IAM-007, can no longer have its deploy keys and outside collaborators read: the
/// lists are missing and the collector's Coverage rows are there. Every other repository is
/// read as before, so the three checks pass on what was read.
#[cfg(test)]
pub(crate) fn failing_repo_unread_demo() -> Snapshot {
    let mut snap = crate::demo::snapshot();
    let web = snap.repos.iter_mut().find(|r| r.name == "web-app").expect("the demo has web-app");
    web.deploy_keys = None;
    web.outside_collaborators = None;
    for area in ["Deploy keys", "Repository collaborators"] {
        snap.gaps.push(Gap {
            area: area.into(),
            repo: "web-app".into(),
            status: 403,
            message: "Resource not accessible by personal access token".into(),
            ..Default::default()
        });
    }
    add_derived_gaps(&mut snap);
    snap
}

/// A workflow's analysis, with `actions/checkout` judged by the commit the repository's
/// workflow dependency lockfile makes it run, where it locks it.
fn analyze_file(r: &Repo, f: &WorkflowFile, reading: &Reading) -> Option<Analysis> {
    let analyze_with = |checkout: &dyn Fn(&str) -> Option<String>| analyze_read(&f.text, reading, checkout);
    match Lock::of(r) {
        // Not onboarded itself, but called by a workflow that is: GitHub does not document which
        // commits it then runs, so no release of actions/checkout is counted on.
        Lock::Read(lock)
            if !lock.workflows.contains_key(&f.path)
                && r.workflows.iter().flatten().any(|w| lock.workflows.contains_key(&w.path) && calls_local_workflow(&w.text, &f.path)) =>
        {
            analyze_with(&|_| None)
        }
        Lock::Read(lock) => analyze_with(&|reference| match lock.lookup(&f.path, "actions/checkout", reference) {
            Locked::NotOnboarded => Some(reference.to_string()),
            Locked::Commit(commit) => Some(commit.to_string()),
            Locked::Missing => None,
        }),
        Lock::Absent | Lock::Unknown => analyze_with(&|reference| Some(reference.to_string())),
    }
}

/// The Coverage message for a workflow dependency lockfile that could not be read, and why.
pub(crate) fn lockfile_unread(why: &str) -> String {
    format!(
        "The workflow dependency lockfile (`.github/workflows/actions.lock`) could not be read: {why}. ACT-004 lists the actions it may lock as not pinned, and ACT-001 does not count on a release of `actions/checkout` refusing fork code in this repository."
    )
}

/// Gaps the checks will run into that the snapshot does not record: workflow files the YAML
/// parser does not accept or limits, a snapshot from an older Shipshape, and a fine-grained token can be shown fewer private repositories
/// than the organization has, or not be told how many there are.
pub fn derived_gaps(snap: &Snapshot) -> Vec<Gap> {
    let has_gap = |area: &str, repo: &str| snap.gaps.iter().any(|g| g.area == area && g.repo == repo);
    let mut out = Vec::new();
    let missing = |area: &str, repo: &str| Gap {
        area: area.into(),
        repo: repo.into(),
        status: 0,
        message: NOT_IN_SNAPSHOT.into(),
        needed_scopes: String::new(),
        ..Default::default()
    };
    for r in snap.repos.iter() {
        out.extend(not_in_snapshot(snap, r).into_iter().filter(|a| !has_gap(a, &r.name)).map(|a| missing(a, &r.name)));
    }
    out.extend(org_not_in_snapshot(snap).into_iter().filter(|a| !has_gap(a, "")).map(|a| missing(a, "")));
    for r in snap.repos.iter().filter(|r| r.active()) {
        let Some(files) = &r.workflows else { continue };
        if has_gap(AREA_WORKFLOW_FILES, &r.name) {
            continue;
        }
        let read: Vec<(&str, Reading)> = files.iter().map(|f| (f.path.as_str(), crate::workflows::read(&f.text))).collect();
        let count = |u: Unread| read.iter().filter(|(_, rd)| matches!(rd, Reading::Unread(x) if *x == u)).count();
        let (limits, json) = (count(Unread::Limits), count(Unread::Json));
        let lines: Vec<&str> = read.iter().filter(|(_, rd)| matches!(rd, Reading::Lines)).map(|(p, _)| *p).collect();
        let gap = |message: String| Gap {
            area: AREA_WORKFLOW_FILES.into(),
            repo: r.name.clone(),
            status: 200,
            message,
            needed_scopes: String::new(),
            ..Default::default()
        };
        if limits > 0 {
            out.push(gap(format!("{limits} workflow file(s) were too large, too deeply nested or expanded too far through aliases to read safely, so this repository's workflows were not analysed.")));
        }
        if json > 0 {
            out.push(gap(format!("{json} workflow file(s) are written as JSON in a form Shipshape's parser does not accept, so this repository's workflows were not analysed.")));
        }
        if limits == 0 && json == 0 && !lines.is_empty() {
            out.push(gap(format!(
                "{} workflow file(s) are not YAML that Shipshape's parser accepts. GitHub refuses a workflow it cannot parse, but parsers can differ, so they were read line by line, where unusual formatting can hide a pattern: {}.",
                lines.len(),
                lines.join(", ")
            )));
        }
    }
    // SEC-012 is unknown where push protection is on and GitHub left the setting out. No call
    // failed, so the collector recorded nothing; without this row Coverage would not say why.
    let unread = snap.repos.iter().filter(|r| code::delegated_bypass_unread(r)).count();
    if unread > 0 && !has_gap(AREA_DELEGATED_BYPASS, "") {
        out.push(Gap {
            area: AREA_DELEGATED_BYPASS.into(),
            repo: String::new(),
            status: 200,
            message: format!(
                "GitHub returned the security settings of {} with push protection on, but without the delegated bypass setting, so SEC-012 could not assess {}. GitHub shows the setting to repository admins, organization owners and security managers; older GitHub Enterprise Server versions do not return it.",
                plural(unread, "repository", "repositories"),
                if unread == 1 { "it" } else { "them" }
            ),
            needed_scopes: String::new(),
            ..Default::default()
        });
    }
    // No identity provider at organization level, on a plan that may have one elsewhere: no call
    // failed, but whether single sign-on is set up could not be seen.
    let no_provider = snap.saml.as_ref().is_some_and(|s| !s.provider) && no_enterprise_cloud(snap).is_none();
    if no_provider && host(snap) == Host::DotCom && !has_gap(AREA_SAML, "") {
        out.push(Gap { area: AREA_SAML.into(), status: 200, message: NO_ORG_PROVIDER.into(), ..Default::default() });
    }
    if let Some((total, seen)) = private_repos_hidden(snap) {
        if !has_gap(AREA_PRIVATE, "") {
            out.push(Gap {
                area: AREA_PRIVATE.into(),
                repo: String::new(),
                status: 403,
                message: format!("The organization has {total} private or internal repositories, but this token could see {seen}. The rest are missing from this report: the token may be limited to public repositories or not granted these ones, or the account running the scan may not have access to them."),
                needed_scopes: String::new(),
                ..Default::default()
            });
        }
    }
    if hidden_repos(snap) == Some(Hidden::Unverified) && !has_gap(AREA_PRIVATE, "") {
        // A scan records null when GitHub left the count out (see `collect::trim_org`).
        let asked = snap.org.get("total_private_repos").is_some();
        let message = if asked { NO_PRIVATE_COUNT } else { NO_PRIVATE_COUNT_IN_SNAPSHOT };
        out.push(Gap { area: AREA_PRIVATE.into(), status: 0, message: message.into(), ..Default::default() });
    }
    out
}

/// Add `derived_gaps` to the snapshot, sorted as the collector sorts them.
/// A second call adds nothing.
pub fn add_derived_gaps(snap: &mut Snapshot) {
    let extra = derived_gaps(snap);
    snap.gaps.extend(extra);
    snap.gaps.sort_by(|a, b| (&a.area, &a.repo).cmp(&(&b.area, &b.repo)));
}

/// Checks whose data GitHub offers only on GitHub Enterprise Cloud: (check, what GitHub offers
/// only there, what that leaves Shipshape unable to do). On Free and Team every one of them is
/// not applicable, decided here for all of them ([`enterprise_cloud_only`], called from `run`)
/// rather than by each check, and `upgrade` tags them "Needs GitHub Enterprise Cloud". The
/// collector asks for none of this data on those plans.
const ENTERPRISE_CLOUD_DATA: &[(&str, &str, &str)] = &[
    ("IAM-011", "SAML single sign-on", "no member can have a linked SAML identity to check"),
    ("IAM-013", SSO_LIST, "Shipshape cannot see which personal access tokens have no expiry date"),
    ("IAM-014", SSO_LIST, "Shipshape cannot see which tokens and SSH keys have gone unused"),
    ("ORG-007", "the audit log API", "Shipshape cannot read the audit log"),
    ("IAM-012", "the audit log API", "Shipshape cannot read owner activity in the audit log"),
];

const SSO_LIST: &str = "the list of tokens and SSH keys members have authorized for SAML single sign-on";

/// The plan, when it is one on which GitHub offers none of the data in
/// [`ENTERPRISE_CLOUD_DATA`]: `free` or `team`, on github.com (or GHE.com, which has neither).
/// Never on GitHub Enterprise Server, where plans work differently, and never for a legacy or
/// unread plan name, which is not taken to rule anything out. An empty API root is a snapshot
/// written against github.com.
pub(crate) fn plan_without_enterprise_cloud<'a>(api_url: &str, plan: Option<&'a str>) -> Option<&'a str> {
    plan.filter(|p| host_of(api_url) != Host::Server && matches!(*p, "free" | "team"))
}

/// [`plan_without_enterprise_cloud`] for a snapshot.
pub(crate) fn no_enterprise_cloud(snap: &Snapshot) -> Option<&str> {
    plan_without_enterprise_cloud(&snap.api_url, snap.org.get("plan").and_then(|v| v.as_str()))
}

/// The outcome of a check in [`ENTERPRISE_CLOUD_DATA`] on a plan without that data: not
/// applicable, saying why. None for any other check or plan.
fn enterprise_cloud_only(snap: &Snapshot, id: &str) -> Option<Outcome> {
    let (_, data, without) = ENTERPRISE_CLOUD_DATA.iter().find(|(check, ..)| *check == id)?;
    let plan = no_enterprise_cloud(snap)?;
    let note = format!(
        "GitHub offers {data} only on GitHub Enterprise Cloud, and this organization is on the `{plan}` plan, so {without}. Not applicable here is not a pass: it means GitHub has nothing to show on this plan."
    );
    Some(Outcome::from_items(Vec::new(), 0, 0, &note))
}

/// Whether fixing a failing check needs more than the organization has.
/// Nothing is claimed when the plan is unknown or the API is not github.com's
/// (plans and billing work differently on GitHub Enterprise Server).
fn upgrade(c: &Ctx, id: &str, o: &Outcome) -> Option<Upgrade> {
    // A check whose data only Enterprise Cloud offers is tagged where it does not apply for that reason.
    let data_needs_plan = ENTERPRISE_CLOUD_DATA.iter().any(|(check, ..)| *check == id);
    let shown = o.status == Status::Fail || (o.status == Status::NotApplicable && data_needs_plan);
    if !shown || c.snap.api_url.trim_end_matches('/') != "https://api.github.com" {
        return None;
    }
    let (_, needs, private_only, meanwhile) = REQUIREMENTS.iter().find(|(check, ..)| *check == id)?;
    let is_private = |i: &Item| c.snap.repos.iter().any(|r| r.name == i.repo && !r.is_public());
    let private = o.items.iter().filter(|i| is_private(i)).count();
    let public = o.items.iter().filter(|i| !i.repo.is_empty() && !is_private(i)).count();
    if *private_only && private == 0 {
        return None;
    }
    // ORG-005 only depends on a paid product when a secret scanning default is
    // what is missing for private and internal repositories; on public ones it is free.
    if id == "ORG-005" && !access::new_repo_gaps(c).is_ok_and(|g| g.private.iter().any(|k| k.starts_with("secret_scanning"))) {
        return None;
    }
    // With only public repositories, the defaults this check asks for cost nothing,
    // but only when private ones are known to be absent, not merely unseen.
    let none_private = match private_count(c.snap) {
        Some(n) => n == 0,
        None => classic_repo_scope(c.snap), // a classic token with `repo` lists private repositories
    };
    let private_unseen = private_gap(c.snap) || private_repos_hidden(c.snap).is_some();
    if id == "ORG-005" && !c.snap.repos.is_empty() && none_private && !private_unseen && c.snap.repos.iter().all(|r| r.is_public()) {
        return None;
    }
    let plan = c.plan()?;
    let rank = plan_rank(plan)?;
    let on_plan = format!("This organization is on the `{plan}` plan.");
    // On a list with both kinds, say which part is free to fix.
    let split = if *private_only && public > 0 {
        format!(
            " This applies to the {} listed; the {} can be fixed now at no cost.",
            plural(private, "private repository", "private repositories"),
            plural(public, "public repository", "public repositories")
        )
    } else {
        String::new()
    };
    // The free secret risk assessment is itself only offered on Team and Enterprise.
    let meanwhile = if id == "SEC-004" && rank == 0 { "" } else { *meanwhile };
    let done = |needs: String, text: String| {
        let parts = [on_plan.as_str(), text.as_str(), split.trim(), meanwhile];
        Some(Upgrade { needs, detail: parts.iter().filter(|p| !p.is_empty()).copied().collect::<Vec<_>>().join(" ") })
    };
    match needs {
        Needs::Plan(min) if rank < plan_rank(min)? => {
            let name = if *min == "team" { "GitHub Team" } else { "GitHub Enterprise Cloud" };
            done(format!("Needs {name}"), String::new())
        }
        Needs::Plan(_) => None,
        Needs::Environments if rank == 0 => done(
            "Needs GitHub Team".into(),
            "Environments, their secrets and branch restrictions on private repositories need GitHub Team; required reviewers there need GitHub Enterprise Cloud.".into(),
        ),
        Needs::Environments if rank == 1 => done(
            "Required reviewers need GitHub Enterprise Cloud".into(),
            "Required reviewers on a private repository's environment need GitHub Enterprise Cloud. Restricting the environment to selected branches works on this plan and clears this finding.".into(),
        ),
        Needs::Environments => None,
        // On Free it cannot be had at all, public repositories included. On Team and Enterprise
        // it needs Secret Protection on the repository; whether a public repository has that is
        // not something Shipshape reads, so nothing is claimed there.
        Needs::DelegatedBypass if rank == 0 => done(
            "Needs GitHub Team and GitHub Secret Protection".into(),
            "Delegated bypass for push protection needs GitHub Team or Enterprise Cloud with GitHub Secret Protection, on public repositories too.".into(),
        ),
        Needs::DelegatedBypass => None,
        Needs::SecretProtection | Needs::CodeSecurity => {
            let (product, key, used) = match needs {
                Needs::SecretProtection => ("GitHub Secret Protection", "secret_scanning", c.snap.secret_protection.as_ref()),
                _ => ("GitHub Code Security", "code_security", c.snap.code_security.as_ref()),
            };
            // The billing figures are the main signal; a private repository
            // with the feature switched on is proof even without them.
            let seen_on = c.snap.repos.iter().any(|r| !r.is_public() && r.security.as_ref().is_some_and(|s| s[key]["status"].as_str() == Some("enabled")));
            match used {
                Some(u) if u.repositories > 0 => done(
                    format!("Billed add-on: {product} (already in use here)"),
                    format!(
                        "{product} is already active on {} ({} billed), so an owner can turn it on for the others; their active committers are billed as well.",
                        plural(u.repositories as usize, "private repository", "private repositories"),
                        plural(u.committers as usize, "active committer", "active committers"),
                    ),
                ),
                _ if seen_on => done(
                    format!("Billed add-on: {product} (already in use here)"),
                    format!("{product} is already switched on for at least one private repository, so an owner can turn it on for the others; their active committers are billed as well."),
                ),
                _ if rank == 0 => done(
                    format!("Needs GitHub Team and {product}"),
                    format!("{product} cannot be added on the Free plan, so on private repositories this needs GitHub Team or Enterprise first."),
                ),
                Some(_) => done(
                    format!("Needs {product} (paid, not active here)"),
                    format!("{product} is a paid add-on billed per active committer, and it is not active on any private repository here. There is no separate purchase step on metered billing: billing starts when an owner enables it."),
                ),
                None => done(
                    format!("Needs {product} (paid)"),
                    format!("{product} is a paid add-on billed per active committer. Whether it is already in use here could not be read."),
                ),
            }
        }
    }
}

pub struct Check {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub category: Category,
    /// Why it matters.
    pub why: &'static str,
    /// What to do about it.
    pub fix: &'static str,
    pub refs: &'static [&'static str],
    pub run: fn(&Ctx) -> Outcome,
}

pub fn all() -> Vec<Check> {
    let mut v = Vec::new();
    v.extend(access::checks());
    v.extend(repos::checks());
    v.extend(code::checks());
    v.extend(actions::checks());
    v.extend(integrations::checks());
    v
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub category: Category,
    pub category_label: &'static str,
    pub why: &'static str,
    pub fix: &'static str,
    pub refs: &'static [&'static str],
    pub status: Status,
    pub items: Vec<Item>,
    pub assessed: usize,
    pub unknown: usize,
    pub note: String,
    /// Set when the fix needs a plan or paid product the organization does not have.
    pub upgrade: Option<Upgrade>,
    #[serde(skip)]
    pub all_or_nothing: bool,
    #[serde(skip)]
    pub per_repo: bool,
    /// The repositories this check could not read, where it knows them by name (see `Outcome`).
    /// Baseline comparison uses it to say an earlier failure there was not re-checked.
    #[serde(skip)]
    pub unread: Vec<String>,
}

impl Finding {
    /// Share of what the check looks at that was read and passed, 0.0 to 1.0. What could not
    /// be read earns nothing: otherwise a failing repository that becomes unreadable would
    /// raise the score, and a pass on part of the organization would count as a full one.
    pub fn pass_fraction(&self) -> f64 {
        let total = self.assessed + self.unknown;
        match self.status {
            Status::Pass if self.unknown == 0 || total == 0 => 1.0,
            Status::Pass => self.assessed as f64 / total as f64,
            Status::Fail if self.items.is_empty() || self.assessed == 0 || self.all_or_nothing => 0.0,
            Status::Fail => (self.assessed - self.items.len().min(self.assessed)) as f64 / total as f64,
            _ => 1.0,
        }
    }

    /// A result (pass or fail) on only part of what the check looks at: the rest could not be
    /// read. A pass like this is never "clear".
    pub fn partly_assessed(&self) -> bool {
        self.status != Status::Unknown && self.unknown > 0
    }

    /// Nothing failing in what was read, but part could not be read.
    pub fn partly_clear(&self) -> bool {
        self.status == Status::Pass && self.unknown > 0
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Audit {
    pub findings: Vec<Finding>,
    /// 0 to 100.
    /// None when nothing could be assessed: no data is not a perfect score.
    pub score: Option<u32>,
    pub grade: Option<char>,
    /// Share of the checks, by weight, that could be assessed (0 to 100).
    /// Below `MIN_ASSESSED` there is no score: too little was seen to give one.
    pub assessed_percent: u32,
}

/// A score needs at least this share of the checks' weight to have been assessed.
pub const MIN_ASSESSED: u32 = 50;

impl Audit {
    pub fn failed(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(|f| f.status == Status::Fail)
    }

    pub fn count(&self, status: Status) -> usize {
        self.findings.iter().filter(|f| f.status == status).count()
    }

    /// Checks with a result that could not read all of what they look at
    /// (`unknown` above zero, status not Unknown). --fail-on-unknown counts them.
    pub fn partly_assessed(&self) -> usize {
        self.findings.iter().filter(|f| f.partly_assessed()).count()
    }

    pub fn failed_at(&self, sev: Severity) -> usize {
        self.failed().filter(|f| f.severity == sev).count()
    }

    /// The most severe failing level, if anything failed.
    pub fn worst(&self) -> Option<Severity> {
        self.failed().map(|f| f.severity).min()
    }
}

/// Per-repository checks that a hidden private or internal repository cannot change: they
/// look at public repositories only (SEC-009, SEC-010, ACT-003, ACT-015, HYG-002), or, for
/// ACT-014, account for hidden repositories themselves.
const NOT_FOR_HIDDEN: &[&str] = &["SEC-009", "SEC-010", "ACT-003", "ACT-015", "HYG-002", "ACT-014"];

/// Checks over organization-wide lists that hold nothing from repositories the token cannot
/// see, although their outcome is not built per repository: the open and bypassed alerts, and
/// the webhooks (counted per hook).
const LISTS_FOR_HIDDEN: &[&str] = &["SEC-001", "SEC-002", "SEC-003", "SEC-013", "INT-005", "INT-006"];

/// How many unknowns repositories hidden from the token add to a check that covers them, and
/// the sentence that says so. None when nothing says repositories are hidden; an unverified
/// list is left to its Coverage row.
pub(crate) fn hidden_unknown(snap: &Snapshot) -> Option<(usize, String)> {
    match hidden_repos(snap)? {
        Hidden::Count(1) => Some((1, "1 private or internal repository was not visible to this token (see Coverage).".into())),
        Hidden::Count(n) => {
            Some((n as usize, format!("{n} private or internal repositories were not visible to this token (see Coverage).")))
        }
        Hidden::Unknown => Some((1, "Private or internal repositories may not have been visible to this token (see Coverage).".into())),
        Hidden::Unverified => None,
    }
}

/// Unknown is not a pass: a check over repositories has not looked at the ones the token could
/// not see. They count as unknown, so a pass on a small visible part becomes Unknown through
/// the rule in `run`, and a check with nothing visible to look at is Unknown rather than "does
/// not apply". With Actions off for the whole organization, hidden repositories have it off too.
fn add_hidden(o: &mut Outcome, c: &Check, hidden: Option<&(usize, String)>, actions_off: bool) {
    let Some((n, text)) = hidden else { return };
    let covers = (o.per_repo && !NOT_FOR_HIDDEN.contains(&c.id)) || LISTS_FOR_HIDDEN.contains(&c.id);
    if !covers || (c.category == Category::Actions && actions_off) {
        return;
    }
    o.unknown += n;
    if o.status == Status::NotApplicable {
        o.status = Status::Unknown;
    }
    o.note = format!("{} {text}", o.note).trim().to_string();
}

pub fn run(snap: &Snapshot) -> Audit {
    let ctx = Ctx::new(snap);
    let hidden = hidden_unknown(snap);
    let actions_off = org_actions_off(snap);
    let mut findings: Vec<Finding> = all()
        .into_iter()
        .map(|c| {
            let mut o = match enterprise_cloud_only(snap, c.id) {
                Some(o) => o,
                None => {
                    let mut o = (c.run)(&ctx);
                    add_hidden(&mut o, &c, hidden.as_ref(), actions_off);
                    o
                }
            };
            // Nothing wrong in what was read, but part was unread. With half or
            // more unread that is not a pass; otherwise say so on the finding.
            if o.status == Status::Pass && o.unknown > 0 {
                let gap = format!("{} of {} could not be assessed (see Coverage).", o.unknown, o.assessed + o.unknown);
                if o.unknown >= o.assessed {
                    o.status = Status::Unknown;
                    o.note =
                        format!("Nothing was found in what could be read, but {gap} That is too little to call this clear. {}", o.note)
                            .trim()
                            .to_string();
                } else {
                    o.note = format!("{} {gap}", o.note).trim().to_string();
                }
            }
            let upgrade = upgrade(&ctx, c.id, &o);
            Finding {
                id: c.id,
                title: c.title,
                severity: c.severity,
                category: c.category,
                category_label: c.category.label(),
                why: c.why,
                fix: c.fix,
                refs: c.refs,
                status: o.status,
                items: o.items,
                assessed: o.assessed,
                unknown: o.unknown,
                upgrade,
                note: o.note,
                all_or_nothing: o.all_or_nothing,
                per_repo: o.per_repo,
                unread: o.unread,
            }
        })
        .collect();
    let rank = |s: Status| match s {
        Status::Fail => 0,
        Status::Unknown => 1,
        Status::Pass => 2,
        Status::NotApplicable => 3,
    };
    findings.sort_by(|a, b| (rank(a.status), a.severity, a.id).cmp(&(rank(b.status), b.severity, b.id)));
    let (score, grade, assessed_percent) = score(&findings);
    Audit { findings, score, grade, assessed_percent }
}

/// Weighted share of assessed checks that pass. Checks that could not be
/// assessed, or do not apply, are left out of both sides of the fraction. A check
/// assessed on only part of what it looks at earns nothing for the unread part
/// (`Finding::pass_fraction`), so a failing repository that becomes unreadable does
/// not raise the score. A check that becomes Unknown (half or more unread) leaves
/// both sides, so in that case the score can still rise; the report says why.
///
/// 100 is kept for "nothing failing, and everything read"; any failing or partly
/// assessed weighted check caps the score at 99. Without the cap, partial credit on
/// a large organization (one repository of forty failing a high check) rounds back
/// up to 100.
pub fn score(findings: &[Finding]) -> (Option<u32>, Option<char>, u32) {
    let (mut earned, mut possible, mut unread) = (0.0, 0.0, 0.0);
    for f in findings {
        match f.status {
            Status::Pass | Status::Fail => {
                possible += f.severity.weight();
                earned += f.severity.weight() * f.pass_fraction();
            }
            Status::Unknown => unread += f.severity.weight(),
            Status::NotApplicable => {}
        }
    }
    let assessed_percent = if possible + unread == 0.0 { 0 } else { (100.0 * possible / (possible + unread)).round() as u32 };
    // A handful of passing checks beside a wall of unread ones is not a result.
    if possible == 0.0 || assessed_percent < MIN_ASSESSED {
        return (None, None, assessed_percent);
    }
    let mut score = (100.0 * earned / possible).round() as u32;
    // Only a failing or partly assessed check with weight earns less than it could; info never caps.
    if earned + 1e-9 < possible {
        score = score.min(99);
    }
    let grade = match score {
        90..=u32::MAX => 'A',
        80..=89 => 'B',
        70..=79 => 'C',
        60..=69 => 'D',
        _ => 'F',
    };
    (Some(score), Some(grade), assessed_percent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn check_ids_are_unique_and_documented() {
        let checks = all();
        let ids: HashSet<_> = checks.iter().map(|c| c.id).collect();
        assert_eq!(ids.len(), checks.len(), "duplicate check id");
        for c in &checks {
            assert!(!c.why.is_empty() && !c.fix.is_empty(), "{} needs why and fix text", c.id);
            assert!(c.refs.iter().all(|r| r.starts_with("https://")), "{} has a non-https reference", c.id);
        }
    }

    #[test]
    fn enterprise_cloud_only_checks_are_decided_in_one_place() {
        let ids: Vec<&str> = ENTERPRISE_CLOUD_DATA.iter().map(|(id, ..)| *id).collect();
        assert_eq!(ids, ["IAM-011", "IAM-013", "IAM-014", "ORG-007", "IAM-012"]);
        for id in &ids {
            assert!(all().iter().any(|c| c.id == *id), "{id} is a check");
            assert_eq!(plan_requirement(id), Some("Needs GitHub Enterprise Cloud"), "{id} in the catalogue");
        }
        // With the data in the snapshot or without it, Free and Team decide the same way.
        for plan in ["free", "team"] {
            for mut snap in [crate::demo::enterprise(), crate::demo::snapshot()] {
                snap.org["plan"] = serde_json::json!(plan);
                let audit = run(&snap);
                for id in &ids {
                    let f = audit.findings.iter().find(|f| f.id == *id).unwrap();
                    assert_eq!((f.status, f.items.len()), (Status::NotApplicable, 0), "{id} {plan}");
                    assert_eq!(f.upgrade.as_ref().map(|u| u.needs.as_str()), Some("Needs GitHub Enterprise Cloud"), "{id} {plan}");
                }
            }
        }
        // Not on Enterprise Cloud, a legacy or unread plan, or GitHub Enterprise Server.
        assert_eq!(plan_without_enterprise_cloud("https://api.github.com", Some("team")), Some("team"));
        assert_eq!(plan_without_enterprise_cloud("", Some("free")), Some("free"));
        for (api, plan) in [
            ("https://api.github.com", Some("enterprise")),
            ("https://api.github.com", Some("business_plus")),
            ("https://api.github.com", None),
            ("https://ghe.example.com/api/v3", Some("team")),
        ] {
            assert_eq!(plan_without_enterprise_cloud(api, plan), None, "{api} {plan:?}");
        }
        // IAM-008 reads a real setting: on Team it still fails, with the tag.
        let f = run(&crate::demo::snapshot()).findings.into_iter().find(|f| f.id == "IAM-008").unwrap();
        assert_eq!(f.status, Status::Fail);
        assert_eq!(f.upgrade.map(|u| u.needs), Some("Needs GitHub Enterprise Cloud".to_string()));
    }

    #[test]
    fn check_ids_have_one_format_so_anchors_stay_stable() {
        // ^[A-Z]+-\d{3}$, without a regex crate.
        let well_formed = |id: &str| {
            id.split_once('-').is_some_and(|(prefix, num)| {
                !prefix.is_empty()
                    && prefix.chars().all(|c| c.is_ascii_uppercase())
                    && num.len() == 3
                    && num.chars().all(|c| c.is_ascii_digit())
            })
        };
        let retired: Vec<&str> = RETIRED.iter().map(|(id, _)| *id).collect();
        for id in all().iter().map(|c| c.id).chain(retired.iter().copied()) {
            assert!(well_formed(id), "{id} does not match ^[A-Z]+-\\d{{3}}$");
            assert_eq!(anchor(id), id.to_ascii_lowercase());
            assert_eq!(doc_url(id), format!("{CHECK_DOCS}#{}", id.to_ascii_lowercase()));
        }
        assert!(!well_formed("ACT-02") && !well_formed("act-002") && !well_formed("ACT-0021") && !well_formed("-002"));
        // A retired ID is never reused by a live check.
        assert!(all().iter().all(|c| !retired.contains(&c.id)));
    }

    #[test]
    fn plan_requirements_cover_the_plan_table_exactly() {
        let labelled: HashSet<&str> = all().iter().map(|c| c.id).filter(|id| plan_requirement(id).is_some()).collect();
        let table: HashSet<&str> = REQUIREMENTS.iter().map(|(id, ..)| *id).collect();
        assert_eq!(labelled, table, "a check in the plan table has no label (unknown plan name?)");
        assert_eq!(plan_requirement("IAM-008"), Some("Needs GitHub Enterprise Cloud"));
        assert_eq!(plan_requirement("BP-001"), Some("Needs GitHub Team or higher for private repositories"));
        assert_eq!(plan_requirement("IAM-001"), None);
    }

    #[test]
    fn check_text_is_safe_to_put_in_markdown() {
        // The catalogue puts why and fix text in paragraphs and titles in table cells and
        // headings: none of it may start a block, hold raw HTML or break a line.
        for c in all() {
            for (field, text) in [("title", c.title), ("why", c.why), ("fix", c.fix)] {
                assert!(!text.contains('\n'), "{} {field} has a line break", c.id);
                let first = text.trim_start().chars().next().unwrap_or(' ');
                assert!(!"#->+*=|".contains(first) && !first.is_ascii_digit(), "{} {field} starts with {first:?}", c.id);
                let outside_code: String = text.split('`').step_by(2).collect();
                assert!(!outside_code.contains('<'), "{} {field} has a `<` outside a code span", c.id);
            }
            for r in c.refs {
                assert!(
                    !r.contains(|ch: char| ch.is_whitespace() || ch == '<' || ch == '>'),
                    "{} reference {r} cannot be an autolink",
                    c.id
                );
            }
        }
    }

    #[test]
    fn stated_check_and_area_counts_match_the_registry() {
        let n = all().len().to_string();
        let areas = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve"]
            [Category::ALL.len()];
        let pages = [("README.md", include_str!("../../README.md")), ("site/index.html", include_str!("../../site/index.html"))];
        for (path, text) in pages {
            // Every "N checks", wherever it stands ("runs N checks", "N checks in seven areas").
            let checks: Vec<&str> = text
                .match_indices(" checks")
                .filter_map(|(at, _)| {
                    let before = &text[..at];
                    let start = before.rfind(|c: char| !c.is_ascii_digit()).map_or(0, |i| i + 1);
                    (start < at).then(|| &text[start..at])
                })
                .collect();
            assert!(
                !checks.is_empty() && checks.iter().all(|s| *s == n),
                "{path} should say \"{n} checks\" wherever it gives a count ({n} checks are registered in \
                 checks::all()), but it says {checks:?}. Update every count in {path}."
            );
            // Every "checks in <number> areas".
            let stated: Vec<&str> =
                text.split("checks in ").skip(1).filter_map(|rest| rest.split_once(" areas").map(|(word, _)| word)).collect();
            assert!(
                stated.iter().all(|s| *s == areas),
                "{path} should say \"{areas} areas\" ({} in Category::ALL), but it says {stated:?}",
                Category::ALL.len()
            );
        }
    }

    #[test]
    fn empty_snapshot_does_not_panic_and_claims_nothing() {
        let audit = run(&Snapshot::default());
        assert_eq!(audit.count(Status::Fail), 0, "{:?}", audit.failed().map(|f| f.id).collect::<Vec<_>>());
        assert_eq!(audit.score, None, "nothing assessed must not read as a perfect score");
    }

    /// A hand-built finding: `failing` affected repositories out of `assessed`.
    fn f(sev: Severity, status: Status, failing: usize, assessed: usize, aon: bool) -> Finding {
        Finding {
            id: "T-1",
            title: "",
            severity: sev,
            category: Category::Hygiene,
            category_label: "",
            why: "",
            fix: "",
            refs: &[],
            status,
            items: (0..failing).map(|i| Item { name: format!("r{i}"), repo: format!("r{i}"), ..Default::default() }).collect(),
            assessed,
            unknown: 0,
            note: String::new(),
            upgrade: None,
            all_or_nothing: aon,
            per_repo: true,
            unread: vec![],
        }
    }

    fn passing_highs(n: usize) -> Vec<Finding> {
        (0..n).map(|_| f(Severity::High, Status::Pass, 0, 40, false)).collect()
    }

    #[test]
    fn score_is_100_when_everything_passes() {
        let v = vec![f(Severity::High, Status::Pass, 0, 9, false), f(Severity::Low, Status::Pass, 0, 9, false)];
        assert_eq!(score(&v), (Some(100), Some('A'), 100));
    }

    #[test]
    fn score_is_below_100_with_a_failing_low_check() {
        let mut v = passing_highs(40);
        v.push(f(Severity::Low, Status::Fail, 1, 1, true));
        // Without the cap: 100 * 240 / 241 = 99.59 rounds to 100.
        assert_eq!(score(&v), (Some(99), Some('A'), 100));
    }

    #[test]
    fn partial_credit_that_rounds_to_100_is_capped_at_99() {
        let mut v = passing_highs(20);
        v.push(f(Severity::High, Status::Fail, 1, 40, false));
        // Without the cap: 100 * (126 - 0.15) / 126 rounds to 100.
        assert_eq!(score(&v), (Some(99), Some('A'), 100));
    }

    #[test]
    fn a_failing_info_check_does_not_cap_the_score() {
        let mut v = passing_highs(3);
        v.push(f(Severity::Info, Status::Fail, 2, 5, false));
        v.push(f(Severity::Info, Status::Fail, 1, 1, true));
        assert_eq!(score(&v), (Some(100), Some('A'), 100));
    }

    #[test]
    fn unknown_and_not_applicable_are_left_out_of_the_score() {
        let mut v = vec![f(Severity::High, Status::Pass, 0, 9, false), f(Severity::Low, Status::Pass, 0, 9, false)];
        v.push(f(Severity::Medium, Status::NotApplicable, 0, 0, false));
        v.push(f(Severity::Critical, Status::NotApplicable, 0, 0, false));
        assert_eq!(score(&v), (Some(100), Some('A'), 100));
        // 7 assessed, 3 unread: 70% assessed, still a score, still 100.
        v.push(f(Severity::Medium, Status::Unknown, 0, 0, false));
        assert_eq!(score(&v), (Some(100), Some('A'), 70));
    }

    #[test]
    fn too_little_assessed_gives_no_score() {
        let v = vec![f(Severity::Low, Status::Pass, 0, 1, false), f(Severity::Critical, Status::Unknown, 0, 0, false)];
        let (s, g, pct) = score(&v);
        assert!(pct < MIN_ASSESSED);
        assert_eq!((s, g, pct), (None, None, 9));
    }

    #[test]
    fn failing_one_more_check_never_raises_the_score() {
        let base = vec![
            f(Severity::Critical, Status::Pass, 0, 10, false),
            f(Severity::High, Status::Fail, 3, 10, false),
            f(Severity::High, Status::Pass, 0, 10, false),
            f(Severity::Medium, Status::Pass, 0, 10, false),
            f(Severity::Medium, Status::Fail, 1, 1, true),
            f(Severity::Low, Status::Pass, 0, 10, false),
            f(Severity::Info, Status::Pass, 0, 10, false),
            f(Severity::High, Status::Unknown, 0, 0, false),
            f(Severity::Low, Status::NotApplicable, 0, 0, false),
        ];
        let before = score(&base).0.unwrap();
        for i in 0..base.len() {
            if base[i].status != Status::Pass {
                continue;
            }
            let mut v = base.clone();
            v[i] = f(v[i].severity, Status::Fail, 1, 1, true);
            let after = score(&v).0.unwrap();
            assert!(after <= before, "failing finding {i} raised the score from {before} to {after}");
        }
    }

    #[test]
    fn more_items_than_assessed_is_clamped() {
        let x = f(Severity::High, Status::Fail, 12, 5, false);
        assert_eq!(x.pass_fraction(), 0.0);
        let v = vec![x, f(Severity::High, Status::Pass, 0, 5, false)];
        assert_eq!(score(&v), (Some(50), Some('F'), 100));
    }

    #[test]
    fn a_partly_assessed_pass_earns_only_what_was_read() {
        let mut partly = f(Severity::High, Status::Pass, 0, 9, false);
        partly.unknown = 1;
        assert!((partly.pass_fraction() - 0.9).abs() < 1e-9);
        // (6 * 0.9 + 1) / 7.
        let v = vec![partly.clone(), f(Severity::Low, Status::Pass, 0, 9, false)];
        assert_eq!(score(&v).0, Some(91));
        // Never 100: a pass on part of the organization is not "nothing failing, everything read".
        let mut nearly = f(Severity::High, Status::Pass, 0, 999, false);
        nearly.unknown = 1;
        assert_eq!(score(&[nearly]).0, Some(99));
        // A failing repository that becomes unreadable earns the same as when it was read.
        let failing = f(Severity::High, Status::Fail, 1, 10, false);
        assert!((failing.pass_fraction() - partly.pass_fraction()).abs() < 1e-9);
        // A failing check with unread parts earns nothing for them either.
        let mut both = f(Severity::High, Status::Fail, 1, 8, false);
        both.unknown = 2;
        assert!((both.pass_fraction() - 0.7).abs() < 1e-9);
    }

    #[test]
    fn a_failing_repository_that_becomes_unreadable_is_not_clear() {
        let before = run(&crate::demo::snapshot());
        let snap = failing_repo_unread_demo();
        let after = run(&snap);
        for id in ["INT-003", "INT-004", "IAM-007"] {
            let was = before.findings.iter().find(|f| f.id == id).unwrap();
            assert_eq!(was.status, Status::Fail, "{id}");
            assert_eq!(was.items.iter().map(|i| i.repo.as_str()).collect::<Vec<_>>(), ["web-app"], "{id}");
            let now = after.findings.iter().find(|f| f.id == id).unwrap();
            // Four of five read and passing: still a pass, but a partial one, and it says so.
            assert_eq!((now.status, now.assessed, now.unknown), (Status::Pass, 4, 1), "{id}: {}", now.note);
            assert!(now.partly_assessed() && now.partly_clear(), "{id}");
            assert_eq!(now.unread, ["web-app"], "{id}");
            assert!(now.note.contains("1 of 5 could not be assessed (see Coverage)."), "{id}: {}", now.note);
            // Losing sight of the failing repository earns no more than the failure did.
            assert!(now.pass_fraction() <= was.pass_fraction() + 1e-9, "{id}");
        }
        assert!(after.partly_assessed() >= before.partly_assessed() + 3);
        let (was, now) = (before.score.unwrap(), after.score.unwrap());
        assert!(now <= was, "the score rose from {was} to {now} because data went missing");
    }

    #[test]
    fn one_failing_repository_on_the_demo_reads_99() {
        let mut a = run(&crate::demo::snapshot());
        for x in &mut a.findings {
            x.status = Status::Pass;
            x.items.clear();
        }
        let act = a.findings.iter_mut().find(|x| x.id == "ACT-001").expect("ACT-001 exists");
        assert_eq!(act.severity, Severity::High);
        act.status = Status::Fail;
        act.assessed = 20;
        act.all_or_nothing = false;
        act.items = vec![Item { name: "r0".into(), repo: "r0".into(), ..Default::default() }];
        assert_eq!(score(&a.findings).0, Some(99));
    }

    /// A JSON-style workflow the parser refuses (a key defined twice). JSON it accepts is read.
    fn infra_with_json_workflow() -> Snapshot {
        let mut snap = crate::demo::snapshot();
        assert_eq!(snap.repos[2].name, "infra");
        snap.repos[2].workflows = Some(vec![crate::model::WorkflowFile {
            path: ".github/workflows/x.yml".into(),
            text: "{\"on\":\"push\",\"on\":\"push\"}".into(),
        }]);
        snap
    }

    #[test]
    fn json_workflow_in_a_snapshot_gets_a_coverage_row() {
        let snap = infra_with_json_workflow();
        let gaps = derived_gaps(&snap);
        assert_eq!(gaps.len(), 1, "{gaps:?}");
        let g = &gaps[0];
        assert_eq!((g.area.as_str(), g.repo.as_str(), g.status), ("Workflow files", "infra", 200));
        assert_eq!(
            g.message,
            "1 workflow file(s) are written as JSON in a form Shipshape's parser does not accept, so this repository's workflows were not analysed."
        );
        assert!(g.needed_scopes.is_empty());

        let mut once = snap.clone();
        add_derived_gaps(&mut once);
        assert_eq!(once.gaps.len(), snap.gaps.len() + 1);
        assert!(derived_gaps(&once).is_empty());
        let before = once.gaps.len();
        add_derived_gaps(&mut once);
        assert_eq!(once.gaps.len(), before, "a second call must add nothing");

        // The collector already recorded it: no second row.
        let mut collected = snap.clone();
        collected.gaps.push(Gap {
            area: "Workflow files".into(),
            repo: "infra".into(),
            status: 200,
            message: "x".into(),
            needed_scopes: String::new(),
            ..Default::default()
        });
        assert!(derived_gaps(&collected).is_empty());

        // A row for another repository does not hide this one, even under an empty name.
        let mut unnamed = collected.clone();
        unnamed.repos[2].name = String::new();
        let gaps = derived_gaps(&unnamed);
        assert_eq!(gaps.iter().map(|g| g.repo.as_str()).collect::<Vec<_>>(), [""], "{gaps:?}");

        // Not active: its workflows are not checked, so nothing to explain.
        let mut shallow = snap.clone();
        shallow.repos[2].deep = false;
        assert!(derived_gaps(&shallow).is_empty());
    }

    #[test]
    fn workflow_files_the_parser_refuses_or_limits() {
        use crate::model::WorkflowFile;
        let file = |path: &str, text: String| WorkflowFile { path: path.into(), text };
        let infra = |snap: &Snapshot| snap.repos.iter().find(|r| r.name == "infra").unwrap().clone();

        // Over a limit: the repository's workflows are not analysed, and checks that read them
        // are unknown for it, never clear.
        let mut snap = crate::demo::snapshot();
        let big = format!("on: push\nx: '{}'\n", "a".repeat(crate::yaml::MAX_BYTES));
        snap.repos[2].workflows.as_mut().unwrap().push(file(".github/workflows/big.yml", big));
        assert!(Ctx::new(&snap).workflows(&infra(&snap)).is_none());
        let gaps = derived_gaps(&snap);
        assert_eq!(gaps.len(), 1, "{gaps:?}");
        assert_eq!(gaps[0].message, "1 workflow file(s) were too large, too deeply nested or expanded too far through aliases to read safely, so this repository's workflows were not analysed.");
        let act004 = run(&snap).findings.into_iter().find(|f| f.id == "ACT-004").unwrap();
        assert!(act004.unread.contains(&"infra".to_string()), "{:?}", act004.unread);

        // Refused, not JSON: read line by line, its findings count, and Coverage names the file.
        let mut snap = crate::demo::snapshot();
        let hostile = ".github/workflows/<b>x</b>.yml";
        let twice = "on: push\npermissions: read-all\npermissions: write-all\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n";
        snap.repos[2].workflows.as_mut().unwrap().push(file(hostile, twice.into()));
        let ctx = Ctx::new(&snap);
        let read = ctx.workflows(&infra(&snap)).expect("assessed");
        assert!(read.iter().any(|(p, a)| p == hostile && a.write_all));
        let gaps = derived_gaps(&snap);
        assert_eq!(gaps.len(), 1, "{gaps:?}");
        assert_eq!(gaps[0].message, format!("1 workflow file(s) are not YAML that Shipshape's parser accepts. GitHub refuses a workflow it cannot parse, but parsers can differ, so they were read line by line, where unusual formatting can hide a pattern: {hostile}."));
        let act = run(&snap).findings.into_iter().find(|f| f.id == "ACT-008").unwrap();
        assert!(act.items.iter().any(|i| i.repo == "infra"), "write-all from the line reader counts");
        add_derived_gaps(&mut snap);
        let html = crate::report::render(&snap, &run(&snap), &Default::default());
        assert!(html.contains("&lt;b&gt;x&lt;/b&gt;.yml") && !html.contains("<b>x</b>"), "the file name is escaped");

        // JSON the parser accepts is read like any other workflow: no row.
        let mut snap = crate::demo::snapshot();
        snap.repos[2].workflows.as_mut().unwrap().push(file(".github/workflows/j.yml", "{\"on\": \"push\", \"jobs\": {}}".into()));
        assert!(Ctx::new(&snap).workflows(&infra(&snap)).is_some());
        assert!(derived_gaps(&snap).is_empty());
    }

    /// The demo with every repository public and a fine-grained token (no scopes).
    fn public_demo(total_private: Option<u64>) -> Snapshot {
        let mut snap = crate::demo::snapshot();
        let approval = snap.repos.iter().find_map(|r| r.fork_pr_approval.clone());
        for r in &mut snap.repos {
            r.visibility = "public".into();
            // As read for a public repository.
            r.fork_pr_approval = r.fork_pr_approval.take().or(approval.clone());
        }
        snap.viewer.scopes = None;
        if let Some(n) = total_private {
            snap.org["total_private_repos"] = serde_json::json!(n);
        }
        snap
    }

    #[test]
    fn hidden_private_repositories_get_a_coverage_row() {
        let gaps = derived_gaps(&public_demo(Some(3)));
        assert_eq!(gaps.len(), 1, "{gaps:?}");
        assert_eq!((gaps[0].area.as_str(), gaps[0].repo.as_str(), gaps[0].status), ("Private repositories", "", 403));
        assert!(gaps[0].message.contains("The organization has 3 private or internal repositories"), "{}", gaps[0].message);
        assert!(gaps[0].message.contains("this token could see 0"), "{}", gaps[0].message);
        assert!(gaps[0].needed_scopes.is_empty());
        assert!(derived_gaps(&public_demo(Some(0))).is_empty());

        // As many non-public repositories listed as the organization has: nothing hidden.
        let mut all_seen = crate::demo::snapshot();
        let private = all_seen.repos.iter().filter(|r| !r.is_public()).count() as u64;
        all_seen.org["total_private_repos"] = serde_json::json!(private);
        assert!(derived_gaps(&all_seen).is_empty());

        // A classic token without `repo` already has the collector's row.
        let mut classic = public_demo(Some(3));
        classic.gaps.push(Gap {
            area: "Private repositories".into(),
            repo: String::new(),
            status: 403,
            message: "x".into(),
            needed_scopes: "repo".into(),
            ..Default::default()
        });
        assert!(derived_gaps(&classic).is_empty());
    }

    /// The demo as a scan with `scopes` and `role` collects it when GitHub leaves out the count.
    fn without_count(scopes: Option<&str>, role: Option<&str>) -> Snapshot {
        let mut snap = crate::demo::snapshot();
        snap.org["total_private_repos"] = serde_json::Value::Null;
        snap.viewer.scopes = scopes.map(str::to_string);
        snap.viewer.role = role.map(str::to_string);
        snap
    }

    #[test]
    fn a_list_that_cannot_be_confirmed_is_unverified() {
        let unverified = Some(Hidden::Unverified);
        // No count: a fine-grained or App token, of a member, an owner or no one.
        for role in [None, Some("member"), Some("admin")] {
            assert_eq!(hidden_repos(&without_count(None, role)), unverified, "{role:?}");
            assert_eq!(hidden_repos(&without_count(Some(""), role)), unverified, "{role:?}");
        }
        // A classic token with `repo` lists what its user can see: everything for an owner only.
        assert_eq!(hidden_repos(&without_count(Some("read:org, repo"), Some("admin"))), None);
        assert_eq!(hidden_repos(&without_count(Some("read:org, repo"), Some("member"))), unverified);
        assert_eq!(hidden_repos(&without_count(Some("repo"), None)), unverified);
        // The other signals come first.
        assert_eq!(hidden_repos(&without_count(Some("read:org"), Some("admin"))), Some(Hidden::Unknown));
        let mut refused = without_count(None, None);
        refused.gaps.push(Gap { area: AREA_PRIVATE.into(), status: 403, ..Default::default() });
        assert_eq!(hidden_repos(&refused), Some(Hidden::Unknown));
        // --repo: only the named repositories matter, and they were found.
        let mut scoped = without_count(None, Some("member"));
        scoped.scoped_to = vec!["api".into()];
        assert_eq!(hidden_repos(&scoped), None);
        assert!(derived_gaps(&scoped).is_empty());
        // The count, matched or too high.
        let mut counted = without_count(None, Some("member"));
        counted.org["total_private_repos"] = serde_json::json!(5);
        assert_eq!(hidden_repos(&counted), None);
        assert!(all_repos_visible(&counted));
        counted.org["total_private_repos"] = serde_json::json!(6);
        assert_eq!(hidden_repos(&counted), Some(Hidden::Count(1)));
        // An organization with no private repository: confirmed only when GitHub says so.
        assert_eq!(hidden_repos(&public_demo(Some(0))), None);
        assert_eq!(hidden_repos(&public_demo(None)), unverified);
        // GitHub Enterprise Server is no different.
        let mut ghes = without_count(None, Some("member"));
        ghes.api_url = "https://ghe.example.com/api/v3".into();
        assert_eq!(hidden_repos(&ghes), unverified);
        assert!(!all_repos_visible(&ghes));
        // The demo is an owner's classic token.
        assert_eq!(hidden_repos(&crate::demo::snapshot()), None);
    }

    #[test]
    fn an_unverified_list_gets_one_coverage_row_that_stays_unverified() {
        let mut snap = without_count(None, Some("member"));
        add_derived_gaps(&mut snap);
        let rows = |s: &Snapshot| s.gaps.iter().filter(|g| g.area == AREA_PRIVATE).cloned().collect::<Vec<_>>();
        let row = rows(&snap);
        assert_eq!(row.len(), 1, "{row:?}");
        assert_eq!((row[0].repo.as_str(), row[0].status, row[0].message.as_str()), ("", 0, NO_PRIVATE_COUNT));
        assert!(row[0].needed_scopes.is_empty() && row[0].needed_permissions.is_empty());
        // The row is not itself a sign that repositories are hidden, also from a saved snapshot.
        let mut saved: Snapshot = serde_json::from_str(&serde_json::to_string(&snap).unwrap()).unwrap();
        add_derived_gaps(&mut saved);
        assert_eq!(rows(&saved).len(), 1);
        assert_eq!(hidden_repos(&saved), Some(Hidden::Unverified));
        // Nor does it change a check's result.
        let results =
            |s: &Snapshot| run(s).findings.iter().map(|f| (f.id, f.status, f.note.clone(), f.upgrade.is_some())).collect::<Vec<_>>();
        for mut s in [without_count(None, Some("member")), public_demo(None), without_count(Some("repo"), Some("member"))] {
            let before = results(&s);
            add_derived_gaps(&mut s);
            assert_eq!(hidden_repos(&s), Some(Hidden::Unverified));
            assert_eq!(results(&s), before);
        }
        // No scope or permission is named for it.
        let named = |s: &Snapshot| crate::advice::summary_line(s);
        assert_eq!(named(&snap), named(&without_count(None, Some("member"))));
        snap.gaps.retain(is_unconfirmed_list);
        assert_eq!(named(&snap), None);
    }

    #[test]
    fn a_snapshot_without_the_count_does_not_blame_the_token() {
        // Written before Shipshape kept the count: the field is absent, not null.
        let mut old = without_count(None, Some("admin"));
        old.org.as_object_mut().unwrap().remove("total_private_repos");
        assert_eq!(hidden_repos(&old), Some(Hidden::Unverified));
        let gaps = derived_gaps(&old);
        assert_eq!(gaps.len(), 1, "{gaps:?}");
        assert_eq!((gaps[0].area.as_str(), gaps[0].status), (AREA_PRIVATE, 0));
        assert_eq!(gaps[0].message, NO_PRIVATE_COUNT_IN_SNAPSHOT);
        assert!(!gaps[0].message.contains("token"));
        assert!(!Hidden::Unverified.sentence().contains("token"));
    }

    #[test]
    fn org005_keeps_its_plan_note_when_private_repos_may_exist() {
        let org005 = |snap: &Snapshot| run(snap).findings.into_iter().find(|f| f.id == "ORG-005").expect("ORG-005 runs");
        let base = org005(&crate::demo::snapshot());
        assert_eq!(base.status, Status::Fail);
        assert!(base.upgrade.is_some(), "the demo's ORG-005 needs a paid product");

        assert!(org005(&public_demo(Some(3))).upgrade.is_some(), "3 private repositories exist but are not listed");
        assert!(org005(&public_demo(Some(0))).upgrade.is_none(), "no private repositories: the defaults are free");
        assert!(org005(&public_demo(None)).upgrade.is_some(), "not shown that private repositories are absent");
        let mut classic = public_demo(None);
        classic.viewer.scopes = Some("read:org, repo".into());
        assert!(org005(&classic).upgrade.is_none(), "a classic token with `repo` lists private repositories");
    }

    #[test]
    fn add_derived_gaps_sorts_by_area_then_repo() {
        let mut snap = infra_with_json_workflow();
        snap.repos[1].workflows = snap.repos[2].workflows.clone();
        snap.gaps.push(Gap {
            area: "Workflow files".into(),
            repo: "web-app".into(),
            status: 200,
            message: "x".into(),
            needed_scopes: String::new(),
            ..Default::default()
        });
        snap.org["total_private_repos"] = serde_json::json!(99);
        add_derived_gaps(&mut snap);
        let keys: Vec<(String, String)> = snap.gaps.iter().map(|g| (g.area.clone(), g.repo.clone())).collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
        for want in [("Workflow files", "api"), ("Workflow files", "infra"), ("Private repositories", "")] {
            assert_eq!(keys.iter().filter(|(a, r)| a == want.0 && r == want.1).count(), 1, "{want:?} in {keys:?}");
        }
        let before = snap.gaps.len();
        add_derived_gaps(&mut snap);
        assert_eq!(snap.gaps.len(), before);
    }

    /// The checks a repository the token cannot see can change: per-repository checks that also
    /// look at private and internal repositories, and the organization-wide alert and webhook lists.
    fn covers_hidden(f: &Finding) -> bool {
        (f.per_repo && !NOT_FOR_HIDDEN.contains(&f.id)) || LISTS_FOR_HIDDEN.contains(&f.id)
    }

    #[test]
    fn hidden_private_repositories_are_not_a_pass() {
        for classic in [false, true] {
            let snap = hidden_private_demo(classic);
            let audit = run(&snap);
            let clear: Vec<_> = audit
                .findings
                .iter()
                .filter(|f| covers_hidden(f) && f.status == Status::Pass && f.unknown == 0)
                .map(|f| (f.id, f.assessed))
                .collect();
            assert!(clear.is_empty(), "classic={classic}: passed on the visible repository alone: {clear:?}");
            for id in ["BP-001", "BP-002", "SEC-002", "SEC-004", "SEC-006", "HYG-001"] {
                let f = audit.findings.iter().find(|f| f.id == id).unwrap();
                assert!(f.unknown > 0 && f.note.contains("not have been visible") == classic, "classic={classic} {id}: {}", f.note);
            }
            for id in ["BP-001", "SEC-002"] {
                let f = audit.findings.iter().find(|f| f.id == id).unwrap();
                assert_eq!(f.status, Status::Unknown, "classic={classic} {id}: {}", f.note);
            }
            let bp001 = audit.findings.iter().find(|f| f.id == "BP-001").unwrap();
            let want = if classic {
                "Private or internal repositories may not have been visible to this token (see Coverage)."
            } else {
                "5 private or internal repositories were not visible to this token (see Coverage)."
            };
            assert!(bp001.note.contains(want), "{}", bp001.note);
            assert_eq!(bp001.unknown, if classic { 1 } else { 5 });
            // A check over public repositories only is not touched.
            let sec009 = audit.findings.iter().find(|f| f.id == "SEC-009").unwrap();
            assert_eq!(sec009.unknown, 0, "{}", sec009.note);
            // Nothing visible to look at is not "does not apply" while repositories are hidden.
            assert!(
                audit.findings.iter().all(|f| !covers_hidden(f) || f.status != Status::NotApplicable),
                "{:?}",
                audit.findings.iter().filter(|f| covers_hidden(f) && f.status == Status::NotApplicable).map(|f| f.id).collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn one_hidden_repository_in_a_larger_organization_keeps_the_pass_and_says_so() {
        // The demo without Dependabot alerts: SEC-002 passes on the three repositories with alerts on.
        let mut snap = crate::demo::snapshot();
        snap.dependabot_alerts = Some(vec![]);
        assert_eq!(run(&snap).findings.iter().find(|f| f.id == "SEC-002").unwrap().status, Status::Pass);
        let private = snap.repos.iter().filter(|r| !r.is_public()).count() as u64;
        snap.org["total_private_repos"] = serde_json::json!(private + 1);
        add_derived_gaps(&mut snap);
        assert_eq!(hidden_repos(&snap), Some(Hidden::Count(1)));
        let f = run(&snap).findings.into_iter().find(|f| f.id == "SEC-002").unwrap();
        assert_eq!(f.status, Status::Pass, "{}", f.note);
        assert_eq!((f.assessed, f.unknown), (3, 1));
        assert!(f.note.contains("1 private or internal repository was not visible to this token (see Coverage)."), "{}", f.note);
        // ACT-014 sees some private repositories here: the hidden one is unknown there too.
        let act014 = run(&snap).findings.into_iter().find(|f| f.id == "ACT-014").unwrap();
        assert_eq!(act014.unknown, 1, "{}", act014.note);
        // An unverified list changes nothing (see an_unverified_list_gets_one_coverage_row_that_stays_unverified).
    }

    #[test]
    fn delegated_bypass_on_the_free_plan_is_tagged_for_public_repositories_too() {
        let mut snap = crate::demo::snapshot();
        snap.org["plan"] = serde_json::json!("free");
        let billing = snap.repos.iter_mut().find(|r| r.name == "billing").unwrap();
        billing.visibility = "public".into();
        let f = run(&snap).findings.into_iter().find(|f| f.id == "SEC-012").unwrap();
        assert_eq!(f.status, Status::Fail);
        assert_eq!(
            f.items.iter().map(|i| (i.repo.as_str(), i.detail.as_str())).collect::<Vec<_>>(),
            [("billing", "push protection on, delegated bypass off")]
        );
        let up = f.upgrade.expect("delegated bypass cannot be had on Free");
        assert_eq!(up.needs, "Needs GitHub Team and GitHub Secret Protection");
        assert!(up.detail.starts_with("This organization is on the `free` plan. Delegated bypass for push protection needs GitHub Team or Enterprise Cloud with GitHub Secret Protection, on public repositories too."), "{}", up.detail);
        assert!(up.detail.contains("Until then, have someone review each secret pushed past push protection"), "{}", up.detail);
        // On Team nothing is claimed: whether the repository has Secret Protection is not read.
        snap.org["plan"] = serde_json::json!("team");
        assert!(run(&snap).findings.into_iter().find(|f| f.id == "SEC-012").unwrap().upgrade.is_none());
        assert_eq!(plan_requirement("SEC-012"), Some("Needs GitHub Team or Enterprise Cloud with GitHub Secret Protection"));
        for id in ["SEC-012", "SEC-013"] {
            let c = all().into_iter().find(|c| c.id == id).unwrap();
            assert!(c.fix.contains("GitHub Team or Enterprise Cloud with GitHub Secret Protection"), "{id}: {}", c.fix);
        }
    }
}
