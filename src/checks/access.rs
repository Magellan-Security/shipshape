//! Identity, access and organization-wide settings.

use std::collections::{BTreeSet, HashSet};

use super::{Category, Check, Ctx, Item, Outcome, Severity, V};
use crate::dates::human_age;
use crate::model::OrgRole;

const DOC_2FA: &str = "https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-two-factor-authentication-for-your-organization/requiring-two-factor-authentication-in-your-organization";
const DOC_DEVICE: &str =
    "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/verifying-new-devices-when-signing-in";
const DOC_BASE: &str = "https://docs.github.com/en/organizations/managing-user-access-to-your-organizations-repositories/managing-repository-roles/setting-base-permissions-for-an-organization";
const DOC_ROLES: &str =
    "https://docs.github.com/en/organizations/managing-peoples-access-to-your-organization-with-roles/roles-in-an-organization";
const DOC_OUTSIDE: &str =
    "https://docs.github.com/en/organizations/managing-organization-settings/setting-permissions-for-adding-outside-collaborators";
const DOC_CREATE: &str =
    "https://docs.github.com/en/organizations/managing-organization-settings/restricting-repository-creation-in-your-organization";
const DOC_VISIBILITY: &str = "https://docs.github.com/en/organizations/managing-organization-settings/restricting-repository-visibility-changes-in-your-organization";
const DOC_DELETE: &str =
    "https://docs.github.com/en/organizations/managing-organization-settings/setting-permissions-for-deleting-or-transferring-repositories";
const DOC_FORK: &str =
    "https://docs.github.com/en/organizations/managing-organization-settings/managing-the-forking-policy-for-your-organization";
const DOC_SECCONFIG: &str = "https://docs.github.com/en/code-security/concepts/security-at-scale/organization-security";
const DOC_ORG_ROLES: &str =
    "https://docs.github.com/en/organizations/managing-peoples-access-to-your-organization-with-roles/permissions-of-predefined-organization-roles";
const DOC_USING_ORG_ROLES: &str =
    "https://docs.github.com/en/organizations/managing-peoples-access-to-your-organization-with-roles/using-organization-roles";
const DOC_SAML_ENFORCE: &str = "https://docs.github.com/en/enterprise-cloud@latest/organizations/managing-saml-single-sign-on-for-your-organization/enforcing-saml-single-sign-on-for-your-organization";
const DOC_SAML_ACCESS: &str = "https://docs.github.com/en/enterprise-cloud@latest/organizations/granting-access-to-your-organization-with-saml-single-sign-on/viewing-and-managing-a-members-saml-access-to-your-organization";
const DOC_SCIM: &str =
    "https://docs.github.com/en/enterprise-cloud@latest/organizations/managing-saml-single-sign-on-for-your-organization/about-scim-for-organizations";
const DOC_PAGES: &str = "https://docs.github.com/en/organizations/managing-organization-settings/managing-the-publication-of-github-pages-sites-for-your-organization";

pub fn checks() -> Vec<Check> {
    vec![
        Check {
            id: "IAM-001",
            title: "Two-factor authentication is not required for the organization",
            severity: Severity::High,
            category: Category::Access,
            why: "Without the requirement, members who have not turned on a second factor sign in with a password. GitHub may ask for a code sent by email when such an account signs in on a new device, so the account is only as safe as its password and its email inbox. Someone with a leaked, reused or phished password who can also get that code can take over the account and everything it can reach in the organization.",
            fix: "Organization settings → Authentication security → Require two-factor authentication. Members without it lose access to the organization's resources until they enable it, and outside collaborators without it are removed, so warn people first.",
            refs: &[DOC_2FA, DOC_DEVICE],
            run: |c| Outcome::from_setting(c.org_bool("two_factor_requirement_enabled"), false, "The organization does not require two-factor authentication."),
        },
        Check {
            id: "IAM-002",
            title: "People without two-factor authentication",
            severity: Severity::High,
            category: Category::Access,
            why: "An account without a second factor is protected by its password and, when GitHub asks for device verification on a new device, a code sent to its email. Someone with the password who can also get that code can take over the account. That includes outside collaborators, who have repository access without being members.",
            fix: "Ask each listed person to enable two-factor authentication, then require it for the whole organization so the gap cannot reopen.",
            refs: &[DOC_2FA, DOC_DEVICE],
            run: |c| {
                let Some(members) = c.snap.two_factor_disabled.as_deref() else {
                    return Outcome::unknown("Only organization owners can list this.");
                };
                let web = web_base(c);
                let person = |login: &String, detail: &str| Item { name: login.clone(), url: format!("{web}/{login}"), detail: detail.into(), repo: String::new(), ..Default::default() };
                let mut items: Vec<Item> = members.iter().map(|l| person(l, "member, no second factor")).collect();
                let outside = c.snap.outside_two_factor_disabled.as_deref();
                items.extend(outside.unwrap_or(&[]).iter().map(|l| person(l, "outside collaborator, no second factor")));
                let people = c.snap.members.as_ref().map(|m| m.len()).unwrap_or(0) + c.snap.outside_collaborators.as_ref().map(|m| m.len()).unwrap_or(0);
                let mut out = Outcome::from_items(items, people.max(1), usize::from(outside.is_none()), "");
                if outside.is_none() {
                    // Half of the people this check is about were not seen.
                    if out.status == super::Status::Pass {
                        out.status = super::Status::Unknown;
                    }
                    out.note = "Members were checked. Outside collaborators without two-factor authentication could not be listed.".into();
                }
                out
            },
        },
        Check {
            id: "IAM-003",
            title: "Members with an insecure second factor such as SMS",
            severity: Severity::Low,
            category: Category::Access,
            why: "GitHub reports these members as having an insecure two-factor method (such as SMS) configured. SMS codes can be intercepted through SIM swapping and number porting. They are better than nothing and weaker than an authenticator app, passkey or security key.",
            fix: "Ask each listed member to add a passkey, security key or authenticator app, and to remove SMS once they have. Owners can enforce this under Organization settings → Authentication security → Only allow secure two-factor methods.",
            refs: &[DOC_2FA],
            run: |c| people_list(c, c.snap.two_factor_insecure.as_deref(), "has an insecure second factor (such as SMS) configured"),
        },
        Check {
            id: "IAM-004",
            title: "The organization has a single owner",
            severity: Severity::Medium,
            category: Category::Access,
            why: "If the only owner loses access to their account, or leaves, nobody can administer the organization. The organization's projects can become inaccessible while that owner is unreachable.",
            fix: "Promote a second trusted person to owner. Two or three owners is the usual balance.",
            refs: &[DOC_ROLES],
            run: |c| match owners(c) {
                None => Outcome::unknown("The full member list with roles could not be read. Run the scan as a member of the organization."),
                Some((1, _)) => Outcome::fail("Only one member has the owner role."),
                Some(_) => Outcome::pass(),
            },
        },
        Check {
            id: "IAM-005",
            title: "A large share of members are owners",
            severity: Severity::Low,
            category: Category::Access,
            why: "Owners can change every setting, delete repositories and remove other members. Each extra owner is one more account whose compromise is a full takeover.",
            fix: "Keep the owner role for the few people who administer the organization. Give everyone else the member role plus team-based repository access.",
            refs: &[DOC_ROLES],
            run: |c| match owners(c) {
                None => Outcome::unknown("The full member list with roles could not be read. Run the scan as a member of the organization."),
                Some((o, total)) if o > 3 && o * 4 > total => Outcome::fail(format!("{o} of {total} members are owners.")),
                Some(_) => Outcome::pass(),
            },
        },
        Check {
            id: "IAM-006",
            title: "Every member gets write or admin access to every repository by default",
            severity: Severity::High,
            category: Category::Access,
            why: "The base permission applies to all members on all repositories. At `write` or `admin`, any one compromised member account can change code everywhere, and at `admin` it can also remove branch protection, change settings and delete repositories.",
            fix: "Organization settings → Member privileges → Base permissions: set to `Read` or `No permission`, then grant write access through teams where it is needed.",
            refs: &[DOC_BASE],
            run: |c| match c.snap.org.get("default_repository_permission").and_then(|v| v.as_str()) {
                Some(p @ ("write" | "admin")) => Outcome::fail(format!("The base permission is `{p}`.")),
                Some("read" | "none") => Outcome::pass(),
                Some(other) => Outcome::unknown(format!("The base permission is `{}`, a value Shipshape does not know.", super::repos::plain_name(other))),
                None => Outcome::unknown("Only organization owners can read this setting."),
            },
        },
        Check {
            id: "IAM-007",
            title: "Outside collaborators with admin access to a repository",
            severity: Severity::High,
            category: Category::Access,
            why: "Outside collaborators are not members, so single sign-on and team-based access reviews do not cover them, yet a repository admin can change protections, add deploy keys and webhooks, and invite others.",
            fix: "Lower each listed collaborator to the least access they need (usually write or read), or make them a member if they belong in the organization.",
            refs: &[DOC_OUTSIDE],
            run: |c| {
                c.each_repo("No repositories to inspect.", |r| match &r.outside_collaborators {
                    None => V::Unknown,
                    Some(list) => {
                        let admins: Vec<&str> = list.iter().filter(|u| u.role == "admin").map(|u| u.login.as_str()).collect();
                        if !admins.is_empty() {
                            V::Fail(format!("admin: {}", admins.join(", ")))
                        } else if list.iter().any(|u| u.role.trim().is_empty()) {
                            // No role returned (older GitHub Enterprise Server): not known to be below admin.
                            V::Unknown
                        } else {
                            V::Pass
                        }
                    }
                })
            },
        },
        Check {
            id: "IAM-008",
            title: "Repository administrators can invite outside collaborators",
            severity: Severity::Low,
            category: Category::Access,
            why: "Any member with admin on a repository can give an outside account access to it without an owner knowing.",
            fix: "Organization settings → Member privileges → Repository outside collaborators: untick \"Allow repository administrators to invite outside collaborators\", so only owners can. This setting is available on GitHub Enterprise Cloud.",
            refs: &[DOC_OUTSIDE],
            run: |c| Outcome::from_setting(c.org_bool("members_can_invite_outside_collaborators"), true, "Repository administrators can invite outside collaborators."),
        },
        Check {
            id: "IAM-009",
            title: "Invitations that expired or have waited more than a week",
            severity: Severity::Low,
            category: Category::Access,
            why: "A pending invitation is access waiting to be claimed by whoever controls the invited mailbox or account. On github.com invitations expire after 7 days; expired ones can no longer be accepted, but they sit in the failed list and usually mean someone who was meant to have access does not, or an offer nobody followed up.",
            fix: "Organization → People → Invitations (and Failed invitations): cancel each listed one, and send a new invitation if the access is still wanted.",
            refs: &["https://docs.github.com/en/organizations/managing-membership-in-your-organization/canceling-or-editing-an-invitation-to-join-your-organization"],
            run: |c| match &c.snap.invitations {
                None => Outcome::unknown("Invitations could not be read."),
                Some(list) => {
                    let items = list
                        .iter()
                        .filter_map(|i| {
                            let age = c.age(&i.created_at);
                            let detail = match (i.failed, age) {
                                (true, Some(d)) => format!("sent {} ago, expired or failed and never accepted", human_age(d)),
                                (true, None) => "expired or failed and never accepted".to_string(),
                                (false, Some(d)) if d > 7 => format!("pending for {}", human_age(d)),
                                (false, None) => "pending; the date it was sent could not be read".to_string(),
                                _ => return None,
                            };
                            Some(Item { name: i.invitee.clone(), url: String::new(), detail, repo: String::new(), ..Default::default() })
                        })
                        .collect();
                    let unread = usize::from(c.snap.failed_invitations_unread);
                    let mut out = Outcome::from_items(items, list.len().max(1), unread, "");
                    if unread > 0 {
                        // Pending invitations alone cannot clear a check about expired ones.
                        if out.status == super::Status::Pass {
                            out.status = super::Status::Unknown;
                        }
                        out.note = "Pending invitations were read. Failed and expired invitations could not be listed.".into();
                    }
                    out
                }
            },
        },
        Check {
            id: "IAM-010",
            title: "People and teams with organization-wide admin through an organization role",
            severity: Severity::High,
            category: Category::Access,
            why: "The All-repository admin role, and any custom role based on the admin role, makes its holders admins of every repository in the organization, including repositories created later: they can change branch protection, settings, deploy keys, webhooks and who has access. CI/CD admin lets its holders manage the organization's Actions policies, runners, secrets and variables. These people are not owners, so they do not show up when you review the owner list, and a role given to a team reaches everyone who joins that team.",
            fix: "Organization settings → Organization roles → Role assignments: remove each listed assignment that is no longer needed. Where people need admin on some repositories, give their team the admin role on those repositories instead of an organization-wide role.",
            refs: &[DOC_ORG_ROLES, DOC_USING_ORG_ROLES],
            run: org_role_admins,
        },
        Check {
            id: "IAM-011",
            title: "Members without a linked single sign-on identity",
            severity: Severity::Medium,
            category: Category::Access,
            why: "Until single sign-on is required, members who have not linked their GitHub account to the organization's identity provider can reach the organization's resources without signing in there, so its sign-in rules and second factor do not apply to them, and blocking them at the identity provider does not stop them. A member with a linked identity needs a session with the identity provider, and tokens and SSH keys authorized for it, even before the requirement is turned on. Turning on the requirement removes everyone without a linked identity, so anyone listed here most likely means it is off, unless the organization's enterprise account requires SAML, which overrides the organization's own configuration and is not visible to an organization's token; GitHub's API does not show either setting. Even with it on, unless SCIM is set up, removing someone at the identity provider does not remove them from the organization, and tokens they authorized keep working until they are revoked.",
            fix: "Ask each listed member to sign in through the identity provider (Organization → People → the member → SAML identity linked shows whether they have), and remove anyone who should no longer have access. Then Organization settings → Authentication security → tick Require SAML SSO authentication for all members; GitHub lists anyone it would remove before you confirm. Store the single sign-on recovery codes first. For removals at the identity provider to take effect on GitHub, set up SCIM.",
            refs: &[DOC_SAML_ENFORCE, DOC_SAML_ACCESS, DOC_SCIM],
            run: saml_unlinked,
        },
        Check {
            id: "IAM-012",
            title: "Owners with no recorded action in the audit log for 90 days",
            severity: Severity::Info,
            category: Category::Access,
            why: "An owner can change every setting and delete any repository. An owner account that nobody uses still gives that power to whoever gets into it, and its holder is less likely to notice when someone else does. Shipshape looks for any action by each owner in the audit log, which GitHub offers through its API on GitHub Enterprise Cloud only. Owners who only browse, or work through tokens, SSH keys or Git, can show no action, so this is a list to confirm, not a list of unused accounts.",
            fix: "Confirm each listed person still needs the owner role, and change them to member if not (Organization → People → Change role). An account used only by automation through a token or SSH key should not be an owner either: give the GitHub App or token it uses only the permissions it needs.",
            refs: &[DOC_ROLES, super::audit::DOC_AUDIT_LOG],
            run: super::audit::quiet_owners,
        },
        // Organization settings
        Check {
            id: "ORG-001",
            title: "Members can create public repositories",
            severity: Severity::Medium,
            category: Category::Organization,
            why: "Any member can publish code under the organization's name. Publishing code that was meant to stay private exposes its source and any secrets in its history.",
            fix: "Organization settings → Member privileges → Repository creation. On GitHub Enterprise Cloud, untick Public so members can only create private repositories. On other plans the choice is all or nothing: turn member repository creation off and let owners create repositories, or accept the risk.",
            refs: &[DOC_CREATE],
            run: |c| Outcome::from_setting(c.org_bool("members_can_create_public_repositories"), true, "Members can create public repositories."),
        },
        Check {
            id: "ORG-002",
            title: "Members can change repository visibility",
            severity: Severity::Medium,
            category: Category::Organization,
            why: "A member with admin on a repository can switch it from private to public in two clicks, exposing its full history.",
            fix: "Organization settings → Member privileges → Repository visibility change: untick the option so only owners can change visibility.",
            refs: &[DOC_VISIBILITY],
            run: |c| Outcome::from_setting(c.org_bool("members_can_change_repo_visibility"), true, "Members can change repository visibility."),
        },
        Check {
            id: "ORG-003",
            title: "Members can delete or transfer repositories",
            severity: Severity::Low,
            category: Category::Organization,
            why: "A member with admin on a repository can delete it or transfer it out of the organization. Deleted repositories can be restored for a limited time; transferred ones are outside your control.",
            fix: "Organization settings → Member privileges → Repository deletion and transfer: untick the option.",
            refs: &[DOC_DELETE],
            run: |c| Outcome::from_setting(c.org_bool("members_can_delete_repositories"), true, "Members can delete or transfer repositories."),
        },
        Check {
            id: "ORG-004",
            title: "Private repositories can be forked",
            severity: Severity::Low,
            category: Category::Organization,
            why: "A fork of a private repository lives in the member's personal account, outside the organization's branch rules and audit view.",
            fix: "Organization settings → Member privileges → Repository forking: untick the option to stop forks of private repositories everywhere. A repository can only allow forking while the organization does, so the alternative is to leave it on here and turn forking off in each repository that should not be forked.",
            refs: &[DOC_FORK],
            run: |c| Outcome::from_setting(c.org_bool("members_can_fork_private_repositories"), true, "Members can fork private repositories."),
        },
        Check {
            id: "ORG-005",
            title: "New repositories do not get security features by default",
            severity: Severity::Medium,
            category: Category::Organization,
            why: "Every repository created from now on starts without Dependabot alerts, secret scanning or push protection until someone remembers to turn them on.",
            fix: "Organization settings → Advanced Security → Configurations: apply a configuration (the GitHub recommended one is a fine start) as the default for new repositories.",
            refs: &[DOC_SECCONFIG],
            run: new_repo_defaults,
        },
        Check {
            id: "ORG-006",
            title: "Members can publish public GitHub Pages sites",
            severity: Severity::Low,
            category: Category::Organization,
            why: "A Pages site published from a private repository is public by default.",
            fix: "Organization settings → Member privileges → Pages creation: untick Public where your plan offers private Pages (Enterprise Cloud). On other plans every Pages site is public, so turn Pages creation off for members if nobody needs it.",
            refs: &[DOC_PAGES],
            run: |c| Outcome::from_setting(c.org_bool("members_can_create_public_pages"), true, "Members can create public Pages sites."),
        },
        Check {
            id: "ORG-007",
            title: "Security-relevant changes in the last 30 days to confirm",
            severity: Severity::Info,
            category: Category::Organization,
            why: "These changes turn off a protection or add a way in: the two-factor requirement or single sign-on turned off, the IP allow list loosened, a repository made public or transferred out, branch protection or a ruleset deleted, secret scanning or push protection turned off, a new owner, deploy key, webhook, GitHub App or OAuth app, or a changed Actions policy. Most are deliberate, but someone who has taken over an account makes the same kinds of change, so each is worth a quick confirmation. This is a list to confirm, not a sign that anything is wrong. Shipshape reads these actions from the audit log, which GitHub offers through its API on GitHub Enterprise Cloud only; changes made through code security configurations are not interpreted.",
            fix: "Ask the person named whether they meant to make each change, and undo it if not. Organization settings → Archive → Logs → Audit log shows the full entry: search for the action, for example `action:protected_branch.destroy`. A reviewed change can be accepted with `--accept`; a later change of the same kind shows again, because its date is part of its name.",
            refs: &[super::audit::DOC_AUDIT_LOG, super::audit::DOC_AUDIT_EVENTS],
            run: super::audit::recent_changes,
        },
    ]
}

/// (owners, all members)
fn owners(c: &Ctx) -> Option<(usize, usize)> {
    // Someone who is not a member is shown public members only, and GitHub
    // ignores the role filter for them, so the roles recorded mean nothing.
    c.snap.viewer.role.as_ref()?;
    let members = c.snap.members.as_ref()?;
    let admins = members.iter().filter(|m| m.role == "admin").count();
    // Every organization has an owner: none in the list means the list is partial.
    (admins > 0).then_some((admins, members.len()))
}

/// What an organization role gives, as far as IAM-010 is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RoleKind {
    /// Admin on every repository: All-repository admin, or a custom role based on admin.
    RepoAdmin,
    /// CI/CD admin: the organization's Actions policies, runners, secrets and variables.
    CiCdAdmin,
    /// Write or maintain on every repository.
    RepoWrite,
    /// Anything else (read, triage, Security manager, App manager, ...): not read.
    Other,
}

/// The settings page's name for a predefined role, recognised whether GitHub spells it
/// `all_repo_admin` or "All-repository admin". Custom and enterprise roles are never
/// taken for one, whatever they are called.
fn predefined_label(r: &OrgRole) -> Option<&'static str> {
    if !matches!(r.source.as_str(), "Predefined" | "") {
        return None;
    }
    let key: String = r.name.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_lowercase()).collect();
    match key.as_str() {
        "allrepositoryadmin" | "allrepoadmin" => Some("All-repository admin"),
        "allrepositorymaintain" | "allrepomaintain" => Some("All-repository maintain"),
        "allrepositorywrite" | "allrepowrite" => Some("All-repository write"),
        "cicdadmin" => Some("CI/CD admin"),
        _ => None,
    }
}

pub(crate) fn role_kind(r: &OrgRole) -> RoleKind {
    match (predefined_label(r), r.base_role.as_str()) {
        (Some("CI/CD admin"), _) => RoleKind::CiCdAdmin,
        (_, "admin") | (Some("All-repository admin"), _) => RoleKind::RepoAdmin,
        (_, "write" | "maintain") | (Some("All-repository write" | "All-repository maintain"), _) => RoleKind::RepoWrite,
        _ => RoleKind::Other,
    }
}

/// The report's name for a role: the settings page's name for a predefined one, and the
/// role's own name, made safe for a code span, for any other.
fn role_label(r: &OrgRole) -> String {
    if let Some(known) = predefined_label(r) {
        return known.into();
    }
    let name = super::repos::plain_name(&r.name);
    let name = if name.is_empty() { "an unnamed role".to_string() } else { format!("`{name}`") };
    let base = if r.base_role.is_empty() { String::new() } else { format!(" (based on {})", super::repos::plain_name(&r.base_role)) };
    match r.source.as_str() {
        "Organization" => format!("custom role {name}{base}"),
        "Enterprise" => format!("enterprise role {name}{base}"),
        _ => format!("{name}{base}"),
    }
}

/// Logins of the organization's owners, when the full member list with roles was read.
fn owner_logins<'a>(c: &'a Ctx) -> Option<HashSet<&'a str>> {
    c.snap.viewer.role.as_ref()?;
    let owners: HashSet<&str> = c.snap.members.as_ref()?.iter().filter(|m| m.role == "admin").map(|m| m.login.as_str()).collect();
    // Every organization has an owner: none in the list means the list is partial.
    (!owners.is_empty()).then_some(owners)
}

/// One user or team holding some of the roles looked at.
struct Holder<'a> {
    team: bool,
    name: &'a str,
    /// Role labels, each with how it is held when that is not plain.
    roles: Vec<String>,
    /// Non-owners who hold a role only through this team.
    members: BTreeSet<&'a str>,
}

/// What the roles' assignments say about who holds them, with owners left out.
struct Holders<'a> {
    list: Vec<Holder<'a>>,
    /// Labels of the roles whose users or teams could not be read.
    unread: Vec<String>,
    /// Owners who hold one of the roles (they have this access anyway).
    owners_left_out: BTreeSet<&'a str>,
}

/// Users who hold a role only through a team are counted under that team, and a team that
/// holds it only through its parent under the parent, so nobody is listed twice.
fn holders<'a>(roles: &[&'a OrgRole], owners: Option<&HashSet<&str>>) -> Holders<'a> {
    let mut out = Holders { list: Vec::new(), unread: Vec::new(), owners_left_out: BTreeSet::new() };
    fn entry<'a, 'b>(list: &'b mut Vec<Holder<'a>>, team: bool, name: &'a str) -> &'b mut Holder<'a> {
        let i = match list.iter().position(|h| h.team == team && h.name == name) {
            Some(i) => i,
            None => {
                list.push(Holder { team, name, roles: Vec::new(), members: BTreeSet::new() });
                list.len() - 1
            }
        };
        &mut list[i]
    }
    for r in roles {
        let label = role_label(r);
        if r.users.is_none() || r.teams.is_none() {
            out.unread.push(label.clone());
        }
        let teams = r.teams.as_deref();
        let listed = |slug: &str| teams.is_some_and(|t| t.iter().any(|x| x.slug == slug));
        // The team an assignment really comes from: up through parents that hold the role too.
        let top = |slug: &'a str| -> &'a str {
            let mut at = slug;
            for _ in 0..16 {
                match teams.and_then(|t| t.iter().find(|x| x.slug == at)) {
                    Some(t) if t.assignment == "indirect" && !t.parent.is_empty() && t.parent != at && listed(&t.parent) => {
                        at = t.parent.as_str()
                    }
                    _ => break,
                }
            }
            at
        };
        for t in teams.into_iter().flatten() {
            if top(&t.slug) == t.slug {
                entry(&mut out.list, true, &t.slug).roles.push(label.clone());
            }
        }
        for u in r.users.as_deref().into_iter().flatten() {
            if owners.is_some_and(|o| o.contains(u.login.as_str())) {
                out.owners_left_out.insert(&u.login);
                continue;
            }
            let via: Vec<&str> = u.inherited_from.iter().map(String::as_str).collect();
            if u.assignment == "indirect" && !via.is_empty() && via.iter().all(|t| listed(t)) {
                for t in via {
                    entry(&mut out.list, true, top(t)).members.insert(&u.login);
                }
                continue;
            }
            let teams_named = || via.iter().map(|t| format!("`{}`", super::repos::plain_name(t))).collect::<Vec<_>>().join(", ");
            let how = match u.assignment.as_str() {
                "indirect" if via.is_empty() => format!("{label} (through a team)"),
                "indirect" => format!("{label} (through team {})", teams_named()),
                "mixed" if via.is_empty() => format!("{label} (directly and through a team)"),
                "mixed" => format!("{label} (directly and through team {})", teams_named()),
                _ => label.clone(),
            };
            entry(&mut out.list, false, &u.login).roles.push(how);
        }
    }
    out
}

/// "a, b and 3 more".
fn short_list(names: &[String]) -> String {
    const SHOWN: usize = 8;
    let mut shown: Vec<String> = names.iter().take(SHOWN).cloned().collect();
    if names.len() > SHOWN {
        shown.push(format!("{} more", names.len() - SHOWN));
    }
    match shown.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        Some((last, _)) => last.clone(),
        None => String::new(),
    }
}

/// Why the organization roles are missing from the snapshot.
fn org_roles_unread(c: &Ctx) -> String {
    match super::recorded_gap(c.snap, super::AREA_ORG_ROLES, "") {
        Some(g) if g.status == 422 => "GitHub answered that organization roles are not available to this organization, so who holds them could not be listed. Check Organization settings → Organization roles → Role assignments by hand.".into(),
        Some(g) if g.status == 200 => "GitHub's answer did not hold the full list of organization roles, so who holds them could not be assessed (see Coverage).".into(),
        Some(_) => "The organization roles could not be read. GitHub lists them and their assignments only to organization owners, and a classic token needs the `admin:org` scope (see Coverage).".into(),
        None => format!(
            "The organization roles are not in this snapshot, which was {}. Scan again to assess them (see Coverage).",
            super::OLDER_SHIPSHAPE
        ),
    }
}

/// IAM-010: non-owners who hold an organization role that makes them admin of every
/// repository, or CI/CD admin. Write and maintain roles are named in the note only.
fn org_role_admins(c: &Ctx) -> Outcome {
    let Some(roles) = c.snap.org_roles.as_deref() else {
        return Outcome::unknown(org_roles_unread(c));
    };
    let owners = owner_logins(c);
    let of_kind = |want: &[RoleKind]| -> Vec<&OrgRole> { roles.iter().filter(|r| want.contains(&role_kind(r))).collect() };
    let admin_roles = of_kind(&[RoleKind::RepoAdmin, RoleKind::CiCdAdmin]);
    let admins = holders(&admin_roles, owners.as_ref());
    let web = web_base(c);
    let items: Vec<Item> = admins
        .list
        .iter()
        .map(|h| {
            let roles = h.roles.join("; ");
            if h.team {
                // Owners are only left out of the count when the owner list was read.
                let detail = match (h.members.len(), owners.is_some()) {
                    (0, _) => format!("team: {roles}"),
                    (1, true) => format!("team: {roles}; 1 member who is not an owner holds it through this team"),
                    (n, true) => format!("team: {roles}; {n} members who are not owners hold it through this team"),
                    (1, false) => format!("team: {roles}; 1 member holds it through this team"),
                    (n, false) => format!("team: {roles}; {n} members hold it through this team"),
                };
                Item {
                    name: format!("{}/{}", c.org_login, h.name),
                    url: format!("{web}/orgs/{}/teams/{}", c.org_login, h.name),
                    detail,
                    repo: String::new(),
                    ..Default::default()
                }
            } else {
                Item {
                    name: h.name.to_string(),
                    url: format!("{web}/{}", h.name),
                    detail: roles,
                    repo: String::new(),
                    ..Default::default()
                }
            }
        })
        .collect();
    let unknown = admins.unread.len();
    // The role list itself was read: with no admin-type role in it, nobody can hold one.
    let assessed = if admin_roles.is_empty() { 1 } else { admin_roles.len() - unknown };
    let mut out = Outcome::from_items(items, assessed, unknown, "");
    // One non-owner with admin everywhere is the whole problem: no partial credit.
    out.all_or_nothing = true;
    let mut notes: Vec<String> = Vec::new();
    if !admins.unread.is_empty() {
        let why = match super::recorded_gap(c.snap, super::AREA_ORG_ROLE_ASSIGNMENTS, "") {
            Some(g) if g.status == 422 => "GitHub answered that organization roles are not available to this organization",
            Some(g) if matches!(g.status, 403 | 404) => "GitHub lists role assignments only to organization owners",
            _ => "see Coverage",
        };
        notes.push(format!("Who holds {} could not be read in full ({why}).", short_list(&admins.unread)));
    }
    if owners.is_none() && !admins.list.is_empty() {
        notes.push("The owner list could not be read, so owners, who have this access anyway, may be among those listed.".into());
    }
    if !admins.owners_left_out.is_empty() {
        let names: Vec<String> = admins.owners_left_out.iter().map(|l| l.to_string()).collect();
        notes.push(format!("Owners who hold one of these roles are left out, since they have this access anyway: {}.", short_list(&names)));
    }
    let write_roles = of_kind(&[RoleKind::RepoWrite]);
    let writers = holders(&write_roles, owners.as_ref());
    if !writers.list.is_empty() {
        let names: Vec<String> = writers
            .list
            .iter()
            .map(|h| {
                let who = if h.team { format!("team {}/{}", c.org_login, h.name) } else { h.name.to_string() };
                format!("{who} ({})", h.roles.join("; "))
            })
            .collect();
        notes.push(format!(
            "Not counted as a failure, but worth a look: these hold write or maintain access to every repository through an organization role: {}.",
            short_list(&names)
        ));
    }
    if !writers.unread.is_empty() {
        notes.push(format!("Who holds {} could not be read.", short_list(&writers.unread)));
    }
    if out.status == super::Status::Unknown {
        // Replace the generic "could not be read with this token" with the reason.
        out.note = String::new();
    }
    out.note = format!("{} {}", out.note, notes.join(" ")).trim().to_string();
    out
}

/// Whether the plan rules out SAML single sign-on: `free` and `team` do not have it. A legacy
/// or unread plan name is not taken to rule it out.
pub(crate) fn plan_without_saml(snap: &crate::model::Snapshot) -> bool {
    matches!(snap.org.get("plan").and_then(|v| v.as_str()), Some("free" | "team"))
}

/// Nothing to assess, with the reason.
fn not_applicable(note: &str) -> Outcome {
    Outcome::from_items(vec![], 0, 0, note)
}

/// What the enterprise note adds to IAM-011 when the organization is known to be in one.
const SAML_ENTERPRISE_NOTE: &str = "This organization belongs to an enterprise account. If the enterprise requires SAML, that overrides this organization's own configuration (GitHub keeps an old organization configuration until it is removed), and the people listed may be covered by it. Shipshape cannot read enterprise settings.";

/// IAM-011: owners and members with no linked identity on the organization's own SAML identity
/// provider. Outside collaborators are left out: single sign-on does not apply to them.
fn saml_unlinked(c: &Ctx) -> Outcome {
    match super::host(c.snap) {
        super::Host::GheCom => {
            return not_applicable(
                "Enterprises on GHE.com use Enterprise Managed Users: accounts are created and managed by the identity provider.",
            )
        }
        super::Host::Server => {
            return not_applicable("Single sign-on is set for the whole instance on GitHub Enterprise Server; Shipshape does not read it.")
        }
        super::Host::DotCom => {}
    }
    // The plan rules SAML out unless GitHub showed a provider all the same.
    if plan_without_saml(c.snap) && !c.snap.saml.as_ref().is_some_and(|s| s.provider) {
        return not_applicable("SAML single sign-on needs GitHub Enterprise Cloud. On this plan, require two-factor authentication (IAM-001) and remove people promptly when they leave.");
    }
    let enterprise = c.snap.in_enterprise();
    let with_note = |mut out: Outcome| {
        if enterprise {
            out.note = format!("{} {SAML_ENTERPRISE_NOTE}", out.note).trim().to_string();
        }
        out
    };
    let Some(saml) = &c.snap.saml else {
        let why = match super::recorded_gap(c.snap, super::AREA_SAML, "") {
            Some(_) => "The organization's single sign-on settings could not be read. GitHub shows them to organization owners, with a classic token that has `read:org` or a GitHub App with Members read (see Coverage).".to_string(),
            None => format!("Single sign-on is not in this snapshot, which was {}. Scan again to assess it (see Coverage).", super::OLDER_SHIPSHAPE),
        };
        return with_note(Outcome::unknown(why));
    };
    if !saml.provider {
        return with_note(Outcome::unknown(format!("{} Check Organization settings → Authentication security.", super::NO_ORG_PROVIDER)));
    }
    let Some(linked) = saml.linked_logins() else {
        return with_note(Outcome::unknown(
            "The organization has its own identity provider, but which members have linked to it could not be read in full (see Coverage).",
        ));
    };
    let Some(members) = crate::model::full_member_list(c.snap) else {
        let why = if c.snap.members.is_some() {
            // Someone who is not a member, or an App's token, is shown public members only.
            "The organization has its own identity provider, but the scan did not run as a member of the organization (a GitHub App's token never does), and GitHub lists concealed members only to members, so who has not linked to it is not known. Run the scan as an organization owner."
        } else {
            "The organization has its own identity provider, but the member list could not be read, so who has not linked to it is not known (see Coverage)."
        };
        return with_note(Outcome::unknown(why));
    };
    let web = web_base(c);
    let mut items: Vec<Item> = Vec::new();
    for owner in [true, false] {
        for m in members.iter().filter(|m| (m.role == "admin") == owner) {
            if linked.contains(&m.login.to_ascii_lowercase()) {
                continue;
            }
            let detail = if owner { "owner, no linked identity" } else { "member, no linked identity" };
            items.push(Item { name: m.login.clone(), url: format!("{web}/{}", m.login), detail: detail.into(), ..Default::default() });
        }
    }
    let mut out = Outcome::from_items(items, members.len().max(1), 0, "");
    out.note = if out.status == super::Status::Pass {
        "Every member has a linked identity. Whether single sign-on is required is not shown by GitHub's API.".into()
    } else {
        "Whether single sign-on is required is not shown by GitHub's API, and SAML required on an enterprise account, which overrides the organization's own, is not visible to an organization's token. If neither is on, turning the requirement on would remove the people listed.".into()
    };
    with_note(out)
}

fn people_list(c: &Ctx, logins: Option<&[String]>, detail: &str) -> Outcome {
    let Some(logins) = logins else {
        return Outcome::unknown("Only organization owners can list this.");
    };
    let total = c.snap.members.as_ref().map(|m| m.len()).unwrap_or(0).max(logins.len()).max(1);
    let web = web_base(c);
    let items = logins
        .iter()
        .map(|l| Item { name: l.clone(), url: format!("{web}/{l}"), detail: detail.to_string(), repo: String::new(), ..Default::default() })
        .collect();
    Outcome::from_items(items, total, 0, "")
}

/// `https://github.com`, or the web host of a GitHub Enterprise Server.
pub fn web_base(c: &Ctx) -> String {
    c.snap
        .org
        .get("html_url")
        .and_then(|v| v.as_str())
        .and_then(|u| u.rsplit_once('/'))
        .map(|(base, _)| base.to_string())
        .unwrap_or_else(|| "https://github.com".into())
}

/// The features ORG-005 asks new repositories to get, by key in a security
/// configuration, with the words the report uses for them.
const NEW_REPO_FEATURES: [(&str, &str); 3] = [
    ("dependabot_alerts", "Dependabot alerts"),
    ("secret_scanning", "secret scanning"),
    ("secret_scanning_push_protection", "push protection"),
];

/// Features new repositories do not get by default, by scope. Keys are
/// `dependabot_alerts`, `secret_scanning`, `secret_scanning_push_protection`.
pub(super) struct NewRepoGaps {
    pub public: Vec<&'static str>,
    pub private: Vec<&'static str>,
    /// The gaps come from the default security configurations rather than the
    /// older per-feature switches.
    pub via_config: bool,
    /// At least one default configuration applies to new repositories of some
    /// visibility. Only meaningful when `via_config` is set.
    pub config_applies: bool,
}

/// Err(note) when it cannot be known.
pub(super) fn new_repo_gaps(c: &Ctx) -> Result<NewRepoGaps, String> {
    let defaults = c.snap.code_security_defaults.as_deref();
    // A default configuration replaces the older per-feature switches.
    if let Some(defaults) = defaults.filter(|d| !d.is_empty()) {
        // A feature is missing for a scope when no configuration that applies
        // to that scope enables it.
        let applies_to = |d: &serde_json::Value, scope: &str| {
            d.get("default_for_new_repos").and_then(|v| v.as_str()).is_some_and(|v| v == "all" || v == scope)
        };
        let missing = |scope: &str| -> Vec<&'static str> {
            let applying: Vec<_> = defaults.iter().filter(|d| applies_to(d, scope)).collect();
            NEW_REPO_FEATURES
                .iter()
                .filter(|(key, _)| !applying.iter().any(|d| d["configuration"][*key].as_str() == Some("enabled")))
                .map(|(key, _)| *key)
                .collect()
        };
        let config_applies = defaults.iter().any(|d| applies_to(d, "public") || applies_to(d, "private_and_internal"));
        return Ok(NewRepoGaps { public: missing("public"), private: missing("private_and_internal"), via_config: true, config_applies });
    }
    let legacy: Vec<(&'static str, Option<bool>)> =
        NEW_REPO_FEATURES.iter().map(|(key, _)| (*key, c.org_bool(&format!("{key}_enabled_for_new_repositories")))).collect();
    if legacy.iter().any(|(_, v)| v.is_none()) {
        // GitHub stopped returning the older per-feature switches on `GET /orgs/{org}` in April
        // 2026. The defaults list is shown to owners and security managers only, so having read
        // it, an empty one means that no default configuration applies to new repositories.
        if defaults.is_some() {
            let all: Vec<&'static str> = NEW_REPO_FEATURES.iter().map(|(key, _)| *key).collect();
            return Ok(NewRepoGaps { public: all.clone(), private: all, via_config: true, config_applies: false });
        }
        return Err("Only organization owners can read these settings.".into());
    }
    let off: Vec<&'static str> = legacy.iter().filter(|(_, v)| *v == Some(false)).map(|(key, _)| *key).collect();
    if !off.is_empty() && defaults.is_none() {
        return Err(
            "The default security configurations could not be read, so it is not known whether new repositories get these features.".into(),
        );
    }
    // The older switches apply to new repositories of every visibility.
    Ok(NewRepoGaps { public: off.clone(), private: off, via_config: false, config_applies: false })
}

/// The report's words for feature keys, in the order checked.
fn feature_labels(keys: &[&str]) -> Vec<&'static str> {
    NEW_REPO_FEATURES.iter().filter(|(key, _)| keys.contains(key)).map(|(_, label)| *label).collect()
}

/// "Dependabot alerts, secret scanning and push protection".
fn feature_list(keys: &[&str]) -> String {
    let labels = feature_labels(keys);
    match labels.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        Some((last, _)) => last.to_string(),
        None => String::new(),
    }
}

fn new_repo_defaults(c: &Ctx) -> Outcome {
    let gaps = match new_repo_gaps(c) {
        Ok(g) => g,
        Err(note) => return Outcome::unknown(note),
    };
    let (public, private) = (gaps.public.as_slice(), gaps.private.as_slice());
    if public.is_empty() && private.is_empty() {
        return Outcome::pass();
    }
    if !gaps.via_config {
        return Outcome::fail(format!(
            "No security configuration is the default for new repositories, and these are off for them: {}.",
            feature_labels(private).join(", ")
        ));
    }
    if !gaps.config_applies {
        return Outcome::fail(format!(
            "No default security configuration is set to apply to new repositories, so they do not get {} from one.",
            feature_list(private)
        ));
    }
    const SET: &str = "A default security configuration is set, but";
    let note = if public == private {
        format!("{SET} new repositories do not get {} from it.", feature_list(public))
    } else if private.is_empty() {
        format!("{SET} new public repositories do not get {} from it.", feature_list(public))
    } else if public.is_empty() {
        format!("{SET} new private and internal repositories do not get {} from it.", feature_list(private))
    } else {
        format!(
            "{SET} new public repositories do not get {}, and new private and internal repositories do not get {}, from it.",
            feature_list(public),
            feature_list(private)
        )
    };
    Outcome::fail(note)
}

#[cfg(test)]
mod tests {
    use crate::checks::{run, Status};
    use crate::model::Snapshot;
    use serde_json::{json, Value};

    #[test]
    fn two_factor_text_does_not_say_a_password_alone_is_enough() {
        // GitHub may ask an account without a second factor for an emailed code on a new
        // device, so the text never says one password is enough on its own.
        for check in super::checks().into_iter().filter(|c| c.id == "IAM-001" || c.id == "IAM-002") {
            let why = check.why.to_lowercase();
            assert!(!why.contains("one phished") && !why.contains("single password") && !why.contains("is enough"), "{}: {why}", check.id);
            assert!(
                why.contains("code") && check.refs.iter().any(|r| r.ends_with("verifying-new-devices-when-signing-in")),
                "{}",
                check.id
            );
        }
    }

    fn org005(snap: &Snapshot) -> crate::checks::Finding {
        run(snap).findings.into_iter().find(|f| f.id == "ORG-005").expect("ORG-005 runs")
    }

    fn config(default_for: &str, dependabot: &str, secrets: &str, push: &str) -> Value {
        json!({
            "default_for_new_repos": default_for,
            "configuration": {
                "dependabot_alerts": dependabot,
                "secret_scanning": secrets,
                "secret_scanning_push_protection": push
            }
        })
    }

    #[test]
    fn missing_only_dependabot_names_it_and_needs_nothing_paid() {
        let mut snap = crate::demo::snapshot();
        snap.code_security_defaults = Some(vec![config("all", "disabled", "enabled", "enabled")]);
        let f = org005(&snap);
        assert_eq!(f.status, Status::Fail);
        assert!(f.note.contains("Dependabot alerts"), "{}", f.note);
        assert!(!f.note.contains("secret scanning") && !f.note.contains("push protection"), "{}", f.note);
        assert!(f.upgrade.is_none(), "Dependabot alerts are free: {:?}", f.upgrade.map(|u| u.needs));
    }

    #[test]
    fn missing_secret_scanning_for_private_repositories_keeps_the_paid_tag() {
        let mut snap = crate::demo::snapshot();
        snap.code_security_defaults = Some(vec![config("all", "enabled", "disabled", "enabled")]);
        let f = org005(&snap);
        assert_eq!(f.status, Status::Fail);
        assert_eq!(f.note, "A default security configuration is set, but new repositories do not get secret scanning from it.");
        assert!(f.upgrade.is_some());
    }

    #[test]
    fn a_public_only_default_names_the_private_scope_alone() {
        let mut snap = crate::demo::snapshot();
        snap.code_security_defaults = Some(vec![config("public", "enabled", "enabled", "enabled")]);
        let f = org005(&snap);
        assert_eq!(f.status, Status::Fail);
        assert!(f.note.contains("private and internal"), "{}", f.note);
        assert!(!f.note.contains("public and"), "{}", f.note);
        assert!(f.note.contains("Dependabot alerts, secret scanning and push protection"), "{}", f.note);
    }

    #[test]
    fn secret_scanning_missing_only_for_public_repositories_is_free() {
        let mut snap = crate::demo::snapshot();
        snap.code_security_defaults =
            Some(vec![config("private_and_internal", "enabled", "enabled", "enabled"), config("public", "enabled", "disabled", "enabled")]);
        let f = org005(&snap);
        assert_eq!(f.status, Status::Fail);
        assert_eq!(f.note, "A default security configuration is set, but new public repositories do not get secret scanning from it.");
        assert!(f.upgrade.is_none(), "{:?}", f.upgrade.map(|u| u.needs));
    }

    #[test]
    fn different_gaps_per_scope_are_named_separately() {
        let mut snap = crate::demo::snapshot();
        snap.code_security_defaults = Some(vec![
            config("private_and_internal", "disabled", "enabled", "enabled"),
            config("public", "enabled", "enabled", "disabled"),
        ]);
        let f = org005(&snap);
        assert_eq!(
            f.note,
            "A default security configuration is set, but new public repositories do not get push protection, and new private and internal repositories do not get Dependabot alerts, from it."
        );
        assert!(f.upgrade.is_none(), "{:?}", f.upgrade.map(|u| u.needs));
    }

    #[test]
    fn defaults_that_apply_to_no_scope_do_not_claim_one_is_set() {
        let mut snap = crate::demo::snapshot();
        snap.code_security_defaults = Some(vec![config("none", "enabled", "enabled", "enabled")]);
        let f = org005(&snap);
        assert_eq!(f.status, Status::Fail);
        assert_eq!(
            f.note,
            "No default security configuration is set to apply to new repositories, so they do not get Dependabot alerts, secret scanning and push protection from one."
        );
        assert!(f.upgrade.is_some());
    }

    #[test]
    fn fully_covered_defaults_pass() {
        let mut snap = crate::demo::snapshot();
        snap.code_security_defaults = Some(vec![config("all", "enabled", "enabled", "enabled")]);
        assert_eq!(org005(&snap).status, Status::Pass);
    }

    /// The demo as an older snapshot or GitHub Enterprise Server returns it, with the per-feature
    /// switches for new repositories that GitHub.com stopped returning in April 2026.
    fn with_legacy_switches(dependabot: bool, secrets: bool, push: bool) -> Snapshot {
        let mut snap = crate::demo::snapshot();
        snap.org["dependabot_alerts_enabled_for_new_repositories"] = json!(dependabot);
        snap.org["secret_scanning_enabled_for_new_repositories"] = json!(secrets);
        snap.org["secret_scanning_push_protection_enabled_for_new_repositories"] = json!(push);
        snap
    }

    #[test]
    fn legacy_switches_all_off_keep_the_old_sentence_and_tag() {
        let snap = with_legacy_switches(false, false, false);
        let f = org005(&snap);
        assert_eq!(f.status, Status::Fail);
        assert_eq!(
            f.note,
            "No security configuration is the default for new repositories, and these are off for them: Dependabot alerts, secret scanning, push protection."
        );
        assert!(f.upgrade.is_some());
    }

    #[test]
    fn legacy_switch_off_only_for_dependabot_needs_nothing_paid() {
        let snap = with_legacy_switches(false, true, true);
        let f = org005(&snap);
        assert_eq!(f.status, Status::Fail);
        assert!(f.note.ends_with("off for them: Dependabot alerts."), "{}", f.note);
        assert!(f.upgrade.is_none());
    }

    #[test]
    fn no_default_configuration_and_no_legacy_switches_fail() {
        // GitHub.com today: the switches are gone, and the defaults list read empty.
        let snap = crate::demo::snapshot();
        assert!(snap.org.get("secret_scanning_enabled_for_new_repositories").is_none(), "the demo follows the current API");
        assert_eq!(snap.code_security_defaults.as_deref(), Some(&[][..]));
        let f = org005(&snap);
        assert_eq!(f.status, Status::Fail);
        assert_eq!(
            f.note,
            "No default security configuration is set to apply to new repositories, so they do not get Dependabot alerts, secret scanning and push protection from one."
        );
        assert!(f.upgrade.is_some(), "the secret scanning default needs Secret Protection on private repositories");
        assert!(!crate::checks::derived_gaps(&snap).iter().any(|g| g.area.contains("security configuration")));
        // Only some of the switches returned: the defaults list still decides.
        let mut part = crate::demo::snapshot();
        part.org["dependabot_alerts_enabled_for_new_repositories"] = json!(true);
        assert_eq!(org005(&part).note, f.note);
    }

    #[test]
    fn unreadable_defaults_and_no_legacy_switches_are_unknown() {
        let mut snap = crate::demo::snapshot();
        snap.code_security_defaults = None;
        let f = org005(&snap);
        assert_eq!(f.status, Status::Unknown);
        assert_eq!(f.note, "Only organization owners can read these settings.");
        assert!(f.upgrade.is_none());
    }

    #[test]
    fn legacy_switch_off_without_readable_configurations_is_unknown() {
        let mut snap = with_legacy_switches(false, false, false);
        snap.code_security_defaults = None;
        let f = org005(&snap);
        assert_eq!(f.status, Status::Unknown);
        assert!(f.note.starts_with("The default security configurations could not be read"), "{}", f.note);
    }

    #[test]
    fn a_collaborator_without_a_role_is_unknown_not_a_pass() {
        let iam007 = |snap: &Snapshot| run(snap).findings.into_iter().find(|f| f.id == "IAM-007").unwrap();
        let mut snap = crate::demo::snapshot();
        let web = snap.repos.iter_mut().find(|r| r.name == "web-app").unwrap();
        web.outside_collaborators = Some(vec![crate::model::Collaborator { login: "contractor_fictional".into(), role: String::new() }]);
        let f = iam007(&snap);
        assert_eq!((f.assessed, f.unknown), (4, 1), "web-app is not counted as passing");
        assert!(f.note.contains("1 of 5 could not be assessed"), "{}", f.note);
        let mut alone = snap.clone();
        alone.repos.retain(|r| r.name == "web-app");
        assert_eq!(iam007(&alone).status, Status::Unknown);
        // An admin beside it is still a failure.
        let web = snap.repos.iter_mut().find(|r| r.name == "web-app").unwrap();
        web.outside_collaborators
            .as_mut()
            .unwrap()
            .push(crate::model::Collaborator { login: "other_fictional".into(), role: "admin".into() });
        assert_eq!(iam007(&snap).status, Status::Fail);
    }
}

#[cfg(test)]
mod org_role_tests {
    use super::{role_kind, RoleKind};
    use crate::checks::{derived_gaps, run, Finding, Status, AREA_ORG_ROLES, AREA_ORG_ROLE_ASSIGNMENTS, NOT_IN_SNAPSHOT};
    use crate::demo::snapshot;
    use crate::model::{Gap, OrgRole, RoleTeam, RoleUser, Snapshot};

    fn iam010(snap: &Snapshot) -> Finding {
        run(snap).findings.into_iter().find(|f| f.id == "IAM-010").expect("IAM-010 runs")
    }

    fn role(name: &str, base: &str, users: Vec<RoleUser>, teams: Vec<RoleTeam>) -> OrgRole {
        OrgRole { name: name.into(), base_role: base.into(), source: "Predefined".into(), users: Some(users), teams: Some(teams) }
    }

    fn user(login: &str, assignment: &str, via: &[&str]) -> RoleUser {
        RoleUser { login: login.into(), assignment: assignment.into(), inherited_from: via.iter().map(|s| s.to_string()).collect() }
    }

    fn team(slug: &str, assignment: &str, parent: &str) -> RoleTeam {
        RoleTeam { slug: slug.into(), assignment: assignment.into(), parent: parent.into() }
    }

    fn with_roles(roles: Vec<OrgRole>) -> Snapshot {
        let mut snap = snapshot();
        snap.org_roles = Some(roles);
        snap
    }

    fn names(f: &Finding) -> Vec<&str> {
        f.items.iter().map(|i| i.name.as_str()).collect()
    }

    #[test]
    fn predefined_role_names_are_recognised_in_either_spelling() {
        for (name, base, kind) in [
            ("All-repository admin", "admin", RoleKind::RepoAdmin),
            ("all_repo_admin", "", RoleKind::RepoAdmin),
            ("CI/CD admin", "", RoleKind::CiCdAdmin),
            ("ci_cd_admin", "", RoleKind::CiCdAdmin),
            ("All-repository write", "write", RoleKind::RepoWrite),
            ("all_repo_maintain", "", RoleKind::RepoWrite),
            ("All-repository read", "read", RoleKind::Other),
            ("Security manager", "", RoleKind::Other),
            ("App manager", "", RoleKind::Other),
        ] {
            assert_eq!(role_kind(&role(name, base, vec![], vec![])), kind, "{name}");
        }
        // A custom role goes by its base role, not by what it is called.
        let custom = |name: &str, base: &str| {
            let mut r = role(name, base, vec![], vec![]);
            r.source = "Organization".into();
            r
        };
        assert_eq!(role_kind(&custom("Release managers", "admin")), RoleKind::RepoAdmin);
        assert_eq!(role_kind(&custom("All-repository admin", "write")), RoleKind::RepoWrite);
        assert_eq!(role_kind(&custom("CI/CD admin", "")), RoleKind::Other);
    }

    #[test]
    fn the_demo_fails_on_a_user_and_a_team_and_notes_the_maintain_team() {
        let f = iam010(&snapshot());
        assert_eq!(f.status, Status::Fail);
        assert_eq!(names(&f), ["acme_fictional/platform", "noor_fictional"]);
        assert_eq!(f.items[0].detail, "team: All-repository admin");
        assert_eq!(f.items[0].url, "https://github.example/orgs/acme_fictional/teams/platform");
        assert_eq!(f.items[1].detail, "All-repository admin");
        assert_eq!(f.items[1].url, "https://github.example/noor_fictional");
        // lee_fictional is an owner and holds the role through the team: neither listed nor counted.
        assert!(f.note.contains("left out, since they have this access anyway: lee_fictional."), "{}", f.note);
        assert!(f.note.contains("team acme_fictional/docs (All-repository maintain)"), "{}", f.note);
        assert!(f.note.starts_with("Owners"), "a failure is not called a pass: {}", f.note);
    }

    #[test]
    fn no_non_owner_holders_pass() {
        let f = iam010(&with_roles(vec![
            role("All-repository admin", "admin", vec![user("robin_fictional", "direct", &[])], vec![]),
            role("CI/CD admin", "", vec![], vec![]),
        ]));
        assert_eq!(f.status, Status::Pass, "{}", f.note);
        assert!(f.items.is_empty());

        // A role list read with no admin-type role in it: nobody can hold one.
        assert_eq!(iam010(&with_roles(vec![])).status, Status::Pass);
    }

    #[test]
    fn owners_are_left_out() {
        let f = iam010(&with_roles(vec![role(
            "All-repository admin",
            "admin",
            vec![user("sam_fictional", "direct", &[]), user("noor_fictional", "direct", &[])],
            vec![],
        )]));
        assert_eq!(f.status, Status::Fail);
        assert_eq!(names(&f), ["noor_fictional"]);
        assert!(f.note.contains("sam_fictional"), "{}", f.note);
    }

    #[test]
    fn cicd_admin_and_custom_admin_roles_fail_with_their_names() {
        let mut custom = role("Release `crew`", "admin", vec![user("noor_fictional", "direct", &[])], vec![]);
        custom.source = "Organization".into();
        let f = iam010(&with_roles(vec![role("ci_cd_admin", "", vec![], vec![team("build", "direct", "")]), custom]));
        assert_eq!(f.status, Status::Fail);
        assert_eq!(names(&f), ["acme_fictional/build", "noor_fictional"]);
        assert_eq!(f.items[0].detail, "team: CI/CD admin");
        assert_eq!(f.items[1].detail, "custom role `Release  crew` (based on admin)");
    }

    #[test]
    fn holders_through_a_team_are_counted_under_it_once() {
        let f = iam010(&with_roles(vec![
            role(
                "All-repository admin",
                "admin",
                vec![
                    user("ari_fictional", "indirect", &["platform"]),
                    user("jo_fictional", "indirect", &["web"]),
                    user("mo_fictional", "mixed", &["platform"]),
                ],
                vec![team("platform", "direct", ""), team("web", "indirect", "platform")],
            ),
            role("CI/CD admin", "", vec![user("ari_fictional", "indirect", &["platform"])], vec![team("platform", "direct", "")]),
        ]));
        assert_eq!(f.status, Status::Fail);
        // `web` holds it only through `platform`; ari_fictional and jo_fictional only through the teams.
        assert_eq!(names(&f), ["acme_fictional/platform", "mo_fictional"]);
        assert_eq!(f.items[0].detail, "team: All-repository admin; CI/CD admin; 2 members who are not owners hold it through this team");
        assert_eq!(f.items[1].detail, "All-repository admin (directly and through team `platform`)");

        // A team list that was not read cannot absorb anyone: the user is listed with the team named.
        let mut roles = vec![role("All-repository admin", "admin", vec![user("ari_fictional", "indirect", &["platform"])], vec![])];
        roles[0].teams = None;
        let f = iam010(&with_roles(roles));
        assert_eq!(names(&f), ["ari_fictional"]);
        assert_eq!(f.items[0].detail, "All-repository admin (through team `platform`)");
    }

    #[test]
    fn write_and_maintain_holders_are_a_note_not_a_failure() {
        let f = iam010(&with_roles(vec![
            role("All-repository admin", "admin", vec![], vec![]),
            role("All-repository write", "write", vec![user("noor_fictional", "direct", &[])], vec![]),
        ]));
        assert_eq!(f.status, Status::Pass);
        assert!(f.note.contains("noor_fictional (All-repository write)"), "{}", f.note);
    }

    #[test]
    fn unread_roles_are_unknown_not_a_pass() {
        let mut snap = snapshot();
        snap.org_roles = None;
        snap.gaps.push(Gap {
            area: AREA_ORG_ROLES.into(),
            status: 404,
            message: "Not Found".into(),
            needed_scopes: "admin:org".into(),
            ..Default::default()
        });
        let f = iam010(&snap);
        assert_eq!(f.status, Status::Unknown);
        assert!(f.note.contains("`admin:org`"), "{}", f.note);
        assert!(!derived_gaps(&snap).iter().any(|g| g.area == AREA_ORG_ROLES), "the recorded gap explains it");

        snap.gaps.last_mut().unwrap().status = 422;
        assert!(iam010(&snap).note.contains("not available to this organization"));

        // The role list read, but not who holds the admin role.
        let mut roles = vec![role("All-repository admin", "admin", vec![], vec![])];
        roles[0].users = None;
        let mut snap = with_roles(roles);
        snap.gaps.push(Gap { area: AREA_ORG_ROLE_ASSIGNMENTS.into(), status: 403, ..Default::default() });
        let f = iam010(&snap);
        assert_eq!(f.status, Status::Unknown);
        assert_eq!(
            f.note,
            "Who holds All-repository admin could not be read in full (GitHub lists role assignments only to organization owners)."
        );
        assert!(!f.note.contains("could not be read with this token"), "{}", f.note);

        // One admin role unread and one read with a holder: still a failure, the gap is told.
        let mut roles = vec![
            role("All-repository admin", "admin", vec![], vec![]),
            role("CI/CD admin", "", vec![user("noor_fictional", "direct", &[])], vec![]),
        ];
        roles[0].teams = None;
        let f = iam010(&with_roles(roles));
        assert_eq!(f.status, Status::Fail);
        assert_eq!(f.unknown, 1);
    }

    #[test]
    fn an_older_snapshot_says_so_instead_of_blaming_the_token() {
        let mut snap = snapshot();
        snap.org_roles = None;
        let gaps = derived_gaps(&snap);
        let row = gaps.iter().find(|g| g.area == AREA_ORG_ROLES).expect("a Coverage row");
        assert_eq!((row.repo.as_str(), row.message.as_str()), ("", NOT_IN_SNAPSHOT));
        let f = iam010(&snap);
        assert_eq!(f.status, Status::Unknown);
        assert!(f.note.contains("older version of Shipshape"), "{}", f.note);
        assert!(!f.note.contains("admin:org"), "{}", f.note);

        // A snapshot file without the field loads, and reads as not collected.
        let mut json = serde_json::to_value(snapshot()).unwrap();
        json.as_object_mut().unwrap().remove("org_roles");
        let old: Snapshot = serde_json::from_value(json).unwrap();
        assert!(old.org_roles.is_none());
    }

    #[test]
    fn owners_unknown_are_said_to_be_possibly_listed() {
        let mut snap = snapshot();
        snap.members = None;
        let f = iam010(&snap);
        assert_eq!(f.status, Status::Fail);
        assert_eq!(names(&f), ["acme_fictional/platform", "noor_fictional"]);
        // lee_fictional, an owner, can no longer be told apart and is counted under the team.
        assert_eq!(f.items[0].detail, "team: All-repository admin; 1 member holds it through this team");
        assert!(f.note.contains("owner list could not be read"), "{}", f.note);
        assert!(!f.note.contains("left out"), "{}", f.note);
    }
}

#[cfg(test)]
mod saml_tests {
    use crate::checks::{derived_gaps, run, Finding, Status, AREA_SAML, NOT_IN_SNAPSHOT, NO_ORG_PROVIDER};
    use crate::demo::snapshot;
    use crate::model::{Gap, OrgRole, RulesetBypass, Saml, Snapshot};
    use serde_json::json;

    fn iam011(snap: &Snapshot) -> Finding {
        run(snap).findings.into_iter().find(|f| f.id == "IAM-011").expect("IAM-011 runs")
    }

    /// The demo on Enterprise Cloud with its own identity provider, to which robin_fictional
    /// (an owner) and noor_fictional (a member) have linked. sam_fictional, lee_fictional and
    /// kai_fictional (owners) have not; contractor_fictional is an outside collaborator.
    fn ghec(linked: &[&str]) -> Snapshot {
        let mut snap = snapshot();
        snap.org["plan"] = json!("enterprise");
        snap.saml = Some(Saml { provider: true, linked: Some(linked.iter().map(|l| l.to_string()).collect()) });
        snap.enterprise_owners = Some(0);
        snap
    }

    #[test]
    fn unlinked_owners_and_members_fail_and_outside_collaborators_are_left_out() {
        let f = iam011(&ghec(&["robin_fictional", "NOOR_fictional", "contractor_fictional"]));
        assert_eq!(f.status, Status::Fail);
        let items: Vec<(&str, &str)> = f.items.iter().map(|i| (i.name.as_str(), i.detail.as_str())).collect();
        assert_eq!(
            items,
            [
                ("sam_fictional", "owner, no linked identity"),
                ("lee_fictional", "owner, no linked identity"),
                ("kai_fictional", "owner, no linked identity"),
            ]
        );
        assert_eq!(f.items[0].url, "https://github.example/sam_fictional");
        assert!(f.note.contains("not shown by GitHub's API"), "{}", f.note);
        assert!(
            f.note.contains("not visible to an organization's token") && !f.note.contains("belongs to an enterprise account"),
            "{}",
            f.note
        );
        assert!(f.upgrade.is_none(), "Enterprise Cloud has the feature");

        let member = iam011(&ghec(&["robin_fictional", "sam_fictional", "lee_fictional", "kai_fictional"]));
        assert_eq!(
            member.items.iter().map(|i| (i.name.as_str(), i.detail.as_str())).collect::<Vec<_>>(),
            [("noor_fictional", "member, no linked identity")]
        );

        let all = iam011(&ghec(&["robin_fictional", "sam_fictional", "lee_fictional", "kai_fictional", "noor_fictional"]));
        assert_eq!(all.status, Status::Pass);
        assert_eq!(all.note, "Every member has a linked identity. Whether single sign-on is required is not shown by GitHub's API.");
    }

    #[test]
    fn an_unread_list_is_unknown_not_a_pass() {
        // Which members linked could not be read in full.
        let mut snap = ghec(&[]);
        snap.saml = Some(Saml { provider: true, linked: None });
        let f = iam011(&snap);
        assert_eq!(f.status, Status::Unknown);
        assert!(f.note.contains("could not be read in full"), "{}", f.note);
        // The member list could not be read, or was read by someone who is not a member.
        let mut snap = ghec(&["robin_fictional"]);
        snap.members = None;
        assert_eq!(iam011(&snap).status, Status::Unknown);
        let mut snap = ghec(&["robin_fictional"]);
        snap.viewer.role = None;
        let f = iam011(&snap);
        assert_eq!(f.status, Status::Unknown);
        assert!(f.note.contains("concealed members only to members"), "{}", f.note);
        // A GitHub App's token is never a member, so the same holds for it: the real reason is given.
        snap.viewer.token_kind = Some("installation".into());
        assert!(iam011(&snap).note.contains("a GitHub App's token never does"));
        // Single sign-on was refused.
        let mut snap = ghec(&[]);
        snap.saml = None;
        snap.gaps.push(Gap { area: AREA_SAML.into(), status: 422, message: "Something went wrong".into(), ..Default::default() });
        let f = iam011(&snap);
        assert_eq!(f.status, Status::Unknown);
        assert!(f.note.contains("`read:org`"), "{}", f.note);
        assert!(!derived_gaps(&snap).iter().any(|g| g.area == AREA_SAML), "the recorded gap explains it");
    }

    #[test]
    fn an_older_snapshot_says_so_and_gets_a_coverage_row_on_github_com_only() {
        let mut snap = snapshot();
        snap.org["plan"] = json!("enterprise");
        snap.saml = None;
        let f = iam011(&snap);
        assert_eq!(f.status, Status::Unknown);
        assert!(f.note.contains("older version of Shipshape"), "{}", f.note);
        let rows = derived_gaps(&snap);
        assert!(rows.iter().any(|g| g.area == AREA_SAML && g.message == NOT_IN_SNAPSHOT), "{rows:?}");
        // A file written before these fields existed loads with them unread.
        let mut value = serde_json::to_value(snapshot()).unwrap();
        for key in ["saml", "ip_allow_list", "enterprise_owners"] {
            value.as_object_mut().unwrap().remove(key);
        }
        let old: Snapshot = serde_json::from_value(value).unwrap();
        assert!(old.saml.is_none() && old.ip_allow_list.is_none() && old.enterprise_owners.is_none());
        // GitHub Enterprise Server never reads it: no row.
        snap.api_url = "https://ghe.example.com/api/v3".into();
        assert!(!derived_gaps(&snap).iter().any(|g| g.area == AREA_SAML));
    }

    #[test]
    fn free_and_team_are_not_applicable_even_when_unread() {
        for plan in ["free", "team"] {
            // An older snapshot, or a read that was refused: the plan already rules SAML out.
            let mut snap = snapshot();
            snap.org["plan"] = json!(plan);
            snap.saml = None;
            assert_eq!(iam011(&snap).status, Status::NotApplicable, "{plan}");
            assert!(!derived_gaps(&snap).iter().any(|g| g.area == AREA_SAML), "{plan}");
            snap.gaps.push(Gap { area: AREA_SAML.into(), status: 422, message: "Something went wrong".into(), ..Default::default() });
            assert_eq!(iam011(&snap).status, Status::NotApplicable, "{plan}");
            // A provider GitHub showed all the same is assessed.
            snap.saml = Some(Saml { provider: true, linked: Some(vec![]) });
            assert_eq!(iam011(&snap).status, Status::Fail, "{plan}");
        }
    }

    #[test]
    fn other_hosts_are_not_applicable() {
        for (api, says) in
            [("https://ghe.example.com/api/v3", "GitHub Enterprise Server"), ("https://api.octocorp.ghe.com", "Enterprise Managed Users")]
        {
            let mut snap = ghec(&[]);
            snap.api_url = api.into();
            let f = iam011(&snap);
            assert_eq!(f.status, Status::NotApplicable, "{api}");
            assert!(f.note.contains(says), "{api}: {}", f.note);
            snap.saml = None;
            assert_eq!(iam011(&snap).status, Status::NotApplicable, "{api}: nothing is read there");
        }
    }

    #[test]
    fn no_organization_provider_depends_on_the_plan() {
        // Free and Team cannot have SAML: not applicable, with what to do instead, and no tag.
        for plan in ["free", "team"] {
            let mut snap = snapshot();
            snap.org["plan"] = json!(plan);
            let f = iam011(&snap);
            assert_eq!(f.status, Status::NotApplicable, "{plan}");
            assert!(f.note.contains("needs GitHub Enterprise Cloud") && f.note.contains("IAM-001"), "{}", f.note);
            assert!(f.upgrade.is_none());
            assert!(!derived_gaps(&snap).iter().any(|g| g.area == AREA_SAML), "{plan}");
        }
        // Enterprise Cloud, a legacy plan name or none: SAML may be set where it cannot be seen.
        for plan in [Some("enterprise"), Some("business_plus"), None] {
            let mut snap = snapshot();
            match plan {
                Some(p) => snap.org["plan"] = json!(p),
                None => {
                    snap.org.as_object_mut().unwrap().remove("plan");
                }
            }
            let f = iam011(&snap);
            assert_eq!(f.status, Status::Unknown, "{plan:?}");
            assert!(f.note.starts_with(NO_ORG_PROVIDER), "{}", f.note);
            let rows = derived_gaps(&snap);
            let row = rows.iter().find(|g| g.area == AREA_SAML).expect("a Coverage row");
            assert_eq!((row.status, row.message.as_str()), (200, NO_ORG_PROVIDER));
        }
    }

    #[test]
    fn the_enterprise_note_follows_each_positive_sign() {
        let noted = |snap: &Snapshot| iam011(snap).note.contains("belongs to an enterprise account");
        assert!(!noted(&ghec(&[])), "0 owners shown is not a sign");
        let mut by_owners = ghec(&[]);
        by_owners.enterprise_owners = Some(2);
        let mut by_runners = ghec(&[]);
        by_runners.runner_groups.as_mut().unwrap()[1].inherited = true;
        let mut by_role = ghec(&[]);
        by_role.org_roles.as_mut().unwrap().push(OrgRole { name: "Auditor".into(), source: "Enterprise".into(), ..Default::default() });
        let mut by_rule = ghec(&[]);
        by_rule.repos[0].rules = Some(vec![json!({"type": "deletion", "ruleset_source_type": "Enterprise"})]);
        let mut by_bypass = ghec(&[]);
        by_bypass.repos[0].ruleset_bypass =
            Some(vec![RulesetBypass { id: 9, name: "enterprise-main".into(), source_type: "Enterprise".into(), actors: None }]);
        for (what, snap) in
            [("owners", by_owners), ("runner group", by_runners), ("role", by_role), ("rule", by_rule), ("bypass", by_bypass)]
        {
            assert!(snap.in_enterprise(), "{what}");
            assert!(noted(&snap), "{what}");
        }
        // The note also goes with an Unknown on Enterprise Cloud with no organization provider.
        let mut unknown = snapshot();
        unknown.org["plan"] = json!("enterprise");
        unknown.enterprise_owners = Some(1);
        let f = iam011(&unknown);
        assert_eq!(f.status, Status::Unknown);
        assert!(f.note.contains("belongs to an enterprise account"), "{}", f.note);
    }
}
