//! GitHub Apps, deploy keys and webhooks.

use super::access::web_base;
use super::{repo_item, Category, Check, Ctx, Item, Outcome, Severity, Status, V};
use crate::dates::human_age;
use crate::model::{Hook, Installation};

const DOC_APPS: &str = "https://docs.github.com/en/organizations/managing-programmatic-access-to-your-organization/reviewing-github-apps-installed-in-your-organization";
const DOC_KEYS: &str = "https://docs.github.com/en/authentication/connecting-to-github-with-ssh/managing-deploy-keys";
const DOC_HOOKS: &str = "https://docs.github.com/en/webhooks/using-webhooks/best-practices-for-using-webhooks";
const DOC_HOOK_SECRET: &str = "https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries";

/// Permissions that let an app change who has access, what runs in CI, or the
/// settings that protect everything else.
const POWERFUL: &[&str] = &[
    "administration",
    "organization_administration",
    "members",
    "workflows",
    "secrets",
    "organization_secrets",
    "organization_hooks",
    "repository_hooks",
    "actions",
    "environments",
    "dependabot_secrets",
    "organization_self_hosted_runners",
    "organization_custom_roles",
];

fn writes(i: &Installation, key: &str) -> bool {
    matches!(i.permissions.get(key).map(String::as_str), Some("write" | "admin"))
}

fn app_items(c: &Ctx, pick: impl Fn(&Installation) -> Option<String>) -> Outcome {
    let Some(apps) = &c.snap.installations else {
        return Outcome::unknown("Installed apps could not be listed with this token.");
    };
    let web = web_base(c);
    let live: Vec<&Installation> = apps.iter().filter(|a| !a.suspended).collect();
    let items = live
        .iter()
        .filter_map(|a| {
            pick(a).map(|detail| Item {
                name: a.app_slug.clone(),
                url: format!("{web}/apps/{}", a.app_slug),
                detail,
                repo: String::new(),
                ..Default::default()
            })
        })
        .collect();
    Outcome::from_items(items, live.len(), 0, "No GitHub Apps are installed.")
}

/// A name that tells webhooks in the same place apart, so baselines and accept entries can
/// follow each one: "organization webhook 7", "web-app webhook 21". The id is GitHub's own
/// and stays the same while the hook exists. A snapshot without one falls back to the target,
/// which holds the scheme and host only.
fn hook_name(place: &str, h: &Hook) -> String {
    if h.id != 0 {
        format!("{place} webhook {}", h.id)
    } else {
        format!("{place} webhook to {}", h.target)
    }
}

/// What a webhook check decided about each active webhook: `V::Fail(detail)`, `V::Pass`, or
/// `V::Unknown` when what it needs could not be read from the hook.
fn hook_items(c: &Ctx, judge: impl Fn(&Hook) -> V) -> Outcome {
    let mut items = Vec::new();
    let (mut assessed, mut unknown) = (0, 0);
    match &c.snap.org_hooks {
        None => unknown += 1,
        Some(hooks) => {
            for h in hooks.iter().filter(|h| h.active) {
                match judge(h) {
                    V::Unknown => unknown += 1,
                    V::Skip => {}
                    V::Pass => assessed += 1,
                    V::Fail(detail) => {
                        assessed += 1;
                        items.push(Item {
                            name: hook_name("organization", h),
                            url: String::new(),
                            detail,
                            repo: String::new(),
                            ..Default::default()
                        });
                    }
                }
            }
        }
    }
    for r in c.snap.repos.iter().filter(|r| r.active()) {
        match &r.hooks {
            None => unknown += 1,
            Some(hooks) => {
                for h in hooks.iter().filter(|h| h.active) {
                    match judge(h) {
                        V::Unknown => unknown += 1,
                        V::Skip => {}
                        V::Pass => assessed += 1,
                        V::Fail(detail) => {
                            assessed += 1;
                            let mut item = repo_item(r, detail);
                            item.name = hook_name(&r.name, h);
                            item.url = format!("{}/settings/hooks/{}", r.html_url, h.id);
                            items.push(item);
                        }
                    }
                }
            }
        }
    }
    let mut out = Outcome::from_items(items, assessed, unknown, "No active webhooks were found.");
    if out.status != Status::Fail && c.snap.org_hooks.is_none() {
        let scope = "Organization-level webhooks could not be read (needs the `admin:org_hook` scope)";
        out.note = if out.status == Status::Unknown || assessed == 0 {
            out.status = Status::Unknown;
            format!("{scope}, and no active repository webhooks were found.")
        } else {
            format!("{scope}, so only repository webhooks were checked.")
        };
    }
    out
}

pub fn checks() -> Vec<Check> {
    vec![
        Check {
            id: "INT-001",
            title: "GitHub Apps with administrative write access",
            severity: Severity::Medium,
            category: Category::Integrations,
            why: "These apps can change repository or organization settings, members, workflows, secrets or webhooks. If the vendor behind one is compromised, the attacker inherits that access to your organization. This is a list to review: some apps legitimately need it.",
            fix: "For each app: confirm it is still used, that the vendor is one you trust with this access, and that it is limited to selected repositories where possible. Uninstall what is unused.",
            refs: &[DOC_APPS],
            run: |c| {
                app_items(c, |a| {
                    let hits: Vec<&str> = POWERFUL.iter().copied().filter(|k| writes(a, k)).collect();
                    (!hits.is_empty()).then(|| format!("{} repositories; write access to: {}", a.repository_selection, hits.join(", ")))
                })
            },
        },
        Check {
            id: "INT-002",
            title: "GitHub Apps that can write code in every repository",
            severity: Severity::Low,
            category: Category::Integrations,
            why: "An app with `contents: write` on all repositories can push commits anywhere in the organization, including to repositories created after it was installed.",
            fix: "Organization settings → GitHub Apps → Configure: switch each listed app to Only select repositories unless it truly needs all of them.",
            refs: &[DOC_APPS],
            run: |c| {
                let mut out = app_items(c, |a| {
                    (a.repository_selection == "all" && writes(a, "contents") && !POWERFUL.iter().any(|k| writes(a, k)))
                        .then(|| "all repositories; contents: write".to_string())
                });
                // Apps with administrative permissions are listed once, under INT-001.
                let elsewhere = c
                    .snap
                    .installations
                    .iter()
                    .flatten()
                    .filter(|a| !a.suspended && a.repository_selection == "all" && writes(a, "contents") && POWERFUL.iter().any(|k| writes(a, k)))
                    .count();
                if elsewhere > 0 {
                    out.note = format!(
                        "{} {} with write access to code in every repository also {} administrative permissions and {} listed under INT-001 instead.",
                        elsewhere,
                        if elsewhere == 1 { "app" } else { "apps" },
                        if elsewhere == 1 { "has" } else { "have" },
                        if elsewhere == 1 { "is" } else { "are" }
                    );
                }
                out
            },
        },
        Check {
            id: "INT-003",
            title: "Deploy keys with write access",
            severity: Severity::Medium,
            category: Category::Integrations,
            why: "A deploy key is an SSH key that is not tied to a person, has no second factor and never expires. One with write access can push code to the repository from wherever the private key ends up.",
            fix: "Replace write deploy keys with a GitHub App or the workflow's own `GITHUB_TOKEN`. If a key must stay, make it read-only unless pushing is its whole purpose.",
            refs: &[DOC_KEYS],
            run: |c| {
                c.each_repo("No repositories to inspect.", |r| match &r.deploy_keys {
                    None => V::Unknown,
                    Some(keys) => {
                        let w: Vec<String> = keys.iter().filter(|k| !k.read_only).map(|k| format!("`{}`", super::repos::plain_name(&k.title))).collect();
                        if w.is_empty() {
                            V::Pass
                        } else {
                            V::Fail(format!("write access: {}", w.join(", ")))
                        }
                    }
                })
            },
        },
        Check {
            id: "INT-004",
            title: "Deploy keys that are old and unused",
            severity: Severity::Low,
            category: Category::Integrations,
            why: "These keys were added more than a year ago and have not been used in the last six months (or ever). A credential nobody uses is one nobody will notice being used.",
            fix: "Delete the listed keys (Settings → Deploy keys). If something breaks, a new key takes a minute to add.",
            refs: &[DOC_KEYS],
            run: |c| {
                c.each_repo("No repositories to inspect.", |r| match &r.deploy_keys {
                    None => V::Unknown,
                    Some(keys) => {
                        let (mut stale, mut unreadable) = (Vec::new(), 0);
                        for k in keys {
                            // A date that does not parse is neither old nor recent.
                            let Some(age) = c.age(&k.created_at) else {
                                unreadable += 1;
                                continue;
                            };
                            if age <= 365 {
                                continue;
                            }
                            let used = match k.last_used.as_deref().filter(|t| !t.is_empty()) {
                                None => "never used".to_string(),
                                Some(t) => match c.age(t) {
                                    Some(d) if d > 180 => format!("last used {} ago", human_age(d)),
                                    Some(_) => continue,
                                    // Used at some point, but when is not known.
                                    None => {
                                        unreadable += 1;
                                        continue;
                                    }
                                },
                            };
                            stale.push(format!("`{}` (added {} ago, {used})", super::repos::plain_name(&k.title), human_age(age)));
                        }
                        if !stale.is_empty() {
                            let unread = if unreadable > 0 { format!(" ({unreadable} more with an unreadable date)") } else { String::new() };
                            V::Fail(format!("{}{unread}", stale.join(", ")))
                        } else if unreadable > 0 {
                            V::Unknown
                        } else {
                            V::Pass
                        }
                    }
                })
            },
        },
        Check {
            id: "INT-005",
            title: "Webhooks that send events without verified TLS",
            severity: Severity::Medium,
            category: Category::Integrations,
            why: "Webhook payloads carry commit messages, file paths, issue and pull request text and details of your members. Sent over plain HTTP, or with certificate checks turned off, they can be read or altered in transit.",
            fix: "Change each listed webhook to an `https://` URL and turn SSL verification on.",
            refs: &[DOC_HOOKS],
            run: |c| {
                let unparsed = std::cell::Cell::new(0usize);
                let mut out = hook_items(c, |h| {
                    if h.target.starts_with("http://") {
                        V::Fail(format!("{} uses plain HTTP", h.target))
                    } else if h.insecure_ssl {
                        V::Fail(format!("{} has SSL verification disabled", h.target))
                    } else if h.target.is_empty() {
                        // No `://` in the URL: whether it is plain HTTP is not known.
                        unparsed.set(unparsed.get() + 1);
                        V::Unknown
                    } else {
                        V::Pass
                    }
                });
                let n = unparsed.get();
                if n > 0 {
                    let text = format!(
                        "{} a URL without a scheme Shipshape could read, so whether {} HTTPS is not known.",
                        super::plural(n, "active webhook has", "active webhooks have"),
                        if n == 1 { "it uses" } else { "they use" }
                    );
                    out.note = if out.status == Status::Unknown && out.assessed == 0 && out.unknown == n {
                        text
                    } else {
                        format!("{} {text}", out.note).trim().to_string()
                    };
                }
                out
            },
        },
        Check {
            id: "INT-006",
            title: "Webhooks without a secret",
            severity: Severity::Low,
            category: Category::Integrations,
            why: "Without a secret the receiver cannot verify that a delivery really came from GitHub, so anyone who learns the URL can send it forged events.",
            fix: "Set a random secret on each listed webhook and verify the `X-Hub-Signature-256` header in the receiver.",
            refs: &[DOC_HOOK_SECRET],
            run: |c| hook_items(c, |h| match (h.has_secret, h.target.as_str()) {
                (true, _) => V::Pass,
                (false, "") => V::Fail("has no secret".into()),
                (false, target) => V::Fail(format!("{target} has no secret")),
            }),
        },
    ]
}

/// The demo with a second insecure webhook beside each existing one: organization hook 2
/// (plain HTTP to exfil.example.net, no secret) and web-app hook 22 (plain HTTP to
/// collector.example.org, no secret).
#[cfg(test)]
pub(crate) fn demo_with_second_hooks() -> crate::model::Snapshot {
    let mut snap = crate::demo::snapshot();
    let mut org = snap.org_hooks.as_ref().unwrap()[0].clone();
    org.id = 2;
    org.target = "http://exfil.example.net".into();
    org.insecure_ssl = false;
    org.has_secret = false;
    snap.org_hooks.as_mut().unwrap().push(org);
    let web = snap.repos.iter_mut().find(|r| r.name == "web-app").unwrap();
    let hooks = web.hooks.as_mut().unwrap();
    let mut second = hooks[0].clone();
    second.id = 22;
    second.target = "http://collector.example.org".into();
    hooks.push(second);
    snap
}

/// The demo with every list of things doubled: each object in an array gets a sibling copy
/// whose names, titles, paths, logins, invitees, targets and ids differ. Several items in one place.
#[cfg(test)]
pub(crate) fn demo_doubled() -> crate::model::Snapshot {
    use serde_json::Value;
    fn double(v: &mut Value) {
        match v {
            Value::Object(m) => m.values_mut().for_each(double),
            Value::Array(a) => {
                a.iter_mut().for_each(double);
                let copies: Vec<Value> = a
                    .iter()
                    .filter(|e| e.is_object())
                    .map(|e| {
                        let mut c = e.clone();
                        for (k, f) in c.as_object_mut().unwrap() {
                            match (k.as_str(), &*f) {
                                ("name" | "title" | "path" | "login" | "invitee" | "app_slug" | "full_name", Value::String(s)) => {
                                    *f = Value::String(format!("{s}-2"))
                                }
                                ("target", Value::String(s)) => *f = Value::String(format!("{s}.other")),
                                ("html_url", Value::String(s)) => *f = Value::String(format!("{s}-2")),
                                ("id" | "app_id", Value::Number(n)) => *f = Value::from(n.as_u64().unwrap_or(0) + 1000),
                                _ => {}
                            }
                        }
                        c
                    })
                    .collect();
                a.extend(copies);
            }
            _ => {}
        }
    }
    let mut v = serde_json::to_value(crate::demo::snapshot()).unwrap();
    double(&mut v);
    serde_json::from_value(v).unwrap()
}

#[cfg(test)]
mod tests {
    use crate::checks::{self, Finding, Status};
    use crate::demo::snapshot;
    use crate::model::{DeployKey, Snapshot};
    use std::collections::HashSet;

    /// The (repo, name) pairs of a finding's items, folded the way baseline and accept keys are.
    fn duplicate_keys(f: &Finding) -> Vec<(String, String)> {
        let mut seen = HashSet::new();
        f.items.iter().map(|i| (i.repo.to_lowercase(), i.name.to_lowercase())).filter(|k| !seen.insert(k.clone())).collect()
    }

    #[test]
    fn r1_no_check_repeats_an_item_key_when_a_place_has_several_items() {
        for snap in [super::demo_with_second_hooks(), super::demo_doubled()] {
            let audit = checks::run(&snap);
            let dupes: Vec<(&str, Vec<(String, String)>)> =
                audit.findings.iter().map(|f| (f.id, duplicate_keys(f))).filter(|(_, d)| !d.is_empty()).collect();
            assert!(dupes.is_empty(), "items that baseline and accept cannot tell apart: {dupes:?}");
        }
        // The doubled snapshot really has several webhooks in one place.
        let snap = super::demo_doubled();
        assert_eq!(snap.org_hooks.as_ref().unwrap().len(), 2);
        assert_eq!(snap.repos.iter().find(|r| r.name == "web-app").unwrap().hooks.as_ref().unwrap().len(), 2);
    }

    #[test]
    fn r1_webhook_items_name_the_hook_and_never_its_path() {
        let audit = checks::run(&super::demo_with_second_hooks());
        let int005 = audit.findings.iter().find(|f| f.id == "INT-005").unwrap();
        let names: Vec<(&str, &str)> = int005.items.iter().map(|i| (i.repo.as_str(), i.name.as_str())).collect();
        assert_eq!(
            names,
            [
                ("", "organization webhook 1"),
                ("", "organization webhook 2"),
                ("web-app", "web-app webhook 21"),
                ("web-app", "web-app webhook 22")
            ]
        );
        let web = int005.items.iter().find(|i| i.name == "web-app webhook 22").unwrap();
        assert_eq!(web.url, "https://github.example/acme_fictional/web-app/settings/hooks/22");
    }

    fn int004(snap: &Snapshot) -> Finding {
        checks::run(snap).findings.into_iter().find(|f| f.id == "INT-004").unwrap()
    }

    /// The demo with web-app's `old-ci-server` key (added 2023, never used) changed by `edit`.
    fn with_old_key(edit: impl Fn(&mut DeployKey)) -> Snapshot {
        let mut snap = snapshot();
        let web = snap.repos.iter_mut().find(|r| r.name == "web-app").unwrap();
        edit(web.deploy_keys.as_mut().unwrap().iter_mut().find(|k| k.title == "old-ci-server").unwrap());
        snap
    }

    /// Every repository whose keys were read holds only web-app's `old-ci-server` key.
    fn everywhere(mut snap: Snapshot) -> Snapshot {
        let key = snap.repos.iter().find(|r| r.name == "web-app").unwrap().deploy_keys.as_ref().unwrap()[0].clone();
        for keys in snap.repos.iter_mut().filter_map(|r| r.deploy_keys.as_mut()) {
            *keys = vec![key.clone()];
        }
        snap
    }

    #[test]
    fn unparseable_key_dates_are_unknown_not_a_pass() {
        let snap = with_old_key(|k| k.created_at = "garbage".into());
        // web-app is counted as not assessed instead of passing.
        let f = int004(&snap);
        assert!(f.items.is_empty(), "{:?}", f.items);
        assert_eq!(f.unknown, 1);
        assert_eq!(int004(&everywhere(snap)).status, Status::Unknown);
    }

    #[test]
    fn unparseable_last_used_is_not_never_used() {
        let snap = with_old_key(|k| k.last_used = Some("not-a-date".into()));
        let f = int004(&snap);
        assert!(f.items.iter().all(|i| !i.detail.contains("never used")), "{:?}", f.items);
        assert_eq!(f.unknown, 1);
        assert_eq!(int004(&everywhere(snap)).status, Status::Unknown);
    }

    #[test]
    fn stale_key_beside_unreadable_key_fails_and_says_so() {
        let mut snap = snapshot();
        let web = snap.repos.iter_mut().find(|r| r.name == "web-app").unwrap();
        let keys = web.deploy_keys.as_mut().unwrap();
        let mut junk = keys.iter().find(|k| k.title == "old-ci-server").unwrap().clone();
        junk.title = "junk-date".into();
        junk.created_at = "garbage".into();
        keys.push(junk);
        let f = int004(&snap);
        let item = f.items.iter().find(|i| i.name == "web-app").unwrap();
        assert!(item.detail.contains("`old-ci-server`"), "{}", item.detail);
        assert!(item.detail.ends_with("(1 more with an unreadable date)"), "{}", item.detail);
    }

    #[test]
    fn old_key_never_used_still_fails() {
        let f = int004(&snapshot());
        assert_eq!(f.status, Status::Fail);
        let item = f.items.iter().find(|i| i.name == "web-app").unwrap();
        assert!(item.detail.contains("`old-ci-server`") && item.detail.contains("never used"), "{}", item.detail);

        // An empty `last_used` is read as never used, as `null` is.
        let mut snap = snapshot();
        let web = snap.repos.iter_mut().find(|r| r.name == "web-app").unwrap();
        web.deploy_keys.as_mut().unwrap()[0].last_used = Some(String::new());
        let f = int004(&snap);
        assert!(f.items.iter().any(|i| i.detail.contains("never used")), "{:?}", f.items);
    }
}

#[cfg(test)]
mod unread_target_tests {
    use crate::checks::{self, Finding, Status};
    use crate::demo::snapshot;
    use crate::model::Snapshot;

    fn finding(snap: &Snapshot, id: &str) -> Finding {
        checks::run(snap).findings.into_iter().find(|f| f.id == id).unwrap()
    }

    /// The demo with its organization webhook fixed and web-app's webhook URL reduced to
    /// nothing, as the collector does for a URL without `://`.
    fn unread_target() -> Snapshot {
        let mut snap = snapshot();
        snap.org_hooks.as_mut().unwrap()[0].insecure_ssl = false;
        let web = snap.repos.iter_mut().find(|r| r.name == "web-app").unwrap();
        web.hooks.as_mut().unwrap()[0].target = String::new();
        snap
    }

    #[test]
    fn a_webhook_url_without_a_scheme_is_unknown_not_a_pass() {
        let f = finding(&unread_target(), "INT-005");
        assert_eq!(f.status, Status::Unknown, "{}", f.note);
        assert_eq!((f.assessed, f.unknown), (1, 1));
        assert!(f.note.contains("1 active webhook has a URL without a scheme Shipshape could read"), "{}", f.note);
        // Without a URL, the secret is still judged, and the detail does not start with a blank.
        let f = finding(&unread_target(), "INT-006");
        let item = f.items.iter().find(|i| i.repo == "web-app").unwrap();
        assert_eq!(item.detail, "has no secret");
    }

    #[test]
    fn deploy_key_titles_cannot_break_code_spans() {
        let mut snap = snapshot();
        let web = snap.repos.iter_mut().find(|r| r.name == "web-app").unwrap();
        web.deploy_keys.as_mut().unwrap()[0].title = "ci`<i>x</i>`".into();
        for id in ["INT-003", "INT-004"] {
            let f = finding(&snap, id);
            let item = f.items.iter().find(|i| i.repo == "web-app").unwrap();
            assert!(item.detail.contains("`ci <i>x</i>`"), "{id}: {}", item.detail);
            assert_eq!(item.detail.matches('`').count(), 2, "{id}: {}", item.detail);
        }
    }
}
