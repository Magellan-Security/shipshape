//! Secret scanning, Dependabot, code scanning and vulnerability disclosure.

use std::collections::BTreeMap;

use super::{plural, repo_item, Category, Check, Ctx, Item, Outcome, Severity, Status, V};
use crate::dates::human_age;
use crate::model::{Alert, BypassedClosed, Repo};
use crate::workflows::Uses;

const DOC_SECRET: &str = "https://docs.github.com/en/code-security/secret-scanning/introduction/about-secret-scanning";
const DOC_PUSH: &str = "https://docs.github.com/en/code-security/secret-scanning/introduction/about-push-protection";
const DOC_DEPENDABOT: &str = "https://docs.github.com/en/code-security/dependabot/dependabot-alerts/about-dependabot-alerts";
const DOC_UPDATES: &str =
    "https://docs.github.com/en/code-security/dependabot/dependabot-security-updates/about-dependabot-security-updates";
const DOC_CODESCAN: &str = "https://docs.github.com/en/code-security/code-scanning/introduction-to-code-scanning/about-code-scanning";
const DOC_POLICY: &str = "https://docs.github.com/en/code-security/getting-started/adding-a-security-policy-to-your-repository";
const DOC_VERSION_UPDATES: &str =
    "https://docs.github.com/en/code-security/dependabot/dependabot-version-updates/about-dependabot-version-updates";
const DOC_RENOVATE: &str = "https://docs.renovatebot.com/configuration-options/";
const DOC_DELEGATED: &str = "https://docs.github.com/en/code-security/secret-scanning/using-advanced-secret-scanning-and-push-protection-features/delegated-bypass-for-push-protection/enabling-delegated-bypass-for-push-protection";
const DOC_PVR: &str = "https://docs.github.com/en/code-security/security-advisories/working-with-repository-security-advisories/configuring-private-vulnerability-reporting-for-a-repository";

/// `enabled`/`disabled` for one feature of `security_and_analysis`.
fn feature(r: &Repo, key: &str) -> Option<bool> {
    r.security.as_ref()?.get(key)?.get("status")?.as_str().map(|s| s == "enabled")
}

pub fn checks() -> Vec<Check> {
    vec![
        Check {
            id: "SEC-001",
            title: "Open secret scanning alerts",
            severity: Severity::Critical,
            category: Category::CodeSecurity,
            why: "GitHub has found credentials committed to these repositories and nobody has resolved the alerts. Until a secret is revoked it works for anyone who can read the repository, its forks or its clones. Repositories are listed most urgent first: secrets GitHub reports as still active, then publicly leaked ones, ones pushed past push protection, ones found in several repositories, then by age. GitHub checks validity only for some kinds of token, so an alert without \"active\" is not known to be safe.",
            fix: "For each alert: revoke or rotate the credential at its provider first, check the provider's logs for use, then close the alert. Start with the ones marked active or publicly leaked. Removing the secret from the code does not remove it from history.",
            refs: &["https://docs.github.com/en/code-security/secret-scanning/managing-alerts-from-secret-scanning/resolving-alerts"],
            run: |c| alerts(c, c.snap.secret_alerts.as_deref(), |_| true, |_| false, "secret", |_, r| feature(r, "secret_scanning"), "Secret scanning is not enabled on any repository, so there are no alerts to count (see SEC-004)."),
        },
        Check {
            id: "SEC-002",
            title: "Open critical or high Dependabot alerts",
            severity: Severity::High,
            category: Category::CodeSecurity,
            why: "These repositories depend on packages with known critical or high severity vulnerabilities. Exploits often follow public advisories quickly.",
            fix: "Merge the Dependabot security update where one exists, upgrade manually where not, and dismiss alerts with a reason only when the vulnerable code path is not reachable.",
            refs: &[DOC_DEPENDABOT],
            run: |c| alerts(c, c.snap.dependabot_alerts.as_deref(), |a| matches!(a.severity.as_str(), "critical" | "high"), |_| false, "dependency", |_, r| r.vulnerability_alerts, "Dependabot alerts are not enabled on any repository, so there are no alerts to count (see SEC-006)."),
        },
        Check {
            id: "SEC-003",
            title: "Open critical, high or error-level code scanning alerts",
            severity: Severity::High,
            category: Category::CodeSecurity,
            why: "Static analysis has flagged likely vulnerabilities in the code itself (injection, unsafe deserialization and similar) and the alerts are still open.",
            fix: "Triage each alert: fix it, or dismiss it with a reason if it is a false positive or test code.",
            refs: &[DOC_CODESCAN],
            run: |c| alerts(c, c.snap.code_alerts.as_deref(), |a| matches!(a.severity.as_str(), "critical" | "high" | "error"), |a| a.severity.trim().is_empty(), "code", code_scanning_on, "Code scanning is not set up on any repository, so there are no alerts to count (see SEC-008)."),
        },
        Check {
            id: "SEC-004",
            title: "Secret scanning is off",
            severity: Severity::High,
            category: Category::CodeSecurity,
            why: "You will not be alerted when a credential is committed to these repositories. A key committed to source keeps working for anyone who can read the repository until it is revoked.",
            fix: "Settings → Advanced Security → Secret Protection: enable. It is free for public repositories; private repositories need GitHub Secret Protection. Applying a security configuration at the organization level enables it everywhere.",
            refs: &[DOC_SECRET],
            run: |c| {
                let out = c.each_repo("No repositories to inspect.", |r| match feature(r, "secret_scanning") {
                    None => V::Unknown,
                    Some(true) => V::Pass,
                    Some(false) => V::Fail(format!("{} repository, secret scanning disabled", r.visibility)),
                });
                out
            },
        },
        Check {
            id: "SEC-005",
            title: "Push protection is off",
            severity: Severity::Medium,
            category: Category::CodeSecurity,
            why: "Secret scanning is on, so leaked credentials are found after they are pushed. Push protection stops the push, before the secret enters history and has to be rotated.",
            fix: "Settings → Advanced Security → Secret Protection → Push protection: enable.",
            refs: &[DOC_PUSH],
            run: |c| {
                c.each_repo("Secret scanning is not enabled on any repository yet (see SEC-004).", |r| {
                    match (feature(r, "secret_scanning"), feature(r, "secret_scanning_push_protection")) {
                        (None, _) | (Some(true), None) => V::Unknown,
                        (Some(false), _) => V::Skip, // reported by SEC-004
                        (Some(true), Some(true)) => V::Pass,
                        (Some(true), Some(false)) => V::Fail("secret scanning is on, push protection is off".into()),
                    }
                })
            },
        },
        Check {
            id: "SEC-006",
            title: "Dependabot alerts are off",
            severity: Severity::Medium,
            category: Category::CodeSecurity,
            why: "Nobody is told when a dependency of these repositories gets a published vulnerability.",
            fix: "Settings → Advanced Security → Dependabot alerts: enable. It is free for every repository.",
            refs: &[DOC_DEPENDABOT],
            run: |c| {
                c.each_repo("No repositories to inspect.", |r| match r.vulnerability_alerts {
                    None => V::Unknown,
                    Some(true) => V::Pass,
                    Some(false) => V::Fail("Dependabot alerts disabled".into()),
                })
            },
        },
        Check {
            id: "SEC-007",
            title: "Dependabot security updates are off",
            severity: Severity::Low,
            category: Category::CodeSecurity,
            why: "Alerts are raised, but fixing each one is manual. Security updates open the pull request for you, which is usually the difference between patched this week and patched eventually.",
            fix: "Settings → Advanced Security → Dependabot security updates: enable.",
            refs: &[DOC_UPDATES],
            run: |c| {
                c.each_repo("Dependabot alerts are not enabled on any repository yet (see SEC-006).", |r| {
                    if r.vulnerability_alerts == Some(false) {
                        return V::Skip; // reported by SEC-006
                    }
                    match feature(r, "dependabot_security_updates") {
                        None => V::Unknown,
                        Some(true) => V::Pass,
                        Some(false) => V::Fail("security updates disabled".into()),
                    }
                })
            },
        },
        Check {
            id: "SEC-008",
            title: "Code scanning is not set up",
            severity: Severity::Low,
            category: Category::CodeSecurity,
            why: "No static analysis runs on these repositories, so common vulnerability classes are only caught if a reviewer spots them.",
            fix: "Settings → Advanced Security → Code Security → CodeQL analysis → Set up → Default. It is free for public repositories; private repositories need GitHub Code Security. A workflow that uploads SARIF from another scanner (on public repositories, or with Code Security) also counts.",
            refs: &[DOC_CODESCAN],
            run: |c| {
                let mut out = c.each_repo("", |r| {
                    if r.empty {
                        return V::Skip;
                    }
                    match code_scanning_on(c, r) {
                        Some(true) => V::Pass,
                        Some(false) if r.code_scanning_default_setup.as_deref() == Some("unavailable") => {
                            V::Fail("GitHub Code Security is not enabled on this repository, and no workflow uses github/codeql-action".into())
                        }
                        Some(false) => V::Fail("no default setup and no workflow using github/codeql-action".into()),
                        None => V::Unknown,
                    }
                });
                if out.status == Status::NotApplicable {
                    out.note = "No repositories with code to scan.".into();
                }
                out
            },
        },
        Check {
            id: "SEC-009",
            title: "Public repositories without a security policy",
            severity: Severity::Low,
            category: Category::CodeSecurity,
            why: "Someone who finds a vulnerability has no stated way to report it privately, so reports arrive as public issues or not at all.",
            fix: "Add a `SECURITY.md` saying how to report a vulnerability. One file in a public `.github` repository covers every repository in the organization.",
            refs: &[DOC_POLICY],
            run: |c| {
                // A SECURITY.md in a public `.github` repository covers every repository.
                // None: that repository exists but was not inspected (for example under --repo).
                let org_wide = match c.snap.repos.iter().find(|r| r.name == ".github" && r.is_public()) {
                    None => Some(false),
                    Some(r) => r.files.as_ref().map(|f| f.security_md),
                };
                c.each_repo("No public repositories for this to apply to (forks and empty repositories are left out).", |r| {
                    if !r.is_public() || r.empty || r.fork {
                        return V::Skip;
                    }
                    match &r.files {
                        _ if org_wide == Some(true) => V::Pass,
                        Some(f) if f.security_md => V::Pass,
                        Some(_) if org_wide == Some(false) => V::Fail("no SECURITY.md".into()),
                        _ => V::Unknown,
                    }
                })
            },
        },
        Check {
            id: "SEC-010",
            title: "Public repositories without private vulnerability reporting",
            severity: Severity::Low,
            category: Category::CodeSecurity,
            why: "Private vulnerability reporting gives researchers a button to report an issue confidentially on GitHub. Without it, the easy path for them is a public issue.",
            fix: "Settings → Advanced Security → Private vulnerability reporting: enable.",
            refs: &[DOC_PVR],
            run: |c| {
                c.each_repo("No public repositories for this to apply to (forks and empty repositories are left out).", |r| {
                    if !r.is_public() || r.fork || r.empty {
                        return V::Skip;
                    }
                    match r.private_vulnerability_reporting {
                        None => V::Unknown,
                        Some(true) => V::Pass,
                        Some(false) => V::Fail("private vulnerability reporting disabled".into()),
                    }
                })
            },
        },
        Check {
            id: "SEC-011",
            title: "No automated dependency updates are configured",
            severity: Severity::Low,
            category: Category::CodeSecurity,
            why: "Neither Dependabot version updates nor Renovate is configured, so dependencies, base images and pinned action versions only move when someone remembers to update them. Dependabot security updates (SEC-007) cover known vulnerabilities only; everything else drifts, and the eventual upgrade is larger and riskier.",
            fix: "Add `.github/dependabot.yml` with an `updates:` entry for each package ecosystem in the repository, including `github-actions` so pinned actions stay current, or add a Renovate configuration such as `renovate.json` or `.github/renovate.json`. Renovate run only from a central configuration, or configured through `package.json`, is not visible to this check. A repository with no dependencies at all can be ignored here.",
            refs: &[DOC_VERSION_UPDATES, DOC_RENOVATE],
            run: |c| {
                // Not in the snapshot and no gap recorded: an older Shipshape wrote it.
                let old = std::cell::Cell::new(0usize);
                let mut out = c.each_repo("No repositories with code to keep up to date (forks, archived and empty repositories are left out).", |r| {
                    if r.empty || r.fork || r.archived {
                        return V::Skip;
                    }
                    match &r.files {
                        None => V::Unknown,
                        Some(f) if f.dependabot_yml || f.renovate == Some(true) => V::Pass,
                        Some(f) if f.renovate.is_none() => {
                            if super::not_in_snapshot(c.snap, r).contains(&super::AREA_RENOVATE) {
                                old.set(old.get() + 1);
                            }
                            V::Unknown
                        }
                        Some(_) => V::Fail("no `.github/dependabot.yml` and no Renovate configuration".into()),
                    }
                });
                super::add_not_in_snapshot_note(&mut out, old.get(), "Renovate configuration");
                out
            },
        },
        Check {
            id: "SEC-012",
            title: "Anyone with write access can bypass push protection",
            severity: Severity::Low,
            category: Category::CodeSecurity,
            why: "Push protection is on, but delegated bypass is off. In GitHub's words, \"by default, anyone with write access to the repository can bypass push protection by specifying a bypass reason\". The bypass is recorded and raises an alert, but the secret is in the repository's history by then. Many organizations accept this and review bypass alerts afterwards instead; that works if someone does review them.",
            fix: "For a review before a blocked secret is pushed: Settings → Advanced Security → Push protection → \"Who can bypass push protection for secret scanning\" → Specific roles or teams, and add who may bypass and review requests. Everyone else then has to request a bypass. In an organization security configuration the option is called Bypass privileges. Delegated bypass needs GitHub Team or Enterprise Cloud with GitHub Secret Protection.",
            refs: &[DOC_PUSH, DOC_DELEGATED],
            run: |c| {
                let mut out = c.each_repo("Push protection is not on for any repository yet (see SEC-004 and SEC-005).", |r| {
                    let (scanning, push) = (feature(r, "secret_scanning"), feature(r, "secret_scanning_push_protection"));
                    if scanning == Some(false) || push == Some(false) {
                        return V::Skip; // reported by SEC-004 or SEC-005
                    }
                    if scanning.is_none() || push.is_none() {
                        return V::Unknown;
                    }
                    // The setting is shown to repository admins, owners and security managers only:
                    // a missing key is unknown, never "off".
                    match feature(r, "secret_scanning_delegated_bypass") {
                        None => V::Unknown,
                        Some(true) => V::Pass,
                        Some(false) => V::Fail("push protection on, delegated bypass off".into()),
                    }
                });
                if out.unknown > 0 && out.assessed == 0 {
                    out.note = "GitHub did not return the delegated bypass setting. It shows it to repository admins, organization owners and security managers. See Coverage.".into();
                }
                out
            },
        },
        Check {
            id: "SEC-013",
            title: "Secrets pushed past push protection and closed as test values or false positives",
            severity: Severity::Medium,
            category: Category::CodeSecurity,
            why: "Someone pushed these secrets past push protection with the reason \"It's used in tests\" or \"It's a false positive\". For those two reasons GitHub records the alert as already closed, so it never appears among the open alerts (SEC-001) and nobody else may have looked at it. Many will be genuine test values or real false positives; they deserve a second look, not an assumption that they are leaks. An alert closed with one of these reasons later, by someone reviewing it, is listed too.",
            fix: "Open the repository's closed secret scanning alerts and look at the bypassed ones. If a value is a real credential, revoke or rotate it at its provider and reopen the alert. To have a reviewer approve such pushes in future, turn on delegated bypass (SEC-012), which needs GitHub Team or Enterprise Cloud with GitHub Secret Protection.",
            refs: &[DOC_PUSH, DOC_DELEGATED],
            run: |c| bypassed_closed(c, c.snap.bypassed_closed.as_deref()),
        },
    ]
}

/// Whether code scanning runs on a repository: default setup, or a CodeQL workflow.
fn code_scanning_on(c: &Ctx, r: &Repo) -> Option<bool> {
    let via_workflow = c.workflows(r).map(|w| {
        w.iter()
            .any(|(_, a)| a.uses.iter().any(|(_, u)| matches!(u, Uses::Action { name, .. } if name.starts_with("github/codeql-action"))))
    });
    match (via_workflow, r.code_scanning_default_setup.as_deref()) {
        (Some(true), _) | (_, Some("configured")) => Some(true),
        // "Off" needs both to have been read: an unread half could be the one that is on.
        (Some(false), Some(_)) => Some(false),
        _ => None,
    }
}

/// One item per repository with matching open alerts. Only repositories where
/// the scanner is on count as assessed: no alerts from a scanner that is off
/// is not a pass. `unsure` picks alerts that may match but cannot be told
/// (no severity): a repository with such alerts and none that match is unknown.
fn alerts(
    c: &Ctx,
    list: Option<&[Alert]>,
    keep: impl Fn(&Alert) -> bool,
    unsure: impl Fn(&Alert) -> bool,
    kind: &str,
    enabled: impl Fn(&Ctx, &Repo) -> Option<bool>,
    none_enabled: &str,
) -> Outcome {
    let Some(list) = list else {
        return Outcome::unknown("Alerts could not be read with this token.");
    };
    let mut by_repo: BTreeMap<&str, Vec<&Alert>> = BTreeMap::new();
    for a in list.iter().filter(|a| keep(a)) {
        by_repo.entry(a.repo.as_str()).or_default().push(a);
    }
    let mut ranked: Vec<(Rank, Item)> = by_repo
        .into_iter()
        .map(|(name, found)| {
            let oldest = found.iter().filter_map(|a| c.age(&a.created_at)).max();
            let critical = found.iter().filter(|a| a.severity == "critical").count();
            let triage = Triage::of(found.iter().copied());
            let rank = if kind == "secret" { triage.rank(oldest) } else { Default::default() };
            let mut detail = match kind {
                "secret" if triage.summary().is_empty() => plural(found.len(), "open alert", "open alerts"),
                "secret" => format!("{}: {}", plural(found.len(), "open alert", "open alerts"), triage.summary()),
                _ if critical > 0 => format!("{critical} critical, {} high", found.len() - critical),
                _ => format!("{} high", found.len()),
            };
            if let Some(days) = oldest {
                detail.push_str(&format!("; oldest open {}", human_age(days)));
            }
            let mut titles: Vec<&str> = found.iter().map(|a| a.title.as_str()).filter(|t| !t.is_empty()).collect();
            titles.sort_unstable();
            titles.dedup();
            if !titles.is_empty() {
                let shown: Vec<&str> = titles.iter().take(3).copied().collect();
                detail.push_str(&format!(" ({}{})", shown.join("; "), if titles.len() > 3 { "; …" } else { "" }));
            }
            let item = match c.snap.repos.iter().find(|r| r.name == name) {
                Some(r) => {
                    let mut item = repo_item(r, detail);
                    item.url = format!("{}/security", r.html_url);
                    item
                }
                None => Item { name: name.to_string(), url: String::new(), detail, repo: name.to_string(), ..Default::default() },
            };
            (rank, item)
        })
        .collect();
    // Most urgent first; a stable sort keeps repositories in name order otherwise.
    ranked.sort_by_key(|(rank, _)| std::cmp::Reverse(*rank));
    let items: Vec<Item> = ranked.into_iter().map(|(_, item)| item).collect();
    // Repositories whose open alerts include some that cannot be judged, and none that match.
    let mut unsure_repos: Vec<&str> = list.iter().filter(|a| unsure(a)).map(|a| a.repo.as_str()).collect();
    unsure_repos.sort_unstable();
    unsure_repos.dedup();
    unsure_repos.retain(|name| !items.iter().any(|i| i.repo == *name));
    let active: Vec<&Repo> = c.snap.repos.iter().filter(|r| r.active()).collect();
    let is_unsure = |r: &Repo| unsure_repos.contains(&r.name.as_str());
    let on = active.iter().filter(|r| !is_unsure(r) && enabled(c, r) == Some(true)).count();
    // Alerts of a repository not in the active list still say the scanner ran somewhere.
    let unsure_elsewhere = unsure_repos.iter().filter(|name| !active.iter().any(|r| r.name == **name)).count();
    let unknown = active.iter().filter(|r| is_unsure(r) || enabled(c, r).is_none()).count() + unsure_elsewhere;
    let mut out = Outcome::from_items(items, on, unknown, none_enabled);
    // One open alert is the problem, however many other repositories have none.
    out.all_or_nothing = true;
    if out.status == Status::Fail {
        out.assessed = out.assessed.max(out.items.len());
    } else if out.status == Status::Pass && on < active.len() {
        out.note = format!("No matching open alerts in the {on} of {} repositories where the scanner is on.", active.len());
    }
    let unsure_n = unsure_repos.len();
    if unsure_n > 0 {
        let text = format!(
            "{} open {kind} scanning alerts without a severity, so whether they are critical, high or error-level is not known.",
            plural(unsure_n, "repository has", "repositories have")
        );
        if out.status == Status::Unknown && out.assessed == 0 && out.unknown == unsure_n {
            out.note = text;
        } else {
            out.note = format!("{} {text}", out.note).trim().to_string();
        }
    }
    out
}

/// Counts of active, publicly leaked, bypassed and multi-repository alerts, then the oldest age in days.
type Rank = (usize, usize, usize, usize, i64);

/// What GitHub reports about a repository's open secret alerts that says which to rotate first.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Triage {
    pub active: usize,
    pub leaked: usize,
    pub bypassed: usize,
    pub multi_repo: usize,
    pub inactive: usize,
}

impl Triage {
    pub fn of<'a>(alerts: impl IntoIterator<Item = &'a Alert>) -> Self {
        let mut t = Triage::default();
        for a in alerts {
            match a.validity.as_deref() {
                Some("active") => t.active += 1,
                Some("inactive") => t.inactive += 1,
                // `unknown`, or not said: nothing either way.
                _ => {}
            }
            t.leaked += usize::from(a.publicly_leaked == Some(true));
            t.bypassed += usize::from(a.bypassed == Some(true));
            t.multi_repo += usize::from(a.multi_repo == Some(true));
        }
        t
    }

    /// Sort key, most urgent first: active, publicly leaked, bypassed, in several repositories, age.
    fn rank(&self, oldest_days: Option<i64>) -> Rank {
        (self.active, self.leaked, self.bypassed, self.multi_repo, oldest_days.unwrap_or(0))
    }

    /// "GitHub reports 2 active, 1 publicly leaked"; empty when GitHub said nothing of note.
    pub fn summary(&self) -> String {
        let parts = [
            (self.active, "GitHub reports ", " active"),
            (self.leaked, "", " publicly leaked"),
            (self.bypassed, "", " pushed past push protection"),
            (self.multi_repo, "", " also found in other repositories"),
            // GitHub checks validity only for some token types, so this is never worded as safe.
            (self.inactive, "GitHub reports ", " inactive"),
        ];
        parts.iter().filter(|(n, ..)| *n > 0).map(|(n, pre, post)| format!("{pre}{n}{post}")).collect::<Vec<_>>().join(", ")
    }

    /// Short labels for the report, with a CSS class for their colour. Each says that at least one
    /// of the repository's secrets is so, not all of them. Inactive and unknown validity get none.
    pub fn tags(&self) -> Vec<(&'static str, &'static str)> {
        [
            (self.active, "GitHub reports an active secret", "hot"),
            (self.leaked, "publicly leaked secret", "hot"),
            (self.bypassed, "pushed past push protection", "warn"),
            (self.multi_repo, "found in several repositories", ""),
        ]
        .into_iter()
        .filter(|(n, ..)| *n > 0)
        .map(|(_, label, class)| (label, class))
        .collect()
    }
}

/// Push protection is on and GitHub did not say whether delegated bypass is (SEC-012 unknown).
pub(crate) fn delegated_bypass_unread(r: &Repo) -> bool {
    r.active()
        && feature(r, "secret_scanning") == Some(true)
        && feature(r, "secret_scanning_push_protection") == Some(true)
        && feature(r, "secret_scanning_delegated_bypass").is_none()
}

/// SEC-013: one item per repository with bypassed secrets closed as test values or false positives.
fn bypassed_closed(c: &Ctx, list: Option<&[BypassedClosed]>) -> Outcome {
    let Some(list) = list else {
        // Refused, cut off or failed (the collector's gap says which), or an older snapshot.
        let why = match super::recorded_gap(c.snap, super::AREA_BYPASSED_CLOSED, "") {
            Some(g) if matches!(g.status, 401 | 403 | 404) => {
                "The closed secret scanning alerts could not be read with this token (see Coverage).".to_string()
            }
            Some(_) => "The closed secret scanning alerts could not be read in full (see Coverage).".to_string(),
            None => format!(
                "The closed secret scanning alerts are not in this snapshot, which was {}. Scan again to assess them (see Coverage).",
                super::OLDER_SHIPSHAPE
            ),
        };
        return Outcome::unknown(why);
    };
    let mut by_repo: BTreeMap<&str, Vec<&BypassedClosed>> = BTreeMap::new();
    for a in list.iter().filter(|a| matches!(a.resolution.as_str(), "used_in_tests" | "false_positive")) {
        by_repo.entry(a.repo.as_str()).or_default().push(a);
    }
    let items: Vec<Item> = by_repo
        .into_iter()
        .map(|(name, found)| {
            let count = |resolution: &str| found.iter().filter(|a| a.resolution == resolution).count();
            let parts: Vec<String> = [(count("used_in_tests"), "as used in tests"), (count("false_positive"), "as a false positive")]
                .into_iter()
                .filter(|(n, _)| *n > 0)
                .map(|(n, how)| format!("{n} {how}"))
                .collect();
            let mut detail = format!("{} closed: {}", plural(found.len(), "bypassed secret", "bypassed secrets"), parts.join(", "));
            // A date after the scan (a clock or a hand-edited snapshot) gets no age.
            if let Some(days) = found.iter().filter_map(|a| c.age(&a.resolved_at)).filter(|d| *d >= 0).min() {
                detail.push_str(&format!("; latest closed {} ago", human_age(days)));
            }
            match c.snap.repos.iter().find(|r| r.name == name) {
                Some(r) => {
                    let mut item = repo_item(r, detail);
                    item.url = format!("{}/security/secret-scanning", r.html_url);
                    item
                }
                None => Item { name: name.to_string(), url: String::new(), detail, repo: name.to_string(), ..Default::default() },
            }
        })
        .collect();
    let active: Vec<&Repo> = c.snap.repos.iter().filter(|r| r.active()).collect();
    let on = active.iter().filter(|r| feature(r, "secret_scanning") == Some(true)).count();
    let unknown = active.iter().filter(|r| feature(r, "secret_scanning").is_none()).count();
    let assessed = on.max(items.len());
    Outcome::from_items(
        items,
        assessed,
        unknown,
        "Secret scanning is not enabled on any repository, so there are no bypasses to look at (see SEC-004).",
    )
}

#[cfg(test)]
mod secret_triage_tests {
    use super::Triage;
    use crate::checks::{self, Finding, Status};
    use crate::demo::snapshot;
    use crate::model::{Alert, BypassedClosed, Snapshot};

    fn find(snap: &Snapshot, id: &str) -> Finding {
        checks::run(snap).findings.into_iter().find(|f| f.id == id).expect("check runs")
    }

    fn alert(repo: &str, created: &str) -> Alert {
        Alert { repo: repo.into(), title: "Token".into(), created_at: created.into(), ..Default::default() }
    }

    #[test]
    fn sec001_lists_the_most_urgent_repositories_first() {
        let mut snap = snapshot();
        let mut old = alert("a-old", "2020-01-01T00:00:00Z");
        old.validity = Some("unknown".into());
        let mut multi = alert("b-multi", "2026-10-01T00:00:00Z");
        multi.multi_repo = Some(true);
        let mut bypassed = alert("c-bypassed", "2026-10-01T00:00:00Z");
        bypassed.bypassed = Some(true);
        bypassed.multi_repo = Some(true);
        let mut leaked = alert("d-leaked", "2026-10-01T00:00:00Z");
        leaked.publicly_leaked = Some(true);
        let mut active = alert("e-active", "2026-10-01T00:00:00Z");
        active.validity = Some("active".into());
        let inactive = Alert { validity: Some("inactive".into()), ..alert("f-inactive", "2026-10-01T00:00:00Z") };
        snap.secret_alerts = Some(vec![old, multi, bypassed, leaked, active, inactive]);
        let f = find(&snap, "SEC-001");
        let names: Vec<&str> = f.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["e-active", "d-leaked", "c-bypassed", "b-multi", "a-old", "f-inactive"]);
        let detail = |n: &str| f.items.iter().find(|i| i.name == n).unwrap().detail.clone();
        assert!(detail("e-active").starts_with("1 open alert: GitHub reports 1 active;"), "{}", detail("e-active"));
        assert!(detail("c-bypassed").starts_with("1 open alert: 1 pushed past push protection, 1 also found in other repositories;"));
        // Unknown validity says nothing at all; inactive is GitHub's word, never "safe".
        assert!(detail("a-old").starts_with("1 open alert; oldest open"), "{}", detail("a-old"));
        assert!(detail("f-inactive").starts_with("1 open alert: GitHub reports 1 inactive;"));
        // One alert, one item: SEC-001 still counts six repositories, not more.
        assert_eq!(f.items.len(), 6);
    }

    #[test]
    fn tags_never_come_from_unknown_or_inactive() {
        let mut a = Alert { validity: Some("unknown".into()), ..Default::default() };
        assert!(Triage::of([&a]).tags().is_empty());
        a.validity = Some("inactive".into());
        assert!(Triage::of([&a]).tags().is_empty());
        a.validity = Some("active".into());
        a.publicly_leaked = Some(true);
        a.bypassed = Some(true);
        a.multi_repo = Some(true);
        let labels: Vec<&str> = Triage::of([&a]).tags().into_iter().map(|(label, _)| label).collect();
        assert_eq!(
            labels,
            ["GitHub reports an active secret", "publicly leaked secret", "pushed past push protection", "found in several repositories"]
        );
        assert!(Triage::of([&Alert::default()]).summary().is_empty(), "an older snapshot says nothing extra");
    }

    #[test]
    fn sec012_needs_the_setting_and_push_protection() {
        let mut snap = snapshot();
        let f = find(&snap, "SEC-012");
        assert_eq!(f.status, Status::Fail);
        assert_eq!(f.items.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(), ["billing"]);
        assert_eq!((f.assessed, f.unknown), (2, 0), "infra passes; web-app (push protection off) and the rest are skipped");

        // A missing key is unknown, not off.
        for r in snap.repos.iter_mut().filter(|r| r.name == "billing") {
            r.security.as_mut().unwrap().as_object_mut().unwrap().remove("secret_scanning_delegated_bypass");
        }
        let f = find(&snap, "SEC-012");
        // Half unread is too little to call clear.
        assert_eq!((f.status, f.assessed, f.unknown), (Status::Unknown, 1, 1));
        assert!(f.items.is_empty());
        // ...and Coverage says why, once.
        let gaps = checks::derived_gaps(&snap);
        let row: Vec<_> = gaps.iter().filter(|g| g.area == checks::AREA_DELEGATED_BYPASS).collect();
        assert_eq!(row.len(), 1);
        assert!(row[0].message.starts_with("GitHub returned the security settings of 1 repository "), "{}", row[0].message);
        assert!(!checks::derived_gaps(&crate::demo::snapshot()).iter().any(|g| g.area == checks::AREA_DELEGATED_BYPASS));

        // Push protection off: skipped, SEC-005 reports it.
        for r in snap.repos.iter_mut().filter(|r| r.name == "infra" || r.name == "billing") {
            r.security.as_mut().unwrap()["secret_scanning_push_protection"]["status"] = "disabled".into();
        }
        let f = find(&snap, "SEC-012");
        assert_eq!(f.status, Status::NotApplicable);
        assert_eq!(find(&snap, "SEC-005").status, Status::Fail);

        // No security object at all (not an admin): unknown.
        for r in &mut snap.repos {
            r.security = None;
        }
        assert_eq!(find(&snap, "SEC-012").status, Status::Unknown);
    }

    #[test]
    fn sec013_is_unknown_when_unread_and_leaves_sec001_alone() {
        let mut snap = snapshot();
        let f = find(&snap, "SEC-013");
        assert_eq!(f.status, Status::Fail);
        assert!(f.items[0].detail.starts_with("1 bypassed secret closed: 1 as used in tests"), "{}", f.items[0].detail);
        let sec001 = find(&snap, "SEC-001");
        snap.bypassed_closed = None;
        assert_eq!(find(&snap, "SEC-013").status, Status::Unknown);
        // An older snapshot has no gap for it, so Coverage says it is not in the snapshot.
        assert!(checks::derived_gaps(&snap).iter().any(|g| g.area == checks::AREA_BYPASSED_CLOSED));
        assert!(find(&snap, "SEC-013").note.contains("not in this snapshot"), "{}", find(&snap, "SEC-013").note);
        // The note follows the gap the collector recorded: refused, or cut off or failed.
        for (status, says) in
            [(403, "could not be read with this token"), (502, "could not be read in full"), (0, "could not be read in full")]
        {
            let mut read = snap.clone();
            read.gaps.push(crate::model::Gap {
                area: checks::AREA_BYPASSED_CLOSED.into(),
                status,
                message: "x".into(),
                ..Default::default()
            });
            let note = find(&read, "SEC-013").note;
            assert!(note.contains(says) && !note.contains("snapshot"), "{status}: {note}");
        }
        let after = find(&snap, "SEC-001");
        assert_eq!((after.status, after.items.len()), (sec001.status, sec001.items.len()));
        snap.bypassed_closed = Some(vec![]);
        assert_eq!(find(&snap, "SEC-013").status, Status::Pass);
        // A closing date after the scan gets no age, and only the two resolutions count.
        let closed = |resolution: &str| BypassedClosed {
            repo: "infra".into(),
            resolution: resolution.into(),
            resolved_at: "2099-01-01T00:00:00Z".into(),
        };
        snap.bypassed_closed = Some(vec![closed("false_positive"), closed("<b>other</b>")]);
        let f = find(&snap, "SEC-013");
        assert_eq!(f.items.len(), 1);
        assert_eq!(f.items[0].detail, "1 bypassed secret closed: 1 as a false positive");
    }
}

#[cfg(test)]
mod dependency_update_tests {
    use crate::checks::{self, Finding, Status};
    use crate::demo::snapshot;
    use crate::model::{Files, Snapshot};

    fn sec011(snap: &Snapshot) -> Finding {
        checks::run(snap).findings.into_iter().find(|f| f.id == "SEC-011").expect("SEC-011 runs")
    }

    fn names(f: &Finding) -> Vec<&str> {
        f.items.iter().map(|i| i.name.as_str()).collect()
    }

    #[test]
    fn sec011_passes_with_either_tool_and_fails_with_neither() {
        let mut snap = snapshot();
        let f = sec011(&snap);
        assert_eq!(f.status, Status::Fail);
        assert_eq!(names(&f), ["web-app", "legacy-importer"]);
        assert_eq!(f.assessed, 5);

        let web = snap.repos.iter_mut().find(|r| r.name == "web-app").unwrap();
        web.files.as_mut().unwrap().renovate = Some(true);
        assert_eq!(names(&sec011(&snap)), ["legacy-importer"]);

        // Dependabot alone is enough, even when Renovate was never read (an old snapshot).
        let api = snap.repos.iter_mut().find(|r| r.name == "api").unwrap();
        api.files.as_mut().unwrap().renovate = None;
        let f = sec011(&snap);
        assert_eq!(names(&f), ["legacy-importer"]);
        assert_eq!(f.unknown, 0);
    }

    #[test]
    fn old_snapshot_without_renovate_is_unknown() {
        let mut snap = snapshot();
        for files in snap.repos.iter_mut().filter_map(|r| r.files.as_mut()) {
            files.dependabot_yml = false;
            files.renovate = None;
        }
        let f = sec011(&snap);
        assert_eq!(f.status, Status::Unknown);
        assert!(f.items.is_empty());
        assert_eq!(f.unknown, 5);

        // Files that could not be read at all are unknown too.
        for r in &mut snap.repos {
            r.files = None;
        }
        assert_eq!(sec011(&snap).status, Status::Unknown);
    }

    #[test]
    fn forks_empty_and_archived_are_skipped() {
        let mut snap = snapshot();
        for r in &mut snap.repos {
            match r.name.as_str() {
                "web-app" => r.fork = true,
                "legacy-importer" => r.empty = true,
                "api" => r.archived = true,
                _ => {}
            }
        }
        let f = sec011(&snap);
        assert!(f.items.is_empty(), "{:?}", f.items);
        assert_eq!(f.status, Status::Pass);
        assert_eq!(f.assessed, 2, "infra and billing");
    }

    #[test]
    fn files_without_renovate_read_as_unknown() {
        let f: Files = serde_json::from_value(serde_json::json!({"codeowners": true, "dependabot_yml": false})).unwrap();
        assert_eq!(f.renovate, None);
        assert!(f.codeowners && !f.dependabot_yml);
    }
}

#[cfg(test)]
mod code_alert_tests {
    use crate::checks::{self, Finding, Status};
    use crate::demo::snapshot;
    use crate::model::Snapshot;

    fn sec003(snap: &Snapshot) -> Finding {
        checks::run(snap).findings.into_iter().find(|f| f.id == "SEC-003").unwrap()
    }

    #[test]
    fn code_alerts_without_a_severity_are_unknown_not_missing() {
        // web-app's only code scanning alert has no severity, and code scanning reads as off
        // everywhere: the alert itself says it ran.
        let mut snap = snapshot();
        snap.code_alerts.as_mut().unwrap()[0].severity = String::new();
        for r in &mut snap.repos {
            r.code_scanning_default_setup = Some("not-configured".into());
            r.workflows = Some(vec![]);
        }
        let f = sec003(&snap);
        assert_eq!(f.status, Status::Unknown, "not 'code scanning is not set up': {}", f.note);
        assert_eq!((f.assessed, f.unknown), (0, 1));
        assert_eq!(f.note, "1 repository has open code scanning alerts without a severity, so whether they are critical, high or error-level is not known.");

        // Beside a repository that passes, it is not counted as passing either.
        let mut snap = snapshot();
        snap.code_alerts.as_mut().unwrap()[0].severity = String::new();
        let api = snap.repos.iter_mut().find(|r| r.name == "api").unwrap();
        api.code_scanning_default_setup = Some("configured".into());
        let web = snap.repos.iter_mut().find(|r| r.name == "web-app").unwrap();
        web.code_scanning_default_setup = Some("configured".into());
        let f = sec003(&snap);
        assert_eq!((f.assessed, f.unknown), (1, 1));
        assert_eq!(f.status, Status::Unknown);

        // With a high alert in the same repository, it fails as before.
        let mut snap = snapshot();
        let mut extra = snap.code_alerts.as_ref().unwrap()[0].clone();
        extra.severity = String::new();
        snap.code_alerts.as_mut().unwrap().push(extra);
        let f = sec003(&snap);
        assert_eq!(f.status, Status::Fail);
        assert!(!f.note.contains("without a severity"), "{}", f.note);
    }
}
