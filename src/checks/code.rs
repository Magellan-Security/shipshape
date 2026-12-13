//! Secret scanning, Dependabot, code scanning and vulnerability disclosure.

use std::collections::BTreeMap;

use super::{plural, repo_item, Category, Check, Ctx, Item, Outcome, Severity, Status, V};
use crate::dates::human_age;
use crate::model::{Alert, Repo};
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
            why: "GitHub has found credentials committed to these repositories and nobody has resolved the alerts. Until a secret is revoked it works for anyone who can read the repository, its forks or its clones.",
            fix: "For each alert: revoke or rotate the credential at its provider first, check the provider's logs for use, then close the alert. Removing the secret from the code does not remove it from history.",
            refs: &["https://docs.github.com/en/code-security/secret-scanning/managing-alerts-from-secret-scanning/resolving-alerts"],
            run: |c| alerts(c, c.snap.secret_alerts.as_deref(), |_| true, "secret", |_, r| feature(r, "secret_scanning"), "Secret scanning is not enabled on any repository, so there are no alerts to count (see SEC-004)."),
        },
        Check {
            id: "SEC-002",
            title: "Open critical or high Dependabot alerts",
            severity: Severity::High,
            category: Category::CodeSecurity,
            why: "These repositories depend on packages with known critical or high severity vulnerabilities. Exploits often follow public advisories quickly.",
            fix: "Merge the Dependabot security update where one exists, upgrade manually where not, and dismiss alerts with a reason only when the vulnerable code path is not reachable.",
            refs: &[DOC_DEPENDABOT],
            run: |c| alerts(c, c.snap.dependabot_alerts.as_deref(), |a| matches!(a.severity.as_str(), "critical" | "high"), "dependency", |_, r| r.vulnerability_alerts, "Dependabot alerts are not enabled on any repository, so there are no alerts to count (see SEC-006)."),
        },
        Check {
            id: "SEC-003",
            title: "Open critical, high or error-level code scanning alerts",
            severity: Severity::High,
            category: Category::CodeSecurity,
            why: "Static analysis has flagged likely vulnerabilities in the code itself (injection, unsafe deserialization and similar) and the alerts are still open.",
            fix: "Triage each alert: fix it, or dismiss it with a reason if it is a false positive or test code.",
            refs: &[DOC_CODESCAN],
            run: |c| alerts(c, c.snap.code_alerts.as_deref(), |a| matches!(a.severity.as_str(), "critical" | "high" | "error"), "code", code_scanning_on, "Code scanning is not set up on any repository, so there are no alerts to count (see SEC-008)."),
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
/// is not a pass.
fn alerts(
    c: &Ctx,
    list: Option<&[Alert]>,
    keep: impl Fn(&Alert) -> bool,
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
    let items: Vec<Item> = by_repo
        .into_iter()
        .map(|(name, found)| {
            let oldest = found.iter().filter_map(|a| c.age(&a.created_at)).max();
            let critical = found.iter().filter(|a| a.severity == "critical").count();
            let mut detail = match kind {
                "secret" => plural(found.len(), "open alert", "open alerts"),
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
            match c.snap.repos.iter().find(|r| r.name == name) {
                Some(r) => {
                    let mut item = repo_item(r, detail);
                    item.url = format!("{}/security", r.html_url);
                    item
                }
                None => Item { name: name.to_string(), url: String::new(), detail, repo: name.to_string(), ..Default::default() },
            }
        })
        .collect();
    let active: Vec<&Repo> = c.snap.repos.iter().filter(|r| r.active()).collect();
    let on = active.iter().filter(|r| enabled(c, r) == Some(true)).count();
    let unknown = active.iter().filter(|r| enabled(c, r).is_none()).count();
    let mut out = Outcome::from_items(items, on, unknown, none_enabled);
    // One open alert is the problem, however many other repositories have none.
    out.all_or_nothing = true;
    if out.status == Status::Fail {
        out.assessed = out.assessed.max(out.items.len());
    } else if out.status == Status::Pass && on < active.len() {
        out.note = format!("No matching open alerts in the {on} of {} repositories where the scanner is on.", active.len());
    }
    out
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
