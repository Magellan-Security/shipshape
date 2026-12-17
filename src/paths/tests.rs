use serde_json::json;

use super::*;
use crate::checks::Status;
use crate::demo;
use crate::model::{RunnerGroup, Secret};

fn run(snap: &Snapshot) -> Paths {
    find(snap, &checks::run(snap))
}

fn ids(snap: &Snapshot) -> Vec<&'static str> {
    run(snap).found.iter().map(|p| p.id).collect()
}

fn get(snap: &Snapshot, id: &str) -> Path {
    run(snap).found.into_iter().find(|p| p.id == id).unwrap_or_else(|| panic!("{id} not found"))
}

/// Why a rule could not be assessed, or "".
fn unread(snap: &Snapshot, id: &str) -> String {
    run(snap).not_assessed.into_iter().find(|x| x.id == id).map(|x| x.reasons.join(" ")).unwrap_or_default()
}

fn repo<'a>(snap: &'a mut Snapshot, name: &str) -> &'a mut Repo {
    snap.repos.iter_mut().find(|r| r.name == name).unwrap()
}

/// The fix sets of a path, as "A+B".
fn fixes(p: &Path) -> Vec<String> {
    p.breaks.iter().map(|b| b.checks.join("+")).collect()
}

fn demo_with(change: impl FnOnce(&mut Snapshot)) -> Snapshot {
    let mut snap = demo::snapshot();
    change(&mut snap);
    snap
}

/// The demo's preview workflow, started by a comment instead of `pull_request_target`: anyone can
/// start it, so PATH-002 holds.
fn on_comment(snap: &mut Snapshot) {
    let w = &mut repo(snap, "web-app").workflows.as_mut().unwrap()[0];
    w.text = w.text.replace("  pull_request_target:\n    types: [opened, synchronize]", "  issue_comment:\n    types: [created]");
}

/// Members read every repository, and an organization secret reaches the private ones: PATH-004.
fn read_base(snap: &mut Snapshot) {
    snap.org["default_repository_permission"] = json!("read");
    snap.org_secrets = Some(vec![Secret { name: "NPM_TOKEN".into(), visibility: "private".into(), ..Default::default() }]);
}

fn variants() -> Vec<(&'static str, Snapshot)> {
    vec![
        ("demo", demo::snapshot()),
        ("on a comment", demo_with(on_comment)),
        ("read base", demo_with(read_base)),
        (
            "the job also uses a secret",
            demo_with(|s| {
                on_comment(s);
                let w = &mut repo(s, "web-app").workflows.as_mut().unwrap()[0];
                w.text = w
                    .text
                    .replace("npm ci && npm run build", "npm ci && npm run build\n        env:\n          NPM: ${{ secrets.NPM_TOKEN }}");
            }),
        ),
        (
            "an enterprise group is open to public repositories",
            demo_with(|s| {
                s.runner_groups.as_mut().unwrap().push(RunnerGroup {
                    id: 9,
                    name: "enterprise-farm".into(),
                    visibility: "all".into(),
                    inherited: true,
                    inherited_allows_public_repositories: Some(true),
                    ..Default::default()
                })
            }),
        ),
        (
            "the privileged job runs on a custom label",
            demo_with(|s| {
                on_comment(s);
                let w = &mut repo(s, "web-app").workflows.as_mut().unwrap()[0];
                w.text = w.text.replace("runs-on: [self-hosted, linux]", "runs-on: build-farm");
            }),
        ),
        (
            "on a comment, read base",
            demo_with(|s| {
                on_comment(s);
                read_base(s);
            }),
        ),
        (
            "a second public repository asks approval of first-time contributors",
            demo_with(|s| {
                let mut r = repo(s, "web-app").clone();
                r.name = "docs-site".into();
                r.workflows = Some(vec![]);
                r.fork_pr_approval = Some(json!({"approval_policy": "first_time_contributors"}));
                s.repos.push(r);
            }),
        ),
        (
            "a second open group whose runner may be kept",
            demo_with(|s| {
                s.runner_groups.as_mut().unwrap().push(RunnerGroup {
                    id: 3,
                    name: "gpu".into(),
                    visibility: "all".into(),
                    allows_public_repositories: Some(true),
                    ..Default::default()
                });
                let mut r = s.org_runners.as_ref().unwrap()[0].clone();
                (r.name, r.runner_group_id, r.ephemeral) = ("gpu-01".into(), Some(3), None);
                s.org_runners.as_mut().unwrap().push(r);
            }),
        ),
        (
            "on a comment, the default token",
            demo_with(|s| {
                on_comment(s);
                let w = &mut repo(s, "web-app").workflows.as_mut().unwrap()[0];
                w.text = w.text.replace("permissions: write-all\n", "");
            }),
        ),
        (
            "on a comment, rulesets only",
            demo_with(|s| {
                on_comment(s);
                let r = repo(s, "web-app");
                r.protection_state = crate::model::Protection::Unprotected;
                r.protection = None;
                r.rules =
                    Some(vec![json!({"type": "pull_request", "ruleset_id": 7, "parameters": {"required_approving_review_count": 0}})]);
                r.ruleset_bypass = Some(vec![crate::model::RulesetBypass { id: 7, actors: Some(vec![]), ..Default::default() }]);
            }),
        ),
        (
            "internal, base none",
            demo_with(|s| {
                read_base(s);
                s.org["default_repository_permission"] = json!("none");
                repo(s, "api").visibility = "internal".into();
            }),
        ),
        (
            "read base, a repository secret only",
            demo_with(|s| {
                read_base(s);
                s.org_secrets = Some(vec![]);
                repo(s, "api").secrets = Some(vec![Secret { name: "DB".into(), ..Default::default() }]);
            }),
        ),
        ("outside collaborators not listed", demo_with(|s| s.outside_two_factor_disabled = None)),
    ]
}

/// Take out every line a workflow check lists, with what is indented under it.
fn remove_hits(snap: &mut Snapshot, audit: &Audit, id: &str) {
    let f = audit.findings.iter().find(|f| f.id == id).unwrap();
    for item in &f.items {
        for w in repo(snap, &item.repo).workflows.iter_mut().flatten() {
            let mut lines: Vec<usize> = item.hits.iter().filter(|h| h.path == w.path).map(|h| h.line).collect();
            lines.sort_unstable();
            lines.dedup();
            let mut text: Vec<&str> = w.text.lines().collect();
            for &l in lines.iter().rev() {
                let indent = |s: &str| s.len() - s.trim_start().len();
                let (at, level) = (l - 1, indent(text[l - 1]));
                let end = (at + 1..text.len()).find(|&i| !text[i].trim().is_empty() && indent(text[i]) <= level).unwrap_or(text.len());
                text.drain(at..end);
            }
            w.text = text.join("\n") + "\n";
        }
    }
}

/// Make exactly the change a path's advice asks for, for a check, and nothing else.
fn apply_fix(snap: &mut Snapshot, audit: &Audit, check: &str) {
    match check {
        "IAM-001" => snap.org["two_factor_requirement_enabled"] = json!(true),
        // Each person listed turns it on; people who could not be listed are not reached.
        "IAM-002" => {
            snap.two_factor_disabled.iter_mut().for_each(Vec::clear);
            snap.outside_two_factor_disabled.iter_mut().for_each(Vec::clear);
        }
        "ACT-015" => {
            let all = json!({"approval_policy": "all_external_contributors"});
            for r in snap.repos.iter_mut().filter(|r| r.is_public()) {
                r.fork_pr_approval = Some(all.clone());
            }
            snap.org_fork_pr_approval = Some(all);
        }
        "ACT-016" => {
            for g in snap.runner_groups.iter_mut().flatten().filter(|g| !g.inherited) {
                g.allows_public_repositories = Some(false);
            }
        }
        "ACT-001" | "ACT-002" => remove_hits(snap, audit, check),
        "ACT-005" => {
            for w in snap.repos.iter_mut().filter_map(|r| r.actions_workflow.as_mut()) {
                w["default_workflow_permissions"] = json!("read");
            }
        }
        "ACT-008" => {
            for w in snap.repos.iter_mut().flat_map(|r| r.workflows.iter_mut().flatten()) {
                w.text = w.text.replace("write-all", "read-all");
            }
        }
        "ACT-014" => {
            let set = |v: &mut Option<Value>| {
                let mut o = v.take().unwrap_or_else(|| json!({"run_workflows_from_fork_pull_requests": true}));
                o["send_secrets_and_variables"] = json!(false);
                o["send_write_tokens_to_workflows"] = json!(false);
                o["require_approval_for_fork_pr_workflows"] = json!(true);
                *v = Some(o);
            };
            for r in snap.repos.iter_mut().filter(|r| !r.is_public()) {
                set(&mut r.fork_pr_private);
            }
            set(&mut snap.org_fork_pr_private);
        }
        other => panic!("no fix is modelled for {other}: add it here before a link offers it"),
    }
}

/// The changes someone may make for a check a path cites but does not offer as a fix: none is
/// credited, so none may make the path go without a trace. Several where there is more than one
/// way to make the check pass.
fn cited_changes(snap: &Snapshot, check: &str, repo_name: &str) -> Vec<Snapshot> {
    let with = |change: &dyn Fn(&mut Snapshot)| {
        let mut s = snap.clone();
        change(&mut s);
        s
    };
    let protect = |approvals: u64, owners: bool| {
        move |s: &mut Snapshot| {
            let r = repo(s, repo_name);
            r.protection_state = crate::model::Protection::Protected;
            r.protection = Some(json!({"required_pull_request_reviews": {
                "required_approving_review_count": approvals,
                "dismiss_stale_reviews": false,
                "require_code_owner_reviews": owners,
            }}));
            if owners {
                r.files.get_or_insert_with(Default::default).codeowners = true;
            }
        }
    };
    match check {
        "ORG-004" => vec![with(&|s| s.org["members_can_fork_private_repositories"] = json!(false))],
        "IAM-006" => vec![with(&|s| s.org["default_repository_permission"] = json!("read"))],
        "IAM-007" => vec![with(&|s| {
            for c in s.repos.iter_mut().flat_map(|r| r.outside_collaborators.iter_mut().flatten()).filter(|c| c.role == "admin") {
                c.role = "write".into();
            }
        })],
        "IAM-010" => vec![with(&|s| s.org_roles.iter_mut().flatten().for_each(|r| r.users.iter_mut().for_each(Vec::clear)))],
        "ACT-010" => vec![with(&|s| s.org_secrets.iter_mut().flatten().for_each(|x| x.visibility = "selected".into()))],
        "ACT-006" => vec![with(&|s| {
            repo(s, repo_name).actions_workflow.get_or_insert_with(|| json!({}))["can_approve_pull_request_reviews"] = json!(false)
        })],
        "BP-007" => vec![with(&|s| {
            let r = repo(s, repo_name);
            if let Some(p) = r.protection.as_mut() {
                p["required_pull_request_reviews"]["dismiss_stale_reviews"] = json!(true);
            }
            for rule in r.rules.iter_mut().flatten().filter(|x| x["type"] == "pull_request") {
                rule["parameters"]["dismiss_stale_reviews_on_push"] = json!(true);
            }
        })],
        "BP-001" | "BP-002" | "BP-003" => vec![with(&protect(1, false)), with(&protect(0, true)), with(&protect(1, true))],
        other => panic!("no change is modelled for {other}, which a path cites: add one here"),
    }
}

/// The automated check of fix credit. For every path in every variant: applying a fix the path
/// credits on its own (or a set it lists) makes it go, with nothing new left unsettled; applying
/// any other single fix it offers, or a change for any check it cites, leaves it found or moves
/// it to not assessed, never away.
#[test]
fn credited_fixes_close_their_paths_and_others_never_hide_them() {
    let (mut credited, mut uncredited) = (0, 0);
    for (name, snap) in variants() {
        let audit = checks::run(&snap);
        let before = find(&snap, &audit);
        for p in &before.found {
            let reasons_before: BTreeSet<String> =
                before.not_assessed.iter().filter(|x| x.id == p.id).flat_map(|x| x.reasons.clone()).collect();
            let offered: BTreeSet<&str> = p
                .steps
                .iter()
                .flat_map(|s| &s.links)
                .flat_map(|l| l.fixes.iter().copied())
                .chain(p.breaks.iter().flat_map(|b| b.checks.iter().copied()))
                .collect();
            let sets: Vec<Vec<&str>> =
                offered.iter().map(|c| vec![*c]).chain(p.breaks.iter().filter(|b| b.checks.len() > 1).map(|b| b.checks.clone())).collect();
            for set in sets {
                let mut fixed = snap.clone();
                for c in &set {
                    // Each against the snapshot as it now is: removing a line moves the ones below it.
                    let now = checks::run(&fixed);
                    apply_fix(&mut fixed, &now, c);
                }
                let after_audit = checks::run(&fixed);
                for c in &set {
                    let f = after_audit.findings.iter().find(|f| f.id == *c).unwrap();
                    assert_ne!(f.status, Status::Fail, "{name}: the change for {c} does not fix it: {:?}", f.items);
                }
                let after = find(&fixed, &after_audit);
                let found = after.found.iter().any(|x| x.id == p.id);
                let left: BTreeSet<String> = after.not_assessed.iter().filter(|x| x.id == p.id).flat_map(|x| x.reasons.clone()).collect();
                if p.breaks.iter().any(|b| b.checks == set) {
                    credited += 1;
                    assert!(!found, "{name}: {} is credited to {set:?} but stays", p.id);
                    let new: Vec<&String> = left.difference(&reasons_before).collect();
                    assert!(new.is_empty(), "{name}: {} is credited to {set:?} but leaves a way round: {new:?}", p.id);
                } else {
                    assert!(found || !left.is_empty(), "{name}: {} vanished after {set:?}, which it does not credit", p.id);
                }
            }
            let cited: BTreeSet<(&str, &str)> = p
                .steps
                .iter()
                .flat_map(|s| &s.links)
                .filter_map(|l| l.check.map(|c| (c, if l.repo.is_empty() { l.subject.as_str() } else { l.repo.as_str() })))
                .filter(|(c, _)| !offered.contains(c))
                .collect();
            for (c, on) in cited {
                for changed in cited_changes(&snap, c, on) {
                    let after = run(&changed);
                    let found = after.found.iter().any(|x| x.id == p.id);
                    let left = after.not_assessed.iter().any(|x| x.id == p.id);
                    assert!(found || left, "{name}: {} vanished after a change for {c} on {on}, which it cites but does not credit", p.id);
                    uncredited += 1;
                }
            }
        }
    }
    assert!(credited >= 8, "the variants exercise too few credited fixes: {credited}");
    assert!(uncredited >= 8, "the variants exercise too few cited checks: {uncredited}");
}

#[test]
fn the_demo_shows_its_paths() {
    let snap = demo::snapshot();
    let p = run(&snap);
    assert_eq!(ids(&snap), ["PATH-001", "PATH-003"]);
    assert_eq!(p.rules, rules().len());
    let one = get(&snap, "PATH-001");
    assert_eq!(one.routes, [["web-app", "runner group build-farm", "infra"]]);
    // ACT-015 alone is not enough: the privileged workflow does not wait for approval.
    assert_eq!(fixes(&one), ["ACT-016", "ACT-001+ACT-002+ACT-015"]);
    assert_eq!(fixes(&get(&snap, "PATH-003")), ["IAM-001", "IAM-002"]);
    let order: Vec<(&str, usize)> = p.fix_first.iter().map(|f| (f.check, f.closes.len())).collect();
    assert_eq!(order, [("ACT-016", 1), ("IAM-001", 1), ("IAM-002", 1)]);
    // PATH-002 is not dropped because GitHub blocks `pull_request_target` by default: it is not settled.
    assert!(
        unread(&snap, "PATH-002").contains("GitHub blocks `pull_request_target` in public repositories"),
        "{}",
        unread(&snap, "PATH-002")
    );
}

/// What must hold for any snapshot.
fn check_invariants(name: &str, snap: &Snapshot) {
    let audit = checks::run(snap);
    let failing: HashSet<&str> = audit.failed().map(|f| f.id).collect();
    let rules = rules();
    for p in find(snap, &audit).found {
        let rule = rules.iter().find(|r| r.id == p.id).unwrap();
        assert!(!p.routes.is_empty() && !p.assumes.is_empty() && !p.references.is_empty(), "{name}: {}", p.id);
        for s in &p.steps {
            assert!(s.links.iter().any(|l| l.sure), "{name}: {}: nothing settled for {:?}", p.id, s.title);
        }
        for l in p.steps.iter().flat_map(|s| &s.links) {
            if let Some(id) = l.check {
                let f = audit.findings.iter().find(|f| f.id == id).unwrap();
                assert_eq!(f.status, Status::Fail, "{name}: {} cites {id}, which does not fail", p.id);
                let listed = f.items.iter().any(|i| i.repo == l.repo && i.name.eq_ignore_ascii_case(&l.item));
                assert!(
                    listed || (l.item.is_empty() && f.items.is_empty()),
                    "{name}: {} cites {id} for {}, which it does not list",
                    p.id,
                    l.subject
                );
            }
            for f in &l.fixes {
                assert!(failing.contains(f), "{name}: {}: {f} does not fail", p.id);
                assert!(rule.how.iter().any(|(id, how)| id == f && !how.is_empty()), "{name}: {} has no advice for {f}", p.id);
            }
            // ACT-010 closes nothing: a narrower visibility still reaches the repositories that need it.
            assert!(!l.fixes.contains(&"ACT-010") && !l.fixes.contains(&"IAM-006"), "{name}: {}: {l:?}", p.id);
        }
    }
}

#[test]
fn only_failing_checks_are_cited_and_every_fix_has_advice() {
    for (name, snap) in variants() {
        check_invariants(name, &snap);
    }
    for base in ["admin", "read", "none"] {
        check_invariants(base, &demo_with(|s| s.org["default_repository_permission"] = json!(base)));
    }
    let known: HashSet<&str> = checks::all().iter().map(|c| c.id).collect();
    let mut seen = HashSet::new();
    for r in rules() {
        assert!(seen.insert(r.id), "{} twice", r.id);
        assert!(r.steps.len() > 1, "{}", r.id);
        assert!(r.how.iter().all(|(id, _)| known.contains(id)), "{}", r.id);
        assert!(r.references.iter().all(|u| u.starts_with("https://docs.github.com/")), "{}", r.id);
    }
}

#[test]
fn a_stranger_can_change_the_default_branch() {
    let snap = demo_with(on_comment);
    let p = get(&snap, "PATH-002");
    assert_eq!(p.routes, [["web-app", "preview.yml", "main"]]);
    assert_eq!(fixes(&p), ["ACT-001", "ACT-008"]);
    // The same job with a secret: no fix to the workflow token is enough, and fixing it leaves the route not settled.
    let with_secret = &variants()[3].1;
    assert_eq!(fixes(&get(with_secret, "PATH-002")), ["ACT-001"]);
    // A rule a token cannot meet guards the branch; one Shipshape does not know is not a guard.
    let ruled = |kind: &str| {
        demo_with(|s| {
            on_comment(s);
            repo(s, "web-app").rules = Some(vec![json!({"type": kind, "ruleset_id": 1})]);
            repo(s, "web-app").ruleset_bypass =
                Some(vec![crate::model::RulesetBypass { id: 1, actors: Some(vec![]), ..Default::default() }]);
        })
    };
    assert!(!ids(&ruled("update")).contains(&"PATH-002") && unread(&ruled("update"), "PATH-002").is_empty());
    for soft in ["copilot_code_review", "max_file_size", "workflows", "required_signatures"] {
        let s = ruled(soft);
        assert!(!ids(&s).contains(&"PATH-002") && unread(&s, "PATH-002").contains("may stop it"), "{soft}");
    }
    // One approval that a workflow may give, or that outlives new commits, is not settled either way.
    let approved = demo_with(|s| {
        on_comment(s);
        repo(s, "web-app").protection.as_mut().unwrap()["required_pull_request_reviews"]["required_approving_review_count"] = json!(1);
    });
    assert!(!ids(&approved).contains(&"PATH-002"));
    assert!(unread(&approved, "PATH-002").contains("still counts after new commits"));
    // Code owners' review is an approval like any other, and covers only the files CODEOWNERS
    // gives an owner, which Shipshape does not read: never a guard that makes the route go.
    let owners = |approvals: u64, ruleset: bool| {
        demo_with(|s| {
            on_comment(s);
            let r = repo(s, "web-app");
            r.files.as_mut().unwrap().codeowners = true;
            if ruleset {
                r.protection_state = crate::model::Protection::Unprotected;
                r.protection = None;
                r.rules = Some(vec![json!({"type": "pull_request", "ruleset_id": 7, "parameters":
                    {"required_approving_review_count": approvals, "require_code_owner_review": true}})]);
                r.ruleset_bypass = Some(vec![crate::model::RulesetBypass { id: 7, actors: Some(vec![]), ..Default::default() }]);
            } else {
                let reviews = &mut r.protection.as_mut().unwrap()["required_pull_request_reviews"];
                reviews["required_approving_review_count"] = json!(approvals);
                reviews["require_code_owner_reviews"] = json!(true);
            }
        })
    };
    for ruleset in [false, true] {
        let one = owners(1, ruleset);
        assert!(!ids(&one).contains(&"PATH-002"));
        assert!(unread(&one, "PATH-002").contains("still counts after new commits"), "{ruleset}: {}", unread(&one, "PATH-002"));
        let none = owners(0, ruleset);
        assert!(!ids(&none).contains(&"PATH-002"));
        assert!(unread(&none, "PATH-002").contains("CODEOWNERS may not cover every file"), "{ruleset}: {}", unread(&none, "PATH-002"));
    }
    // Without a CODEOWNERS file the requirement asks for nothing.
    let no_file = demo_with(|s| {
        on_comment(s);
        repo(s, "web-app").protection.as_mut().unwrap()["required_pull_request_reviews"]["require_code_owner_reviews"] = json!(true);
    });
    assert_eq!(fixes(&get(&no_file, "PATH-002")), ["ACT-001", "ACT-008"]);
    // GitHub Actions on a bypass list gets past everything.
    let bypass = demo_with(|s| {
        on_comment(s);
        let r = repo(s, "web-app");
        r.rules = Some(vec![json!({"type": "update", "ruleset_id": 1})]);
        r.ruleset_bypass = Some(vec![crate::model::RulesetBypass {
            id: 1,
            actors: Some(vec![crate::model::BypassActor {
                actor_type: "Integration".into(),
                actor_id: Some(ACTIONS_APP_ID),
                bypass_mode: "always".into(),
            }]),
            ..Default::default()
        }]);
    });
    assert!(ids(&bypass).contains(&"PATH-002"));
}

#[test]
fn a_shared_runner_must_really_be_shared() {
    // A job on a custom label may or may not run on the shared machine: not a way in that ACT-015 alone leaves.
    let custom = &variants()[5].1;
    let p = get(custom, "PATH-001");
    assert!(!fixes(&p).contains(&"ACT-015".to_string()), "{:?}", fixes(&p));
    assert!(p.steps[0].links.iter().any(|l| !l.sure && l.detail.contains("may run on a self-hosted runner")));
    // An enterprise group open to public repositories is a way round the organization's own groups.
    let enterprise = &variants()[4].1;
    assert!(!fixes(&get(enterprise, "PATH-001")).contains(&"ACT-016".to_string()));
    // Requiring approval only of first-time contributors passes ACT-015 and leaves the path.
    let first_time = demo_with(|s| repo(s, "web-app").fork_pr_approval = Some(json!({"approval_policy": "first_time_contributors"})));
    assert!(ids(&first_time).contains(&"PATH-001"));
    assert!(get(&first_time, "PATH-001").assumes.iter().any(|a| a.contains("one change merged")));
    // A runner in a group Shipshape could not match may take jobs from public repositories, so
    // closing the groups it read is not enough on its own.
    let unmatched = demo_with(|s| {
        let mut r = s.org_runners.as_ref().unwrap()[0].clone();
        (r.name, r.runner_group_id) = ("mystery".into(), Some(77));
        s.org_runners.as_mut().unwrap().push(r);
    });
    assert!(!fixes(&get(&unmatched, "PATH-001")).contains(&"ACT-016".to_string()));
    assert!(unread(&unmatched, "PATH-001").contains("`mystery` could not be matched to a runner group"));
    // Ephemeral runners, a private-only group or no private repository on a self-hosted runner: no path.
    for change in [
        |s: &mut Snapshot| s.org_runners.as_mut().unwrap()[0].ephemeral = Some(true),
        |s: &mut Snapshot| s.runner_groups.as_mut().unwrap()[1].visibility = "private".into(),
        |s: &mut Snapshot| repo(s, "infra").workflows.as_mut().unwrap().truncate(2),
    ] {
        let s = demo_with(change);
        assert!(!ids(&s).contains(&"PATH-001") && unread(&s, "PATH-001").is_empty());
    }
}

#[test]
fn an_account_without_a_second_factor() {
    let snap = demo::snapshot();
    let p = get(&snap, "PATH-003");
    assert!(p.steps[0].links.iter().all(|l| l.detail.starts_with("has no second factor")), "never 'a password alone'");
    // Device verification can stop a password on its own, so the path never says one is enough.
    assert!(p.title.contains("has no second factor"), "{}", p.title);
    for text in [p.title, p.who].into_iter().chain(p.steps.iter().map(|s| s.title)) {
        assert!(!text.to_lowercase().contains("one password") && !text.contains("enough"), "{text}");
    }
    assert!(p.assumes.iter().any(|a| a.contains("device verification")));
    // A member who is not an owner, at base read: their team access is not collected, so not assessed.
    let member = demo_with(|s| {
        s.org["default_repository_permission"] = json!("read");
        s.two_factor_disabled = Some(vec!["noor_fictional".into()]);
        s.org_roles.as_mut().unwrap()[0].users.as_mut().unwrap().clear();
    });
    assert!(get(&member, "PATH-003").routes.iter().all(|r| r[0] != "noor_fictional"));
    assert!(unread(&member, "PATH-003").contains("team"), "{}", unread(&member, "PATH-003"));
    // Required for the organization: nothing to find. Not read: not assessed.
    assert!(!ids(&demo_with(|s| s.org["two_factor_requirement_enabled"] = json!(true))).contains(&"PATH-003"));
    let unknown = demo_with(|s| s.two_factor_disabled = None);
    assert!(unread(&unknown, "PATH-003").contains("could not be listed"));
    // Outside collaborators not listed: having each person listed turn it on does not reach them.
    let outside = demo_with(|s| s.outside_two_factor_disabled = None);
    assert_eq!(fixes(&get(&outside, "PATH-003")), ["IAM-001"]);
    assert!(unread(&outside, "PATH-003").contains("Outside collaborators without a second factor could not be listed"));
    // An outside collaborator who can only read is no route; lowering an admin to write still is one.
    let reader = demo_with(|s| repo(s, "web-app").outside_collaborators.as_mut().unwrap()[0].role = "read".into());
    assert!(get(&reader, "PATH-003").routes.iter().all(|r| r[0] != "contractor_fictional"));
    let writer = demo_with(|s| repo(s, "web-app").outside_collaborators.as_mut().unwrap()[0].role = "write".into());
    assert!(get(&writer, "PATH-003").routes.iter().any(|r| r[0] == "contractor_fictional"));
}

#[test]
fn read_access_and_forks_of_private_repositories() {
    let snap = demo_with(read_base);
    let p = get(&snap, "PATH-004");
    assert_eq!(p.routes, [["any member", "api"]]);
    assert_eq!(fixes(&p), ["ACT-014"]);
    // On the Free plan organization secrets do not reach private repositories.
    let free = demo_with(|s| {
        read_base(s);
        s.org["plan"] = json!("free");
    });
    assert!(!ids(&free).contains(&"PATH-004"));
    // Organization secrets not read: not settled, never a path or nothing.
    let unknown = demo_with(|s| {
        read_base(s);
        s.org_secrets = None;
    });
    assert!(!ids(&unknown).contains(&"PATH-004") && unread(&unknown, "PATH-004").contains("organization's secrets could not be read"));
    // With write access a member needs no fork.
    assert!(!ids(&demo::snapshot()).contains(&"PATH-004"));
    // Forking turned off: forks made before may remain, so the route is not settled, never gone.
    let no_forks = demo_with(|s| {
        read_base(s);
        s.org["members_can_fork_private_repositories"] = json!(false);
    });
    assert!(!ids(&no_forks).contains(&"PATH-004"));
    assert!(unread(&no_forks, "PATH-004").contains("whether forks made before that remain"), "{}", unread(&no_forks, "PATH-004"));
    // The plan not read: an organization secret may not reach a private repository.
    let no_plan = demo_with(|s| {
        read_base(s);
        s.org.as_object_mut().unwrap().remove("plan");
    });
    assert!(!ids(&no_plan).contains(&"PATH-004"));
    assert!(unread(&no_plan, "PATH-004").contains("the plan could not be read"), "{}", unread(&no_plan, "PATH-004"));
    // Secrets not sent, but a write token is, with no approval: it can push a branch that starts a
    // workflow with secrets. Not settled, and closed by the change ACT-014 asks for.
    let write = demo_with(|s| {
        read_base(s);
        repo(s, "api").fork_pr_private = Some(json!({"run_workflows_from_fork_pull_requests": true,
            "send_write_tokens_to_workflows": true, "send_secrets_and_variables": false, "require_approval_for_fork_pr_workflows": false}));
        s.org_fork_pr_private.as_mut().unwrap()["send_write_tokens_to_workflows"] = json!(true);
    });
    assert!(!ids(&write).contains(&"PATH-004"));
    assert!(unread(&write, "PATH-004").contains("gets a token that can write"), "{}", unread(&write, "PATH-004"));
    // The organization's setting caps the repository's.
    let mut capped = write.clone();
    capped.org_fork_pr_private.as_mut().unwrap()["send_write_tokens_to_workflows"] = json!(false);
    assert!(unread(&capped, "PATH-004").is_empty());
}

#[test]
fn unreadable_data_is_neither_a_path_nor_the_absence_of_one() {
    let groups = demo_with(|s| s.runner_groups = None);
    assert!(!ids(&groups).contains(&"PATH-001") && unread(&groups, "PATH-001").contains("runner groups could not be read"));
    let workflows = demo_with(|s| repo(s, "infra").workflows = None);
    assert!(!ids(&workflows).contains(&"PATH-001") && unread(&workflows, "PATH-001").contains("may send a job to a self-hosted runner"));
    let protection = demo_with(|s| {
        on_comment(s);
        repo(s, "web-app").protection_state = crate::model::Protection::Unknown;
    });
    assert!(!ids(&protection).contains(&"PATH-002") && unread(&protection, "PATH-002").contains("could not be read"));
    let not_inspected = demo_with(|s| repo(s, "api").deep = false);
    assert!(run(&not_inspected).limits.iter().any(|l| l.contains("1 repository was not inspected")));
}

/// One step with many injection lines was quadratic in the prototype (360 KB took 37 s). Four
/// times the input must cost far less than sixteen times the time.
#[test]
fn a_large_workflow_takes_linear_time() {
    let timed = |n: usize| {
        let lines = "          echo \"${{ github.event.comment.body }}\"\n".repeat(n);
        let text = format!("name: Big\non: issue_comment\npermissions: write-all\njobs:\n  big:\n    runs-on: [self-hosted, linux]\n    steps:\n      - run: |\n{lines}");
        let snap = demo_with(|s| {
            repo(s, "web-app")
                .workflows
                .as_mut()
                .unwrap()
                .push(crate::model::WorkflowFile { path: ".github/workflows/big.yml".into(), text })
        });
        let audit = checks::run(&snap);
        let start = std::time::Instant::now();
        let p = find(&snap, &audit);
        assert!(p.found.iter().any(|p| p.id == "PATH-002"));
        start.elapsed()
    };
    let (small, large) = (timed(5_000), timed(20_000));
    assert!(large < small * 10 + std::time::Duration::from_secs(1), "250 KB took {small:?}, 1 MB took {large:?}");
    assert!(large.as_secs() < 60, "attack paths took {large:?} on a 1 MB workflow");
}

/// Unknown is neither a path nor its absence, field by field: a value nulled or left out, as an
/// older Shipshape or a failed request leaves it, never makes a path or a not-assessed rule go
/// without a trace. A repository that was not inspected is listed under limits instead.
#[test]
fn every_unread_field_leaves_a_trace() {
    let bases = [
        ("demo", demo::snapshot()),
        ("on a comment", demo_with(on_comment)),
        (
            "on a comment, read base",
            demo_with(|s| {
                on_comment(s);
                read_base(s);
            }),
        ),
    ];
    let (mut tried, mut gone) = (0, Vec::new());
    for (name, snap) in bases {
        let before = run(&snap);
        let shown: BTreeSet<&str> = before.found.iter().map(|p| p.id).chain(before.not_assessed.iter().map(|x| x.id)).collect();
        let value = serde_json::to_value(&snap).unwrap();
        // The fields of the snapshot, the organization, and each repository, runner group and runner.
        let mut fields: Vec<(String, String)> = Vec::new();
        let mut members = |at: &str, v: &Value| {
            for k in v.as_object().into_iter().flat_map(|m| m.keys()) {
                fields.push((at.to_string(), k.clone()));
            }
        };
        members("", &value);
        members("/org", &value["org"]);
        for list in ["repos", "runner_groups", "org_runners"] {
            for (i, item) in value[list].as_array().into_iter().flatten().enumerate() {
                members(&format!("/{list}/{i}"), item);
            }
        }
        for (at, key) in fields {
            // GitHub always gives a repository's visibility, and without it a public repository
            // reads as private. A snapshot without its list of repositories has none to look at.
            if (key == "visibility" && at.starts_with("/repos/")) || (at.is_empty() && key == "repos") {
                continue;
            }
            for remove in [false, true] {
                let mut v = value.clone();
                let Some(m) = v.pointer_mut(&at).and_then(Value::as_object_mut) else { continue };
                if remove {
                    m.remove(&key);
                } else {
                    m.insert(key.clone(), Value::Null);
                }
                let Ok(changed) = serde_json::from_value::<Snapshot>(v) else { continue };
                tried += 1;
                let after = run(&changed);
                let traced = |id: &str| {
                    after.found.iter().any(|p| p.id == id)
                        || after.not_assessed.iter().any(|x| x.id == id)
                        || after.limits.len() > before.limits.len()
                };
                for id in shown.iter().filter(|id| !traced(id)) {
                    gone.push(format!("{name}: {id} when {at}/{key} was {}", if remove { "left out" } else { "null" }));
                }
            }
        }
    }
    assert!(gone.is_empty(), "went without a trace:\n{}", gone.join("\n"));
    assert!(tried > 300, "too few fields tried: {tried}");
}

/// An expression this does not place on an event, in a workflow an outsider may be able to start,
/// is not settled rather than left out.
#[test]
fn an_unplaced_expression_is_not_settled() {
    let wiki = |on: &str| {
        demo_with(|s| {
            let w = &mut repo(s, "web-app").workflows.as_mut().unwrap()[0];
            w.text = format!("name: Wiki\non: {on}\npermissions: write-all\njobs:\n  w:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"${{{{ github.event.pages[0].page_name }}}}\"\n");
        })
    };
    let gollum = wiki("gollum");
    assert_eq!(checks::run(&gollum).findings.iter().find(|f| f.id == "ACT-002").unwrap().status, Status::Fail);
    assert!(!ids(&gollum).contains(&"PATH-002"));
    assert!(unread(&gollum, "PATH-002").contains("does not know which events fill this expression"), "{}", unread(&gollum, "PATH-002"));
    // On an event that gives an outsider no write token, it is no way in.
    assert!(unread(&wiki("pull_request"), "PATH-002").is_empty());
}

/// Thousands of expressions on one line: every hit on it gives the same entry, so it is read once.
#[test]
fn a_long_workflow_line_takes_linear_time() {
    let timed = |n: usize| {
        let line = " \"${{ github.event.comment.body }}\"".repeat(n);
        let text = format!("name: Big\non: issue_comment\npermissions: write-all\njobs:\n  big:\n    runs-on: [self-hosted, linux]\n    steps:\n      - run: echo{line}\n");
        let snap = demo_with(|s| {
            repo(s, "web-app")
                .workflows
                .as_mut()
                .unwrap()
                .push(crate::model::WorkflowFile { path: ".github/workflows/big.yml".into(), text })
        });
        let audit = checks::run(&snap);
        let start = std::time::Instant::now();
        let p = find(&snap, &audit);
        assert!(p.found.iter().any(|p| p.id == "PATH-002"));
        start.elapsed()
    };
    let (small, large) = (timed(2_000), timed(8_000));
    assert!(large < small * 10 + std::time::Duration::from_secs(1), "{small:?} for 2,000 expressions, {large:?} for 8,000");
}

#[test]
fn the_docs_list_every_rule() {
    let docs = include_str!("../../docs/attack-paths.md");
    for r in rules() {
        assert!(docs.contains(&format!("## {}: {}", r.id, r.title)), "docs/attack-paths.md lacks {}", r.id);
    }
}

/// Private repositories this token could not see may be the victims, or hold the secrets: the
/// rules that end in a private repository are not assessed, never quietly empty.
#[test]
fn hidden_private_repositories_leave_routes_not_assessed() {
    for classic in [false, true] {
        let hidden = checks::hidden_private_demo(classic);
        let p = run(&hidden);
        let not_assessed: Vec<&str> = p.not_assessed.iter().map(|x| x.id).collect();
        assert!(not_assessed.contains(&"PATH-001"), "{classic}: {not_assessed:?}");
        assert!(unread(&hidden, "PATH-001").contains("visible to this token"), "{}", unread(&hidden, "PATH-001"));
        // PATH-004 is looked for only below write; the demo's base permission is write.
        let read = {
            let mut s = hidden.clone();
            s.org["default_repository_permission"] = json!("read");
            s
        };
        assert!(run(&read).not_assessed.iter().any(|x| x.id == "PATH-004"), "{classic}");
        assert!(!run(&hidden).not_assessed.iter().any(|x| x.id == "PATH-004"), "{classic}: with write a member needs no fork");
        // An outside collaborator without a second factor whose only listed access is hidden.
        let outside = {
            let mut s = hidden.clone();
            s.outside_two_factor_disabled = Some(vec!["ghost_fictional".into()]);
            s
        };
        assert!(unread(&outside, "PATH-003").contains("ghost_fictional"), "{classic}: {}", unread(&outside, "PATH-003"));
        assert!(unread(&outside, "PATH-003").contains("could not see"), "{classic}");
    }
    // With nothing public, the hidden repositories reach no shared runner: nothing to say.
    let mut private_only = checks::hidden_private_demo(false);
    for r in &mut private_only.repos {
        r.visibility = "private".into();
    }
    assert!(!run(&private_only).not_assessed.iter().any(|x| x.id == "PATH-001"));
    // Every repository visible: the demo's PATH-001 is found and not marked as hidden.
    assert!(!unread(&demo::snapshot(), "PATH-001").contains("visible to this token"));
}

/// PATH-001 makes a route per public repository and runner group, and every one of them ends in
/// the same private repositories. That list is shared, not copied: copied, 3000 repositories and
/// 60 groups took 10 GB.
#[test]
fn a_shared_runner_in_a_large_organization_shares_its_lists() {
    let snap = demo_with(|s| {
        let (public, private) = (repo(s, "web-app").clone(), repo(s, "infra").clone());
        for n in 0..500 {
            s.repos.push(Repo { name: format!("pub-{n}"), ..public.clone() });
            s.repos.push(Repo { name: format!("priv-{n}"), ..private.clone() });
        }
        let runner = s.org_runners.as_ref().unwrap()[0].clone();
        for g in 0..20 {
            let id = 100 + g;
            s.runner_groups.as_mut().unwrap().push(RunnerGroup {
                id,
                name: format!("farm-{g}"),
                visibility: "all".into(),
                // Half of them do not say whether they take public repositories: not settled.
                allows_public_repositories: if g % 2 == 0 { Some(true) } else { None },
                ..Default::default()
            });
            let mut r = runner.clone();
            (r.name, r.runner_group_id, r.ephemeral) = (format!("farm-{g}-01"), Some(id), Some(false));
            s.org_runners.as_mut().unwrap().push(r);
        }
    });
    let audit = checks::run(&snap);
    let cx = Cx::new(&snap, &audit);
    let mut out = Out::default();
    shared_runner(&cx, &mut out);
    assert!(out.routes.len() >= 500 * 20, "{}", out.routes.len());
    let last = &out.routes[out.routes.len() - 1].steps[2];
    assert!(last.len() > 500 && Rc::strong_count(last) > 500, "the private repositories are one shared list");
    let start = std::time::Instant::now();
    let p = find(&snap, &audit);
    let took = start.elapsed();
    assert!(p.found.iter().any(|p| p.id == "PATH-001"));
    assert!(took.as_secs() < 30, "attack paths took {took:?}");
    // One reason per runner group, not one per public repository and group.
    let reasons = p.not_assessed.iter().filter(|x| x.id == "PATH-001").map(|x| x.reasons.len()).sum::<usize>();
    assert!((10..100).contains(&reasons), "{reasons} reasons");
    let shown = unread(&snap, "PATH-001");
    assert!(shown.contains("Through web-app, pub-0, pub-1, pub-2, pub-3 and 496 more → runner group farm-1 → "), "{shown}");
}

/// A backtick in a name would end the code span `names` wraps it in.
#[test]
fn names_are_plain_inside_their_code_spans() {
    assert_eq!(names(["a`b", "c"]), "`a b` and `c`");
    assert_eq!(names(["1", "2", "3", "4", "5", "6", "7"]), "`1`, `2`, `3`, `4`, `5` and 2 more");
    assert_eq!(names(Vec::<String>::new()), "");
}

/// Organization secrets are one link per private repository, not one per secret and repository.
#[test]
fn organization_secrets_are_one_link_per_repository() {
    let snap = demo_with(|s| {
        read_base(s);
        let mut list: Vec<Secret> =
            (0..30).map(|n| Secret { name: format!("S{n:02}"), visibility: "all".into(), ..Default::default() }).collect();
        list.push(Secret { name: "PICKED".into(), visibility: "selected".into(), ..Default::default() });
        s.org_secrets = Some(list);
    });
    let p = get(&snap, "PATH-004");
    let links = &p.steps[3].links;
    assert_eq!(links.len(), 2, "{links:?}");
    assert!(
        links[0].sure && links[0].detail.contains("organization secrets `S00`") && links[0].detail.contains("and 25 more"),
        "{links:?}"
    );
    // It cites ACT-010 for one of the secrets that check lists; no fix is offered for it.
    assert_eq!((links[0].check, links[0].item.as_str()), (Some("ACT-010"), "S00"));
    assert!(links.iter().all(|l| l.fixes.is_empty()));
    assert!(!links[1].sure && links[1].detail.contains("organization secret `PICKED`; which repositories are selected"), "{links:?}");
    assert_eq!(fixes(&p), ["ACT-014"]);
}

/// A step anchored in a gated job and aliased into an open, self-hosted job that holds a secret:
/// the alias is the open job's own checkout, and the paths through that job stay.
#[test]
fn an_aliased_checkout_in_another_job_keeps_its_paths() {
    let snap = demo_with(|s| {
        let files = repo(s, "web-app").workflows.as_mut().unwrap();
        files.retain(|f| !f.path.ends_with("preview.yml"));
        files.push(crate::model::WorkflowFile {
            path: ".github/workflows/qa.yml".into(),
            text: "on: issue_comment\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    environment: review\n    steps:\n      - &co\n        run: gh pr checkout ${{ github.event.issue.number }}\n  b:\n    runs-on: [self-hosted]\n    steps:\n      - *co\n      - run: make\n        env:\n          T: ${{ secrets.DEPLOY_FICTIONAL }}\n".into(),
        });
    });
    let audit = checks::run(&snap);
    let act = audit.findings.iter().find(|f| f.id == "ACT-001").unwrap();
    let lines: Vec<usize> = act
        .items
        .iter()
        .filter(|i| i.repo == "web-app")
        .flat_map(|i| &i.hits)
        .filter(|h| h.path.ends_with("qa.yml"))
        .map(|h| h.line)
        .collect();
    assert_eq!(lines, [9, 13]);
    let p = get(&snap, "PATH-001");
    let sure: Vec<&str> = p.steps.iter().flat_map(|s| &s.links).filter(|l| l.sure).map(|l| l.detail.as_str()).collect();
    assert!(sure.iter().any(|d| d.contains("`qa.yml` line 13 checks out the pull request's code, on `issue_comment`")), "{sure:?}");
    let why = unread(&snap, "PATH-002");
    assert!(why.contains("Through web-app → qa.yml → main, not settled") && why.contains("also uses secrets"), "{why}");
}
