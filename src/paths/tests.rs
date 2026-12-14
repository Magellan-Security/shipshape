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
        "IAM-002" => {
            snap.two_factor_disabled = Some(vec![]);
            snap.outside_two_factor_disabled = Some(vec![]);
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

/// The automated check of fix credit. For every path in every variant: applying a fix the path
/// credits on its own (or a set it lists) makes it go, with nothing new left unsettled; applying
/// any other single fix it offers leaves it found or moves it to not assessed, never away.
#[test]
fn credited_fixes_close_their_paths_and_others_never_hide_them() {
    let mut credited = 0;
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
        }
    }
    assert!(credited >= 8, "the variants exercise too few credited fixes: {credited}");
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
    // With write access a member needs no fork, and with forking off there is none.
    assert!(!ids(&demo::snapshot()).contains(&"PATH-004"));
    assert!(!ids(&demo_with(|s| {
        read_base(s);
        s.org["members_can_fork_private_repositories"] = json!(false);
    }))
    .contains(&"PATH-004"));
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

#[test]
fn the_docs_list_every_rule() {
    let docs = include_str!("../../docs/attack-paths.md");
    for r in rules() {
        assert!(docs.contains(&format!("## {}: {}", r.id, r.title)), "docs/attack-paths.md lacks {}", r.id);
    }
}
