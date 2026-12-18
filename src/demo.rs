//! A fictional organization that trips nearly every check.
//!
//! It powers `shipshape demo`, the screenshots in the README and the tests.
//! Nothing here describes a real organization.
//!
//! The demo is published, so it must not name or link to a real account.
//! Every account name (the organization, people, apps, and the owner of a
//! third-party action) ends in `_fictional`. A GitHub organization or personal
//! account cannot contain an underscore, and `fictional` is longer than the 3
//! to 8 characters of an Enterprise Managed User shortcode, so no managed user
//! can have the name either. Teams are named inside the organization. Web
//! links go to `github.example`, a name reserved by RFC 2606; build new URLs
//! from `hub`. A test fails if the report names a URL outside its allow-list.

use serde_json::json;

use crate::model::Snapshot;

const SHA: &str = "11bd71901bbe5b1630ceea73d27597364c9af683";
/// The commit a fictional action's `v4` tag was locked to.
const PNPM_SHA: &str = "8e2f4a6c0b1d3e5f7a9c2b4d6e8f0a1c3e5b7d9f";

const WF_PR_TARGET: &str = r#"name: Preview
on:
  pull_request_target:
    types: [opened, synchronize]
permissions: write-all
jobs:
  preview:
    runs-on: [self-hosted, linux]
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          allow-unsafe-pr-checkout: true
      - uses: some-vendor_fictional/deploy-preview@v2
      - run: |
          echo "Building ${{ github.event.pull_request.title }}"
          npm ci && npm run build
      # A script in quotes: Shipshape parses the YAML, so the checkout in it is read too.
      - run: "gh pr checkout ${{ github.event.pull_request.number }} && npm run lint"
        env:
          GH_TOKEN: ${{ github.token }}
"#;

const WF_CI_UNPINNED: &str = r#"name: CI
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: some-vendor_fictional/setup-pnpm@v4
      - uses: docker://registry.example/linter:latest
      - run: pnpm install && pnpm test
"#;

/// ACT-019: a pull request's artifact is unpacked over the checkout, then a script from it runs.
const WF_PUBLISH_PREVIEW: &str = r#"name: Publish preview
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
permissions:
  contents: read
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/download-artifact@v4
        with:
          name: preview
          run-id: ${{ github.event.workflow_run.id }}
          github-token: ${{ github.token }}
      - run: ./scripts/deploy.sh
        env:
          DEPLOY_TOKEN: ${{ secrets.PREVIEW_DEPLOY_TOKEN }}
"#;

/// The same handover done safely: unpacked under runner.temp and read as data, with a full
/// release of the download action that GitHub's advisory matching does not list (ACT-017).
/// `@v4` above is read as 4.0.0 and listed against GHSA-cxww-7g56-2vh6.
const WF_PREVIEW_REPORT: &str = r#"name: Preview report
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
permissions:
  contents: read
jobs:
  report:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4.1.8
        with:
          name: preview
          path: ${{ runner.temp }}/artifacts
          run-id: ${{ github.event.workflow_run.id }}
          github-token: ${{ github.token }}
      - run: |
          number=$(cat "$RUNNER_TEMP/artifacts/pr-number")
          [[ "$number" =~ ^[0-9]+$ ]] || exit 1
          echo "Preview built for pull request $number"
"#;

fn wf_pinned() -> String {
    format!(
        "name: CI\non: [push, pull_request]\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@{SHA} # v4.2.2\n      - run: make test\n"
    )
}

/// Clean on its own: what makes it part of an attack path (PATH-001) is who else can use the runner.
fn wf_self_hosted() -> String {
    format!(
        "name: Plan\non:\n  push:\n    branches: [main]\npermissions:\n  contents: read\njobs:\n  plan:\n    runs-on: [self-hosted, linux]\n    steps:\n      - uses: actions/checkout@{SHA} # v4.2.2\n      - run: make plan\n"
    )
}

pub fn snapshot() -> Snapshot {
    let hub = "https://github.example/acme_fictional";
    let secure = json!({
        "secret_scanning": {"status": "enabled"},
        "secret_scanning_push_protection": {"status": "enabled"},
        "secret_scanning_delegated_bypass": {"status": "enabled"},
        "dependabot_security_updates": {"status": "enabled"}
    });
    // The same, except that anyone with write access can bypass push protection (SEC-012).
    let mut open_bypass = secure.clone();
    open_bypass["secret_scanning_delegated_bypass"] = json!({"status": "disabled"});
    let strict_actions = json!({"enabled": true, "allowed_actions": "selected"});
    let read_token = json!({"default_workflow_permissions": "read", "can_approve_pull_request_reviews": false});
    let loose_actions = json!({"enabled": true, "allowed_actions": "all"});
    let write_token = json!({"default_workflow_permissions": "write", "can_approve_pull_request_reviews": true});

    let value = json!({
        "schema": 1,
        "tool_version": env!("CARGO_PKG_VERSION"),
        "collected_at": "2026-11-01T12:00:00Z",
        "api_url": "https://api.github.com",
        "viewer": {"login": "robin_fictional", "role": "admin", "scopes": "admin:org_hook, read:org, repo", "token_kind": "oauth"},
        "org": {
            "login": "acme_fictional",
            "plan": "team",
            "name": "Acme Demo (fictional)",
            "html_url": hub,
            "two_factor_requirement_enabled": false,
            "default_repository_permission": "write",
            "members_can_invite_outside_collaborators": true,
            "members_can_create_public_repositories": true,
            "members_can_change_repo_visibility": true,
            "members_can_delete_repositories": true,
            "members_can_fork_private_repositories": true,
            "members_can_create_public_pages": true
        },
        "members": [
            {"login": "robin_fictional", "html_url": "https://github.example/robin_fictional", "role": "admin"},
            {"login": "sam_fictional", "html_url": "https://github.example/sam_fictional", "role": "admin"},
            {"login": "lee_fictional", "html_url": "https://github.example/lee_fictional", "role": "admin"},
            {"login": "kai_fictional", "html_url": "https://github.example/kai_fictional", "role": "admin"},
            {"login": "noor_fictional", "html_url": "https://github.example/noor_fictional", "role": "member"}
        ],
        "org_roles": [
            {"name": "All-repository admin", "base_role": "admin", "source": "Predefined",
             "users": [
                {"login": "noor_fictional", "assignment": "direct"},
                {"login": "lee_fictional", "assignment": "indirect", "inherited_from": ["platform"]}
             ],
             "teams": [{"slug": "platform", "assignment": "direct"}]},
            {"name": "CI/CD admin", "base_role": "", "source": "Predefined", "users": [], "teams": []},
            {"name": "All-repository maintain", "base_role": "maintain", "source": "Predefined", "users": [], "teams": [{"slug": "docs", "assignment": "direct"}]},
            {"name": "All-repository write", "base_role": "write", "source": "Predefined", "users": [], "teams": []}
        ],
        "two_factor_disabled": ["sam_fictional"],
        "two_factor_insecure": ["lee_fictional"],
        "outside_collaborators": [{"login": "contractor_fictional", "html_url": "https://github.example/contractor_fictional"}],
        "outside_two_factor_disabled": ["contractor_fictional"],
        // The demo is on Team, which has no SAML single sign-on, list of authorized credentials
        // or audit log API: the collector asks for none of them there, and IAM-011, IAM-013,
        // IAM-014, ORG-007 and IAM-012 are not applicable, tagged "Needs GitHub Enterprise
        // Cloud". `enterprise()` below has that data, for the tests.
        "sso": {"skipped": "plan"},
        "secret_protection": {"repositories": 1, "committers": 4},
        "code_security": {"repositories": 0, "committers": 0},
        "invitations": [{"invitee": "former-intern@example.com", "role": "direct_member", "created_at": "2026-07-20T09:00:00Z", "inviter": "robin_fictional"}],
        "installations": [
            {"app_slug": "ci-helper_fictional", "app_id": 1001, "repository_selection": "all", "created_at": "2024-02-11T10:00:00Z", "updated_at": "2026-01-05T10:00:00Z",
             "permissions": {"administration": "write", "contents": "write", "workflows": "write", "metadata": "read"}},
            {"app_slug": "autofix-bot_fictional", "app_id": 1002, "repository_selection": "all", "created_at": "2025-06-01T10:00:00Z", "updated_at": "2026-06-01T10:00:00Z",
             "permissions": {"contents": "write", "pull_requests": "write", "metadata": "read"}},
            {"app_slug": "compliance-reader_fictional", "app_id": 1003, "repository_selection": "selected", "created_at": "2025-01-15T10:00:00Z", "updated_at": "2026-03-01T10:00:00Z",
             "permissions": {"members": "read", "metadata": "read", "administration": "read"}}
        ],
        "org_hooks": [
            {"id": 1, "active": true, "events": ["push", "pull_request"], "target": "https://chatops.example.com", "insecure_ssl": true, "has_secret": true, "last_status": 200}
        ],
        "org_actions_permissions": {"enabled_repositories": "all", "allowed_actions": "all"},
        "org_actions_workflow": {"default_workflow_permissions": "write", "can_approve_pull_request_reviews": true},
        "org_runners": [{"name": "build-01", "os": "linux", "status": "online", "runner_group_id": 2, "ephemeral": false}],
        "runner_groups": [
            {"id": 1, "name": "Default", "visibility": "all", "default": true, "inherited": false, "allows_public_repositories": false, "restricted_to_workflows": false},
            {"id": 2, "name": "build-farm", "visibility": "all", "default": false, "inherited": false, "allows_public_repositories": true, "restricted_to_workflows": false}
        ],
        "org_fork_pr_private": {"run_workflows_from_fork_pull_requests": true, "send_write_tokens_to_workflows": false, "send_secrets_and_variables": true, "require_approval_for_fork_pr_workflows": false}, "org_fork_pr_approval": {"approval_policy": "first_time_contributors_new_to_github"},
        "code_security_defaults": [],
        "ip_allow_list": {"enabled": false},
        "enterprise_owners": 0,
        "dependabot_alerts": [
            {"repo": "api", "severity": "critical", "title": "examplelib: remote code execution in template rendering", "created_at": "2026-03-02T10:00:00Z", "html_url": format!("{hub}/api/security/dependabot/1")},
            {"repo": "api", "severity": "high", "title": "samplehttp: request smuggling", "created_at": "2026-09-12T10:00:00Z", "html_url": format!("{hub}/api/security/dependabot/2")},
            {"repo": "api", "severity": "medium", "title": "tinyyaml: denial of service", "created_at": "2026-10-01T10:00:00Z", "html_url": format!("{hub}/api/security/dependabot/3")}
        ],
        "secret_alerts": [
            {"repo": "web-app", "title": "Amazon AWS Access Key ID", "created_at": "2026-05-04T10:00:00Z", "html_url": format!("{hub}/web-app/security/secret-scanning/1"),
             "validity": "unknown", "publicly_leaked": true, "multi_repo": false, "bypassed": false},
            // Pushed past push protection in billing, where anyone with write access can bypass it (SEC-012).
            {"repo": "billing", "title": "Stripe API Key", "created_at": "2026-10-20T10:00:00Z", "html_url": format!("{hub}/billing/security/secret-scanning/1"),
             "validity": "active", "publicly_leaked": false, "multi_repo": false, "bypassed": true}
        ],
        "bypassed_closed": [
            {"repo": "billing", "resolution": "used_in_tests", "resolved_at": "2026-10-12T10:00:00Z"}
        ],
        "code_alerts": [
            {"repo": "web-app", "severity": "high", "title": "Database query built from user-controlled sources", "created_at": "2026-08-15T10:00:00Z", "html_url": format!("{hub}/web-app/security/code-scanning/1")}
        ],
        "gaps": [
            {"area": "Organization Actions secrets", "repo": "", "status": 403, "message": "You must be an org admin or have the actions secrets fine-grained permission.", "needed_scopes": "admin:org"},
            {"area": "Ruleset bypass lists", "repo": "billing", "status": 403, "message": "GitHub returned an organization ruleset without its bypass list; it shows that list only to organization owners.", "needed_scopes": "admin:org"}
        ],
        "repos": [
            {
                "name": "web-app", "full_name": "acme_fictional/web-app", "html_url": format!("{hub}/web-app"), "visibility": "public",
                "default_branch": "main", "description": "Customer-facing web application", "language": "TypeScript",
                "created_at": "2023-01-10T10:00:00Z", "pushed_at": "2026-10-30T10:00:00Z", "deep": true, "viewer_admin": true,
                "security": {"secret_scanning": {"status": "enabled"}, "secret_scanning_push_protection": {"status": "disabled"}, "dependabot_security_updates": {"status": "disabled"}},
                "protection_state": "protected",
                "protection": {
                    "required_pull_request_reviews": {"required_approving_review_count": 0, "dismiss_stale_reviews": false},
                    "enforce_admins": {"enabled": false}, "allow_force_pushes": {"enabled": true}, "allow_deletions": {"enabled": true}
                },
                "rules": [],
                "deploy_keys": [
                    {"id": 11, "title": "old-ci-server", "read_only": false, "created_at": "2023-02-01T10:00:00Z", "last_used": null},
                    {"id": 12, "title": "docs-mirror", "read_only": true, "created_at": "2026-04-01T10:00:00Z", "last_used": "2026-10-29T10:00:00Z"}
                ],
                "hooks": [
                    {"id": 21, "active": true, "events": ["push"], "target": "http://jenkins.internal.example:8080", "insecure_ssl": false, "has_secret": false, "last_status": 502}
                ],
                "outside_collaborators": [{"login": "contractor_fictional", "role": "admin"}],
                "vulnerability_alerts": true, "private_vulnerability_reporting": false, "code_scanning_default_setup": "not-configured",
                "actions_permissions": loose_actions, "actions_workflow": write_token,
                "secrets": [
                    {"name": "AWS_SECRET_ACCESS_KEY", "created_at": "2023-03-01T10:00:00Z", "updated_at": "2023-03-01T10:00:00Z"},
                    {"name": "SENTRY_TOKEN", "created_at": "2026-06-01T10:00:00Z", "updated_at": "2026-06-01T10:00:00Z"}
                ],
                "runners": [{"name": "preview-runner", "os": "linux", "status": "online"}],
                "environments": [{"name": "production", "required_reviewers": false, "wait_timer": false, "branch_policy": false, "admins_can_bypass": true}],
                "workflows": [{"path": ".github/workflows/preview.yml", "text": WF_PR_TARGET}, {"path": ".github/workflows/ci.yml", "text": WF_CI_UNPINNED}, {"path": ".github/workflows/publish-preview.yml", "text": WF_PUBLISH_PREVIEW}],
                "files": {"codeowners": false, "security_md": false, "dependabot_yml": false, "renovate": false}, "fork_pr_approval": {"approval_policy": "first_time_contributors_new_to_github"}
            },
            {
                "name": "api", "full_name": "acme_fictional/api", "html_url": format!("{hub}/api"), "visibility": "private",
                "default_branch": "main", "description": "Core API", "language": "Go",
                "created_at": "2023-01-12T10:00:00Z", "pushed_at": "2026-10-31T10:00:00Z", "deep": true, "viewer_admin": true,
                "security": {"secret_scanning": {"status": "disabled"}, "secret_scanning_push_protection": {"status": "disabled"}, "dependabot_security_updates": {"status": "disabled"}},
                "protection_state": "unprotected", "rules": [],
                "deploy_keys": [], "hooks": [], "outside_collaborators": [],
                "vulnerability_alerts": false, "code_scanning_default_setup": "unavailable",
                "actions_permissions": loose_actions, "actions_workflow": write_token,
                "secrets": [], "runners": [], "environments": [],
                "workflows": [{"path": ".github/workflows/ci.yml", "text": WF_CI_UNPINNED}],
                // A workflow dependency lockfile locks the CI workflow's actions (ACT-004 lists only its image).
                "files": {"codeowners": false, "security_md": false, "dependabot_yml": true, "renovate": false, "actions_lock": true, "lockfile": {
                    "workflows": {".github/workflows/ci.yml": ["actions/checkout@v4", "some-vendor_fictional/setup-pnpm@v4"]},
                    "commits": {"actions/checkout@v4": SHA, "some-vendor_fictional/setup-pnpm@v4": PNPM_SHA}
                }}, "fork_pr_private": {"run_workflows_from_fork_pull_requests": true, "send_write_tokens_to_workflows": true, "send_secrets_and_variables": true, "require_approval_for_fork_pr_workflows": false}
            },
            {
                "name": "infra", "full_name": "acme_fictional/infra", "html_url": format!("{hub}/infra"), "visibility": "private",
                "default_branch": "main", "description": "Terraform for production", "language": "HCL",
                "created_at": "2023-05-01T10:00:00Z", "pushed_at": "2026-09-15T10:00:00Z", "deep": true, "viewer_admin": true,
                "security": secure,
                "protection_state": "protected",
                "protection": {"enforce_admins": {"enabled": true}, "allow_force_pushes": {"enabled": false}, "allow_deletions": {"enabled": false}},
                // Force pushes are blocked, except for one person and one app (BP-004).
                "force_push_exempt": [{"kind": "User", "name": "kai_fictional"}, {"kind": "App", "name": "ci-helper_fictional"}],
                "rules": [],
                "deploy_keys": [], "hooks": [], "outside_collaborators": [],
                "vulnerability_alerts": true, "code_scanning_default_setup": "unavailable",
                "actions_permissions": strict_actions, "actions_workflow": read_token,
                "selected_actions": {"github_owned_allowed": true, "verified_allowed": false, "patterns_allowed": ["example-vendor_fictional/*"]},
                "secrets": [], "runners": [],
                "environments": [{"name": "production", "required_reviewers": true, "wait_timer": false, "branch_policy": true, "admins_can_bypass": false}],
                "workflows": [{"path": ".github/workflows/ci.yml", "text": wf_pinned()}, {"path": ".github/workflows/preview-report.yml", "text": WF_PREVIEW_REPORT}, {"path": ".github/workflows/plan.yml", "text": wf_self_hosted()}],
                "files": {"codeowners": true, "security_md": false, "dependabot_yml": true, "renovate": false}, "fork_pr_private": {"run_workflows_from_fork_pull_requests": false, "send_write_tokens_to_workflows": false, "send_secrets_and_variables": false, "require_approval_for_fork_pr_workflows": false}
            },
            {
                "name": "billing", "full_name": "acme_fictional/billing", "html_url": format!("{hub}/billing"), "visibility": "private",
                "default_branch": "main", "description": "Billing service", "language": "Python",
                "created_at": "2024-02-01T10:00:00Z", "pushed_at": "2026-10-28T10:00:00Z", "deep": true, "viewer_admin": true,
                "security": open_bypass,
                "protection_state": "unprotected",
                "rules": [
                    {"type": "pull_request", "ruleset_id": 4101, "parameters": {"required_approving_review_count": 1, "dismiss_stale_reviews_on_push": false}},
                    {"type": "required_status_checks", "ruleset_id": 4101, "parameters": {"required_status_checks": [{"context": "ci"}]}},
                    {"type": "non_fast_forward", "ruleset_id": 4101}, {"type": "deletion", "ruleset_id": 4101},
                    {"type": "deletion", "ruleset_id": 4102}
                ],
                // `org-baseline` is an organization ruleset. The token has no `admin:org`, so GitHub
                // hid its bypass list and only said that this account cannot bypass it.
                "ruleset_bypass": [
                    {"id": 4101, "name": "protect-main", "source_type": "Repository", "actors": [{"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "always"}, {"actor_type": "Integration", "actor_id": 1001, "bypass_mode": "pull_request"}], "viewer_bypass": "always", "read_here": true},
                    {"id": 4102, "name": "org-baseline", "source_type": "Organization", "viewer_bypass": "never", "read_here": true}
                ],
                "deploy_keys": [], "hooks": [], "outside_collaborators": [],
                "vulnerability_alerts": true, "code_scanning_default_setup": "unavailable",
                "actions_permissions": strict_actions, "actions_workflow": read_token,
                // An allow-list in name only: `*` lets every action through but the one excluded.
                "selected_actions": {"github_owned_allowed": true, "verified_allowed": false, "patterns_allowed": ["*", "!untrusted_fictional/*"]},
                "secrets": [{"name": "PAYMENTS_SANDBOX_KEY", "created_at": "2026-09-01T10:00:00Z", "updated_at": "2026-09-01T10:00:00Z"}],
                "runners": [], "environments": [],
                "workflows": [{"path": ".github/workflows/ci.yml", "text": wf_pinned()}],
                "files": {"codeowners": true, "security_md": false, "dependabot_yml": true, "renovate": false}, "fork_pr_private": {"run_workflows_from_fork_pull_requests": true, "send_write_tokens_to_workflows": false, "send_secrets_and_variables": false, "require_approval_for_fork_pr_workflows": true}
            },
            {
                "name": "legacy-importer", "full_name": "acme_fictional/legacy-importer", "html_url": format!("{hub}/legacy-importer"), "visibility": "private",
                "default_branch": "master", "description": "One-off data import from the old system", "language": "Ruby",
                "created_at": "2023-02-01T10:00:00Z", "pushed_at": "2024-01-20T10:00:00Z", "deep": true, "viewer_admin": true,
                "security": {"secret_scanning": {"status": "disabled"}, "secret_scanning_push_protection": {"status": "disabled"}, "dependabot_security_updates": {"status": "disabled"}},
                "protection_state": "unprotected", "rules": [],
                "deploy_keys": [], "hooks": [], "outside_collaborators": [],
                "vulnerability_alerts": false, "code_scanning_default_setup": "unavailable",
                "actions_permissions": loose_actions, "actions_workflow": write_token,
                "secrets": [], "runners": [], "environments": [], "workflows": [],
                "files": {"codeowners": false, "security_md": false, "dependabot_yml": false, "renovate": false}, "fork_pr_private": {"run_workflows_from_fork_pull_requests": false, "send_write_tokens_to_workflows": false, "send_secrets_and_variables": false, "require_approval_for_fork_pr_workflows": false}
            },
            {
                "name": "old-marketing-site", "full_name": "acme_fictional/old-marketing-site", "html_url": format!("{hub}/old-marketing-site"), "visibility": "private",
                "archived": true, "default_branch": "main", "description": "Replaced in 2024", "language": "HTML",
                "created_at": "2022-06-01T10:00:00Z", "pushed_at": "2024-03-01T10:00:00Z", "deep": false
            }
        ]
    });
    let mut snap: Snapshot = serde_json::from_value(value).expect("the demo snapshot matches the model");
    actions_supply(&mut snap);
    snap
}

/// The demo organization on GitHub Enterprise Cloud, with what only that plan shows: its own
/// SAML identity provider, which every member but noor_fictional has linked to (IAM-011), the
/// tokens and SSH keys members have authorized for it (IAM-013, IAM-014), and the audit log
/// (ORG-007, IAM-012). The published demo stays on Team and shows none of this; this is the
/// fixture that renders and tests those checks with data. Fingerprints are fictional.
#[cfg(test)]
pub fn enterprise() -> Snapshot {
    use crate::model::{AuditEvent, AuditLog, OwnerActivity, Saml, SsoAccess};
    let mut snap = snapshot();
    snap.org["plan"] = json!("enterprise");
    let linked = ["robin_fictional", "sam_fictional", "lee_fictional", "kai_fictional"];
    snap.saml = Some(Saml { provider: true, linked: Some(linked.map(String::from).to_vec()) });
    let credentials = serde_json::from_value(json!([
        {"login": "kai_fictional", "credential_id": 9101, "key_id": 5501, "kind": "token", "scopes": ["repo", "admin:org"],
         "authorized_at": "2025-03-10T09:00:00Z", "last_used": "2026-10-30T08:00:00Z", "no_use_recorded": false, "no_expiry": true},
        {"login": "robin_fictional", "credential_id": 9102, "key_id": 5502, "kind": "token",
         "authorized_at": "2026-09-01T09:00:00Z", "last_used": "2026-10-31T10:00:00Z", "no_use_recorded": false,
         "expires_at": "2027-03-01T00:00:00Z", "no_expiry": false},
        {"login": "lee_fictional", "credential_id": 9103, "key_id": 5503, "kind": "ssh_key", "fingerprint": "fictional-fp-old-laptop",
         "authorized_at": "2024-10-15T09:00:00Z", "no_use_recorded": true},
        {"login": "sam_fictional", "credential_id": 9104, "key_id": 5504, "kind": "ssh_key", "fingerprint": "fictional-fp-workstation",
         "authorized_at": "2026-10-20T09:00:00Z", "last_used": "2026-10-31T09:00:00Z", "no_use_recorded": false}
    ]))
    .expect("the credentials match the model");
    snap.sso = Some(SsoAccess { skipped: None, credentials: Some(credentials), unrecognised: 0 });
    let ev = |action: &str, actor: &str, date: &str, target: &str| AuditEvent {
        action: action.into(),
        actor: actor.into(),
        date: date.into(),
        target: target.into(),
    };
    snap.audit_log = Some(AuditLog {
        since: "2026-10-02".into(),
        events: vec![
            ev("org.disable_two_factor_requirement", "robin_fictional", "2026-10-11", ""),
            ev("protected_branch.destroy", "sam_fictional", "2026-10-20", "api"),
        ],
        ..Default::default()
    });
    snap.owner_activity =
        Some(OwnerActivity { since: "2026-08-03".into(), checked: 4, inactive: vec!["kai_fictional".into()], unread: vec![] });
    snap
}

/// A commit that a fictional action's release tag points at.
const VENDOR_SHA: &str = "5f3c9a1e2b7d4c6f8a0e1d2c3b4a5f6e7d8c9b0a";

/// ACT-017 and ACT-018: a release workflow in `web-app`, advisories that are as fictional as the
/// actions they name, and GitHub's real advisory for `actions/download-artifact`, which the demo's
/// workflows use. A fictional advisory's id has a character GitHub's ids never use (`0`, `1`, `d`,
/// `e`, `o`), so no real advisory has it and the report does not link it.
fn actions_supply(snap: &mut Snapshot) {
    let release = format!(
        "name: Release\non:\n  push:\n    tags: ['v*']\npermissions:\n  contents: write\njobs:\n  release:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@{SHA} # v4.2.2\n      - uses: example-vendor_fictional/sign-artifacts@{VENDOR_SHA} # v1.3.0\n      - uses: example-vendor_fictional/legacy-upload@v1\n      - uses: example-vendor_fictional/notify@main\n"
    );
    if let Some(web) = snap.repos.iter_mut().find(|r| r.name == "web-app") {
        web.workflows
            .get_or_insert_with(Vec::new)
            .push(crate::model::WorkflowFile { path: ".github/workflows/release.yml".into(), text: release });
    }
    let fictional = |id: &str, sev: &str, what: &str, package: &str, range: &str, patched: Option<&str>| json!({"ghsa_id": id, "severity": sev, "summary": format!("Fictional advisory for the demo: {what}"), "package": package, "range": range, "first_patched": patched});
    snap.action_advisories = serde_json::from_value(json!([
        fictional(
            "GHSA-demo-0000-0001",
            "high",
            "the v2 tag pointed at a malicious commit for two hours; it has been restored.",
            "some-vendor_fictional/deploy-preview",
            "= 2",
            None
        ),
        fictional(
            "GHSA-demo-0000-0002",
            "medium",
            "signing keys are written to the job log.",
            "example-vendor_fictional/sign-artifacts",
            ">= 1.0.0, < 1.4.1",
            Some("1.4.1")
        ),
        fictional(
            "GHSA-demo-0000-0003",
            "low",
            "webhook URLs are written to the job log.",
            "example-vendor_fictional/notify",
            "< 3.1.0",
            Some("3.1.0")
        ),
        // Real: https://github.com/advisories/GHSA-cxww-7g56-2vh6 (CVE-2024-42471).
        {
            "ghsa_id": "GHSA-cxww-7g56-2vh6",
            "severity": "high",
            "summary": "@actions/download-artifact has an Arbitrary File Write via artifact extraction",
            "package": "actions/download-artifact",
            "range": ">= 4.0.0, < 4.1.3",
            "first_patched": "4.1.3"
        },
    ]))
    .ok();
    let repo = |name: &str, archived: bool| json!({"name": name, "archived": archived});
    snap.action_repos = serde_json::from_value(json!([
        repo("actions/checkout", false),
        repo("actions/download-artifact", false),
        repo("some-vendor_fictional/setup-pnpm", false),
        repo("some-vendor_fictional/deploy-preview", false),
        repo("example-vendor_fictional/legacy-upload", true),
        repo("example-vendor_fictional/notify", false),
        {"name": "example-vendor_fictional/sign-artifacts", "archived": false, "pinned_tags": {VENDOR_SHA: "v1.3.0"}},
    ]))
    .ok();
    // `example-vendor_fictional/notify@main` is a branch: recorded under Coverage, as the collector does.
    let unmatched = crate::checks::unmatched_versions(snap);
    snap.gaps.extend(unmatched);
    snap.gaps.sort_by(|a, b| (&a.area, &a.repo).cmp(&(&b.area, &b.repo)));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::{self, Status};
    use crate::report;

    /// Checks the demo does not fail: one owner and four owners cannot both be true, and
    /// organization secrets are left unreadable to show a "could not be assessed" check.
    const NOT_IN_DEMO: &[&str] = &["IAM-004", "ACT-010"];

    /// Checks whose data GitHub offers only on GitHub Enterprise Cloud. The demo is on Team, so
    /// they are not applicable there; `enterprise()` shows them with data.
    const ENTERPRISE_CLOUD_ONLY: [&str; 5] = ["IAM-011", "IAM-013", "IAM-014", "ORG-007", "IAM-012"];

    #[test]
    fn demo_fails_every_check_it_can() {
        let audit = checks::run(&snapshot());
        let not_failing: Vec<_> = audit
            .findings
            .iter()
            .filter(|f| f.status != Status::Fail && !NOT_IN_DEMO.contains(&f.id) && !ENTERPRISE_CLOUD_ONLY.contains(&f.id))
            .map(|f| (f.id, f.status))
            .collect();
        assert!(not_failing.is_empty(), "the demo should trip these checks: {not_failing:?}");
        assert!(audit.score.unwrap() < 60, "score {:?}", audit.score);
    }

    #[test]
    fn the_team_demo_shows_no_enterprise_cloud_data_and_says_why() {
        let snap = snapshot();
        assert_eq!(snap.org["plan"], "team");
        let audit = checks::run(&snap);
        for id in ENTERPRISE_CLOUD_ONLY {
            let f = audit.findings.iter().find(|f| f.id == id).unwrap();
            assert_eq!((f.status, f.items.len()), (Status::NotApplicable, 0), "{id}");
            assert!(
                f.note.contains("only on GitHub Enterprise Cloud, and this organization is on the `team` plan")
                    && f.note.contains("not a pass"),
                "{id}: {}",
                f.note
            );
            let up = f.upgrade.as_ref().unwrap_or_else(|| panic!("{id} is tagged"));
            assert_eq!(up.needs, "Needs GitHub Enterprise Cloud", "{id}");
            assert!(up.detail.starts_with("This organization is on the `team` plan. On this plan, "), "{id}: {}", up.detail);
        }
        let html = report::render(&snap, &audit, &report::Meta { demo: true, ..Default::default() });
        assert!(html.contains("<dt>Single sign-on</dt><dd>needs GitHub Enterprise Cloud</dd>"));
        for never in ["token 5501", "SSH key 5503", "fictional-fp-", "no recorded action since"] {
            assert!(!html.contains(never), "{never}: Enterprise Cloud data in the Team demo");
        }
    }

    #[test]
    fn the_enterprise_fixture_renders_every_enterprise_cloud_check_with_data() {
        let snap = enterprise();
        let audit = checks::run(&snap);
        let html = report::render(&snap, &audit, &report::Meta { demo: true, ..Default::default() });
        let expect = [
            ("IAM-011", "noor_fictional", "member, no linked identity"),
            ("IAM-013", "kai_fictional token 5501", "classic token (scopes: `admin:org`, `repo`)"),
            ("IAM-014", "lee_fictional SSH key 5503", "no access recorded"),
            ("ORG-007", "Two-factor requirement turned off · 2026-10-11", "latest by robin_fictional"),
            ("IAM-012", "kai_fictional", "no recorded action since 2026-08-03"),
        ];
        for (id, name, detail) in expect {
            let f = audit.findings.iter().find(|f| f.id == id).unwrap();
            assert_eq!(f.status, Status::Fail, "{id}: {}", f.note);
            assert!(f.upgrade.is_none(), "{id}: nothing to upgrade on Enterprise Cloud");
            let item = f.items.iter().find(|i| i.name == name).unwrap_or_else(|| panic!("{id}: {name}"));
            assert!(item.detail.contains(detail), "{id}: {}", item.detail);
            assert!(html.contains(&format!(r#"id="f-{id}""#)), "{id} rendered");
            assert!(html.contains(&report::esc(name)), "{id}: {name} rendered");
        }
        assert!(html.contains("organization identity provider; 4 of 5 members linked"));
    }

    #[test]
    fn failing_checks_name_what_is_affected() {
        let audit = checks::run(&snapshot());
        for f in audit.failed() {
            assert!(!f.items.is_empty() || !f.note.is_empty(), "{} fails without saying why", f.id);
        }
        let bp1 = audit.findings.iter().find(|f| f.id == "BP-001").unwrap();
        let names: Vec<_> = bp1.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["api", "legacy-importer"], "rulesets protect billing; classic protection covers web-app and infra");
        let bp4 = audit.findings.iter().find(|f| f.id == "BP-004").unwrap();
        let items: Vec<_> = bp4.items.iter().map(|i| (i.name.as_str(), i.detail.as_str())).collect();
        assert_eq!(
            items,
            [
                ("web-app", "`main`: force pushes are allowed"),
                ("infra", "`main`: force pushes are blocked, but the branch protection rule exempts user `kai_fictional` and app `ci-helper_fictional`"),
            ],
            "billing's ruleset lets only repository admins bypass it, which BP-005 reports"
        );
    }

    #[test]
    fn a_fixed_organization_passes() {
        let mut snap = snapshot();
        snap.org["two_factor_requirement_enabled"] = json!(true);
        snap.org["default_repository_permission"] = json!("read");
        snap.two_factor_disabled = Some(vec![]);
        snap.outside_two_factor_disabled = Some(vec![]);
        snap.secret_alerts = Some(vec![]);
        let audit = checks::run(&snap);
        for id in ["IAM-001", "IAM-002", "IAM-006", "SEC-001"] {
            assert_eq!(audit.findings.iter().find(|f| f.id == id).unwrap().status, Status::Pass, "{id}");
        }
        assert!(audit.score > checks::run(&snapshot()).score);
    }

    #[test]
    fn no_alerts_from_a_scanner_that_is_off_is_not_a_pass() {
        let mut snap = snapshot();
        snap.secret_alerts = Some(vec![]);
        for r in &mut snap.repos {
            r.security = Some(json!({"secret_scanning": {"status": "disabled"}}));
        }
        let audit = checks::run(&snap);
        let sec1 = audit.findings.iter().find(|f| f.id == "SEC-001").unwrap();
        assert_eq!(sec1.status, Status::NotApplicable);
        assert!(sec1.note.contains("SEC-004"));
    }

    #[test]
    fn pdf_variant_expands_findings_and_drops_controls() {
        let snap = snapshot();
        let audit = checks::run(&snap);
        let pdf = report::render(&snap, &audit, &report::Meta { for_pdf: true, ..Default::default() });
        assert!(pdf.contains(r#"data-status="fail" data-repos="web-app" open>"#));
        assert!(!pdf.contains("Save as PDF"));
        let screen = report::render(&snap, &audit, &report::Meta { pdf: Some("report.pdf".into()), ..Default::default() });
        assert!(screen.contains(r#"href="report.pdf" download="shipshape-acme_fictional-2026-11-01.pdf""#));
        assert!(!screen.contains(r#"id="print""#));
    }

    #[test]
    fn unreadable_data_is_unknown_not_a_pass() {
        let mut snap = snapshot();
        snap.two_factor_disabled = None;
        snap.org_secrets = None;
        snap.org_fork_pr_private = None;
        snap.org_fork_pr_approval = None;
        snap.runner_groups = None;
        for r in &mut snap.repos {
            r.security = None;
            r.workflows = None;
            r.fork_pr_private = None;
            r.fork_pr_approval = None;
        }
        let audit = checks::run(&snap);
        for id in ["IAM-002", "ACT-010", "SEC-004", "ACT-004", "ACT-014", "ACT-015", "ACT-016"] {
            assert_eq!(audit.findings.iter().find(|f| f.id == id).unwrap().status, Status::Unknown, "{id}");
        }
    }

    #[test]
    fn report_is_self_contained_and_escapes_hostile_names() {
        let mut snap = snapshot();
        snap.repos[1].name = r#"api"><script>alert(1)</script>"#.into();
        snap.repos[1].html_url = "javascript:alert(1)".into();
        snap.org["name"] = json!("<img src=x onerror=alert(1)>");
        let audit = checks::run(&snap);
        let html =
            report::render(&snap, &audit, &report::Meta { api_calls: Some(42), pdf: Some("report.pdf".into()), ..Default::default() });
        assert_eq!(html.matches("<script>").count(), 1, "only the report's own script");
        assert!(!html.contains("<img src=x"));
        assert!(!html.contains("href=\"javascript:"));
        assert!(html.contains("Content-Security-Policy"));
        // Nothing is fetched: no external stylesheets, scripts, images or fonts.
        for needle in ["<link", "src=\"http", "@import", "url(http"] {
            assert!(!html.contains(needle), "report references the network: {needle}");
        }
        for f in &audit.findings {
            assert!(html.contains(&format!("id=\"f-{}\"", f.id)), "{} missing from the report", f.id);
        }
    }

    fn screen_report(snap: &Snapshot) -> (checks::Audit, String) {
        let audit = checks::run(snap);
        let html = report::render(snap, &audit, &report::Meta::default());
        (audit, html)
    }

    #[test]
    fn every_affected_row_names_its_repository() {
        let (audit, html) = screen_report(&snapshot());
        let all: usize = audit.findings.iter().map(|f| f.items.len()).sum();
        assert!(all > 0);
        assert_eq!(html.matches("<tr data-repo=").count(), all, "each Affected row carries data-repo");
        // The repository filter can narrow findings that mix repositories with organization-level rows.
        assert!(html.contains("<tr data-repo=\"web-app\">"));
        let with_items = audit.findings.iter().filter(|f| !f.items.is_empty()).count();
        assert_eq!(html.matches(r#"<p class="muted others hidden"></p>"#).count(), with_items, "one count line per Affected table");
    }

    #[test]
    fn search_text_leaves_out_headings_and_references() {
        let (_, html) = screen_report(&snapshot());
        let start = html.find("id=\"f-ACT-001\"").expect("ACT-001 rendered");
        let tag = &html[start..start + html[start..].find('>').unwrap()];
        let value = tag.split("data-text=\"").nth(1).expect("data-text on the finding").split('"').next().unwrap();
        assert!(value.starts_with("act-001 "), "{value}");
        for boilerplate in ["how to fix it", "why it matters", "docs.github.com", "reference"] {
            assert!(!value.contains(boilerplate), "data-text contains {boilerplate:?}: {value}");
        }
        assert!(!value.contains('`'));
        assert_eq!(value, value.to_lowercase());
    }

    #[test]
    fn hostile_repository_names_stay_escaped_in_row_markers() {
        let mut snap = snapshot();
        snap.repos[1].name = r#"api"><script>alert(1)</script>"#.into();
        let (_, html) = screen_report(&snap);
        assert_eq!(html.matches("<script>").count(), 1, "only the report's own script");
        assert!(html.contains(r#"data-repo="api&quot;&gt;&lt;script&gt;"#));
        // The finding's search text (not just the Affected name cell) carries the escaped name.
        let in_search_text = html
            .split(" data-text=\"")
            .skip(1)
            .map(|rest| rest.split('"').next().unwrap())
            .any(|value| value.contains("api&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(in_search_text, "a data-text value holds the escaped hostile name");
    }

    /// The demo as an older Shipshape wrote it: without the fork pull request
    /// settings, Renovate, ruleset bypass lists, ruleset ids, lists of allowed actions, runner groups and
    /// the runners' groups, read by an owner whose token has `admin:org`, with no gaps recorded.
    fn older_snapshot() -> Snapshot {
        let mut snap = snapshot();
        snap.org_roles = None;
        snap.action_advisories = None;
        snap.action_repos = None;
        snap.org_fork_pr_private = None;
        snap.org_fork_pr_approval = None;
        snap.runner_groups = None;
        for r in snap.org_runners.iter_mut().flatten() {
            r.runner_group_id = None;
            r.ephemeral = None;
        }
        for r in &mut snap.repos {
            r.ruleset_bypass = None;
            r.force_push_exempt = None;
            r.selected_actions = None;
            r.fork_pr_private = None;
            r.fork_pr_approval = None;
            if let Some(f) = r.files.as_mut() {
                f.renovate = None;
            }
            for rule in r.rules.iter_mut().flatten() {
                rule.as_object_mut().unwrap().remove("ruleset_id");
            }
        }
        snap.viewer.scopes = Some("admin:org, admin:org_hook, read:org, repo".into());
        snap.viewer.role = Some("admin".into());
        snap.gaps.clear();
        snap
    }

    #[test]
    fn older_snapshot_unknowns_are_listed_under_coverage_without_blaming_the_token() {
        let mut snap = older_snapshot();
        checks::add_derived_gaps(&mut snap);
        let rows: Vec<(&str, &str)> = snap.gaps.iter().map(|g| (g.area.as_str(), g.repo.as_str())).collect();
        for want in [
            ("Renovate configuration", "web-app"),
            ("Renovate configuration", "legacy-importer"),
            ("Fork pull request approval policy", "web-app"),
            ("Fork pull request settings", "api"),
            ("Fork pull request settings", "billing"),
            ("Ruleset bypass lists", "billing"),
            ("Force-push exemptions", "infra"),
            ("Allowed actions list", "infra"),
            ("Allowed actions list", "billing"),
            ("Organization fork pull request settings (private repositories)", ""),
            ("Organization fork pull request approval policy", ""),
            ("Organization runner groups", ""),
            ("Organization roles", ""),
            ("Actions advisory database", ""),
            ("Action repositories", ""),
        ] {
            assert!(rows.contains(&want), "{want:?} missing from Coverage: {rows:?}");
        }
        assert!(snap.gaps.iter().all(|g| g.message.contains("older version of Shipshape")), "{:?}", snap.gaps);
        assert!(checks::derived_gaps(&snap).is_empty(), "a second pass adds nothing");

        let audit = checks::run(&snap);
        let get = |id: &str| audit.findings.iter().find(|f| f.id == id).unwrap();
        let act7 = get("ACT-007");
        assert_eq!((act7.assessed, act7.unknown), (3, 2), "{}", act7.note);
        assert!(!act7.note.contains("could not be read with this token"), "{}", act7.note);
        assert!(act7.note.contains("2 repositories have no list of allowed actions in this snapshot"), "{}", act7.note);
        for id in ["ACT-014", "ACT-015", "ACT-016", "ACT-017", "ACT-018", "IAM-010"] {
            let f = get(id);
            assert_eq!(f.status, Status::Unknown, "{id}");
            assert!(!f.note.contains("admin:org"), "{id} blames a scope the token has: {}", f.note);
            assert!(!f.note.contains("could not be read with this token"), "{id}: {}", f.note);
            assert_eq!(f.note.matches("older version of Shipshape").count(), 1, "{id} gives the cause once: {}", f.note);
            assert!(!f.note.contains("own setting was used"), "{id}: {}", f.note);
        }
        let sec11 = get("SEC-011");
        assert_eq!(sec11.unknown, 2);
        assert!(!sec11.note.contains("could not be read with this token"), "SEC-011 blames the token: {}", sec11.note);
        assert!(sec11.note.contains("no Renovate configuration in this snapshot"), "{}", sec11.note);
        let bp4 = get("BP-004");
        assert_eq!((bp4.unknown, bp4.items.len()), (2, 1), "infra and billing; web-app allows force pushes: {}", bp4.note);
        assert!(!bp4.note.contains("could not be read with this token"), "{}", bp4.note);
        assert!(
            bp4.note.contains("2 repositories have no list of who is exempt from the force-push block in this snapshot"),
            "{}",
            bp4.note
        );
        let bp5 = get("BP-005");
        assert_eq!(bp5.unknown, 1);
        assert!(!bp5.note.contains("only to people who can edit that ruleset"), "{}", bp5.note);
        assert!(bp5.note.contains("not in this snapshot"), "{}", bp5.note);

        let html = report::render(&snap, &audit, &report::Meta::default());
        assert!(!html.contains("GitHub refused no request outright"));
        assert!(html.contains("scan again with this version of Shipshape"));
        // Unread advisories are not "none" in the inventory, and the header names both gaps.
        let inventory = html.split(r#"<section id="actions-inventory""#).nth(1).unwrap().split("</section>").next().unwrap();
        assert!(!inventory.contains(">none<"), "{inventory}");
        assert!(inventory.contains(">not read<"), "{inventory}");
        assert!(inventory.contains("The advisory database and whether repositories are archived were not read"), "{inventory}");

        // A gap the collector recorded keeps its own row and its scope advice.
        let mut refused = older_snapshot();
        refused.viewer.scopes = Some("read:org, repo".into());
        refused.gaps.push(crate::model::Gap {
            area: "Organization fork pull request settings (private repositories)".into(),
            repo: String::new(),
            status: 403,
            message: "Must have admin rights".into(),
            needed_scopes: "admin:org".into(),
            ..Default::default()
        });
        assert!(!checks::derived_gaps(&refused).iter().any(|g| g.area.starts_with("Organization fork pull request settings")));
        let f = checks::run(&refused).findings.into_iter().find(|f| f.id == "ACT-014").unwrap();
        assert!(f.note.contains("could not be read (it needs the `admin:org` scope)"), "{}", f.note);
    }

    #[test]
    fn act015_scope_text_does_not_count_the_organization_default_as_a_repository() {
        let mut snap = snapshot();
        snap.org_fork_pr_approval = Some(json!({"approval_policy": "first_time_contributors"}));
        let f = checks::run(&snap).findings.into_iter().find(|f| f.id == "ACT-015").unwrap();
        assert_eq!(report::scope_text(&f), "1 repository");

        snap.org_fork_pr_approval = None;
        snap.gaps.push(crate::model::Gap {
            area: "Organization fork pull request approval policy".into(),
            repo: String::new(),
            status: 403,
            message: "Must have admin rights".into(),
            needed_scopes: "admin:org".into(),
            ..Default::default()
        });
        let f = checks::run(&snap).findings.into_iter().find(|f| f.id == "ACT-015").unwrap();
        assert_eq!(report::scope_text(&f), "1 repository · 1 not assessed");
        assert!(f.note.contains("The organization's default could not be read"), "{}", f.note);
    }

    #[test]
    fn ruleset_names_cannot_break_code_spans_or_carry_control_characters() {
        let mut snap = snapshot();
        let billing = snap.repos.iter_mut().find(|r| r.name == "billing").unwrap();
        billing.ruleset_bypass.as_mut().unwrap()[0].name = "x`y\n\u{1b}[31mRED\u{1b}]8;;http://evil\u{7}link\u{202e}".into();
        let f = checks::run(&snap).findings.into_iter().find(|f| f.id == "BP-005").unwrap();
        let detail = &f.items.iter().find(|i| i.name == "billing").unwrap().detail;
        assert_eq!(detail.matches('`').count(), 4, "{detail:?}");
        assert!(detail.chars().all(|c| crate::terminal_safe(&c)), "{detail:?}");
        assert!(detail.contains("ruleset `x y  [31mRED ]8;;http://evil link`: repository admins can always bypass it"), "{detail:?}");
    }

    #[test]
    fn a_hidden_rulesets_name_is_escaped_in_the_partial_note() {
        let mut snap = snapshot();
        let billing = snap.repos.iter_mut().find(|r| r.name == "billing").unwrap();
        let hidden = billing.ruleset_bypass.as_mut().unwrap().iter_mut().find(|k| k.actors.is_none()).unwrap();
        hidden.name = "<script>alert(1)</script>".into();
        let audit = checks::run(&snap);
        let f = audit.findings.iter().find(|f| f.id == "BP-005").unwrap();
        assert!(f.note.contains("cannot bypass ruleset `<script>alert(1)</script>`."), "{}", f.note);
        let html = report::render(&snap, &audit, &report::Meta::default());
        assert_eq!(html.matches("<script>").count(), 1, "only the report's own script");
        assert!(html.contains("cannot bypass ruleset <code>&lt;script&gt;alert(1)&lt;/script&gt;</code>."));
        assert!(!html.contains(" style="));
    }

    #[test]
    fn demo_shows_advisories_archived_actions_and_the_inventory() {
        let snap = snapshot();
        let audit = checks::run(&snap);
        let get = |id: &str| audit.findings.iter().find(|f| f.id == id).unwrap();
        let act17 = get("ACT-017");
        assert_eq!(act17.status, Status::Fail);
        let web = &act17.items.iter().find(|i| i.repo == "web-app").unwrap().detail;
        // A version tag where Dependabot alerts are on, and a commit pin mapped through its release tag.
        assert!(web.contains("preview.yml:14 `some-vendor_fictional/deploy-preview@v2` (read as 2.0.0 as GitHub does): GHSA-demo-0000-0001 (high severity) lists `= 2` as affected, no patched version, also raised by Dependabot"), "{web}");
        assert!(web.contains("`example-vendor_fictional/sign-artifacts@5f3c9a1e2b7d` (release `v1.3.0`): GHSA-demo-0000-0002 (medium severity) lists `>= 1.0.0, < 1.4.1` as affected, first patched `1.4.1`"), "{web}");
        assert!(!web.contains("1.4.1`, also raised"), "Dependabot does not alert on commit pins: {web}");
        assert!(web.contains("1 use could not be matched (see Coverage)"), "{web}");
        assert!(!web.to_lowercase().contains("compromised code"));
        let act18 = get("ACT-018");
        assert_eq!(act18.status, Status::Fail);
        assert_eq!(
            act18.items.iter().map(|i| i.detail.as_str()).collect::<Vec<_>>(),
            ["release.yml:13 `example-vendor_fictional/legacy-upload@v1`"]
        );
        // An archived hit next to a use whose repository could not be looked up says so.
        let mut partial = snap.clone();
        partial.action_repos.as_mut().unwrap().retain(|r| r.name != "example-vendor_fictional/notify");
        let item = checks::run(&partial).findings.into_iter().find(|f| f.id == "ACT-018").unwrap().items.remove(0);
        assert!(
            item.detail.ends_with("· for 1 other use it could not be read whether the repository is archived (see Coverage)"),
            "{}",
            item.detail
        );
        // The branch ref is listed under Coverage, not passed.
        let gap = snap.gaps.iter().find(|g| g.area == "Action versions").expect("a Coverage row");
        assert_eq!(gap.repo, "web-app");
        assert!(gap.message.contains("example-vendor_fictional/notify@main: not a release version"), "{}", gap.message);

        let html = report::render(&snap, &audit, &report::Meta::default());
        assert!(html.contains(r##"<a href="#actions-inventory">Actions inventory <span class="count">7</span></a>"##));
        assert!(html.contains(r#"<a href="https://github.com/advisories/GHSA-cxww-7g56-2vh6" target="_blank""#));
        // The fictional advisories have ids GitHub cannot issue, so no link leads to a missing page.
        assert!(html.contains("GHSA-demo-0000-0002") && !html.contains("advisories/GHSA-demo"));
        assert!(html.contains(r#"<span class="tag hit">1 use in range</span>"#));
        assert!(html.contains("Nothing to change on the token. Use a release tag"));
    }

    /// ACT-017 and ACT-019 agree on the demo's download steps: the unsafe one on `@v4` is listed by
    /// both, and the safe one, on a full fixed release under runner.temp, by neither.
    #[test]
    fn download_artifact_advice_agrees_between_act017_and_act019() {
        let snap = snapshot();
        let audit = checks::run(&snap);
        let items = |id: &str| -> Vec<String> {
            let f = audit.findings.iter().find(|f| f.id == id).unwrap();
            f.items.iter().map(|i| format!("{}: {}", i.repo, i.detail)).collect()
        };
        let (act17, act19) = (items("ACT-017"), items("ACT-019"));
        assert!(
            act17
                .iter()
                .any(|i| i
                    .contains("publish-preview.yml:13 `actions/download-artifact@v4` (read as 4.0.0 as GitHub does): GHSA-cxww-7g56-2vh6")),
            "{act17:?}"
        );
        assert!(act19.iter().any(|i| i.contains("publish-preview.yml:13")), "{act19:?}");
        for list in [&act17, &act19] {
            assert!(!list.iter().any(|i| i.contains("preview-report.yml")), "{list:?}");
        }
    }

    #[test]
    fn inventory_without_actions_and_too_many_tags_say_what_is_true() {
        let mut snap = snapshot();
        for r in &mut snap.repos {
            r.workflows = Some(Vec::new());
        }
        (snap.action_advisories, snap.action_repos) = (None, None);
        snap.gaps.retain(|g| !g.area.starts_with("Action"));
        snap.gaps.push(crate::model::Gap {
            area: checks::AREA_ACTION_TAGS.into(),
            status: 0,
            message: "`x/y`: more than 5000 tags".into(),
            ..Default::default()
        });
        let html = report::render(&snap, &checks::run(&snap), &report::Meta::default());
        assert!(html.contains("No actions from other repositories were found"));
        assert!(!html.contains("was not read") && !html.contains("were not read"), "no Coverage row backs it");
        assert!(html.contains("running the scan again will not help"));
    }

    #[test]
    fn advisory_text_is_escaped_and_odd_ids_are_not_linked() {
        let mut snap = snapshot();
        let adv = &mut snap.action_advisories.as_mut().unwrap()[0];
        adv.summary = r#"<img src=x onerror=alert(1)> "quoted""#.into();
        adv.range = "= 2<script>".into();
        adv.first_patched = Some("<b>3</b>".into());
        adv.ghsa_id = r#"GHSA-2222-2222-2222" onclick="x"#.into();
        let html = report::render(&snap, &checks::run(&snap), &report::Meta::default());
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt; &quot;quoted&quot;"));
        assert!(html.contains("<code>= 2&lt;script&gt;</code>") && html.contains("<code>&lt;b&gt;3&lt;/b&gt;</code>"));
        assert!(!html.contains("<img src=x") && !html.contains("<b>3</b>") && !html.contains(r#"" onclick="x"#));
        assert!(!html.contains("advisories/GHSA-2222"), "an id without GitHub's shape is not linked");

        // The patched version cannot break the detail's code spans or reach a terminal.
        let mut snap = snapshot();
        let adv = snap.action_advisories.as_mut().unwrap().iter_mut().find(|a| a.ghsa_id == "GHSA-demo-0000-0002").unwrap();
        adv.first_patched = Some("1.4.1`<img src=x>`\u{1b}[31m\u{202e}".into());
        let f = checks::run(&snap).findings.into_iter().find(|f| f.id == "ACT-017").unwrap();
        let detail = &f.items.iter().find(|i| i.repo == "web-app").unwrap().detail;
        assert!(detail.chars().all(|c| crate::terminal_safe(&c)), "{detail:?}");
        assert!(detail.contains("lists `>= 1.0.0, < 1.4.1` as affected, first patched `1.4.1 <img src=x>  [31m`"), "{detail:?}");
    }

    /// Hosts the demo may name besides reserved ones: the API it says it read, the reference
    /// pages checks cite, and Magellan's site.
    const LINK_HOSTS: &[&str] = &[
        "api.github.com",
        "docs.github.com",
        "securitylab.github.com",
        "codeql.github.com",
        "docs.renovatebot.com",
        "www.magellansec.com",
    ];
    const REPOSITORY: &str = "https://github.com/Magellan-Security/shipshape";
    /// GitHub's advisory database, which check references cite. `advisories` is not an account.
    const ADVISORIES: &str = "https://github.com/advisories/GHSA-";

    /// Whether `host` is under a name reserved for examples by RFC 2606.
    fn reserved_host(host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        let host = host.split(':').next().unwrap_or_default();
        [".example", ".test", ".invalid"].iter().any(|tld| host.ends_with(tld))
            || ["example.com", "example.org", "example.net"].iter().any(|d| host == *d || host.ends_with(&format!(".{d}")))
    }

    /// Whether the text at the start of `url` is a link the published demo may carry.
    fn allowed_link(url: &str) -> bool {
        // The repository itself, not a look-alike such as `.../shipshape-fork` or `.../shipshapeX`.
        if let Some(rest) = url.strip_prefix(REPOSITORY) {
            return !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
        }
        // As a link, or as the link text the report shows without the scheme.
        if url.starts_with(ADVISORIES) || url.starts_with(ADVISORIES.trim_start_matches("https://")) {
            return true;
        }
        // GitHub's page for a new fine-grained token, prefilled with read permissions (Coverage).
        if url.starts_with(&format!("{}?", crate::advice::TOKEN_TEMPLATE_BASE)) {
            return true;
        }
        // The sources of the public incidents in "Seen in the wild": fixed, reviewed references
        // like the checks' own, not demo data, and never a page on github.com other than an
        // advisory (a test in incidents.rs). Matched in full up to the end of the link, not by
        // host, with or without the scheme as the report shows them.
        let ends = |rest: &str| rest.is_empty() || rest.starts_with(['"', '\'', ' ', '<', ')', ',', '\n']);
        if crate::incidents::INCIDENTS
            .iter()
            .flat_map(|i| i.sources)
            .filter(|s| !s.starts_with("https://github.com/"))
            .any(|s| [s, s.trim_start_matches("https://")].iter().any(|s| url.strip_prefix(s).is_some_and(ends)))
        {
            return true;
        }
        let (secure, rest) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
            (Some(rest), _) => (true, rest),
            (_, Some(rest)) => (false, rest),
            _ => return false,
        };
        let host = rest.split(['/', '?', '#', '"', '\'', ' ', '<', ')', ',', '\n']).next().unwrap_or_default();
        reserved_host(host) || (secure && LINK_HOSTS.contains(&host))
    }

    #[test]
    fn the_link_allow_list_refuses_look_alikes() {
        for ok in [
            REPOSITORY,
            "https://github.com/Magellan-Security/shipshape/blob/main/README.md",
            "https://github.example/acme_fictional",
            "http://jenkins.internal.example:8080",
            "https://github.com/advisories/GHSA-cxww-7g56-2vh6",
            "github.com/advisories/GHSA-cxww-7g56-2vh6",
            "https://blog.pypi.org/posts/2024-12-11-ultralytics-attack-analysis/",
            "blog.pypi.org/posts/2024-12-11-ultralytics-attack-analysis/\" class",
            "https://github.com/settings/personal-access-tokens/new?name=shipshape-read-only&amp;expires_in=7",
        ] {
            assert!(allowed_link(ok), "{ok}");
        }
        for bad in [
            "https://github.com/Magellan-Security/shipshape-anything",
            "https://github.com/Magellan-Security/shipshapeX",
            "https://github.com/acme_fictional",
            "http://docs.github.com/x",
            "https://example.com.evil.net/",
            "github.com/someone",
            "https://github.com/advisories-fork/x",
            "https://github.com/ultralytics",
            "https://github.com/ultralytics/ultralytics/issues/18027",
            "https://github.com/nrwl/nx/security/advisories/GHSA-cxm3-wv7p-598c",
            "https://blog.pypi.org/posts/2024-12-11-ultralytics-attack-analysis/x",
            "https://blog.pypi.org/other",
            "https://github.com/settings/personal-access-tokens/newer",
        ] {
            assert!(!allowed_link(bad), "{bad}");
        }
    }

    #[test]
    fn the_published_demo_links_to_no_real_account() {
        let snap = snapshot();
        let audit = checks::run(&snap);
        let screen = report::render(&snap, &audit, &report::Meta { csv: Some("findings.csv".into()), ..Default::default() });
        let pdf = report::render(&snap, &audit, &report::Meta { for_pdf: true, ..Default::default() });
        for html in [&screen, &pdf] {
            let hrefs: Vec<&str> = html.split("href=\"").skip(1).filter_map(|s| s.split('"').next()).collect();
            assert!(hrefs.iter().filter(|h| h.starts_with("https://github.example/")).count() > 50, "demo items should link");
            for href in hrefs {
                let relative = !href.contains(':') && !href.starts_with("//");
                assert!(relative || allowed_link(href), "the demo links to {href}");
            }
        }
        // Every URL and every `github.com/...` in the published files, links or plain text.
        let csv = crate::export::findings_csv(&audit, None, None);
        let md = crate::export::summary_markdown(&snap, &audit, None, None);
        let json = serde_json::to_string_pretty(&crate::findings_json(&snap, &audit, None, None)).unwrap();
        let mut urls = 0;
        for text in [screen, pdf, csv, md, json] {
            for (at, _) in text.match_indices("://") {
                let start = text[..at].rfind(|c: char| !c.is_ascii_alphanumeric()).map_or(0, |i| i + 1);
                let url = &text[start..];
                // Copy such as "use an `https://` URL" names a scheme, not a host.
                let has_host = text[at + 3..].starts_with(|c: char| c.is_ascii_alphanumeric());
                if url.starts_with("http") && has_host {
                    urls += 1;
                    assert!(allowed_link(url), "{}", &url[..60.min(url.len())]);
                }
            }
            for (at, _) in text.match_indices("github.com/") {
                if text[..at].ends_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-')) {
                    continue; // a subdomain such as docs.github.com, not an account page
                }
                let start = text[..at].rfind(|c: char| c.is_whitespace() || matches!(c, '"' | '(' | ',' | '<' | '>')).map_or(0, |i| i + 1);
                assert!(allowed_link(&text[start..]), "{}", &text[start..(at + 40).min(text.len())]);
            }
        }
        assert!(urls > 100, "the scan should see the demo's URLs");
    }

    #[test]
    fn the_pages_landing_page_is_strict_and_says_the_demo_is_fictional() {
        let page = include_str!("../site/index.html");
        let csp = r#"<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'none'">"#;
        assert!(page.contains(csp));
        let lower = page.to_lowercase();
        for banned in ["style=", "<style", "<script", "<img", "<iframe", "javascript:", "http://"] {
            assert!(!lower.contains(banned), "the landing page contains {banned}");
        }
        assert!(page.contains("<strong>a fictional organization</strong>"));
        for linked in [r#"href="demo/""#, r#"href="site.css""#, &format!(r#"href="{REPOSITORY}""#)] {
            assert!(page.contains(linked), "{linked}");
        }
        for href in page.split("href=\"").skip(1).filter_map(|s| s.split('"').next()) {
            let relative = !href.contains(':') && !href.starts_with("//");
            assert!(relative || allowed_link(href), "the landing page links to {href}");
        }
    }

    /// Where GitHub Pages serves the site that `.github/workflows/pages.yml` publishes.
    const PAGES: &str = "https://magellan-security.github.io/shipshape/";

    /// The value of `attr="..."` in the text of one tag.
    fn attribute<'a>(tag: &'a str, attr: &str) -> Option<&'a str> {
        tag.split(&format!(" {attr}=\"")).nth(1)?.split('"').next()
    }

    /// Each `<meta property=...>` or `<meta name=...>` tag as (that name, its content).
    fn meta_tags(html: &str) -> Vec<(&str, &str)> {
        html.split("<meta")
            .skip(1)
            .filter_map(|tag| {
                let tag = tag.split('>').next()?;
                Some((attribute(tag, "property").or_else(|| attribute(tag, "name"))?, attribute(tag, "content")?))
            })
            .collect()
    }

    #[test]
    fn the_published_pages_have_link_previews_with_absolute_urls() {
        // The image is a PNG of the size the tags state, well under the 5 MB X allows.
        let image = include_bytes!("../site/preview.png");
        assert_eq!(&image[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(&image[12..16], b"IHDR");
        let dimension = |at: usize| u32::from_be_bytes(image[at..at + 4].try_into().unwrap());
        assert_eq!((dimension(16), dimension(20)), (1200, 630));
        assert!(image.len() < 1024 * 1024, "site/preview.png is {} bytes", image.len());

        let demo_head = include_str!("../site/demo-head.html");
        let pages = [
            ("site/index.html", include_str!("../site/index.html"), PAGES.to_string()),
            ("site/demo-head.html", demo_head, format!("{PAGES}demo/")),
        ];
        for (path, html, url) in pages {
            let tags = meta_tags(html);
            let one = |key: &str| {
                let found: Vec<&str> = tags.iter().filter(|(k, _)| *k == key).map(|(_, v)| *v).collect();
                assert_eq!(found.len(), 1, "{path} should have one {key} meta tag, it has {found:?}");
                found[0]
            };
            // Crawlers fetch these without the page's location, so every URL is absolute and on Pages.
            assert_eq!(one("og:url"), url, "{path}");
            assert_eq!(one("og:image"), format!("{PAGES}preview.png"), "{path}");
            for (key, value) in &tags {
                if value.contains("://") || value.starts_with('/') {
                    assert!(value.starts_with(PAGES), "{path}: {key} is {value}");
                }
            }
            assert_eq!(one("og:type"), "website", "{path}");
            assert_eq!(one("og:image:type"), "image/png", "{path}");
            assert_eq!((one("og:image:width"), one("og:image:height")), ("1200", "630"), "{path}");
            assert_eq!(one("twitter:card"), "summary_large_image", "{path}");
            // X uses the og: tags when the twitter: ones are absent, and cuts text past these lengths.
            let title = html.split("<title>").nth(1).and_then(|t| t.split("</title>").next()).unwrap();
            assert_eq!(one("og:title"), title, "{path}");
            for (key, max) in [("og:title", 70), ("og:description", 200), ("og:image:alt", 420)] {
                let n = one(key).chars().count();
                assert!(n > 0 && n <= max, "{path}: {key} is {n} characters, X shows up to {max}");
            }
            assert!(one("og:description").contains("fictional") || one("og:description").contains("made-up"), "{path}");
        }

        // site/build.sh puts demo-head.html in place of the demo report's one <title> line.
        assert!(demo_head.starts_with("<title>") && demo_head.matches("<title>").count() == 1);
        let build = include_str!("../site/build.sh");
        assert!(build.contains("demo-head.html") && build.contains("preview.png"));
        let snap = snapshot();
        let audit = checks::run(&snap);
        let report = report::render(&snap, &audit, &report::Meta { csv: Some("findings.csv".into()), ..Default::default() });
        assert_eq!(report.lines().filter(|l| l.starts_with("<title>")).count(), 1);
        assert!(meta_tags(&report).iter().all(|(k, _)| !k.starts_with("og:") && !k.starts_with("twitter:")));
    }

    #[test]
    fn the_action_expects_the_demo_organization_in_a_demo_baseline() {
        let login = snapshot().org["login"].as_str().unwrap().to_ascii_lowercase();
        let action = include_str!("../action.yml");
        assert!(action.contains(&format!("then expect={login}; else")), "action.yml must expect {login} as a demo baseline's organization");
    }

    #[test]
    fn the_demo_shows_a_checkout_only_the_yaml_parser_reads() {
        // The quoted one-line script in preview.yml: the line reader alone did not read it.
        assert!(matches!(crate::workflows::read(WF_PR_TARGET), crate::workflows::Reading::Parsed(_)));
        assert_eq!(crate::workflows::analyze(WF_PR_TARGET).pr_head_checkouts, [12, 19]);
        let act001 = crate::checks::run(&snapshot()).findings.into_iter().find(|f| f.id == "ACT-001").unwrap();
        let web = act001.items.iter().find(|i| i.repo == "web-app").unwrap();
        assert!(web.hits.iter().any(|h| h.line == 19 && h.path == ".github/workflows/preview.yml"), "{:?}", web.hits);
    }

    #[test]
    fn shipshape_s_own_workflows_pass_its_workflow_checks() {
        let ours = [("ci.yml", include_str!("../.github/workflows/ci.yml")), ("pages.yml", include_str!("../.github/workflows/pages.yml"))];
        for (path, text) in ours {
            let a = crate::workflows::analyze(text);
            assert!(a.has_permissions && !a.write_all && !a.self_hosted, "{path}");
            assert!(a.injections.is_empty() && a.privileged_triggers.is_empty(), "{path}: {:?}", a.injections);
            assert!(!a.uses.is_empty(), "{path}");
            for (line, uses) in &a.uses {
                // `uses: ./` is the action in this repository (action.yml), tested at the same commit.
                let ok = matches!(uses, crate::workflows::Uses::Action { pinned: true, .. } | crate::workflows::Uses::Local);
                assert!(ok, "{path}:{line} {uses:?}");
            }
        }
    }
}
