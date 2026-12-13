| ID | Severity | Area | Check |
|---|---|---|---|
| IAM-001 | High | Identity & access | Two-factor authentication is not required for the organization |
| IAM-002 | High | Identity & access | People without two-factor authentication |
| IAM-003 | Low | Identity & access | Members with an insecure second factor such as SMS |
| IAM-004 | Medium | Identity & access | The organization has a single owner |
| IAM-005 | Low | Identity & access | A large share of members are owners |
| IAM-006 | High | Identity & access | Every member gets write or admin access to every repository by default |
| IAM-007 | High | Identity & access | Outside collaborators with admin access to a repository |
| IAM-008 | Low | Identity & access | Repository administrators can invite outside collaborators |
| IAM-009 | Low | Identity & access | Invitations that expired or have waited more than a week |
| IAM-010 | High | Identity & access | People and teams with organization-wide admin through an organization role |
| ORG-001 | Medium | Organization settings | Members can create public repositories |
| ORG-002 | Medium | Organization settings | Members can change repository visibility |
| ORG-003 | Low | Organization settings | Members can delete or transfer repositories |
| ORG-004 | Low | Organization settings | Private repositories can be forked |
| ORG-005 | Medium | Organization settings | New repositories do not get security features by default |
| ORG-006 | Low | Organization settings | Members can publish public GitHub Pages sites |
| BP-001 | High | Branch protection | Default branch has no protection |
| BP-002 | Medium | Branch protection | Default branch accepts direct pushes (no pull request required) |
| BP-003 | Medium | Branch protection | Pull requests can merge without an approving review |
| BP-004 | Medium | Branch protection | Force pushes are allowed on the default branch |
| BP-005 | Low | Branch protection | Administrators can bypass default-branch protection |
| BP-006 | Low | Branch protection | No status checks are required before merging |
| BP-007 | Low | Branch protection | Approvals survive new commits |
| BP-008 | Info | Branch protection | Deletion is not blocked on the default branch |
| BP-009 | Info | Branch protection | No CODEOWNERS file |
| BP-010 | Low | Branch protection | Code owners are not required to approve changes |
| HYG-001 | Low | Repository hygiene | Repositories with no pushes in over a year that are not archived |
| HYG-002 | Info | Repository hygiene | Public repositories to confirm |
| SEC-001 | Critical | Code security | Open secret scanning alerts |
| SEC-002 | High | Code security | Open critical or high Dependabot alerts |
| SEC-003 | High | Code security | Open critical, high or error-level code scanning alerts |
| SEC-004 | High | Code security | Secret scanning is off |
| SEC-005 | Medium | Code security | Push protection is off |
| SEC-006 | Medium | Code security | Dependabot alerts are off |
| SEC-007 | Low | Code security | Dependabot security updates are off |
| SEC-008 | Low | Code security | Code scanning is not set up |
| SEC-009 | Low | Code security | Public repositories without a security policy |
| SEC-010 | Low | Code security | Public repositories without private vulnerability reporting |
| SEC-011 | Low | Code security | No automated dependency updates are configured |
| SEC-012 | Low | Code security | Anyone with write access can bypass push protection |
| SEC-013 | Medium | Code security | Secrets pushed past push protection and closed as test values or false positives |
| ACT-001 | High | Actions & CI/CD | Privileged workflow checks out untrusted pull request code |
| ACT-002 | High | Actions & CI/CD | Attacker-controlled text is expanded into a workflow script |
| ACT-003 | High | Actions & CI/CD | Self-hosted runners on public repositories |
| ACT-004 | Medium | Actions & CI/CD | Third-party actions are not pinned to a commit |
| ACT-005 | Medium | Actions & CI/CD | Workflow token defaults to read and write |
| ACT-006 | Medium | Actions & CI/CD | Workflows can approve pull requests |
| ACT-007 | Medium | Actions & CI/CD | Any action from any publisher is allowed to run |
| ACT-008 | Medium | Actions & CI/CD | Workflow grants `write-all` permissions |
| ACT-009 | Low | Actions & CI/CD | Workflows rely on a writable default token (no `permissions:` block) |
| ACT-010 | Low | Actions & CI/CD | Organization secrets available to every repository |
| ACT-011 | Low | Actions & CI/CD | Actions secrets unchanged for more than a year |
| ACT-012 | Low | Actions & CI/CD | Production environments without deployment protection |
| ACT-013 | Medium | Actions & CI/CD | Organization Actions defaults give workflows broad access |
| ACT-014 | High | Actions & CI/CD | Private repositories give workflows from forks secrets or a write token |
| ACT-015 | Low | Actions & CI/CD | Workflows from first-time contributors run without a maintainer's approval |
| ACT-016 | High | Actions & CI/CD | Organization runner groups let public repositories use self-hosted runners |
| INT-001 | Medium | Apps, keys & webhooks | GitHub Apps with administrative write access |
| INT-002 | Low | Apps, keys & webhooks | GitHub Apps that can write code in every repository |
| INT-003 | Medium | Apps, keys & webhooks | Deploy keys with write access |
| INT-004 | Low | Apps, keys & webhooks | Deploy keys that are old and unused |
| INT-005 | Medium | Apps, keys & webhooks | Webhooks that send events without verified TLS |
| INT-006 | Low | Apps, keys & webhooks | Webhooks without a secret |
