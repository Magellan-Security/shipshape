# Attack paths

Each check in Shipshape is rated on its own. An attack path shows how several findings combine into
one route an attacker could take, and which fix closes it. The report lists the paths after the
overview, `findings.json` has them under `attack_paths`, and the terminal summary counts them.
They come from four fixed rules over the data a scan already read: no AI, nothing sent anywhere,
and no effect on findings, the score, exit codes, baselines, SARIF or CSV.

## How to read them

- **Every step connects to the next:** each is about the same repository, job, runner group or
  person as the one after it. A path is not proof: nothing is tested, and what Shipshape could not
  read is listed as an assumption.
- **A fix is credited only if nothing goes round it.** Every way through a step is listed, whether
  or not the others are there. A fix is credited on its own only when it closes every way through
  one step, in every route, including ways that are "not settled". Otherwise the path lists the
  fixes that must go together, or says none of those Shipshape checks for is enough. The test suite
  applies each credited fix to the demo organization and checks that the path goes, and that any
  other fix leaves it listed or not assessed.
- **"Not settled" is neither a path nor its absence.** Such a way through never makes a path on its
  own, and keeps a fix for the others from being credited. A route that rests on one is listed under
  "Not fully assessed" with the reason. Shipshape does not collect team access, so where a rule
  would need it the route is not assessed.
- **Repositories the token could not see are not left out quietly.** When private or internal
  repositories were hidden from the token (or may have been), PATH-001 is listed as not fully
  assessed wherever a public repository can reach a shared self-hosted runner group, and so is
  PATH-004 wherever members read below write: a hidden repository may be the one that shares the
  runner or holds the secrets. An outside collaborator without a second factor whose access
  Shipshape cannot see keeps a "not settled" route under PATH-003.
- **Finding none does not mean there is none,** and accepting a risk (`--accept`) does not close a
  route: the step is marked accepted.

In `findings.json`, `attack_paths` has `found` (each with `id`, `steps` and their `links`, `routes`,
`assumes` and `breaks`), `not_assessed`, `limits`, `fix_first`, `rules` and `note`. A link has
`sure: false` when it is not settled, and `fixes` lists the failing checks whose fix takes it away.
Each entry in `breaks` is a set of checks that closes the path when all are fixed; a set of one is a
fix credited on its own. The report shows the first few links and routes of each path;
`findings.json` lists them all, which in a large organization can run to thousands of entries.
Routes that are not settled and differ only in where they start share one reason under
`not_assessed` (for PATH-001, one per runner group, naming the first few public repositories), and
a repository's organization secrets are one link, not one per secret.

## PATH-001: A stranger's pull request reaches private repositories through a shared runner

From anyone with a GitHub account to the code, secrets and tokens of private repositories whose jobs
run on the same machine.

1. Their code runs on a self-hosted runner of a public repository with no approval: only accounts new
   to GitHub need it (ACT-015), or only first-time contributors do (one merged change gets past
   that), or a privileged workflow that ACT-001 or ACT-002 lists runs on a self-hosted runner. A pull
   request's own workflow file can ask for any runner.
2. An organization runner group takes jobs from that repository (ACT-016) and keeps a runner between
   jobs.
3. A private or internal repository has a job that asks for a self-hosted runner, and the group is
   open to every repository.

A job counts as GitHub-hosted only when `runs-on` is one standard label such as `ubuntu-latest`; a
custom label, group, matrix or expression is not settled. Nor are a group shared by the enterprise
(its runners are not listed), a group limited to selected workflows, or the private repositories a
`selected` group allows. A runner that is in no runner group Shipshape read, and not ephemeral,
is a way through step 2 that no fix closes. **Assumes:** the jobs go to the same machine (labels are not compared) and
nothing outside GitHub wipes it.

## PATH-002: A stranger's comment or pull request changes the default branch

From anyone with a GitHub account to their own code on the default branch of a public repository.

1. They get commands into a job with the repository's own access: a line ACT-001 or ACT-002 lists,
   in a workflow started by an issue, comment or discussion. Since 2 December 2026 GitHub blocks
   `pull_request_target` in public repositories unless an Actions policy allows it, and Shipshape
   does not read those policies, so a line reached only through it is not settled; nor is one behind
   `workflow_run`, a condition, a label or a job that could not be told apart, or an expression
   Shipshape does not tie to an event (such as a wiki page name on `gollum`). ACT-001 already
   leaves out checkouts that `actions/checkout` refuses.
2. That job's token can change code: `write-all` (ACT-008), `contents: write`, or no `permissions:`
   where the default token can write (ACT-005). If the job also uses a secret, that may be a token
   that can push, so no token fix is credited.
3. The default branch takes it without a review: no protection (BP-001), direct pushes (BP-002) or no
   approval required (BP-003), with nothing else that may stop a token, such as required checks,
   signatures or a rule type Shipshape does not know. An approval a workflow may give (ACT-006) or
   that outlives new commits (BP-007) is not settled. Code owners' review counts as one more
   approval, not a guard: CODEOWNERS may leave files without an owner, and Shipshape reads only
   whether the file exists. GitHub Actions on a bypass list gets past all.

Branch protection is not credited as a fix: requiring one approval opens the ways round in step 3.
**Assumes:** nothing else in the workflow keeps outsiders out, and where a pull request's code is
checked out, a later step runs something from it.

## PATH-003: An account that can change code has no second factor

From someone who gets the password of one account listed and gets past device verification to what
it can reach: the whole organization for an owner, otherwise the code of the repositories it can
write to and the secrets their workflows can read. The password alone is not assumed to be enough.

1. The account has no second factor (IAM-002) and the organization does not require one (IAM-001).
2. It is an owner, holds an organization role with write or admin on every repository, gets write or
   admin through the base permission (IAM-006), or is an outside collaborator with write, maintain or
   admin (IAM-007).

Requiring two-factor authentication, or each person turning it on, closes the path. If members or
outside collaborators without it could not be listed, only requiring it is credited. Lowering the base
permission or a collaborator's role is not credited: write can still come through a team, which is
not collected, and a collaborator lowered from admin to write can still push. A member with none of
the access above is not assessed. **Assumes:** the password leaks, is reused or is phished; the
attacker also gets past GitHub's device verification, which can ask an account without a second
factor for an emailed code on a new device; and there is no single sign-on in front.

## PATH-004: Read access is enough to get a private repository's secrets

From any member, or someone who takes over a member's account, to the Actions secrets of the private
repositories listed. Looked for only where the base permission is below write.

1. Every member can read the repository: the base permission is read, or it is internal.
2. Members can fork private repositories (ORG-004).
3. A pull request from a fork gets its secrets with no approval (ACT-014), and the organization's
   setting does not override that. Not settled: a pull request from a fork that gets a write token
   with no approval (it may push a branch that starts a workflow with secrets), and a privileged
   workflow that ACT-001 or ACT-002 lists.
4. There are secrets: repository secrets, or organization secrets that reach it (not on the Free
   plan, where they do not reach private repositories; if the plan could not be read, they are not
   settled). Organization secrets are named in one link per repository; secrets shared with
   selected repositories are not settled, since which repositories are selected is not collected.

Turning forking off is not credited: whether forks made before that remain is not settled, so with
forking off a route that ACT-014 still opens is listed as not fully assessed.
**Assumes:** forking is not turned off in the repository itself.
