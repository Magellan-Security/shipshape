//! The reading of GitHub Actions workflow files.
//!
//! A file is first parsed as YAML ([`crate::yaml::structure`]) and written out in one plain block
//! form, with aliases expanded and flow collections, quoting, folding and explicit keys resolved.
//! The line reader below then runs on that form, and the lines it reports are mapped back to the
//! file's own ([`read`], [`analyze_read`]). A file the parser does not accept is read line by line
//! as it is, and the repository's Coverage says so; a file over the parser's limits, or a
//! JSON-style file it does not accept, is not assessed.
//!
//! The line reader follows indentation to know which job it is in and which lines are script,
//! text or structure, and recognises what the checks need (`uses:` references, triggers, scripts,
//! `permissions:`, job- and step-level `if:` fork guards). A `uses:` reference is an action
//! (`owner/repo@ref`), a Docker image, a local path (`./x`) or GitHub's self-repository form
//! (`$/x`), which names no publisher or version. Read on a file as it is (the fallback), it also
//! handles what the plain form never has: a document whose top-level keys are indented (see
//! [`dedent_root`]), one-line flow collections a few levels deep, and a `*alias` of an anchored
//! step, list of steps, `with:` mapping or one-line value. Script lines joined by a trailing
//! backslash are read as one command. It can miss a word split by a backslash, strings handed to
//! programs other than a shell or to a shell inside `$( )`, a ref set by an earlier command of a
//! chain over several lines, and values built across steps; on the fallback it can also miss
//! multi-line flow collections, quoted or folded scripts and other unusual formatting. `<<:` merge
//! keys are not read: GitHub's workflow parser does not apply them, except perhaps in a
//! `%YAML 1.1` file (see [`crate::yaml`]), which is read line by line. It does not invent findings
//! from comments or from text inside other multi-line values. For a deep workflow audit use a
//! dedicated linter.

use crate::yaml::{self, Fail, Normalized, Origin};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Uses {
    /// `./path` in the same repository.
    Local,
    /// `$/path`: GitHub's self-repository reference to an action in this
    /// repository. It names no publisher or version, so no check lists it.
    SelfRepo,
    Docker {
        image: String,
        pinned: bool,
    },
    Action {
        owner: String,
        name: String,
        reference: String,
        pinned: bool,
    },
}

#[derive(Debug, Clone, Default)]
pub struct Analysis {
    /// (line number, reference)
    pub uses: Vec<(usize, Uses)>,
    pub pull_request_target: bool,
    /// Which of `pull_request_target`, `workflow_run` and `issue_comment` start this workflow.
    pub privileged_triggers: Vec<&'static str>,
    /// Lines where a privileged workflow checks out a pull request's code.
    pub pr_head_checkouts: Vec<usize>,
    /// Those of them that cannot bring in a fork's code, because of the release
    /// of actions/checkout they use: as `uses:` names it, or as a lockfile locks
    /// it (see [`analyze_with`]). That holds on github.com.
    pub refused_checkouts: Vec<usize>,
    /// Those of them that have a fork guard, but one a deleted fork gets past.
    pub deleted_fork_checkouts: Vec<usize>,
    /// (line number, expression) where attacker-controlled text is expanded into a script.
    pub injections: Vec<(usize, String)>,
    pub has_permissions: bool,
    pub write_all: bool,
    pub self_hosted: bool,
    /// Where a privileged workflow unpacks another run's artifacts in a place
    /// that a later step of the same job runs from.
    pub artifact_downloads: Vec<ArtifactDownload>,
    /// (line, why) where `dawidd6/action-download-artifact` can take an
    /// artifact from a run in a fork, whatever starts the workflow.
    pub fork_artifacts: Vec<(usize, ForkArtifacts)>,
}

/// What fetches another run's artifacts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ArtifactSource {
    /// `actions/download-artifact` with `run-id` and `github-token`.
    DownloadArtifact,
    /// `dawidd6/action-download-artifact`, which always reads another run.
    Dawidd6,
    /// `gh run download` in a script.
    GhRunDownload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactDownload {
    pub line: usize,
    pub source: ArtifactSource,
    /// The line of the first later step of the same job that runs something,
    /// or of a later command in the download's own step (`same_step`).
    pub runs_at: usize,
    pub same_step: bool,
    /// Unpacked under the runner's temporary directory, listed only because of `zip_slip`.
    pub temp: bool,
    /// actions/download-artifact pinned to 4.0.0 to 4.1.2, whose extraction can write outside `path`.
    pub zip_slip: bool,
    /// A `with: path:` that starts with `$RUNNER_TEMP`, which an action input does not expand.
    pub literal_env: bool,
    /// dawidd6/action-download-artifact pinned to a commit or branch with no
    /// `allow_forks:`: whether that release takes artifacts from forks is not known.
    pub version_unknown: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ForkArtifacts {
    /// `allow_forks: true`.
    Allowed,
    /// v2.28.0 to v3, where `allow_forks` defaults to true, without `allow_forks: false`.
    DefaultOn,
    /// Before v2.28.0, which has no `allow_forks` input and always looks in forks.
    NoInput,
    /// From v2.28.0 or an unknown release, with `allow_forks` set to something
    /// other than `true` or `false`, such as an expression: not evaluated here.
    Unread,
}

/// Event fields an outside contributor controls. Expanding these inside a
/// script lets them run commands in the job.
const UNTRUSTED: &[&str] = &[
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.event.pull_request.head.repo.default_branch",
    "github.event.pull_request.head.repo.description",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.discussion.title",
    "github.event.discussion.body",
    "github.event.head_commit.message",
    "github.event.head_commit.author.email",
    "github.event.head_commit.author.name",
    "github.event.head_commit.committer.email",
    "github.event.head_commit.committer.name",
    "github.event.changes.title.from",
    "github.event.changes.body.from",
    "github.event.commits",
    "github.event.pages",
    "github.event.workflow_run.head_branch",
    "github.event.workflow_run.display_title",
    "github.event.workflow_run.head_commit.message",
    "github.event.workflow_run.head_commit.author.email",
    "github.event.workflow_run.head_commit.author.name",
    "github.event.workflow_run.head_commit.committer.email",
    "github.event.workflow_run.head_commit.committer.name",
    "github.event.workflow_run.head_repository.description",
    "github.event.workflow_run.pull_requests",
    "github.head_ref",
];

/// Parts of `if:` conditions (lowercased, whitespace removed, string literals
/// still quoted) that can keep a job away from pull requests opened from
/// forks. Each match is then read as a whole comparison by `guard_holds`.
const SAME_REPO_GUARDS: &[&str] = &[
    // Equal to this repository, or to one named repository.
    "head_repository.full_name==",
    "head.repo.full_name==",
    "github.repository==github.event.workflow_run.head_repository.full_name",
    "github.repository==github.event.pull_request.head.repo.full_name",
    "head.repo.fork==false",
    "head.repo.fork!=true",
    "head_repository.fork==false",
    "head_repository.fork!=true",
    "!github.event.pull_request.head.repo.fork",
    "!github.event.workflow_run.head_repository.fork",
    "workflow_run.event!='pull_request'",
    "workflow_run.event=='push'",
    "workflow_run.event=='schedule'",
];

/// The event fields a fork guard can test, written out in full: a misspelt
/// path reads a missing field, and a missing field passes `== false`.
const PR_FORK: &str = "github.event.pull_request.head.repo.fork";
const PR_NAME: &str = "github.event.pull_request.head.repo.full_name";
const RUN_FORK: &str = "github.event.workflow_run.head_repository.fork";
const RUN_NAME: &str = "github.event.workflow_run.head_repository.full_name";
const RUN_EVENT: &str = "github.event.workflow_run.event";

/// The `pull_request_target` activity types that need the pull request's fork
/// to exist. For any other, its author can delete the fork first, or have had
/// it deleted: the event then comes without a head repository, which passes
/// `head.repo.fork == false` and which actions/checkout does not refuse.
const FORK_EXISTS_TYPES: &[&str] = &["opened", "synchronize", "reopened"];

/// The releases of actions/checkout that refuse fork code, for `uses:` pinned
/// to a commit: v7.0.1, v7.0.0, v6.1.0, v5.1.0, v4.4.0, v3.7.0 and v2.8.0.
/// Any other commit is taken for one that does not, so add new releases here:
/// the commit of the tag, once `src/unsafe-pr-checkout-helper.ts` has been read there.
const REFUSING_COMMITS: &[&str] = &[
    "3d3c42e5aac5ba805825da76410c181273ba90b1",
    V7_0_0,
    "d23441a48e516b6c34aea4fa41551a30e30af803",
    "fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09",
    "11d5960a326750d5838078e36cf38b85af677262",
    "a37ce9120846195fa4ece8f58b268e6043cb2f26",
    "0717577d45739eb3c851188b29f50ed6c0b2194e",
];
const V7_0_0: &str = "9c091bb21b7c1c1d1991bb908d89e4e9dddfe3e0";

/// `ref:` expressions for which such a release refuses a fork's code, and the
/// base repository's own commit. Under the other trigger they are empty, which
/// is the base repository too.
const REFUSED_REFS: &[&str] = &[
    "github.event.pull_request.head.sha",
    "github.event.pull_request.merge_commit_sha",
    "github.event.workflow_run.head_sha",
    "github.event.workflow_run.head_commit.id",
    "github.sha",
    "github.ref",
];

/// The name of the pull request's branch. Without a `repository:` it is looked
/// up in the base repository. Before v7.0.1 and the releases made with it, a
/// name that starts with an invisible space is trimmed, and can so become a commit id.
const HEAD_BRANCHES: &[&str] = &["github.head_ref", "github.event.pull_request.head.ref", "github.event.workflow_run.head_branch"];

/// Expressions naming the head repository of a pull request, or its owner.
const FORK_REPO: &[&str] = &[
    "pull_request.head.repo.",
    "pull_request.head.user.",
    "pull_request.user.login",
    "workflow_run.head_repository.",
    // On issue_comment, the author of the pull request the comment is on.
    "issue.user.login",
];

const PR_HEAD: &[&str] = &[
    "github.event.pull_request.head.",
    "github.event.pull_request.merge_commit_sha",
    // The head commit after a push to the pull request (`synchronize`).
    "github.event.after",
    "github.event.workflow_run.head_",
    "github.head_ref",
    "refs/pull/",
];

/// Triggers that run with the base repository's secrets and token while the
/// code or text involved can come from someone outside it.
const PRIVILEGED: &[&str] = &["pull_request_target", "workflow_run", "issue_comment"];

/// Keys whose value is a script that `${{ }}` is expanded into before it runs.
const SCRIPT_KEYS: &[&str] = &["run", "script", "inlineScript"];

/// Step inputs that decide where an artifact download unpacks, and whether it
/// reads another run. `working-directory` is where `gh run download` unpacks by default.
const ARTIFACT_INPUTS: &[&str] =
    &["path", "run-id", "github-token", "skip-decompress", "run_id", "allow_forks", "skip_unpack", "working-directory"];

/// actions/download-artifact 4.0.0 to 4.1.2 extract path-traversal names
/// outside `path` (GHSA-cxww-7g56-2vh6, CVE-2024-42471; fixed in 4.1.3, which
/// the `v4` tag includes). The tags and their commits, read from the action's
/// repository; the v4.1.1 tag is annotated, and this is the commit it points to.
/// Maintenance: a new advisory for the action needs its range added here.
const ZIP_SLIP_RELEASES: &[&str] = &[
    "v4.0.0",
    "v4.1.0",
    "v4.1.1",
    "v4.1.2",
    "7a1cd3216ca9260cd8022db641d960b1db4d1be4",
    "f44cd7b40bfd40b6aa1cc1b9b5b7bf03d3c67110",
    "6b208ae046db98c579e8a3aa621ab581ff575935",
    "eaceaf801fd36c7dee90939fad912460b18a1ffe",
];

/// dawidd6/action-download-artifact releases, as (major, minor): `allow_forks`
/// exists from v2.28.0 and defaults to false from v4 (its pull request #290).
/// GHSA-5xr6-xhww-33m4 gives the affected range as `< 6`, but v4 and v5 read the
/// same default as v6, so they are not listed. Maintenance: recheck these
/// against the action's `action.yml` if the advisory or the action changes.
const DAWIDD_ALLOW_FORKS: (u32, u32) = (2, 28);
const DAWIDD_FORKS_OFF: (u32, u32) = (4, 0);

#[derive(Clone, Copy, PartialEq)]
enum Block {
    /// A `run:`/`script:` body.
    Script,
    /// A multi-line job-level `if:`.
    JobIf,
    /// A multi-line step-level `if:`.
    StepIf,
    /// A folded or literal `ref:` input of a step.
    Ref,
    /// A folded or literal `repository:` input of a step.
    Repository,
    /// A folded or literal `path:` input of a step.
    Path,
    /// A folded or literal `uses:` (`uses: >-` with the reference on the next
    /// line), read at the line of its key.
    Uses(usize),
    /// Any other multi-line value: text, not workflow structure.
    Opaque,
}

#[derive(Clone, Copy, PartialEq)]
enum Section {
    On,
    Jobs,
    Other,
}

#[derive(Default)]
struct Job {
    permissions: bool,
    /// The job-level `if:`, joined into one line.
    condition: Condition,
}

/// An `if:` condition joined into one line, and whether it was written as a
/// folded or literal block (`if: >-`), whose text is never a quoted scalar.
#[derive(Default)]
struct Condition {
    text: String,
    block: bool,
}

impl Condition {
    fn push(&mut self, text: &str) {
        // A guard written in a YAML comment guards nothing.
        self.text.push(' ');
        self.text.push_str(strip_comment(text));
    }
}

/// Events GitHub can start a workflow with, as `github.event_name` names them.
const EVENTS: &[&str] = &[
    "branch_protection_rule",
    "check_run",
    "check_suite",
    "create",
    "delete",
    "deployment",
    "deployment_status",
    "discussion",
    "discussion_comment",
    "dynamic",
    "fork",
    "gollum",
    "issue_comment",
    "issues",
    "label",
    "merge_group",
    "milestone",
    "page_build",
    "project",
    "project_card",
    "project_column",
    "public",
    "pull_request",
    "pull_request_comment",
    "pull_request_review",
    "pull_request_review_comment",
    "pull_request_target",
    "push",
    "registry_package",
    "release",
    "repository_dispatch",
    "schedule",
    "status",
    "watch",
    "workflow_call",
    "workflow_dispatch",
    "workflow_run",
];

/// True when an `if:` condition keeps fork pull requests out under every
/// privileged trigger of the workflow. An `||` could let them back in, so a
/// condition with one is not trusted. `deleted_forks`: see `guard_holds`.
fn same_repo_only(condition: &Condition, triggers: &[&str], deleted_forks: bool) -> bool {
    let trimmed = condition.text.trim();
    // A YAML escape (`\x27`, `\_`) in a double-quoted scalar can hide or make
    // a quote or a name: such a condition is not read.
    if !condition.block && trimmed.starts_with('"') && trimmed.contains('\\') {
        return false;
    }
    // GitHub ignores case in names and in string comparisons. Quotes stay, so
    // `fork != 'true'` (always true: 'true' is not the boolean) is not `fork != true`.
    let text = if condition.block { trimmed.to_string() } else { yaml_unquote(trimmed) };
    // Spaces mean nothing outside string literals, but inside one they are part of it.
    let mut inside = false;
    let squeezed: String = text
        .chars()
        .filter(|&c| {
            inside ^= c == '\'';
            inside || !c.is_whitespace()
        })
        .collect::<String>()
        .to_ascii_lowercase();
    let mut compact: &str = &squeezed;
    // `!(...)` could invert a guard, and `(...) == false` compares one.
    if ["||", "!(", "!!", ")==", ")!=", ")<", ")>", "==(", "!=("].iter().any(|s| compact.contains(s)) {
        return false;
    }
    if compact.contains("${{") {
        // Text around or between `${{ }}` makes the condition a string, which is always true.
        match compact.strip_prefix("${{").and_then(|c| c.strip_suffix("}}")) {
            Some(inner) if !inner.contains("${{") => compact = inner,
            _ => return false,
        }
    }
    // Unbalanced quotes or parentheses: a YAML comment may have cut the condition short (` #`
    // starts one in a plain value), so it guards nothing.
    if !balanced(compact) {
        return false;
    }
    // quoted[i]: byte i is inside a '...' string literal. `''` toggles twice.
    let mut inside = false;
    let quoted: Vec<bool> = compact
        .bytes()
        .map(|b| {
            inside ^= b == b'\'';
            inside
        })
        .collect();
    let bare = bare_groups(compact, &quoted);
    let guards: Vec<&str> = SAME_REPO_GUARDS
        .iter()
        .flat_map(|g| compact.match_indices(g).map(move |(i, _)| (i, i + g.len())))
        .filter(|&(i, _)| !quoted[i])
        .filter_map(|(i, end)| clause(compact, &bare, i, end))
        .collect();
    triggers.iter().all(|t| skips_event(compact, &quoted, &bare, t) || guards.iter().any(|c| guard_holds(c, t, deleted_forks)))
}

/// A YAML-quoted scalar without its quotes.
fn yaml_unquote(value: &str) -> String {
    let inner = |q: char| value.strip_prefix(q).and_then(|v| v.strip_suffix(q));
    match (inner('\''), inner('"')) {
        (Some(v), _) => v.replace("''", "'"),
        (_, Some(v)) => v.replace("\\\"", "\"").replace("\\\\", "\\"),
        _ => value.to_string(),
    }
}

/// True when `compact[from..to]` stands on its own: one operand of a chain of
/// `&&`, inside nothing but bare groups (see `bare_groups`).
fn alone(compact: &str, bare: &[bool], from: usize, to: usize) -> bool {
    let (before, after) = (&compact[..from], &compact[to..]);
    (before.is_empty() || before.ends_with("&&") || before.ends_with('('))
        && (after.is_empty() || after.starts_with("&&") || after.starts_with(')'))
        && bare.get(from).copied().unwrap_or(false)
}

/// bare[i]: every group open at byte i is a bare group, one that opens where
/// an operand of `&&` starts and closes where one ends. A group that is a
/// call's argument list (`format(...)`, `toJSON(...)`) or is compared
/// (`(...) < 1`) turns what is inside into a value, which can be true
/// whatever it says. Two passes, so a long condition stays cheap.
fn bare_groups(compact: &str, quoted: &[bool]) -> Vec<bool> {
    let bytes = compact.as_bytes();
    let opens = |i: usize| {
        let before = &compact[..i];
        before.is_empty() || before.ends_with("&&") || before.ends_with('(')
    };
    let closes = |i: usize| {
        let after = &compact[i + 1..];
        after.is_empty() || after.starts_with("&&") || after.starts_with(')')
    };
    // good[i]: the `(` at byte i opens a bare group. A `)` without its `(`
    // leaves everything before it inside something unknown.
    let (mut good, mut open, mut stray) = (vec![false; bytes.len()], Vec::new(), None);
    for i in (0..bytes.len()).filter(|&i| !quoted[i]) {
        match bytes[i] {
            b'(' => open.push(i),
            b')' => match open.pop() {
                Some(o) => good[o] = opens(o) && closes(i),
                None => stray = Some(i),
            },
            _ => {}
        }
    }
    let (mut bare, mut open, mut not_bare) = (vec![false; bytes.len()], Vec::new(), 0usize);
    for i in 0..bytes.len() {
        bare[i] = not_bare == 0 && stray.is_none_or(|s| i > s);
        if quoted[i] {
            continue;
        }
        match bytes[i] {
            b'(' => {
                not_bare += usize::from(!good[i]);
                open.push(good[i]);
            }
            b')' => not_bare -= usize::from(open.pop() == Some(false)),
            _ => {}
        }
    }
    bare
}

/// The whole comparison around `compact[start..end]`, with both operands, or
/// None when it is not a condition of its own.
fn clause<'a>(compact: &'a str, bare: &[bool], start: usize, end: usize) -> Option<&'a str> {
    let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | '[' | ']');
    // By characters: a multi-byte character can stand right before the field.
    let from = compact[..start].char_indices().rev().find(|&(_, c)| !part(c)).map_or(0, |(i, c)| i + c.len_utf8()).min(start);
    let rest = &compact[end..];
    let to = match rest.strip_prefix('\'') {
        // A string literal operand, quotes included.
        Some(literal) => literal.find('\'').map_or(compact.len(), |i| end + i + 2),
        None => rest.find(|c| !part(c)).map_or(compact.len(), |i| end + i),
    };
    alone(compact, bare, from, to).then(|| &compact[from..to])
}

/// True when the condition asks for another event by name, so the job does
/// not run for `trigger` at all. Only a quoted name counts: `== env.EVENT`
/// could hold any event. The name must be exactly an event's: `!= 'push '`
/// is true for every event, and `== 'push '` asks for none.
fn skips_event(compact: &str, quoted: &[bool], bare: &[bool], trigger: &str) -> bool {
    const NAME: &str = "github.event_name";
    compact.match_indices(NAME).filter(|&(i, _)| !quoted[i]).any(|(i, _)| {
        let rest = &compact[i + NAME.len()..];
        let Some((equal, rest)) = rest.strip_prefix("==").map(|r| (true, r)).or_else(|| rest.strip_prefix("!=").map(|r| (false, r))) else {
            return false;
        };
        let Some((name, after)) = rest.strip_prefix('\'').and_then(|r| r.split_once('\'')) else {
            return false;
        };
        // `compact` is lowercased, so the comparison ignores case as GitHub's does.
        let skips = if equal { name != trigger && EVENTS.contains(&name) } else { name == trigger };
        skips && alone(compact, bare, i, compact.len() - after.len())
    })
}

/// True when one guard keeps forks out of a run started by `trigger`.
///
/// An event field that the trigger's payload does not have is null, and
/// GitHub's loose comparison makes `null == false`, `null != true` and `!null`
/// all true: such a guard lets every run through. Only `pull_request_target`
/// carries `github.event.pull_request`, and only `workflow_run` carries
/// `github.event.workflow_run`.
///
/// The same goes for a pull request whose fork has been deleted: its
/// `head.repo` is null, and so is `head.repo.fork`. With `deleted_forks` the
/// workflow can be started for one, so that flag keeps nothing out. The name
/// does: null never equals it.
fn guard_holds(clause: &str, trigger: &str, deleted_forks: bool) -> bool {
    let (pr, run) = (trigger == "pull_request_target", trigger == "workflow_run");
    let pr_flag = pr && !deleted_forks;
    if let Some(field) = clause.strip_prefix('!') {
        return (field == PR_FORK && pr_flag) || (field == RUN_FORK && run);
    }
    let Some(op) = clause.find("==").into_iter().chain(clause.find("!=")).min() else {
        return false;
    };
    let (left, equal, right) = (&clause[..op], clause[op..].starts_with("=="), &clause[op + 2..]);
    let (field, other) = if [PR_FORK, PR_NAME, RUN_FORK, RUN_NAME, RUN_EVENT].contains(&left) { (left, right) } else { (right, left) };
    let repository = matches!(other, "github.repository" | "github.event.repository.full_name")
        || (other.len() > 2 && other.starts_with('\'') && other.ends_with('\'') && other.contains('/'));
    match (field, equal, other) {
        // A missing field is never equal to a repository name or an event
        // name, so these hold whatever the trigger.
        (PR_NAME | RUN_NAME, true, _) if repository => true,
        (RUN_EVENT, true, "'push'" | "'schedule'") => true,
        (PR_NAME, true, "github.event.pull_request.base.repo.full_name") => pr,
        (RUN_NAME, true, "github.event.workflow_run.repository.full_name") => run,
        (PR_FORK, true, "false") | (PR_FORK, false, "true") => pr_flag,
        (RUN_FORK, true, "false") | (RUN_FORK, false, "true") => run,
        (RUN_EVENT, false, "'pull_request'") => run,
        _ => false,
    }
}

/// Where a possible checkout of pull request code was seen.
#[derive(Clone)]
struct Checkout {
    line: usize,
    job: Option<usize>,
    /// Set for a `ref:` input: it only counts in a step that uses actions/checkout.
    step: Option<usize>,
    /// Set when the ref comes from another step or job: it only counts if the
    /// workflow handles a pull request head somewhere.
    indirect: bool,
    /// Set when the ref is `${{ env.NAME }}`: it only counts if an `env:`
    /// entry of that name is assigned from a pull request head value.
    via_env: Option<String>,
    /// Set for a `repository:` input naming the pull request's head repository.
    fork_repo: bool,
    /// The step it is in, for a step-level `if:` guard.
    at_step: usize,
}

impl Checkout {
    /// A checkout run by a script line, or derived from one.
    fn script(line: usize, job: Option<usize>, at_step: usize) -> Self {
        Checkout { line, job, step: None, indirect: false, via_env: None, fork_repo: false, at_step }
    }
}

#[derive(Default)]
struct State {
    jobs: Vec<Job>,
    checkouts: Vec<Checkout>,
    /// Counts steps, so a `ref:` can be matched to the `uses:` beside it.
    step: usize,
    checkout_steps: HashSet<usize>,
    /// What decides whether actions/checkout refuses fork code, by step:
    /// `uses`, `ref` and `repository`.
    inputs: HashMap<usize, Vec<(&'static str, String)>>,
    /// True once any pull request head value appears in the workflow.
    handles_pr_head: bool,
    /// Names of `env:` entries assigned from a pull request head value.
    head_env: Vec<String>,
    /// `git fetch`/`git checkout` of a shell variable: (line, job, step, script text)
    git_var_checkouts: Vec<(usize, Option<usize>, usize, String)>,
    /// Step-level `if:` conditions by step, each joined into one line.
    step_conditions: HashMap<usize, Condition>,
    /// `${{ env.NAME }}` used in a script: (line, name, expression)
    env_refs: Vec<(usize, String, String)>,
    /// Names of `env:` entries assigned from attacker-controlled fields.
    tainted_env: Vec<String>,
    /// YAML anchors on a step (`- &co`) or a list of steps (`steps: &s`):
    /// name -> (first step, last step once the list has ended).
    anchors: HashMap<String, (usize, Option<usize>)>,
    /// `*name` aliases repeating anchored steps: (line, job, first step, last step).
    aliases: Vec<(usize, Option<usize>, usize, usize)>,
    /// Anchors on a `with:` mapping (`with: &w`): name -> the step they are in.
    with_anchors: HashMap<String, usize>,
    /// `with: *w` aliases repeating those inputs: (line, job, step, anchored step).
    with_aliases: Vec<(usize, Option<usize>, usize, usize)>,
    /// Steps that run something, in order: (line, job, step, what).
    runners: Vec<(usize, Option<usize>, usize, Runs)>,
    gh_downloads: Vec<GhDownload>,
    /// Steps whose script changes into the runner's temporary directory.
    temp_dirs: HashSet<usize>,
}

/// `gh run download` in a script.
struct GhDownload {
    line: usize,
    job: Option<usize>,
    step: usize,
    dir: String,
    /// The script has changed into the runner's temporary directory before it.
    in_temp: bool,
    /// The first later command of the same step that runs something.
    then: Option<usize>,
}

/// How a step runs something.
#[derive(Clone, Copy, PartialEq)]
enum Runs {
    Script,
    /// `uses: ./...`
    Local,
    /// Any other `uses:`.
    Action,
}

impl State {
    fn alias(&mut self, line: usize, name: &str) {
        if let Some(&(first, last)) = self.anchors.get(name) {
            self.aliases.push((line, self.jobs.len().checked_sub(1), first, last.unwrap_or(self.step)));
        }
    }

    fn input(&mut self, key: &'static str, value: &str) {
        self.inputs.entry(self.step).or_default().push((key, value.to_string()));
    }

    fn runs(&mut self, line: usize, what: Runs) {
        self.runners.push((line, self.jobs.len().checked_sub(1), self.step, what));
    }
}

/// A workflow written as a JSON document (valid YAML that the line reader would misread): its
/// first line that is not blank or a comment starts with `{`.
pub fn json_style(text: &str) -> bool {
    text.trim_start_matches('\u{feff}')
        .split(['\n', '\r'])
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .is_some_and(|l| l.starts_with('{'))
}

/// The text with its top-level keys moved to the first column. A document may indent its root
/// mapping (`---` then `  on:` and `  jobs:`), which is valid YAML that GitHub runs, while the
/// readers here take a top-level key to start at column 0. The indentation of the first line
/// with content (not blank, a comment, `---`, `...` or a `%` directive) is taken off every line
/// indented at least that much, so line numbers stay the same. Unchanged when it is 0.
pub fn dedent_root(text: &str) -> String {
    let body = text.trim_start_matches('\u{feff}');
    let spaces = |l: &str| l.len() - l.trim_start_matches(' ').len();
    let content = |l: &&str| {
        let t = l.trim();
        !t.is_empty() && !t.starts_with('#') && !t.starts_with("---") && !t.starts_with("...") && !t.starts_with('%')
    };
    let base = body.lines().find(content).map_or(0, spaces);
    if base == 0 {
        return text.to_string();
    }
    let mut out = body.lines().map(|l| if spaces(l) >= base { &l[base..] } else { l }).collect::<Vec<_>>().join("\n");
    out.push('\n');
    out
}

/// How a workflow file is read.
#[derive(Debug, Clone)]
pub enum Reading {
    /// Parsed as YAML: the readers run on the plain form, and its lines map back to the file's.
    Parsed(Normalized),
    /// Shipshape's parser did not accept it: read line by line as it is.
    Lines,
    /// Not assessed.
    Unread(Unread),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unread {
    /// Over the parser's size, depth or alias limits, or a circular alias.
    Limits,
    /// Written as JSON in a form the parser does not accept: the line reader would misread it.
    Json,
}

/// Parse a workflow file once; [`analyze_read`] and `paths::jobs::read_with` take the result.
pub fn read(text: &str) -> Reading {
    match yaml::structure(text) {
        Ok(n) => Reading::Parsed(n),
        Err(Fail::TooLarge(_)) => Reading::Unread(Unread::Limits),
        Err(Fail::Invalid(why)) if why == yaml::CIRCULAR => Reading::Unread(Unread::Limits),
        Err(Fail::Invalid(_)) if json_style(text) => Reading::Unread(Unread::Json),
        Err(Fail::Invalid(_)) => Reading::Lines,
    }
}

pub fn analyze(text: &str) -> Analysis {
    analyze_with(text, &|reference| Some(reference.to_string()))
}

/// [`analyze`] where what runs for `actions/checkout@{ref}` may not be what `uses:` names:
/// `checkout` maps the ref as written to the ref or commit that runs, or to None when that is not
/// known (a workflow dependency lockfile decides it). Only `refused_checkouts` depends on it.
/// Empty for a file that is not assessed ([`Reading::Unread`]).
pub fn analyze_with(text: &str, checkout: &dyn Fn(&str) -> Option<String>) -> Analysis {
    analyze_read(text, &read(text), checkout).unwrap_or_default()
}

/// [`analyze_with`] on a file already [`read`]: None when it is not assessed.
pub fn analyze_read(text: &str, reading: &Reading, checkout: &dyn Fn(&str) -> Option<String>) -> Option<Analysis> {
    match reading {
        Reading::Parsed(n) => Some(remap(analyze_lines(&n.text, checkout), n)),
        Reading::Lines => Some(analyze_lines(text, checkout)),
        Reading::Unread(_) => None,
    }
}

/// Move every finding from a line of the plain form to the file's line it came from. What an
/// alias brought in is reported at the alias, unless the same finding is already reported where
/// the anchored text is written and in the same job: an aliased step is listed once, where it is
/// written, when its own job lists it there. An alias in another job is a finding of its own,
/// since that job can differ in its gates, runner and secrets.
fn remap(mut a: Analysis, n: &Normalized) -> Analysis {
    let jobs = jobs_of(&n.text);
    let jobs = jobs.as_slice();
    a.uses = place(std::mem::take(&mut a.uses), n, jobs, |u| &mut u.0, |u| u.1.clone());
    // A checkout is the same finding only with the same verdict: an aliased `ref:` handed to
    // another release of actions/checkout is its own.
    let checkouts: Vec<(usize, bool, bool)> =
        a.pr_head_checkouts.iter().map(|&l| (l, a.refused_checkouts.contains(&l), a.deleted_fork_checkouts.contains(&l))).collect();
    let checkouts = place(checkouts, n, jobs, |c| &mut c.0, |c| (c.1, c.2));
    a.pr_head_checkouts = checkouts.iter().map(|c| c.0).collect();
    a.refused_checkouts = checkouts.iter().filter(|c| c.1).map(|c| c.0).collect();
    a.deleted_fork_checkouts = checkouts.iter().filter(|c| c.2).map(|c| c.0).collect();
    for list in [&mut a.pr_head_checkouts, &mut a.refused_checkouts, &mut a.deleted_fork_checkouts] {
        list.dedup();
    }
    a.injections = place(std::mem::take(&mut a.injections), n, jobs, |i| &mut i.0, |i| i.1.clone());
    a.fork_artifacts = place(std::mem::take(&mut a.fork_artifacts), n, jobs, |f| &mut f.0, |f| f.1);
    for d in a.artifact_downloads.iter_mut() {
        d.runs_at = n.origin(d.runs_at).report;
    }
    let key = |d: &ArtifactDownload| (d.source, d.same_step, d.temp, d.zip_slip, d.literal_env, d.version_unknown);
    a.artifact_downloads = place(std::mem::take(&mut a.artifact_downloads), n, jobs, |d| &mut d.line, key);
    a
}

/// The job each line of the plain form is in, as the index of the line of its key, for lines
/// counted from 0. In that form a job's key is the only text two spaces in under a top-level
/// `jobs:` (script lines are deeper), and an empty line belongs to what is around it.
fn jobs_of(text: &str) -> Vec<Option<usize>> {
    let (mut in_jobs, mut job) = (false, None);
    text.split('\n')
        .enumerate()
        .map(|(i, l)| {
            if l.is_empty() {
            } else if !l.starts_with(' ') {
                in_jobs = l == "jobs:";
                job = None;
            } else if in_jobs && l.starts_with("  ") && !l[2..].starts_with(' ') {
                job = Some(i);
            }
            job
        })
        .collect()
}

/// See [`remap`]. `line` gives an item's line, `key` what makes two items at a line the same
/// finding.
fn place<T, K: std::hash::Hash + Eq>(
    items: Vec<T>,
    n: &Normalized,
    jobs: &[Option<usize>],
    line: impl Fn(&mut T) -> &mut usize,
    key: impl Fn(&T) -> K,
) -> Vec<T> {
    let job = |at: usize| jobs.get(at.wrapping_sub(1)).copied().flatten();
    let placed: Vec<(Origin, Option<usize>, T)> = items
        .into_iter()
        .map(|mut t| {
            let at = line(&mut t);
            let (origin, job) = (n.origin(*at), job(*at));
            *at = origin.report;
            (origin, job, t)
        })
        .collect();
    // Each line's own (not aliased) findings, by job, line and finding.
    let own: HashSet<(Option<usize>, usize, K)> =
        placed.iter().filter(|(o, _, _)| !o.via_alias).map(|(o, j, t)| (*j, o.report, key(t))).collect();
    let mut out: Vec<T> = Vec::with_capacity(placed.len());
    for (o, j, mut t) in placed {
        let k = key(&t);
        if o.via_alias && own.contains(&(j, o.written, k)) {
            continue;
        }
        let at = *line(&mut t);
        if out.last_mut().is_some_and(|prev| *line(prev) == at && key(prev) == key(&t)) {
            continue;
        }
        out.push(t);
    }
    out
}

/// The line reader: [`analyze_with`] on text as it is, without parsing it first.
fn analyze_lines(text: &str, checkout: &dyn Fn(&str) -> Option<String>) -> Analysis {
    let mut a = Analysis::default();
    let mut st = State::default();
    // (indentation of the key that owns the block, what the block is)
    let mut block: Option<(usize, Block)> = None;
    let mut section = Section::Other;
    let mut top_level_permissions = false;
    let (mut job_indent, mut job_key_indent): (Option<usize>, Option<usize>) = (None, None);
    let mut env_indent: Option<usize> = None;
    let mut on_child_indent: Option<usize> = None;
    // The current job's `steps:` list: (indentation of `steps:`, and of the
    // dash and the keys of its items once one is seen).
    let mut steps: Option<(usize, Option<(usize, usize)>)> = None;
    // A job's `defaults:` holds shell settings, not scripts.
    let mut defaults_indent: Option<usize> = None;
    // The indentation of a step's dash written alone on its line (`-`, `- &co`).
    let mut pending_dash: Option<usize> = None;
    // The anchor of the current job's `steps:` list, until the list ends.
    let mut steps_anchor: Option<String> = None;

    // YAML breaks lines at CR, LF or CRLF.
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    let text = dedent_root(&text);
    let text = text.as_str();
    let scalars = scalar_anchors(text);
    let lines: Vec<&str> = text.trim_start_matches('\u{feff}').lines().collect();
    // The first line after the script command being read.
    let mut command_end = 0;
    for (idx, &raw) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let indent = raw.len() - raw.trim_start().len();
        let trimmed = raw.trim();

        if let Some((key_indent, kind)) = block {
            if trimmed.is_empty() || indent > key_indent {
                match kind {
                    Block::Script => {
                        scan_expressions(trimmed, line_no, &mut a, &mut st);
                        if idx >= command_end {
                            let command = command_lines(&lines[idx..], key_indent);
                            command_end = idx + command.len();
                            scan_command(&command, line_no, &mut st);
                        }
                    }
                    Block::JobIf => note_guard(trimmed, &mut st),
                    Block::StepIf => note_step_guard(trimmed, &mut st),
                    Block::Ref => apply("ref", trimmed, line_no, &mut a, &mut st),
                    Block::Repository => apply("repository", trimmed, line_no, &mut a, &mut st),
                    Block::Path if !trimmed.is_empty() => st.input("path", trimmed),
                    Block::Path => {}
                    // A reference is one word, so its first line is all of it.
                    Block::Uses(key_line) if !trimmed.is_empty() => {
                        apply("uses", trimmed, key_line, &mut a, &mut st);
                        block = Some((key_indent, Block::Opaque));
                    }
                    Block::Uses(_) => {}
                    Block::Opaque => {}
                }
                continue;
            }
            block = None;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if PR_HEAD.iter().any(|p| trimmed.contains(p)) {
            st.handles_pr_head = true;
        }
        if env_indent.is_some_and(|e| indent <= e) {
            env_indent = None;
        }
        if defaults_indent.is_some_and(|d| indent <= d) {
            defaults_indent = None;
        }

        let (mut item, key_indent, in_list) = match trimmed.strip_prefix("- ") {
            // The item's keys line up with its first key, however wide the dash gap is.
            Some(rest) => (rest.trim_start(), indent + 2 + (rest.len() - rest.trim_start().len()), true),
            None => (trimmed, indent, false),
        };
        // `- &co` alone, or before a flow mapping, anchors the step. In
        // `- &r run: |` the anchor belongs to the key `run`, and the step's
        // keys line up with the `&`.
        let mut anchor = None;
        if in_list && (item.starts_with('&') || item.starts_with('!')) {
            let rest = strip_node_props(strip_comment(item));
            if rest.is_empty() || rest.starts_with('{') {
                anchor = item.strip_prefix('&').and_then(|a| a.split_whitespace().next()).map(str::to_string);
            }
            item = rest;
        }
        let counts_step = env_indent.is_none() && section == Section::Jobs;
        if (in_list || trimmed == "-") && counts_step {
            st.step += 1;
            if let Some(name) = anchor {
                st.with_anchors.remove(&name);
                st.anchors.insert(name, (st.step, Some(st.step)));
            }
        }
        if trimmed == "-" || (in_list && item.is_empty()) {
            // A list item whose keys start on the next line.
            if counts_step && steps.is_some_and(|(s, _)| indent >= s) {
                pending_dash = Some(indent);
            }
            continue;
        }
        let pair = split_key(item);

        if indent == 0 && in_list && section == Section::On {
            // `on:` followed by a list at the same indentation.
        } else if indent == 0 {
            on_child_indent = None;
            section = match pair.as_ref().map(|(k, _)| k.as_str()) {
                Some("on") => Section::On,
                Some("jobs") => Section::Jobs,
                _ => Section::Other,
            };
            (job_indent, job_key_indent) = (None, None);
        } else if section == Section::Jobs {
            let level = *job_indent.get_or_insert(indent);
            if indent == level {
                // Every key here names a job, whatever its value: `build: &build`,
                // or a whole job written as a flow mapping on one line.
                if pair.is_some() {
                    st.jobs.push(Job::default());
                    job_key_indent = None;
                    // A `ref:` outside any step of this job must not pair with the
                    // last step of the job before.
                    st.step += 1;
                }
            } else if job_key_indent.is_none() {
                job_key_indent = Some(indent);
            }
        }
        if section == Section::On && indent > 0 {
            on_child_indent.get_or_insert(indent);
        }
        // Event names sit directly under `on:`; deeper lists are branches and paths.
        let at_event_level = section == Section::On && (indent == 0 || on_child_indent == Some(indent));
        let in_step = section == Section::Jobs && job_key_indent.is_some_and(|k| key_indent > k);
        let at_job_level = section == Section::Jobs && !in_list && job_key_indent == Some(indent) && !st.jobs.is_empty();
        // A list can sit at the indentation of its key.
        if steps.is_some_and(|(s, _)| indent < s || (indent == s && !in_list)) {
            steps = None;
            if let Some(range) = steps_anchor.take().and_then(|name| st.anchors.get_mut(&name)) {
                range.1 = Some(st.step);
            }
        }
        let dash = pending_dash.take();
        if let Some((_, items)) = steps.as_mut() {
            if in_list && items.is_none_or(|(dash, _)| dash == indent) {
                *items = Some((indent, key_indent));
            }
            // The first key under a dash that stood alone.
            if let Some(dash) = dash.filter(|&d| !in_list && indent > d && items.is_none_or(|(i, _)| i == d)) {
                *items = Some((dash, indent));
            }
            if in_list && item.starts_with('*') {
                st.alias(line_no, strip_comment(&item[1..]));
            }
        }
        if at_job_level && pair.as_ref().is_some_and(|(k, _)| k == "steps") {
            steps = Some((indent, None));
            let value = pair.as_ref().map_or("", |(_, v)| strip_comment(v));
            if let Some(name) = value.strip_prefix('&').and_then(|a| a.split_whitespace().next()) {
                st.anchors.insert(name.to_string(), (st.step + 1, None));
                steps_anchor = Some(name.to_string());
            } else if let Some(name) = value.strip_prefix('*') {
                st.alias(line_no, name.trim());
            }
        }
        // A step's inputs are text for an action: the runner is chosen outside them.
        let in_steps = steps.is_some();
        // A key of a step itself, not of its `with:` or `env:`.
        let at_step_level = env_indent.is_none() && steps.is_some_and(|(_, items)| items.is_some_and(|(_, k)| k == key_indent));

        let Some((key, value)) = pair else {
            // A bare list item or a flow mapping. In a flow list over several
            // lines each item ends with a comma, and each mapping is a step.
            let bare = strip_comment(item).trim_end_matches(',').trim_end();
            if in_steps && !in_list && bare.starts_with('{') && counts_step {
                st.step += 1;
            }
            if at_event_level {
                note_triggers(bare, &mut a);
            }
            if !in_steps && mentions(bare, "self-hosted") {
                a.self_hosted = true;
            }
            // A bare `- {...}` item has already counted as a step.
            apply_flow("", bare, line_no, &mut a, &mut st, 0);
            continue;
        };
        // `uses: *co`, `ref: *sha`: an alias of an anchored one-line value is that value.
        let aliased = strip_comment(value).strip_prefix('*').and_then(|name| scalars.get(name.trim()));
        let raw_value = aliased.map_or(value, String::as_str);
        // `&anchor |` and `!!str >-` are block scalars, and `env: &e` is a mapping.
        let value = strip_node_props(strip_comment(raw_value));
        let in_env = env_indent.is_some();
        if let Some(name) = raw_value.strip_prefix('&').and_then(|n| n.split_whitespace().next()) {
            if key == "with" && !in_env && section == Section::Jobs {
                st.with_anchors.insert(name.to_string(), st.step);
            } else {
                // The last anchor of a name is the one that counts.
                st.with_anchors.remove(name);
            }
        }
        if at_job_level && key == "defaults" {
            defaults_indent = Some(indent);
        }
        let in_defaults = defaults_indent.is_some();

        if in_env {
            if has_untrusted(raw_value) {
                st.tainted_env.push(key.clone());
            }
            if PR_HEAD.iter().any(|p| raw_value.contains(p)) {
                st.head_env.push(key.clone());
            }
        }
        if !in_env
            && !in_steps
            && !matches!(key.as_str(), "name" | "description" | "if" | "run" | "script" | "inlineScript")
            && mentions(value, "self-hosted")
        {
            a.self_hosted = true;
        }
        if at_event_level {
            if indent == 0 {
                note_triggers(value, &mut a);
            } else {
                note_triggers(&key, &mut a);
            }
        }

        // `run`/`script` are scripts inside a step, not as a job id or an env name.
        let is_script = in_step && !in_env && !in_defaults && SCRIPT_KEYS.contains(&key.as_str());
        if is_script && key == "run" {
            st.runs(line_no, Runs::Script);
        }
        if value.starts_with('|') || value.starts_with('>') {
            let kind = if is_script {
                Block::Script
            } else if key == "if" && at_job_level {
                Block::JobIf
            } else if key == "if" && at_step_level {
                Block::StepIf
            } else if key == "ref" && in_step && !in_env {
                Block::Ref
            } else if key == "repository" && in_step && !in_env {
                Block::Repository
            } else if key == "path" && in_step && !in_env {
                Block::Path
            } else if key == "uses" && section == Section::Jobs && !in_env && !in_defaults {
                Block::Uses(line_no)
            } else {
                Block::Opaque
            };
            // A download input written as a block scalar (`allow_forks: >-`) is
            // not read. A marker value keeps it from counting as unset, so
            // `allow_forks` is listed as not worked out rather than passed.
            if kind == Block::Opaque && in_step && !in_env && !in_defaults {
                if let Some(input) = ARTIFACT_INPUTS.iter().find(|i| **i == key && **i != "working-directory") {
                    st.input(input, "|");
                }
            }
            // A block condition's text is never a quoted scalar.
            match kind {
                Block::JobIf => st.jobs.last_mut().into_iter().for_each(|j| j.condition.block = true),
                Block::StepIf => st.step_conditions.entry(st.step).or_default().block = true,
                _ => {}
            }
            block = Some((key_indent, kind));
            continue;
        }

        match key.as_str() {
            "if" if at_job_level => {
                note_guard(raw_value, &mut st);
                // A plain scalar can continue on following, more indented lines.
                block = Some((key_indent, Block::JobIf));
            }
            "if" if at_step_level => {
                note_step_guard(raw_value, &mut st);
                block = Some((key_indent, Block::StepIf));
            }
            "permissions" if indent == 0 || at_job_level => {
                if indent == 0 {
                    top_level_permissions = true;
                } else if let Some(job) = st.jobs.last_mut() {
                    job.permissions = true;
                }
                if unquote(value) == "write-all" {
                    a.write_all = true;
                }
            }
            "env" if value.is_empty() => env_indent = Some(key_indent),
            _ if is_script => {
                // The whole value is script: a ` #` in it is not a YAML comment.
                scan_script(raw_value, line_no, &mut a, &mut st);
                block = Some((key_indent, Block::Script));
            }
            // A custom shell is a command template: `${{ }}` in it runs like a script.
            "shell" if in_defaults => {
                for expr in expressions(raw_value) {
                    if value_operands(&normalize(expr)).any(untrusted_operand) {
                        a.injections.push((line_no, expr.to_string()));
                    }
                }
            }
            _ if in_env || in_defaults => {}
            _ => apply(&key, value, line_no, &mut a, &mut st),
        }
        if !in_env && !in_defaults {
            apply_flow(&key, value, line_no, &mut a, &mut st, 0);
        }
    }

    // Every job must declare permissions for the workflow to count as covered.
    // An empty file runs nothing, so there is nothing to grant.
    a.has_permissions = top_level_permissions || text.trim().is_empty() || (!st.jobs.is_empty() && st.jobs.iter().all(|j| j.permissions));
    a.pull_request_target = a.privileged_triggers.contains(&"pull_request_target");
    if !a.privileged_triggers.is_empty() {
        // Sets, so the work grows with the size of the file and not with entries times lines.
        let head_vars: HashSet<&str> = st.head_env.iter().map(String::as_str).collect();
        let head_env: HashSet<String> = st.head_env.iter().map(|h| h.to_ascii_lowercase()).collect();
        for (line, job, step, script) in &st.git_var_checkouts {
            if shell_vars(script).iter().any(|v| head_vars.contains(v)) {
                st.checkouts.push(Checkout::script(*line, *job, *step));
            }
        }
        let comment = a.privileged_triggers.contains(&"issue_comment");
        // A pull request head as far as its value goes, wherever it is used.
        let is_head = |c: &Checkout| {
            (!c.indirect || st.handles_pr_head || comment)
                // `env:` entries are collected over the whole file, so where they are defined does not matter.
                // This over-approximates: an entry in one job's env also counts for another job.
                && c.via_env.as_ref().is_none_or(|n| head_env.contains(&n.to_ascii_lowercase()))
        };
        // `with: *w` hands the anchored step's inputs to another step: one checkout, at the alias.
        let head_inputs: HashSet<usize> = st.checkouts.iter().filter(|c| is_head(c)).filter_map(|c| c.step).collect();
        let repeated = st.with_aliases.iter().filter(|(.., anchored)| head_inputs.contains(anchored));
        let repeated: Vec<Checkout> =
            repeated.map(|&(line, job, step, _)| Checkout { step: Some(step), ..Checkout::script(line, job, step) }).collect();
        st.checkouts.extend(repeated);
        // Steps where actions/checkout keeps a fork's code out, whatever the trigger.
        let refusing: HashSet<usize> = if opts_out(&lines) || (a.pull_request_target && other_types(&lines, FORK_EXISTS_TYPES)) {
            HashSet::new()
        } else {
            let refuses = |inputs: &[(&str, String)]| a.privileged_triggers.iter().all(|t| refuses_fork(inputs, t, checkout));
            st.inputs.iter().filter(|(_, inputs)| refuses(inputs)).map(|(step, _)| *step).collect()
        };
        let reported = |deleted_forks: bool, refusing: &HashSet<usize>| -> Vec<usize> {
            let same_repo = |c: &Condition| same_repo_only(c, &a.privileged_triggers, deleted_forks);
            // A job limited to branches of this repository cannot be reached from a fork.
            let guarded_jobs: Vec<bool> = st.jobs.iter().map(|j| same_repo(&j.condition)).collect();
            let guarded = |job: Option<usize>| job.and_then(|j| guarded_jobs.get(j).copied()).unwrap_or(false);
            // So is a step with such a guard of its own.
            let guarded_steps: HashSet<usize> = st.step_conditions.iter().filter(|(_, c)| same_repo(c)).map(|(s, _)| *s).collect();
            // Everything but the job's own guard.
            let counts = |c: &Checkout| {
                !guarded_steps.contains(&c.at_step)
                    && c.step.is_none_or(|s| st.checkout_steps.contains(&s) && !refusing.contains(&s))
                    && is_head(c)
            };
            let found: Vec<&Checkout> = st.checkouts.iter().filter(|c| !guarded(c.job) && counts(c)).collect();
            // A step with a head `ref:` is reported at the ref, not again at its `repository:`.
            let ref_steps: HashSet<usize> = found.iter().filter(|c| !c.fork_repo).filter_map(|c| c.step).collect();
            let mut lines: Vec<usize> =
                found.iter().filter(|c| !c.fork_repo || c.step.is_none_or(|s| !ref_steps.contains(&s))).map(|c| c.line).collect();
            // A `*alias` repeats the anchored steps, checkouts included, in its own job:
            // reported once at the alias if any of those steps checks out the head.
            // Looked up in a sorted list, so many aliases of many checkouts stay cheap.
            let mut steps: Vec<usize> = st.checkouts.iter().filter(|c| counts(c)).map(|c| c.at_step).collect();
            steps.sort_unstable();
            for &(line, job, first, last) in &st.aliases {
                let i = steps.partition_point(|&s| s < first);
                if !guarded(job) && steps.get(i).is_some_and(|&s| s <= last) {
                    lines.push(line);
                }
            }
            lines.sort_unstable();
            lines.dedup();
            lines
        };
        let none = HashSet::new();
        let checkouts = reported(false, &none);
        // By line, so one that also holds a checkout that is not refused stays out.
        let let_in = reported(false, &refusing);
        a.refused_checkouts = checkouts.iter().copied().filter(|l| let_in.binary_search(l).is_err()).collect();
        if a.pull_request_target && other_types(&lines, FORK_EXISTS_TYPES) {
            a.pr_head_checkouts = reported(true, &none);
            a.deleted_fork_checkouts = a.pr_head_checkouts.iter().copied().filter(|l| checkouts.binary_search(l).is_err()).collect();
        } else {
            a.pr_head_checkouts = checkouts;
        }
    }
    let deleted_forks = a.pull_request_target && other_types(&lines, FORK_EXISTS_TYPES);
    artifact_downloads(&mut a, &st, deleted_forks);
    let tainted_env: HashSet<String> = st.tainted_env.iter().map(|t| t.to_ascii_lowercase()).collect();
    for (line, name, expr) in st.env_refs {
        if tainted_env.contains(&name.to_ascii_lowercase()) {
            a.injections.push((line, expr));
        }
    }
    a.injections.sort();
    a
}

/// True when a line seems to set `allow-unsafe-pr-checkout`, to anything but
/// `false`. Read over the whole file, so no way of writing it is missed.
fn opts_out(lines: &[&str]) -> bool {
    const INPUT: &str = "allow-unsafe-pr-checkout";
    lines.iter().map(|l| strip_comment(l.trim()).to_ascii_lowercase()).any(|l| {
        let off = split_key(&l).is_some_and(|(key, value)| key == INPUT && unquote(value) == "false");
        l.contains(INPUT) && !off
    })
}

/// True when a step is an actions/checkout that cannot bring a fork's code
/// into a run started by `trigger`: it refuses to, or looks in the base
/// repository. See https://github.com/actions/checkout/blob/v7.0.1/src/unsafe-pr-checkout-helper.ts
fn refuses_fork(inputs: &[(&str, String)], trigger: &str, checkout: &dyn Fn(&str) -> Option<String>) -> bool {
    // It refuses nothing on issue_comment.
    let head_repository = match trigger {
        "pull_request_target" => PR_NAME,
        "workflow_run" => RUN_NAME,
        _ => return false,
    };
    let get = |key: &str| inputs.iter().filter(|(k, _)| *k == key).map(|(_, v)| v.as_str()).collect::<Vec<&str>>();
    let (uses, refs, repositories) = (get("uses"), get("ref"), get("repository"));
    // Anything twice is two steps that were not told apart.
    if uses.len() != 1 || refs.len() > 1 || repositories.len() > 1 || refs.len() + repositories.len() == 0 {
        return false;
    }
    let reference = match parse_uses(uses[0]) {
        Some(Uses::Action { name, reference, .. }) if name.eq_ignore_ascii_case("actions/checkout") => match checkout(&reference) {
            Some(runs) => runs.to_ascii_lowercase(),
            None => return false,
        },
        _ => return false,
    };
    if !refusing_release(&reference) {
        return false;
    }
    // `${{ a || b }}` and nothing else.
    let operands = |value: &str| -> Vec<String> {
        let inner = unquote(value).strip_prefix("${{").and_then(|v| v.strip_suffix("}}")).unwrap_or("");
        inner.split("||").map(|op| op.trim().to_string()).collect()
    };
    if let Some(repository) = repositories.first() {
        let names = operands(repository);
        if names[0] == head_repository {
            return true;
        }
        if !names.iter().all(|n| [PR_NAME, RUN_NAME, "github.repository"].contains(&n.as_str())) {
            return false;
        }
    }
    // From here on it is the base repository.
    let trims = reference == "v7.0.0" || reference == V7_0_0;
    let known = |op: &String| REFUSED_REFS.contains(&op.as_str()) || (!trims && HEAD_BRANCHES.contains(&op.as_str()));
    refs.first().is_none_or(|value| {
        let pull = unquote(value).strip_prefix("refs/pull/").and_then(|v| v.strip_suffix("/head").or_else(|| v.strip_suffix("/merge")));
        match pull {
            Some(number) => {
                operands(number).iter().all(|n| ["github.event.number", "github.event.pull_request.number"].contains(&n.as_str()))
            }
            None => operands(value).iter().all(known),
        }
    })
}

/// True for the releases of actions/checkout that refuse a fork's code: from
/// v7.0.0, and from one release of each older major version but v1, whose
/// floating tags (`v4`) have moved to it.
fn refusing_release(reference: &str) -> bool {
    let version: Option<Vec<u32>> = reference.strip_prefix('v').and_then(|v| v.split('.').map(|n| n.parse().ok()).collect());
    match version.as_deref() {
        Some([major]) => *major >= 2,
        Some([major, minor, _]) => match major {
            0 | 1 => false,
            2 => *minor >= 8,
            3 => *minor >= 7,
            4 => *minor >= 4,
            5 | 6 => *minor >= 1,
            _ => true,
        },
        _ => REFUSING_COMMITS.contains(&reference),
    }
}

/// True when `pull_request_target` lists activity types other than `known`,
/// or lists them in a form that is not read here. Without `types:` it runs on
/// opened, synchronize and reopened. Other types can come for a pull request
/// whose fork has been deleted.
fn other_types(lines: &[&str], known: &[&str]) -> bool {
    let code = lines.iter().map(|l| (l.len() - l.trim_start().len(), strip_comment(l.trim())));
    let code: Vec<(usize, &str)> = code.filter(|(_, l)| !l.is_empty()).collect();
    let types = yaml_entry(YamlNode::Block(&code), "on")
        .and_then(|on| on.map_or(Ok(None), |n| yaml_entry(n, "pull_request_target")))
        .and_then(|event| event.map_or(Ok(None), |n| yaml_entry(n, "types")));
    match types {
        Ok(None) => false,
        Ok(Some(YamlNode::Text(list))) => unknown_types(&list, known),
        Ok(Some(YamlNode::Block(items))) => unknown_types(&items.iter().map(|(_, l)| *l).collect::<Vec<_>>().join(" "), known),
        Err(Unreadable) => true,
    }
}

/// True unless every word of a `types:` list is one of `known`. A list cut
/// off halfway, an alias or a block scalar is not.
fn unknown_types(list: &str, known: &[&str]) -> bool {
    list.matches('[').count() != list.matches(']').count()
        || list
            .split(|c: char| c.is_whitespace() || matches!(c, ',' | '[' | ']'))
            .filter(|word| !matches!(*word, "" | "-"))
            .any(|word| !known.contains(&unquote(word)))
}

/// The value of a YAML key: the lines below it, as (indentation, text), or
/// one text when it is written inline or as a flow collection.
enum YamlNode<'a> {
    Block(&'a [(usize, &'a str)]),
    Text(String),
}

struct Unreadable;

/// The value of `key` in a YAML mapping, None when it has no such key or an
/// empty value.
fn yaml_entry<'a>(node: YamlNode<'a>, key: &str) -> Result<Option<YamlNode<'a>>, Unreadable> {
    let lines = match node {
        YamlNode::Block(lines) => lines,
        YamlNode::Text(text) => {
            if text.starts_with('*') {
                return Err(Unreadable);
            }
            let found = flow_pairs(&text).into_iter().find(|(k, _)| k == key);
            return match found {
                Some((_, value)) => Ok((!value.is_empty()).then(|| YamlNode::Text(strip_node_props(&value).to_string()))),
                // `{"types":[...]}`, or a mapping cut off halfway.
                None if text.starts_with('{') && names_key(&text, key) => Err(Unreadable),
                None => Ok(None),
            };
        }
    };
    let level = lines.first().map_or(0, |l| l.0);
    let entry = lines.iter().enumerate().filter(|(_, l)| l.0 == level).find_map(|(i, (_, l))| match split_key(l) {
        Some((k, value)) if k == key => Some((i, strip_node_props(value))),
        _ => None,
    });
    let Some((i, value)) = entry else {
        // `? key` on a line and `: value` on the next is YAML too.
        return if lines.iter().any(|l| l.0 == level && l.1.starts_with("? ")) { Err(Unreadable) } else { Ok(None) };
    };
    // What belongs to the key: deeper lines, and a list or a closing bracket at its own level.
    let below = &lines[i + 1..];
    let end = below.iter().position(|(indent, l)| *indent < level || (*indent == level && !l.starts_with(['-', ']', '}'])));
    let below = &below[..end.unwrap_or(below.len())];
    if value.is_empty() && !below.first().is_some_and(|(_, l)| l.starts_with(['{', '['])) {
        return Ok((!below.is_empty()).then_some(YamlNode::Block(below)));
    }
    let text: Vec<&str> = std::iter::once(value).chain(below.iter().map(|(_, l)| *l)).collect();
    Ok(Some(YamlNode::Text(text.join(" ").trim().to_string())))
}

/// True when a flow mapping seems to have `key` in it: the word, then a colon.
fn names_key(text: &str, key: &str) -> bool {
    text.match_indices(key).any(|(i, _)| {
        let starts = !text[..i].ends_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
        starts && text[i + key.len()..].trim_start_matches(['"', '\'']).trim_start().starts_with(':')
    })
}

/// The parts of a workflow that mean the same wherever they appear.
fn apply(key: &str, value: &str, line_no: usize, a: &mut Analysis, st: &mut State) {
    match key {
        "uses" => {
            st.input("uses", value);
            if let Some(u) = parse_uses(value) {
                // A reusable workflow handed a `ref:` input can check it out with this run's secrets.
                let reusable = value.contains(".github/workflows/");
                if reusable || matches!(&u, Uses::Action { name, .. } if name.eq_ignore_ascii_case("actions/checkout")) {
                    st.checkout_steps.insert(st.step);
                }
                st.runs(line_no, if u == Uses::Local { Runs::Local } else { Runs::Action });
                a.uses.push((line_no, u));
            }
        }
        // actions/checkout of another repository without `ref:` takes that
        // repository's default branch: for the head repository, the fork's.
        "ref" | "repository" => {
            let fork_repo = key == "repository";
            let value = normalize(value);
            st.input(if fork_repo { "repository" } else { "ref" }, &value);
            let head: &[&str] = if fork_repo { FORK_REPO } else { PR_HEAD };
            let direct = head.iter().any(|p| value.contains(p));
            // A value computed by an earlier step or job, as ChatOps workflows do.
            let indirect = !direct && (value.contains("steps.") || value.contains("needs.")) && value.contains("${{");
            let (job, at_step) = (st.jobs.len().checked_sub(1), st.step);
            let checkout = |indirect, via_env| Checkout { line: line_no, job, step: Some(at_step), indirect, via_env, fork_repo, at_step };
            if direct || indirect {
                st.checkouts.push(checkout(indirect, None));
            } else if value.contains("${{") {
                // `${{ env.NAME }}`: a checkout of the head if NAME holds a head value.
                for name in env_names(&value) {
                    st.checkouts.push(checkout(false, Some(name)));
                }
            }
        }
        "with" => {
            if let Some(&anchored) = value.strip_prefix('*').and_then(|name| st.with_anchors.get(name.trim())) {
                st.with_aliases.push((line_no, st.jobs.len().checked_sub(1), st.step, anchored));
            }
        }
        _ if SCRIPT_KEYS.contains(&key) => {
            if key == "run" {
                st.runs(line_no, Runs::Script);
            }
            scan_script(value, line_no, a, st)
        }
        _ => {
            if let Some(input) = ARTIFACT_INPUTS.iter().find(|i| **i == key) {
                st.input(input, value);
            }
        }
    }
}

fn note_triggers(text: &str, a: &mut Analysis) {
    for event in PRIVILEGED {
        if mentions(text, event) && !a.privileged_triggers.contains(event) {
            a.privileged_triggers.push(event);
        }
    }
}

fn note_guard(text: &str, st: &mut State) {
    if let Some(job) = st.jobs.last_mut() {
        job.condition.push(text);
    }
}

fn note_step_guard(text: &str, st: &mut State) {
    st.step_conditions.entry(st.step).or_default().push(text);
}

/// `key: value` gives `("key", "value")`, with the key unquoted.
/// Returns None for anything that is not a mapping entry.
fn split_key(item: &str) -> Option<(String, &str)> {
    if item.starts_with('{') || item.starts_with('[') {
        return None;
    }
    let (key, rest) = match item.chars().next()? {
        q @ ('"' | '\'') => {
            let end = item[1..].find(q)? + 1;
            (&item[1..end], item[end + 1..].strip_prefix(':')?)
        }
        _ => {
            let colon = item.find(':')?;
            (&item[..colon], &item[colon + 1..])
        }
    };
    let plain = !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ' ' | '/'));
    if !plain || !(rest.is_empty() || rest.starts_with(' ') || rest.starts_with('\t')) {
        return None;
    }
    Some((key.trim().to_string(), rest.trim()))
}

/// The entries of a one-line `{ key: value, key: value }` mapping.
fn flow_pairs(value: &str) -> Vec<(String, String)> {
    let Some(inner) = value.strip_prefix('{').and_then(|v| v.strip_suffix('}')) else {
        return Vec::new();
    };
    split_top(inner).into_iter().filter_map(|p| split_key(p.trim()).map(|(k, v)| (k, v.to_string()))).collect()
}

/// The items of a one-line `[ item, item ]` list, trimmed.
fn flow_items(value: &str) -> Vec<&str> {
    let Some(inner) = value.strip_prefix('[').and_then(|v| v.strip_suffix(']')) else {
        return Vec::new();
    };
    if inner.trim().is_empty() {
        return Vec::new();
    }
    split_top(inner).into_iter().map(str::trim).collect()
}

/// Splits on commas that are not inside `${{ }}`, quotes or nested brackets.
fn split_top(inner: &str) -> Vec<&str> {
    let (mut parts, mut depth, mut quote, mut start, mut escaped) = (Vec::new(), 0i32, None::<char>, 0usize, false);
    let (mut prev, mut closed_single) = (' ', false);
    for (i, c) in inner.char_indices() {
        let after_single = std::mem::take(&mut closed_single);
        let at_token_start = token_start(prev);
        prev = c;
        if escaped {
            escaped = false;
            continue;
        }
        match (quote, c) {
            // `\"` does not end a double-quoted string.
            (Some('"'), '\\') => escaped = true,
            (Some(q), c) if c == q => {
                quote = None;
                closed_single = c == '\'';
            }
            (Some(_), _) => {}
            // As in strip_comment: a quote opens only where a token starts.
            (None, '\'') if at_token_start || after_single => quote = Some(c),
            (None, '"') if at_token_start => quote = Some(c),
            (None, '{' | '[' | '(') => depth += 1,
            (None, '}' | ']' | ')') => depth -= 1,
            (None, ',') if depth == 0 => {
                parts.push(&inner[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&inner[start..]);
    parts
}

/// Reads a one-line flow collection given as the value of `key`: its entries
/// mean what they would mean written out on lines of their own.
fn apply_flow(key: &str, value: &str, line_no: usize, a: &mut Analysis, st: &mut State, depth: u8) {
    // Hostile input can nest brackets without end.
    if depth > 4 {
        return;
    }
    if value.starts_with('{') {
        for (k, v) in flow_pairs(value) {
            if key == "env" {
                if has_untrusted(&v) {
                    st.tainted_env.push(k.clone());
                }
                if PR_HEAD.iter().any(|p| v.contains(p)) {
                    st.head_env.push(k.clone());
                }
                continue;
            }
            apply(&k, &v, line_no, a, st);
            if v.starts_with('{') || v.starts_with('[') {
                apply_flow(&k, &v, line_no, a, st, depth + 1);
            }
        }
    } else if value.starts_with('[') {
        for item in flow_items(value) {
            if key == "steps" && item.starts_with('{') {
                // Each mapping is one step, so its `uses:` and `ref:` pair up.
                st.step += 1;
                apply_flow("", item, line_no, a, st, depth + 1);
            } else if item.starts_with('{') || item.starts_with('[') {
                apply_flow("", item, line_no, a, st, depth + 1);
            }
        }
    }
}

/// The `NAME`s of `env.NAME` read inside the `${{ }}` expressions of a value.
fn env_names(value: &str) -> Vec<String> {
    let (mut names, mut seen) = (Vec::new(), HashSet::new());
    for expr in expressions(value) {
        let normalized = normalize(expr);
        for (i, _) in normalized.match_indices("env.") {
            // `env.` must start a name, not end one (`inputs.myenv.x`).
            if normalized[..i].chars().next_back().is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) {
                continue;
            }
            let name: String = normalized[i + 4..].chars().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-')).collect();
            if !name.is_empty() && seen.insert(name.clone()) {
                names.push(name);
            }
        }
    }
    names
}

/// Anchors on one-line values (`uses: &co actions/checkout@<sha>`), by name, so a
/// `*name` alias elsewhere reads as the value. A later anchor of the same name wins.
/// Anchors on mappings, lists and block scalars are not followed.
fn scalar_anchors(text: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let item = line.trim_start();
        let item = item.strip_prefix("- ").map_or(item, str::trim_start);
        let Some((_, value)) = split_key(item) else { continue };
        let value = strip_comment(value);
        let Some(name) = value.strip_prefix('&').and_then(|a| a.split_whitespace().next()) else { continue };
        let rest = strip_node_props(value);
        if !rest.is_empty() && !rest.starts_with(['|', '>', '{', '[']) {
            out.insert(name.to_string(), rest.to_string());
        }
    }
    out
}

/// A value without the YAML anchor (`&name`) and tag (`!tag`, `!!str`) in front of it.
fn strip_node_props(mut value: &str) -> &str {
    while value.starts_with('&') || value.starts_with('!') {
        value = value.find(char::is_whitespace).map_or("", |i| value[i..].trim_start());
    }
    value
}

fn unquote(value: &str) -> &str {
    value.trim_matches(|c| c == '"' || c == '\'')
}

/// True when a quote right after `prev` opens a string. Expression operators
/// count: in `a&&'x #y'||true` the string is quoted text, not a comment.
fn token_start(prev: char) -> bool {
    prev.is_whitespace() || matches!(prev, ':' | ',' | '[' | '{' | '(' | '!' | '=' | '&' | '|' | '<' | '>')
}

fn strip_comment(value: &str) -> &str {
    if value.starts_with('#') {
        return "";
    }
    // A ` #` inside quotes is text, not a comment. A quote opens only where a
    // token starts, so the apostrophe in `don't # x` does not hide the comment.
    let (mut quote, mut prev, mut escaped, mut closed_single) = (None, ' ', false, false);
    for (i, c) in value.char_indices() {
        let after_single = std::mem::take(&mut closed_single);
        if escaped {
            // `\"` does not end a double-quoted string.
            escaped = false;
            prev = c;
            continue;
        }
        let at_token_start = i == 0 || token_start(prev);
        match (quote, c) {
            (Some('"'), '\\') => escaped = true,
            (Some(q), _) if q == c => {
                quote = None;
                closed_single = c == '\'';
            }
            (Some(_), _) => {}
            // `''` in a single-quoted string is an escaped quote: close, then reopen.
            (None, '\'') if at_token_start || after_single => quote = Some(c),
            (None, '"') if at_token_start => quote = Some(c),
            (None, '#') if prev.is_whitespace() && i > 0 => return value[..i].trim(),
            _ => {}
        }
        prev = c;
    }
    value.trim()
}

/// True when `word` appears whole (not as part of a longer name).
fn mentions(value: &str, word: &str) -> bool {
    value.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-')).any(|w| w == word)
}

/// True when a workflow calls the reusable workflow at `path` (`.github/workflows/build.yml`) in
/// its own repository: `uses: ./.github/workflows/build.yml`. Line by line, so it may also match
/// such a line where it does not run, which only ever makes a caller of more workflows.
pub fn calls_local_workflow(text: &str, path: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim_start();
        let line = line.strip_prefix("- ").map_or(line, str::trim_start);
        line.strip_prefix("uses:")
            .is_some_and(|v| unquote(strip_comment(v.trim()).trim_end().trim_end_matches(',')).strip_prefix("./") == Some(path))
    })
}

fn parse_uses(value: &str) -> Option<Uses> {
    // A trailing comma is left over from a JSON-style mapping.
    let v = unquote(strip_comment(value).trim_end_matches(','));
    if v.is_empty() || v.contains("${{") {
        return None;
    }
    if v.starts_with("./") || v.starts_with("../") {
        return Some(Uses::Local);
    }
    if v.starts_with("$/") {
        return Some(Uses::SelfRepo);
    }
    if let Some(image) = v.strip_prefix("docker://") {
        return Some(Uses::Docker { image: image.to_string(), pinned: image.contains("@sha256:") });
    }
    let (path, reference) = v.split_once('@')?;
    let mut parts = path.split('/');
    let owner = parts.next()?.to_string();
    let repo = parts.next()?.to_string();
    if owner.is_empty() || repo.is_empty() {
        return None;
    }
    // A full commit id: SHA-1 (40 hex) or SHA-256 (64 hex).
    let pinned = matches!(reference.len(), 40 | 64) && reference.bytes().all(|b| b.is_ascii_hexdigit());
    Some(Uses::Action { owner, name: path.to_string(), reference: reference.to_string(), pinned })
}

/// The `${{ }}` expressions in a piece of text, trimmed.
fn expressions(content: &str) -> Vec<&str> {
    let (mut out, mut rest) = (Vec::new(), content);
    while let Some(start) = rest.find("${{") {
        let after = &rest[start + 3..];
        let Some(end) = after.find("}}") else { break };
        out.push(after[..end].trim());
        rest = &after[end + 2..];
    }
    out
}

/// Lowercased, with `a['b']` rewritten as `a.b`.
fn normalize(expr: &str) -> String {
    expr.to_ascii_lowercase().replace("['", ".").replace("[\"", ".").replace("']", "").replace("\"]", "")
}

/// The operands of `&&`/`||` that can become the expression's value. A
/// comparison or a `contains()`-style call yields a boolean, not the text.
fn value_operands(normalized: &str) -> impl Iterator<Item = &str> {
    normalized.split("&&").flat_map(|p| p.split("||")).map(str::trim).filter(|op| !yields_boolean(op))
}

/// True when an operand is a comparison or a test. Only what is outside calls
/// and strings decides: `format('{0}', title, a == b)` is still text.
fn yields_boolean(op: &str) -> bool {
    boolean_at(op, 0)
}

fn boolean_at(op: &str, depth: u8) -> bool {
    // `(x)` is whatever x is, and `!x` is always a boolean.
    let op = strip_groups(op);
    if op.starts_with('!') {
        return true;
    }
    // `format('{0}', a == b)` is the text 'true' or 'false' when every argument
    // after the literal format string is itself a comparison or a test.
    // Hostile input can nest calls without end: past a few levels it is text.
    let squeezed: String = op.chars().filter(|c| !c.is_whitespace()).collect();
    if let Some(args) = squeezed.strip_prefix("format(").and_then(|a| a.strip_suffix(')')).filter(|a| depth < 4 && balanced(a)) {
        let args = split_top(args);
        if args.len() > 1 && args[0].starts_with('\'') && args[0].ends_with('\'') && args[1..].iter().all(|a| boolean_at(a, depth + 1)) {
            return true;
        }
    }
    let (mut top, mut depth, mut quoted) = (String::new(), 0usize, false);
    for c in op.chars() {
        match c {
            '\'' => quoted = !quoted,
            _ if quoted || c.is_whitespace() => {}
            '(' => {
                if depth == 0 {
                    top.push(c);
                }
                depth += 1;
            }
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    top.push(c);
                }
            }
            _ if depth == 0 => top.push(c),
            _ => {}
        }
    }
    top.contains("==") || top.contains("!=") || ["contains()", "startswith()", "endswith()"].iter().any(|f| top.starts_with(f))
}

/// `op` without the parentheses that wrap all of it, in one pass however
/// deep they go. `(a) && (b)` is not wrapped: its first `(` closes early.
fn strip_groups(op: &str) -> &str {
    let bytes = op.as_bytes();
    // close[i]: where the `(` at byte i closes, outside string literals.
    let (mut close, mut open, mut quoted) = (vec![None; bytes.len()], Vec::new(), false);
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' => quoted = !quoted,
            _ if quoted => {}
            b'(' => open.push(i),
            b')' => {
                if let Some(o) = open.pop() {
                    close[o] = Some(i);
                }
            }
            _ => {}
        }
    }
    let (mut start, mut end) = (0, bytes.len());
    loop {
        while start < end && bytes[start].is_ascii_whitespace() {
            start += 1;
        }
        while end > start && bytes[end - 1].is_ascii_whitespace() {
            end -= 1;
        }
        if start < end && bytes[start] == b'(' && close[start] == Some(end - 1) {
            (start, end) = (start + 1, end - 1);
        } else {
            return &op[start..end];
        }
    }
}

/// True when the parentheses outside string literals pair up and never close
/// more than they opened, so `(a) && (b)` is not taken for one group.
fn balanced(text: &str) -> bool {
    let (mut depth, mut quoted) = (0usize, false);
    for c in text.chars() {
        match c {
            '\'' => quoted = !quoted,
            _ if quoted => {}
            '(' => depth += 1,
            ')' => match depth.checked_sub(1) {
                Some(d) => depth = d,
                None => return false,
            },
            _ => {}
        }
    }
    depth == 0 && !quoted
}

fn untrusted_operand(op: &str) -> bool {
    // `toJSON( github.event )` is the same call: spaces inside an expression mean nothing.
    let op: String = op.chars().filter(|c| !c.is_whitespace()).collect();
    let op = op.as_str();
    // toJSON of an object holds every field below it: the whole github context or
    // event, or `github.event.pull_request`, includes titles and bodies. A field
    // that is not free text (`toJSON(github.event.repository.name)`) is not a risk.
    for (i, _) in op.match_indices("tojson(") {
        let arg = op[i + "tojson(".len()..].split(')').next().unwrap_or("");
        if !arg.is_empty() && UNTRUSTED.iter().any(|u| *u == arg || u.strip_prefix(arg).is_some_and(|rest| rest.starts_with('.'))) {
            return true;
        }
    }
    // Lists of commits and wiki pages: only their free-text fields are a risk.
    if op.contains("github.event.commits") {
        return [".message", ".author.name", ".author.email"].iter().any(|f| op.contains(f));
    }
    if op.contains("github.event.pages") {
        return op.contains(".page_name");
    }
    // Of a workflow run's pull requests, only the branch names are chosen by the author.
    if op.contains("github.event.workflow_run.pull_requests") {
        return [".head.ref", ".base.ref"].iter().any(|f| op.contains(f));
    }
    UNTRUSTED.iter().any(|u| op.contains(u))
}

/// Commands that run the command after them (with its options).
const WRAPPERS: &[&str] = &["env", "sudo", "time", "timeout", "nice", "nohup", "exec", "command", "xargs"];

/// True when `command` appears where a shell would run it, not inside a
/// string (a comment template that mentions the command, say).
fn runs(content: &str, command: &str) -> bool {
    if !content.contains(command) {
        return false;
    }
    let words = shell_words(content);
    content.match_indices(command).any(|(i, _)| runs_at(content, &words, i))
}

/// How far `runs_at` reads back from a command. Hostile input can put options
/// and commands on a line without end.
const MAX_WORDS_BACK: usize = 50;

/// True when a shell would run the command that starts at byte `i` of
/// `content`, whose shell words are `words`.
fn runs_at(content: &str, words: &[(usize, usize)], i: usize) -> bool {
    let option =
        |w: &str| w.len() > 1 && w.starts_with('-') && w.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '='));
    let plain = |w: &str| w.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'));
    // `NAME=value` words and wrappers (`env -u X`, `sudo -E`, `time`) right
    // before a command still run it: `GH_TOKEN=x gh pr checkout 1`. Only when
    // the command starts a word, so a quoted string that mentions it stays text.
    let mut cut = i;
    let at = words.partition_point(|&(_, end)| end <= i);
    if words.get(at).is_some_and(|&(start, _)| start == i) {
        for k in (at.saturating_sub(MAX_WORDS_BACK)..at).rev() {
            let (start, end) = words[k];
            let word = &content[start..end];
            // The value of an option (`nice -n 10`) or a duration (`timeout 60`).
            // This walks back over any plain word after an option, such as
            // `foo` in `echo -e foo gh pr checkout`: the separator check below
            // still finds `echo` there, so that stays text.
            let previous = k.checked_sub(1).map(|p| &content[words[p].0..words[p].1]);
            let option_value = plain(word) && previous.is_some_and(|p| option(p) || p == "timeout");
            // A word ending in a separator (`GH_TOKEN=x;`, `A=1&&`) ends the command before.
            if word.ends_with([';', '&', '|']) || !(WRAPPERS.contains(&word) || is_assignment(word) || option(word) || option_value) {
                break;
            }
            cut = start;
        }
    }
    // What is left must end a command, or be a keyword that starts one.
    let before = content[..cut].trim_end();
    let last = before.rsplit(char::is_whitespace).next().unwrap_or("").trim_start_matches([';', '&', '|']);
    before.is_empty()
        || ["&&", "||", ";", "|", "&", "(", "!", "{"].iter().any(|s| before.ends_with(s))
        || ["then", "do", "if", "else", "elif", "while", "until"].contains(&last)
}

/// The (start, end) of each shell word in a line. A quoted string, a
/// `${{ }}` expression or a `$( )` substitution does not split a word at its
/// spaces, and a quote after a backslash does not open or close a string.
fn shell_words(content: &str) -> Vec<(usize, usize)> {
    let (mut words, mut start, mut quote) = (Vec::new(), None::<usize>, None::<char>);
    let mut chars = content.char_indices();
    while let Some((i, c)) = chars.next() {
        if c == '\\' && quote != Some('\'') {
            start.get_or_insert(i);
            chars.next();
            continue;
        }
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            continue;
        }
        if content[i..].starts_with("${{") {
            start.get_or_insert(i);
            let end = content[i..].find("}}").map_or(content.len(), |e| i + e + 2);
            // Skip to the end of the expression.
            while chars.offset() < end && chars.next().is_some() {}
            continue;
        }
        if content[i..].starts_with("$(") {
            start.get_or_insert(i);
            let mut depth = 0usize;
            let mut end = content.len();
            for (j, c) in content[i + 1..].char_indices() {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end = i + 1 + j + 1;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            while chars.offset() < end && chars.next().is_some() {}
            continue;
        }
        match c {
            c if c.is_whitespace() => {
                if let Some(s) = start.take() {
                    words.push((s, i));
                }
            }
            '\'' | '"' | '`' => {
                start.get_or_insert(i);
                quote = Some(c);
            }
            _ => {
                start.get_or_insert(i);
            }
        }
    }
    if let Some(s) = start {
        words.push((s, content.len()));
    }
    words
}

/// The shell variables a line reads as `$NAME`, `${NAME}` or `${NAME:-x}`
/// (and the other parameter expansions), found in one pass.
fn shell_vars(script: &str) -> HashSet<&str> {
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut vars = HashSet::new();
    for (i, _) in script.match_indices('$') {
        let rest = &script[i + 1..];
        let (braced, rest) = match rest.strip_prefix('{') {
            Some(inner) => (true, inner),
            None => (false, rest),
        };
        let end = rest.find(|c: char| !ident(c)).unwrap_or(rest.len());
        if end > 0 && (!braced || rest[end..].starts_with(['}', ':', '-', '=', '+', '?', '#', '%', '/', '^', ',', '@', '['])) {
            vars.insert(&rest[..end]);
        }
    }
    vars
}

/// The git subcommands a line runs, read past options such as `-C dir`. The
/// line is split at spaces only, so `git` is found inside a quoted
/// `sh -c '...'` or `eval "..."` string, after `!` and in a `{ ...; }` group.
fn git_subcommands(flat: &str) -> Vec<&str> {
    let words: Vec<&str> = flat.split(' ').collect();
    let mut found = Vec::new();
    for (i, word) in words.iter().enumerate() {
        let command = word.rsplit(['(', ';', '&', '|', '`', '/']).next().unwrap_or("");
        if command.trim_start_matches(['"', '\'', '!', '{']) != "git" {
            continue;
        }
        let mut j = i + 1;
        while let Some(option) = words.get(j).filter(|w| w.starts_with('-')) {
            // Options whose value can follow as a word of its own.
            let takes_value =
                matches!(*option, "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--super-prefix" | "--exec-path");
            j += if takes_value { 2 } else { 1 };
        }
        // `fetch'` at the end of `sh -c 'git fetch'`, or `checkout;`.
        found.extend(words.get(j).map(|w| w.trim_end_matches(['"', '\'', ';', ')', '&', '|', '`', '}'])));
    }
    found
}

/// True for a shell `NAME=value` word.
fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

fn has_untrusted(text: &str) -> bool {
    expressions(text).iter().any(|e| value_operands(&normalize(e)).any(untrusted_operand))
}

/// A shell word without its quotes and backslashes.
fn shell_unquote(word: &str) -> String {
    let (mut out, mut quote) = (String::new(), None::<char>);
    let mut chars = word.chars().peekable();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), _) if c == q => quote = None,
            (Some('\''), _) => out.push(c),
            // In double quotes a backslash only escapes a few characters.
            (Some(_), '\\') if !chars.peek().is_some_and(|n| matches!(n, '"' | '\\' | '$' | '`')) => out.push(c),
            (_, '\\') => out.extend(chars.next()),
            (None, '\'' | '"') => quote = Some(c),
            _ => out.push(c),
        }
    }
    out
}

/// Hostile input can repeat `eval` without end: at most this many strings
/// are read per command, and this many words of one `eval`.
const MAX_SHELL_STRINGS: usize = 20;
const MAX_EVAL_WORDS: usize = 200;

/// The scripts a command hands to a shell: the string after `bash -c`, and
/// what follows `eval`. Only where the shell itself is run: `echo bash -c '...'`
/// is text.
fn shell_strings(flat: &str) -> Vec<String> {
    let words = shell_words(flat);
    let text = |k: usize| words.get(k).map_or("", |&(start, end)| &flat[start..end]);
    let mut found = Vec::new();
    for (k, &(_, end)) in words.iter().enumerate() {
        let name = text(k).trim_start_matches(['(', '{', '!']);
        let command = name.rsplit('/').next().unwrap_or("");
        if !matches!(command, "eval" | "bash" | "sh" | "zsh" | "dash") || !runs_at(flat, &words, end - name.len()) {
            continue;
        }
        if found.len() == MAX_SHELL_STRINGS {
            break;
        }
        let mut j = k + 1;
        if command == "eval" {
            // Up to the end of the command: what comes after it is not evaluated.
            let mut script = Vec::new();
            while j < words.len().min(k + MAX_EVAL_WORDS) && !matches!(text(j), "&&" | "||" | "|" | ";" | "&") {
                script.push(shell_unquote(text(j)));
                j += 1;
                if text(j - 1).ends_with(';') {
                    break;
                }
            }
            found.push(script.join(" "));
            continue;
        }
        let mut has_script = false;
        while text(j).starts_with(['-', '+']) {
            let short = !text(j).starts_with("--");
            has_script |= short && text(j).contains('c');
            // `-o pipefail`, `-euo pipefail`: the option's name is a word of its own.
            j += if short && text(j).ends_with(['o', 'O']) { 2 } else { 1 };
        }
        if has_script && j < words.len() {
            found.push(shell_unquote(text(j)));
        }
    }
    found
}

/// A command and the scripts in it that it hands to a shell, a few levels deep.
fn shell_scripts(flat: &str) -> Vec<String> {
    let (mut scripts, mut from) = (vec![flat.to_string()], 0);
    for _ in 0..3 {
        let to = scripts.len();
        for i in from..to {
            let inner = shell_strings(&scripts[i]);
            scripts.extend(inner);
            scripts.truncate(MAX_SHELL_STRINGS);
        }
        from = to;
    }
    scripts
}

/// A command line without gh's `-R`/`--repo` option between `gh` and its
/// subcommands: `gh pr -R o/r checkout 1` reads as `gh pr checkout 1`.
fn without_repo_option(flat: &str) -> String {
    const GH: &str = "gh ";
    let (mut out, mut rest) = (String::new(), flat);
    while let Some(i) = rest.find(GH) {
        let (before, after) = rest.split_at(i + GH.len());
        out.push_str(before);
        // Only this far: a long line full of `gh ` stays cheap.
        let window = &after[..after.char_indices().nth(200).map_or(after.len(), |(i, _)| i)];
        let words = shell_words(window);
        let mut k = 0;
        while let Some(&(start, end)) = words.get(k) {
            k += match &window[start..end] {
                "pr" => {
                    out.push_str("pr ");
                    1
                }
                "-R" | "--repo" => 2,
                w if w.starts_with("-R") || w.starts_with("--repo=") => 1,
                _ => break,
            };
        }
        rest = &after[words.get(k).map_or(window.len(), |&(start, _)| start)..];
    }
    out + rest
}

/// True when a script puts a pull request's code in the working tree with
/// gh. `gh co` is gh's built-in alias for `gh pr checkout`.
fn gh_checkout(script: &str) -> bool {
    let script = without_repo_option(script);
    ["gh pr checkout", "gh pr co ", "gh co "].iter().any(|c| runs(&script, c))
}

/// Where `gh run download` starts in a script that runs it, and the directory
/// it unpacks into: its `-D`/`--dir`, or `.`.
fn gh_run_download(script: &str) -> Option<(usize, String)> {
    const COMMAND: &str = "gh run download";
    if !script.contains(COMMAND) {
        return None;
    }
    let words = shell_words(script);
    let (at, _) = script.match_indices(COMMAND).find(|&(i, _)| runs_at(script, &words, i))?;
    let after = &script[at + COMMAND.len()..];
    let mut words = shell_words(after).into_iter().map(|(start, end)| &after[start..end]);
    let mut dir = ".".to_string();
    while let Some(word) = words.next() {
        if matches!(word, "&&" | "||" | "|" | ";" | "&") {
            break;
        }
        // `-D dir;` ends the command too.
        let ends = |w: &str| w.ends_with([';', '&', '|']);
        let mut last = ends(word);
        let word = word.trim_end_matches([';', '&', '|']);
        let value = match word {
            "-D" | "--dir" if !last => words.next().inspect(|w| last = ends(w)).map(|w| w.trim_end_matches([';', '&', '|'])),
            _ => word.strip_prefix("--dir=").or_else(|| word.strip_prefix("-D").filter(|v| !v.is_empty())),
        };
        if let Some(value) = value {
            dir = shell_unquote(value);
        }
        if last {
            break;
        }
    }
    Some((at, dir))
}

/// False for a command that runs no file: `cd`, `echo`, `mkdir`, `sleep`, `test`
/// and the like, a shell keyword alone (`done`, `fi`), and `gh run` (another
/// `gh run download`, `gh run view`), with no `$( )` or backticks in it. A
/// keyword that a command follows (`then ./run.sh`, `do make`) is looked past.
/// `$(( ))` is arithmetic, not a command.
fn runs_something(command: &str) -> bool {
    const INERT: &[&str] = &[
        "cd", "pushd", "popd", "echo", "printf", "mkdir", "ls", "true", "false", "set", "exit", "break", "continue", "sleep", "rm", ":",
        "test", "[", "[[", "wait", "done", "fi", "esac", "}", "for",
    ];
    const LEADING: &[&str] = &["then", "do", "else", "elif", "if", "while", "until", "!", "{"];
    let mut words = command.split_whitespace().skip_while(|w| LEADING.contains(w));
    let first = words.next().unwrap_or("");
    let inert = first.is_empty() || INERT.contains(&first) || (first == "gh" && words.next() == Some("run"));
    let substitutes = command.match_indices("$(").any(|(i, _)| !command[i + 2..].starts_with('('));
    !inert || substitutes || command.contains('`')
}

/// True for `cd`/`pushd` into the runner's temporary directory.
fn enters_temp(command: &str) -> bool {
    let words = shell_words(command);
    let word = |k: usize| words.get(k).map(|&(start, end)| &command[start..end]);
    matches!(word(0), Some("cd" | "pushd")) && word(1).is_some_and(|dir| outside_workspace(&shell_unquote(dir), Expands::Shell))
}

/// What expands a download path before it is used.
#[derive(Clone, Copy, PartialEq)]
enum Expands {
    /// Nothing: an action input such as dawidd6's `path`.
    Nothing,
    /// A leading `~`, as actions/download-artifact does.
    Home,
    /// A shell: `~` and `$RUNNER_TEMP`.
    Shell,
}

/// True for a download directory outside the workspace: under the runner's
/// temporary directory, `/tmp` or (where `~` is expanded) a folder in the home
/// directory other than `work`. The home directory itself holds the workspace
/// (`~/work/<repo>/<repo>`), so `~` and `~/` are inside it. An action input does
/// not expand `$RUNNER_TEMP`, so there it names a folder in the workspace. A
/// `..` can lead back in.
fn outside_workspace(path: &str, expands: Expands) -> bool {
    let path: String = unquote(path.trim()).chars().filter(|c| !c.is_whitespace()).collect();
    if path.split('/').any(|segment| segment == "..") {
        return false;
    }
    let under = |text: &str, prefix: &str| text == prefix || text.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('/'));
    let expression = path.to_ascii_lowercase();
    under(&expression, "${{runner.temp}}")
        || under(&path, "/tmp")
        || (expands != Expands::Nothing && home_child(&path))
        || (expands == Expands::Shell && (under(&path, "$RUNNER_TEMP") || under(&path, "${RUNNER_TEMP}")))
}

/// True for `~/<folder>/...` where the first folder named is not `work`.
fn home_child(path: &str) -> bool {
    path.strip_prefix("~/").and_then(|rest| rest.split('/').find(|s| !s.is_empty() && *s != ".")).is_some_and(|first| first != "work")
}

/// True for the workspace itself: no path, `.`, or `${{ github.workspace }}`.
fn workspace_root(path: &str) -> bool {
    let path: String = unquote(path.trim()).chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_lowercase();
    matches!(path.trim_end_matches('/'), "" | "." | "${{github.workspace}}" | "$github_workspace" | "${github_workspace}")
}

/// A release named by a tag such as `v2`, `v2.28` or `v2.27.0`, as (major,
/// minor). A major version alone is its latest release.
fn release(reference: &str) -> Option<(u32, u32)> {
    let parts: Option<Vec<u32>> = reference.strip_prefix(['v', 'V']).unwrap_or(reference).split('.').map(|n| n.parse().ok()).collect();
    match parts?.as_slice() {
        [major] => Some((*major, u32::MAX)),
        [major, minor] | [major, minor, _] => Some((*major, *minor)),
        _ => None,
    }
}

/// Fills `artifact_downloads` and `fork_artifacts`. `deleted_forks`: see `guard_holds`.
fn artifact_downloads(a: &mut Analysis, st: &State, deleted_forks: bool) {
    // The line and job of each step's `uses:`.
    let mut uses_at: HashMap<usize, (usize, Option<usize>)> = HashMap::new();
    for &(line, job, step, what) in &st.runners {
        if what != Runs::Script {
            uses_at.entry(step).or_insert((line, job));
        }
    }
    // (line, job, step, source, paths, what expands them, zip slip, version
    // unknown, the line of a later command in the same step that runs something)
    let mut found = Vec::new();
    let mut steps: Vec<(&usize, &Vec<(&str, String)>)> = st.inputs.iter().collect();
    steps.sort_by_key(|(step, _)| **step);
    for (&step, inputs) in steps {
        let get = |key: &str| inputs.iter().rev().find(|(k, _)| *k == key).map(|(_, v)| unquote(v).trim().to_ascii_lowercase());
        let Some(Uses::Action { name, reference, .. }) = get("uses").and_then(|u| parse_uses(&u)) else { continue };
        let Some(&(line, job)) = uses_at.get(&step) else { continue };
        let paths: Vec<String> = inputs.iter().filter(|(k, _)| *k == "path").map(|(_, v)| v.clone()).collect();
        let set = |key: &str| get(key).is_some_and(|v| !v.is_empty());
        if name == "actions/download-artifact" {
            // Without a token it reads the run it is in.
            if set("run-id") && set("github-token") && get("skip-decompress").as_deref() != Some("true") {
                let zip_slip = ZIP_SLIP_RELEASES.contains(&reference.as_str());
                found.push((line, job, step, ArtifactSource::DownloadArtifact, paths, Expands::Home, zip_slip, false, None));
            }
        } else if name == "dawidd6/action-download-artifact" {
            let allow = get("allow_forks");
            let version = release(&reference);
            // The action reads it as a YAML boolean; anything else (an
            // expression) is not evaluated here, so it is listed.
            let unread = allow.as_deref().is_some_and(|v| v != "true" && v != "false");
            let why = match version {
                _ if allow.as_deref() == Some("true") => Some(ForkArtifacts::Allowed),
                Some(v) if v < DAWIDD_ALLOW_FORKS => Some(ForkArtifacts::NoInput),
                _ if unread => Some(ForkArtifacts::Unread),
                Some(v) if v < DAWIDD_FORKS_OFF && allow.as_deref() != Some("false") => Some(ForkArtifacts::DefaultOn),
                _ => None,
            };
            a.fork_artifacts.extend(why.map(|w| (line, w)));
            // Without `run_id` it searches the workflow's runs, and a release
            // that leaves out forks then takes only this repository's runs.
            let own_runs = !set("run_id") && why.is_none() && version.is_some();
            if get("skip_unpack").as_deref() != Some("true") && !own_runs {
                let unknown = version.is_none() && allow.is_none();
                found.push((line, job, step, ArtifactSource::Dawidd6, paths, Expands::Nothing, false, unknown, None));
            }
        }
    }
    if a.privileged_triggers.is_empty() {
        return;
    }
    // Each step's last `working-directory`, read once rather than per download.
    let workdirs: HashMap<usize, &str> = st
        .inputs
        .iter()
        .filter_map(|(step, i)| Some((*step, i.iter().rev().find(|(k, _)| *k == "working-directory")?.1.as_str())))
        .collect();
    for d in &st.gh_downloads {
        let relative = !d.dir.starts_with(['/', '$', '~']);
        let path = match workdirs.get(&d.step).filter(|_| relative) {
            _ if relative && d.in_temp => "${{ runner.temp }}".to_string(),
            Some(w) if !workspace_root(&d.dir) => format!("{}/{}", unquote(w), d.dir),
            Some(w) => w.to_string(),
            None => d.dir.clone(),
        };
        found.push((d.line, d.job, d.step, ArtifactSource::GhRunDownload, vec![path], Expands::Shell, false, false, d.then));
    }
    if found.is_empty() {
        return;
    }
    let same_repo = |c: &Condition| same_repo_only(c, &a.privileged_triggers, deleted_forks);
    let guarded_job = |job: Option<usize>| job.and_then(|j| st.jobs.get(j)).is_some_and(|j| same_repo(&j.condition));
    let guarded_steps: HashSet<usize> = st.step_conditions.iter().filter(|(_, c)| same_repo(c)).map(|(s, _)| *s).collect();
    // Runners are in step order, so a job's are together. For each, the first
    // unguarded one from it on in its job: of any kind, and one that runs code
    // from the workspace (a script or a local action). One pass, from the end.
    let count = st.runners.len();
    let (mut next_any, mut next_code) = (vec![None; count], vec![None; count]);
    let (mut any, mut code) = (None, None);
    for i in (0..count).rev() {
        let (line, job, step, what) = st.runners[i];
        if st.runners.get(i + 1).is_some_and(|r| r.1 != job) {
            (any, code) = (None, None);
        }
        if !guarded_steps.contains(&step) {
            any = Some(line);
            if what != Runs::Action {
                code = Some(line);
            }
        }
        (next_any[i], next_code[i]) = (any, code);
    }
    for (line, job, step, source, paths, expands, zip_slip, version_unknown, then) in found {
        if guarded_job(job) || guarded_steps.contains(&step) {
            continue;
        }
        let temp = !paths.is_empty() && paths.iter().all(|p| outside_workspace(p, expands));
        let root = paths.is_empty() || paths.iter().any(|p| workspace_root(p));
        if temp && !zip_slip {
            continue;
        }
        // Escaping `path`, the files can land anywhere, the workspace root included.
        let i = st.runners.partition_point(|r| r.2 <= step);
        let next = st.runners.get(i).filter(|r| r.1 == job).and_then(|_| if root || zip_slip { next_any[i] } else { next_code[i] });
        let Some(runs_at) = then.or(next) else { continue };
        let literal_env = expands != Expands::Shell
            && !temp
            && paths.iter().any(|p| unquote(p.trim()).starts_with("$RUNNER_TEMP") || unquote(p.trim()).starts_with("${RUNNER_TEMP}"));
        let same_step = then.is_some();
        a.artifact_downloads.push(ArtifactDownload { line, source, runs_at, same_step, temp, zip_slip, literal_env, version_unknown });
    }
    a.artifact_downloads.sort_by_key(|d| d.line);
}

/// A command line without its quoted text. A string without spaces (a ref, a
/// URL) is an argument, and one with a `$( )` or a backtick in it runs a command.
fn without_quoted_text(flat: &str) -> String {
    let argument = |word: &str| {
        let (mut spaces, mut rest) = (false, word);
        // Spaces inside `${{ }}` are not the string's.
        while let Some((before, after)) = rest.split_once("${{") {
            spaces |= before.contains(' ');
            rest = after.split_once("}}").map_or("", |(_, tail)| tail);
        }
        !(spaces || rest.contains(' ')) || word.contains("$(") || word.contains('`')
    };
    let words = shell_words(flat);
    let kept = words.iter().map(|&(start, end)| &flat[start..end]).map(|w| if argument(w) { w } else { "''" });
    kept.collect::<Vec<_>>().join(" ")
}

/// The commands of a command line, split at `&&`, `||`, `;` and `|`. Inside a
/// string these are text, unless a `$( )` or backticks in it run a command.
fn commands(flat: &str) -> Vec<&str> {
    let mut found = Vec::new();
    // The quotes, groups and substitutions that are open: `"`, `'`, `` ` `` or `(`.
    let mut open: Vec<char> = Vec::new();
    let mut start = 0;
    let mut chars = flat.char_indices();
    while let Some((i, c)) = chars.next() {
        let rest = &flat[i..];
        let quote = open.last().copied().filter(|q| matches!(q, '"' | '\''));
        if rest.starts_with("${{") {
            // `||` in an expression is not the shell's.
            let end = rest.find("}}").map_or(flat.len(), |e| i + e + 2);
            while chars.offset() < end && chars.next().is_some() {}
            continue;
        }
        match c {
            _ if quote == Some('\'') => {
                if c == '\'' {
                    open.pop();
                }
            }
            '\\' => {
                chars.next();
            }
            '"' | '`' if open.last() == Some(&c) => {
                open.pop();
            }
            '"' | '`' => open.push(c),
            '(' if quote.is_none() || flat[..i].ends_with('$') => open.push(c),
            _ if quote.is_some() => {}
            '\'' => open.push(c),
            ')' if open.last() == Some(&'(') => {
                open.pop();
            }
            ';' | '|' => {
                found.push(&flat[start..i]);
                start = i + 1;
            }
            '&' if rest.starts_with("&&") => {
                found.push(&flat[start..i]);
                // Both characters: a third `&` starts the next command, not an empty slice.
                chars.next();
                start = i + 2;
            }
            _ => {}
        }
    }
    found.push(&flat[start..]);
    found.into_iter().map(str::trim).filter(|c| !c.is_empty()).collect()
}

/// The lines of the script command that starts at the first of `lines`: that
/// line, and the ones a backslash at the end joins to it. `key_indent` is the
/// indentation of the key the script belongs to.
fn command_lines<'a>(lines: &[&'a str], key_indent: usize) -> Vec<&'a str> {
    let continued = |line: &str| {
        let backslashes = line.len() - line.trim_end_matches('\\').len();
        // `\\` is a backslash, and one that ends a comment joins nothing.
        backslashes % 2 == 1 && !line.trim_start().starts_with('#') && strip_comment(line).ends_with('\\')
    };
    let mut command: Vec<&str> = Vec::new();
    let mut quotes = [false; 2];
    for (i, &line) in lines.iter().enumerate() {
        let content = line.trim();
        let indent = line.len() - line.trim_start().len();
        if i > 0 && (content.is_empty() || indent <= key_indent || content.starts_with('#')) {
            break;
        }
        // `cd src\`, then `gh ...`: a path in PowerShell or cmd, where a
        // backslash joins nothing. In a string it is text all the same.
        let path = command.last().is_some_and(|l| l.trim_end_matches('\\').ends_with(|c: char| c.is_alphanumeric()));
        if path && quotes == [false; 2] && (content.starts_with("gh ") || content.starts_with("git ")) {
            break;
        }
        for (open, quote) in quotes.iter_mut().zip(['"', '\'']) {
            *open ^= content.matches(quote).count() % 2 == 1;
        }
        command.push(content);
        if !continued(line) {
            break;
        }
    }
    command
}

fn scan_script(content: &str, line_no: usize, a: &mut Analysis, st: &mut State) {
    scan_command(&[content], line_no, st);
    scan_expressions(content, line_no, a, st);
}

/// Looks for a checkout of pull request code in one command, given as its
/// lines. It is reported at the first of them.
fn scan_command(lines: &[&str], line_no: usize, st: &mut State) {
    // A shell comment does nothing.
    if lines.iter().all(|l| l.starts_with('#')) {
        return;
    }
    // `gh  pr checkout` runs the same command.
    let flatten = |line: &str| line.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut texts: Vec<String> = lines.iter().map(|l| flatten(l)).collect();
    let flat = match lines {
        [_] => texts[0].clone(),
        _ => texts.iter().map(|l| l.strip_suffix('\\').unwrap_or(l).trim_end()).collect::<Vec<_>>().join(" "),
    };
    let scripts = shell_scripts(&flat);
    let names_head = |text: &str| PR_HEAD.iter().any(|p| text.contains(p));
    let clones = |script: &str| runs(script, "gh repo clone");
    let cloned = if lines.len() > 1 {
        // Joining must not turn a message spread over lines into a command,
        // and the tests for git below do not look at quotes. Nor must it let a
        // `git fetch` take its ref from the next command of an `&& \` chain.
        let unquoted: Vec<String> = scripts.iter().map(|s| without_quoted_text(s)).collect();
        let joined: Vec<&str> = unquoted.iter().flat_map(|s| commands(s)).collect();
        texts.extend(joined.iter().map(|c| c.to_string()));
        joined.iter().any(|c| names_head(c) && clones(c))
    } else {
        names_head(&flat) && scripts.iter().any(|s| clones(s))
    };
    let (job, step) = (st.jobs.len().checked_sub(1), st.step);
    // A later command of the step that downloaded runs where the files landed.
    if let Some(d) = st.gh_downloads.last_mut().filter(|d| d.step == step && d.then.is_none()) {
        if scripts.iter().flat_map(|s| commands(s)).any(runs_something) {
            d.then = Some(line_no);
        }
    }
    if let Some((script, (at, dir))) = scripts.iter().find_map(|s| gh_run_download(s).map(|d| (s, d))) {
        // A `cd` after the download does not move it.
        let in_temp = st.temp_dirs.contains(&step) || commands(&script[..at]).into_iter().any(enters_temp);
        let then = commands(&script[at..]).into_iter().skip(1).any(runs_something).then_some(line_no);
        st.gh_downloads.push(GhDownload { line: line_no, job, step, dir, in_temp, then });
    }
    if scripts.iter().flat_map(|s| commands(s)).any(enters_temp) {
        st.temp_dirs.insert(step);
    }
    let mut checkout = cloned || scripts.iter().any(|s| gh_checkout(s));
    let mut vars = Vec::new();
    for text in texts {
        let subcommands = git_subcommands(&text);
        // Subcommands that fetch or put other code in the working tree. The
        // plain text test is a fallback for forms the word split misses.
        let git = subcommands.iter().any(|s| {
            matches!(*s, "fetch" | "checkout" | "switch" | "clone" | "pull" | "remote" | "worktree" | "reset" | "merge" | "rebase")
        }) || ["git fetch", "git checkout", "git switch"].iter().any(|g| text.contains(g));
        let head = names_head(&text);
        if head {
            // A step that works the head commit out here can hand it to a later checkout.
            st.handles_pr_head = true;
        }
        let pulls = subcommands.iter().any(|s| matches!(*s, "fetch" | "pull")) || text.contains("git fetch");
        checkout |= (pulls && text.contains("pull/")) || (git && head);
        if git {
            // `git checkout ${{ env.HEAD }}`: a checkout of the head if HEAD holds a head value.
            for name in env_names(&text) {
                st.checkouts.push(Checkout { via_env: Some(name), ..Checkout::script(line_no, job, step) });
            }
            if text.contains('$') {
                vars.push(text);
            }
        }
    }
    if checkout {
        st.checkouts.push(Checkout::script(line_no, job, step));
    } else {
        st.git_var_checkouts.extend(vars.into_iter().map(|text| (line_no, job, step, text)));
    }
}

/// Looks for attacker-controlled text expanded into a line of script. `${{ }}`
/// is expanded inside shell comments too.
fn scan_expressions(content: &str, line_no: usize, a: &mut Analysis, st: &mut State) {
    for expr in expressions(content) {
        let normalized = normalize(expr);
        for op in value_operands(&normalized) {
            if untrusted_operand(op) {
                a.injections.push((line_no, expr.to_string()));
                break;
            }
            if let Some(name) = op.strip_prefix("env.") {
                st.env_refs.push((line_no, name.to_string(), expr.to_string()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_calls_to_a_reusable_workflow_in_the_same_repository() {
        let caller =
            "jobs:\n  a:\n    uses: ./.github/workflows/build.yml\n  b:\n    steps:\n      - uses: \"./.github/workflows/lint.yml\" # x\n";
        assert!(calls_local_workflow(caller, ".github/workflows/build.yml"));
        assert!(calls_local_workflow(caller, ".github/workflows/lint.yml"));
        assert!(!calls_local_workflow(caller, ".github/workflows/Build.yml"), "paths keep their case");
        assert!(!calls_local_workflow(caller, ".github/workflows/build"));
        assert!(!calls_local_workflow("uses: octo/x/.github/workflows/build.yml@v1\n", ".github/workflows/build.yml"));
    }

    #[test]
    fn json_style_detects_flow_documents() {
        for t in ["{\"on\":\"push\"}", "\u{feff}  {", "\n{", "# a comment\r\n\n  {\"on\": \"push\"}"] {
            assert!(json_style(t), "{t:?}");
        }
        for t in ["on: push", "# {", "# x\non: {push: {}}", ""] {
            assert!(!json_style(t), "{t:?}");
        }
    }

    #[test]
    fn corpus_round_three() {
        // A wide dash gap: `env` is a sibling of `run`, not part of the script.
        let safe = analyze("on:\n  issues:\njobs:\n  a:\n    steps:\n      -   run: |\n              echo \"$TITLE\"\n          env:\n              TITLE: ${{ github.event.issue.title }}\n");
        assert!(safe.injections.is_empty(), "{:?}", safe.injections);
        // The head commit worked out in a script, then checked out by reference.
        let derived = analyze("on:\n  pull_request_target:\njobs:\n  a:\n    steps:\n      - id: tag\n        run: |\n          echo sha=${{ github.event.pull_request.head.sha }} >> $GITHUB_OUTPUT\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ steps.tag.outputs.sha }}\n");
        assert_eq!(derived.pr_head_checkouts.len(), 1);
        let git = analyze("on:\n  pull_request_target:\njobs:\n  a:\n    steps:\n      - run: |\n          git checkout ${{ github.event.pull_request.head.sha }}\n");
        assert_eq!(git.pr_head_checkouts, vec![7]);
        // The command named inside a string is not a checkout.
        let text = analyze("on:\n  pull_request_target:\njobs:\n  a:\n    steps:\n      - uses: actions/github-script@v7\n        with:\n          script: |\n            const body = `Run \\`gh pr checkout 1\\` to test`;\n");
        assert!(text.pr_head_checkouts.is_empty());
        let number = analyze("on:\n  workflow_run:\n    workflows: [CI]\njobs:\n  a:\n    steps:\n      - run: echo ${{ github.event.workflow_run.pull_requests[0].number }}\n");
        assert!(number.injections.is_empty());
        // `!= 'pull_request_target'` is not a fork guard.
        let weak = analyze("on:\n  workflow_run:\n    workflows: [CI]\njobs:\n  b:\n    if: github.event.workflow_run.event != 'pull_request_target'\n    steps:\n      - run: gh pr checkout 12\n");
        assert_eq!(weak.pr_head_checkouts.len(), 1);
        let commented = analyze("on:\n  pull_request_target:\njobs:\n  b:\n    if: always() # head.repo.fork == false\n    steps:\n      - run: gh pr checkout 12\n");
        assert_eq!(commented.pr_head_checkouts.len(), 1);
        let double = analyze("on:\n  pull_request_target:\njobs:\n  b:\n    if: ${{ !!github.event.pull_request.head.repo.fork }}\n    steps:\n      - run: gh pr checkout 12\n");
        assert_eq!(double.pr_head_checkouts.len(), 1);
        // A `#` inside a quoted string does not hide the `||` after it.
        let quoted = analyze("on:\n  pull_request_target:\njobs:\n  b:\n    if: github.event.pull_request.head.repo.fork == false && github.actor != 'a #b' || true\n    steps:\n      - run: gh pr checkout 12\n");
        assert_eq!(quoted.pr_head_checkouts.len(), 1);
        let bom = analyze("\u{feff}on:\n  pull_request_target:\njobs:\n  b:\n    steps:\n      - run: gh pr checkout 12\n");
        assert_eq!(bom.pr_head_checkouts.len(), 1);
        let json = analyze("jobs:\n  a:\n    steps:\n      - \"uses\": \"some-org/tool@11bd71901bbe5b1630ceea73d27597364c9af683\",\n");
        assert!(json.uses.iter().all(|(_, u)| matches!(u, Uses::Action { pinned: true, .. })), "{:?}", json.uses);
    }

    #[test]
    fn fork_guard_needs_its_field_in_every_trigger() {
        // An issue_comment event has no `pull_request`: the missing field is null, and `null == false` is true.
        let guard = "github.event.pull_request.head.repo.fork == false";
        let comment = format!("on: issue_comment\njobs:\n  test:\n    if: {guard}\n    runs-on: ubuntu-latest\n    steps:\n      - run: gh pr checkout ${{{{ github.event.issue.number }}}}\n      - run: make test\n");
        assert_eq!(analyze(&comment).pr_head_checkouts, vec![7]);
        let negated = comment.replace(guard, "${{ !github.event.pull_request.head.repo.fork }}");
        assert_eq!(analyze(&negated).pr_head_checkouts, vec![7]);
        // Field against field: both are missing, and null equals null.
        let both = comment.replace(guard, "github.event.pull_request.head.repo.full_name == github.event.pull_request.base.repo.full_name");
        assert_eq!(analyze(&both).pr_head_checkouts, vec![7]);
        // A missing field never equals the repository's name, so that guard holds for any trigger.
        let named = comment.replace(guard, "github.event.pull_request.head.repo.full_name == github.repository");
        assert!(analyze(&named).pr_head_checkouts.is_empty());
        let literal = comment.replace(guard, "github.event.pull_request.head.repo.full_name == 'Org/repo'");
        assert!(analyze(&literal).pr_head_checkouts.is_empty());

        // On pull_request_target the workflow_run fields are missing, and the other way round.
        let mixed = "on: [pull_request_target, workflow_run]\njobs:\n  t:\n    if: GUARD\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
        for weak in [
            "github.event.workflow_run.head_repository.fork == false",
            "github.event.workflow_run.event != 'pull_request'",
            "github.event.pull_request.head.repo.fork == false",
        ] {
            assert_eq!(analyze(&mixed.replace("GUARD", weak)).pr_head_checkouts, vec![8], "{weak}");
        }
        // One guard for each trigger, or a job limited to one event by name, does keep forks out.
        for strong in [
            "github.event.workflow_run.head_repository.fork == false && github.event.pull_request.head.repo.fork == false",
            "github.event_name == 'pull_request_target' && github.event.pull_request.head.repo.fork == false",
            "github.event.workflow_run.head_repository.full_name == github.repository",
        ] {
            assert!(analyze(&mixed.replace("GUARD", strong)).pr_head_checkouts.is_empty(), "{strong}");
        }
        // `!github.event_name == ...` is not a limit to that event.
        let negated_name =
            mixed.replace("GUARD", "!github.event_name == 'pull_request_target' && github.event.pull_request.head.repo.fork == false");
        assert_eq!(analyze(&negated_name).pr_head_checkouts, vec![8]);
    }

    #[test]
    fn event_name_limit_needs_a_quoted_other_event() {
        let job = "on: pull_request_target\njobs:\n  t:\n    if: COND\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
        let step = "on: pull_request_target\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        if: COND\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
        // Not a name at all: any of these can hold pull_request_target.
        // GitHub compares strings ignoring case. `== 'push' == false` is true here.
        for open in [
            "github.event_name == env.EVENT",
            "github.event_name == needs.setup.outputs.event",
            "github.event_name == vars.EVENT",
            "github.event_name == inputs.event",
            "github.event_name == format('{0}', 'push')",
            "github.event_name == 'PULL_REQUEST_TARGET'",
            "github.event_name == 'Pull_Request_Target'",
            "github.event_name == 'push' == false",
            "github.actor != 'github.event_name == push'",
        ] {
            assert_eq!(analyze(&job.replace("COND", open)).pr_head_checkouts, vec![9], "job: {open}");
            assert_eq!(analyze(&step.replace("COND", open)).pr_head_checkouts, vec![9], "step: {open}");
        }
        // A quoted other event, in any case, means the job does not run on pull_request_target.
        for closed in [
            "github.event_name == 'push'",
            "${{ github.event_name == 'Push' }}",
            "\"github.event_name == 'push'\"",
            "github.event_name != 'pull_request_target'",
            "(github.event_name == 'push') && github.actor != 'x'",
        ] {
            assert!(analyze(&job.replace("COND", closed)).pr_head_checkouts.is_empty(), "job: {closed}");
            assert!(analyze(&step.replace("COND", closed)).pr_head_checkouts.is_empty(), "step: {closed}");
        }
    }

    #[test]
    fn non_ascii_before_a_guard_field_does_not_panic() {
        // A zero-width space, or a Cyrillic `е` making the path another (missing) field.
        let job = "on: pull_request_target\njobs:\n  a:\n    if: COND\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
        let step = "on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        if: COND\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
        for cond in [
            "\u{200b}github.event.pull_request.head.repo.fork == false",
            "github.\u{435}vent.pull_request.head.repo.fork == false",
            "é!github.event.pull_request.head.repo.fork",
            "github.event.pull_request.head.repo.full_name == 'ö/ü'é",
        ] {
            assert_eq!(analyze(&job.replace("COND", cond)).pr_head_checkouts, vec![9], "job: {cond}");
            assert_eq!(analyze(&step.replace("COND", cond)).pr_head_checkouts, vec![9], "step: {cond}");
        }
        assert_eq!(clause("éhead.repo.fork==false", &[true; 23], 2, 23), None);
    }

    #[test]
    fn fork_guard_must_be_a_real_comparison() {
        let job = "on: pull_request_target\njobs:\n  a:\n    if: COND\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
        let step = "on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        if: COND\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
        for weak in [
            // 'true' is a string: compared with a boolean it never equals it.
            "github.event.pull_request.head.repo.fork != 'true'",
            "github.event.pull_request.head.repo.fork == 'false'",
            // Guard text inside a string literal.
            "${{ !contains('head.repo.fork == false', github.actor) }}",
            "github.event.pull_request.title != 'head.repo.fork == false'",
            // Misspelt paths read a missing field, and null == false.
            "github.pull_request.head.repo.fork == false",
            "github.event.pull_requests.head.repo.fork == false",
            // Always true, or not the comparison it looks like.
            "github.event.pull_request.head.repo.full_name == github.event.pull_request.head.repo.full_name",
            "github.event.pull_request.head.repo.full_name == format('{0}/{1}', github.event.pull_request.user.login, github.event.repository.name)",
            "!github.event.pull_request.head.repo.fork == false",
            "contains(github.event.pull_request.head.repo.fork == false, 'x')",
            "${{ github.event.pull_request.head.repo.fork == false }} && true",
        ] {
            assert_eq!(analyze(&job.replace("COND", weak)).pr_head_checkouts, vec![9], "job: {weak}");
            assert_eq!(analyze(&step.replace("COND", weak)).pr_head_checkouts, vec![9], "step: {weak}");
        }
        for strong in [
            "github.event.pull_request.head.repo.fork == false",
            "GitHub.Event.Pull_Request.Head.Repo.Fork != true",
            "${{ !github.event.pull_request.head.repo.fork }}",
            "\"github.event.pull_request.head.repo.fork == false && github.actor != 'x'\"",
            "'github.event.pull_request.head.repo.full_name == ''Org/repo'''",
            "github.event.pull_request.head.repo.full_name == github.event.pull_request.base.repo.full_name",
            "github.repository == github.event.pull_request.head.repo.full_name",
        ] {
            assert!(analyze(&job.replace("COND", strong)).pr_head_checkouts.is_empty(), "job: {strong}");
            assert!(analyze(&step.replace("COND", strong)).pr_head_checkouts.is_empty(), "step: {strong}");
        }
    }

    #[test]
    fn step_written_under_a_bare_dash() {
        let guarded = "on: pull_request_target\njobs:\n  a:\n    steps:\n      -\n        if: github.event.pull_request.head.repo.full_name == github.repository\n        uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
        assert!(analyze(guarded).pr_head_checkouts.is_empty());
        let anchored = guarded.replace("      -\n", "      - &co\n");
        assert!(analyze(&anchored).pr_head_checkouts.is_empty());
        // A guard on the step before does not carry over.
        let next = "on: pull_request_target\njobs:\n  a:\n    steps:\n      -\n        if: github.event.pull_request.head.repo.fork == false\n        run: echo\n      -\n        uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
        assert_eq!(analyze(next).pr_head_checkouts, vec![11]);
    }

    #[test]
    fn yaml_aliases_repeat_steps_in_their_own_job() {
        let anchor = "on: pull_request_target\njobs:\n  a:\n    if: github.event.pull_request.head.repo.fork == false\n    steps:\n      - &co\n        uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
        assert_eq!(analyze(&format!("{anchor}  b:\n    steps:\n      - *co\n      - run: make\n")).pr_head_checkouts, vec![12]);
        // `- &co uses: ...` anchors the key `uses`, so `*co` is the text "uses", not the step.
        let inline = anchor.replace("      - &co\n        uses", "      - &co uses");
        assert!(analyze(&format!("{inline}  b:\n    steps:\n      - *co\n")).pr_head_checkouts.is_empty());
        // Before a flow mapping the anchor names the step.
        let flow = "on: pull_request_target\njobs:\n  a:\n    if: github.event.pull_request.head.repo.fork == false\n    steps:\n      - &co { uses: actions/checkout@v4, with: { ref: \"${{ github.event.pull_request.head.sha }}\" } }\n";
        assert_eq!(analyze(&format!("{flow}  b:\n    steps:\n      - *co\n")).pr_head_checkouts, vec![9]);
        let list = anchor.replace("    steps:\n", "    steps: &steps\n");
        assert_eq!(analyze(&format!("{list}  b:\n    runs-on: ubuntu-latest\n    steps: *steps\n")).pr_head_checkouts, vec![12]);
        // Repeated in another guarded job, it is still guarded.
        let guarded = format!("{anchor}  b:\n    if: github.event.pull_request.head.repo.fork == false\n    steps:\n      - *co\n");
        assert!(analyze(&guarded).pr_head_checkouts.is_empty());
        // An alias of a step without a checkout is nothing.
        let other = anchor.replace("      - &co\n", "      - &x\n        run: echo\n      -\n");
        assert!(analyze(&format!("{other}  b:\n    steps:\n      - *x\n")).pr_head_checkouts.is_empty());
    }

    #[test]
    fn repository_input_forms() {
        let base = "on: pull_request_target\njobs:\n  t:\n    env:\n      FORK: ${{ github.event.pull_request.head.repo.full_name }}\n    steps:\n      - id: r\n        run: echo repo=${{ github.event.pull_request.head.repo.full_name }} >> $GITHUB_OUTPUT\n      - uses: actions/checkout@v4\n        with:\n          repository: VALUE\n";
        for value in [
            "${{ env.FORK }}",
            "${{ steps.r.outputs.repo }}",
            "${{ github.event.pull_request.user.login }}/${{ github.event.repository.name }}",
            "${{ github.event.pull_request.head.user.login }}/tool",
            "${{ github.event['pull_request']['head']['repo']['full_name'] }}",
        ] {
            assert_eq!(analyze(&base.replace("VALUE", value)).pr_head_checkouts, vec![11], "{value}");
        }
        let folded = base.replace("VALUE", ">-\n            ${{ github.event.pull_request.head.repo.full_name }}");
        assert_eq!(analyze(&folded).pr_head_checkouts, vec![12]);
        assert!(analyze(&base.replace("VALUE", "${{ github.repository }}")).pr_head_checkouts.is_empty());
        // Bracket notation in `ref:` too.
        let bracket = "on: pull_request_target\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event['pull_request']['head']['sha'] }}\n";
        assert_eq!(analyze(bracket).pr_head_checkouts, vec![7]);
    }

    #[test]
    fn more_script_checkout_forms() {
        let env =
            "on: issue_comment\njobs:\n  t:\n    env:\n      HEAD: ${{ github.head_ref }}\n    steps:\n      - run: |\n          SCRIPT\n";
        for script in [
            "GH_TOKEN=$(cat token.txt) gh pr checkout 1",
            "GH_TOKEN=`cat token.txt` gh pr checkout 1",
            "gh  pr checkout 1",
            "gh co 1",
            "env -u GH_HOST gh pr checkout 1",
            "if [ -n \"$X\" ]; then echo; else gh pr checkout 1; fi",
            "time gh pr checkout 1",
            "sudo -E gh pr checkout 1",
            "ls -l && gh pr checkout 1",
            "git pull origin pull/1/head",
            "git -C src fetch origin pull/1/head",
            "git clone ${{ github.event.pull_request.head.repo.clone_url }} pr && cd pr && make",
            "git fetch origin \"${HEAD:-main}\"",
            "git checkout ${{ env.HEAD }}",
        ] {
            assert_eq!(analyze(&env.replace("SCRIPT", script)).pr_head_checkouts, vec![8], "{script}");
        }
        for text in [
            "echo -n gh pr checkout 1",
            "echo todo gh pr checkout 1",
            "echo \"$(date) gh pr checkout 1\"",
            "git checkout ${{ env.OTHER }}",
            "git log -n 5 pull/1",
        ] {
            assert!(analyze(&env.replace("SCRIPT", text)).pr_head_checkouts.is_empty(), "{text}");
        }
    }

    #[test]
    fn defaults_shell_and_format_operands() {
        let shell = "on: issues\njobs:\n  t:\n    defaults:\n      run:\n        shell: bash -c \"${{ github.event.issue.title }}\" {0}\n    steps:\n      - run: echo\n";
        assert_eq!(analyze(shell).injections.iter().map(|i| i.0).collect::<Vec<_>>(), vec![6]);
        let format = "jobs:\n  t:\n    steps:\n      - run: echo ${{ format('{0} {1}', github.event.issue.title, github.ref == 'refs/heads/main') }}\n";
        assert_eq!(analyze(format).injections.len(), 1);
        for boolean in
            ["github.event.issue.title == 'x'", "!contains(github.event.issue.title, 'x')", "startsWith(github.event.issue.title, 'a')"]
        {
            assert!(yields_boolean(&normalize(boolean)), "{boolean}");
        }
        // Deep nesting is read without recursion and without panicking.
        let deep = format!("{}github.head_ref{}", "(".repeat(100_000), ")".repeat(100_000));
        assert!(!yields_boolean(&deep));
        let calls = format!("{}github.head_ref == 'x'{}", "format('{0}', ".repeat(10_000), ")".repeat(10_000));
        assert!(!yields_boolean(&calls));
    }

    #[test]
    fn tojson_of_whole_github_context_and_inner_spaces() {
        for script in ["echo '${{ toJSON(github) }}'", "echo '${{ toJSON( github.event ) }}'", "echo '${{ toJson( github ) }}'"] {
            let a = analyze(&format!("on: issues\njobs:\n  t:\n    steps:\n      - run: {script}\n"));
            assert_eq!(a.injections.len(), 1, "{script}");
        }
        // Through an env entry, too.
        let env = "on: issues\njobs:\n  t:\n    env:\n      CTX: ${{ toJSON(github) }}\n    steps:\n      - run: echo '${{ env.CTX }}'\n";
        assert_eq!(analyze(env).injections.len(), 1);
        // One field of the github context is not the whole of it.
        assert!(analyze("jobs:\n  t:\n    steps:\n      - run: echo '${{ toJSON(github.sha) }}'\n").injections.is_empty());
        // A field that is not free text is not a risk; an object holding free text is.
        for safe in ["github.event.repository.name", "github.event.pull_request.number"] {
            let wf = format!("on: pull_request_target\njobs:\n  t:\n    steps:\n      - run: echo '${{{{ toJSON({safe}) }}}}'\n");
            assert!(analyze(&wf).injections.is_empty(), "{safe}");
        }
        for risky in ["github.event.pull_request", "github.event.head_commit", "github.event.commits", "github.event.pull_request.title"] {
            let wf = format!("on: pull_request_target\njobs:\n  t:\n    steps:\n      - run: echo '${{{{ toJSON({risky}) }}}}'\n");
            assert_eq!(analyze(&wf).injections.len(), 1, "{risky}");
        }
    }

    #[test]
    fn checkout_of_fork_repository_without_ref() {
        // Another repository without `ref:` is checked out at its default branch: the fork's code.
        let fork = "on: pull_request_target\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          repository: ${{ github.event.pull_request.head.repo.full_name }}\n      - run: npm test\n";
        assert_eq!(analyze(fork).pr_head_checkouts, vec![8]);
        let run = "on:\n  workflow_run:\n    workflows: [CI]\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n        with: { repository: \"${{ github.event.workflow_run.head_repository.full_name }}\" }\n";
        assert_eq!(analyze(run).pr_head_checkouts, vec![8]);
        // With a head `ref:` beside it the step is reported once, at the ref.
        let both = fork.replace("full_name }}\n", "full_name }}\n          ref: ${{ github.event.pull_request.head.sha }}\n");
        assert_eq!(analyze(&both).pr_head_checkouts, vec![9]);
        // This repository, another action's input, or plain pull_request are not findings.
        assert!(analyze(&fork.replace("github.event.pull_request.head.repo.full_name", "github.repository")).pr_head_checkouts.is_empty());
        assert!(analyze(&fork.replace("actions/checkout@v4", "some-org/tool@v1")).pr_head_checkouts.is_empty());
        assert!(analyze(&fork.replace("pull_request_target", "pull_request")).pr_head_checkouts.is_empty());
    }

    #[test]
    fn gh_pr_checkout_after_inline_env_assignment() {
        for script in [
            "GH_TOKEN=${{ github.token }} gh pr checkout ${{ github.event.issue.number }}",
            "GH_TOKEN=\"$TOKEN\" GH_REPO='a b' gh pr checkout 12",
            "env GH_TOKEN=x gh pr checkout 12",
            "cd src && GH_TOKEN=x gh pr checkout 12",
            "export GH_TOKEN=${{ secrets.T }}; gh pr checkout ${{ github.event.issue.number }}",
            "export A=1&& gh pr checkout 12",
            "A=1; B=2 gh pr checkout 12",
        ] {
            let a = analyze(&format!("on: issue_comment\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: {script}\n"));
            assert_eq!(a.pr_head_checkouts, vec![6], "{script}");
        }
        assert!(runs("A=1 B=${{ x y }} gh pr checkout 1", "gh pr checkout"));
        // Still text, not a command: inside a string, or after a word that is not an assignment.
        assert!(!runs("echo \"X=1 gh pr checkout 1\"", "gh pr checkout"));
        assert!(!runs("echo X=1 gh pr checkout 1", "gh pr checkout"));
        assert!(!runs("echo 'it''s X=1 gh pr checkout 1'", "gh pr checkout"));
    }

    #[test]
    fn yaml_anchors_and_tags_do_not_shift_structure() {
        // An anchored job is a job of its own: it does not inherit the guard of the job before.
        let guard = "on: pull_request_target\njobs:\n  safe:\n    if: github.event.pull_request.head.repo.fork == false\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n  build: &build\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
        assert_eq!(analyze(guard).pr_head_checkouts, vec![13]);
        // Nor its permissions.
        assert!(!analyze("jobs:\n  a:\n    permissions: {}\n    steps: []\n  b: &b # anchored\n    steps: []\n").has_permissions);
        // An anchored block scalar is still a block scalar.
        let folded = "on: pull_request_target\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: &r >-\n            ${{ github.event.pull_request.head.sha }}\n";
        assert_eq!(analyze(folded).pr_head_checkouts, vec![8]);
        for props in ["&b |", "!!str |", "&b !!str >-"] {
            let body = analyze(&format!("jobs:\n  t:\n    steps:\n      - uses: a/comment@v1\n        with:\n          body: {props}\n            permissions: write-all\n            - uses: vendor/deploy@v1\n"));
            assert!(!body.write_all && body.uses.len() == 1, "{props}: {:?}", body.uses);
        }
        // An anchored env mapping is still env.
        let env = "on: pull_request_target\njobs:\n  t:\n    env: &e\n      HEAD: ${{ github.event.pull_request.head.sha }}\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ env.HEAD }}\n";
        assert_eq!(analyze(env).pr_head_checkouts, vec![9]);
        assert_eq!(strip_node_props("&a !!str value"), "value");
        assert_eq!(strip_node_props("&only"), "");
        // An alias of an anchored one-line value reads as that value.
        let pinned = "on: pull_request_target\njobs:\n  a:\n    steps:\n      - uses: &co actions/checkout@0123456789abcdef0123456789abcdef01234567\n  b:\n    steps:\n      - uses: *co\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
        assert_eq!(analyze(pinned).pr_head_checkouts, vec![10]);
        let sha = "on: pull_request_target\nenv:\n  X: &sha ${{ github.event.pull_request.head.sha }}\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: *sha\n";
        assert_eq!(analyze(sha).pr_head_checkouts, vec![9]);
    }

    #[test]
    fn step_level_fork_guard_on_the_checkout_step() {
        let guard = "github.event.pull_request.head.repo.fork == false";
        let step = format!("on: pull_request_target\njobs:\n  b:\n    steps:\n      - if: {guard}\n        uses: actions/checkout@v4\n        with:\n          ref: ${{{{ github.event.pull_request.head.sha }}}}\n");
        assert!(analyze(&step).pr_head_checkouts.is_empty());
        // Any key order, a script checkout, a folded condition, a list at the steps key's indentation.
        let after = format!("on: pull_request_target\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{{{ github.event.pull_request.head.sha }}}}\n        if: {guard}\n");
        assert!(analyze(&after).pr_head_checkouts.is_empty());
        let script = format!("on: pull_request_target\njobs:\n  b:\n    steps:\n    - name: test\n      if: {guard}\n      run: |\n        gh pr checkout 12\n");
        assert!(analyze(&script).pr_head_checkouts.is_empty());
        let folded = format!("on: pull_request_target\njobs:\n  b:\n    steps:\n      - if: >-\n          github.actor != 'bot' &&\n          {guard}\n        run: gh pr checkout 12\n");
        assert!(analyze(&folded).pr_head_checkouts.is_empty());
        // The same guard on issue_comment reads a missing field and keeps nothing out.
        assert_eq!(analyze(&step.replace("pull_request_target", "issue_comment")).pr_head_checkouts, vec![8]);
        // An action input named `if` is not a condition, and `||` is not trusted.
        let input = format!("on: pull_request_target\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          if: {guard}\n          ref: ${{{{ github.event.pull_request.head.sha }}}}\n");
        assert_eq!(analyze(&input).pr_head_checkouts, vec![8]);
        assert_eq!(analyze(&step.replace(guard, &format!("{guard} || always()"))).pr_head_checkouts, vec![8]);
    }

    #[test]
    fn self_hosted_not_from_step_inputs() {
        for steps in [
            "    steps:\n      - uses: a/comment@v1\n        with:\n          message: We moved off self-hosted runners\n",
            "    steps:\n    - uses: a/labels@v1\n      with:\n        labels:\n          - self-hosted\n",
            "    steps: [ { uses: a/comment@v1, with: { message: self-hosted } } ]\n",
        ] {
            let a = analyze(&format!("on: push\npermissions: {{}}\njobs:\n  t:\n    runs-on: ubuntu-latest\n{steps}"));
            assert!(!a.self_hosted, "{steps}");
        }
        // The runner itself, after the steps or chosen from a workflow input, still counts.
        assert!(analyze("jobs:\n  t:\n    steps:\n      - run: echo\n    runs-on: [self-hosted]\n").self_hosted);
        let input = "on:\n  workflow_dispatch:\n    inputs:\n      runner:\n        type: choice\n        options: [ubuntu-latest, self-hosted]\njobs:\n  t:\n    runs-on: ${{ inputs.runner }}\n    steps:\n      - run: echo\n";
        assert!(analyze(input).self_hosted);
    }

    #[test]
    fn defaults_run_is_not_a_script() {
        let title = "${{ github.event.pull_request.title }}";
        for defaults in [
            format!("    defaults:\n      run:\n        working-directory: {title}\n"),
            format!("    defaults: {{ run: {{ working-directory: \"{title}\" }} }}\n"),
        ] {
            let a = analyze(&format!("jobs:\n  t:\n{defaults}    steps:\n      - run: echo\n"));
            assert!(a.injections.is_empty(), "{defaults}: {:?}", a.injections);
        }
        // A step's `run:` after the defaults still is.
        let after = format!("jobs:\n  t:\n    defaults:\n      run:\n        shell: bash\n    steps:\n      - run: echo {title}\n");
        assert_eq!(analyze(&after).injections.len(), 1);
    }

    #[test]
    fn head_env_lookup_is_linear() {
        // Shell variables are read from each script line once, not once per env entry.
        let vars = shell_vars("git checkout $HEAD ${REF}/x $A_1-$b ${{ env.X }} $ ${ $$");
        let mut names: Vec<&str> = vars.into_iter().collect();
        names.sort_unstable();
        assert_eq!(names, vec!["A_1", "HEAD", "REF", "b"]);
        // `$HEAD_SHA` is another variable than `$HEAD`, but `${HEAD:-main}` and `${HEAD%/*}` read HEAD.
        assert!(!shell_vars("git checkout $HEAD_SHA ${HEAD_SHA}").contains("HEAD"));
        assert!(shell_vars("git checkout ${HEAD:-main}").contains("HEAD"));
        assert!(shell_vars("git checkout ${HEAD%/*}").contains("HEAD"));
        assert!(!shell_vars("echo ${#HEAD} ${!HEAD}").contains("HEAD"));
        // Many env entries and many script lines: found, and quickly.
        let n = 2_000;
        let env: String = (0..n).map(|i| format!("        H{i}: ${{{{ github.head_ref }}}}\n")).collect();
        let lines: String = (0..n).map(|i| format!("            git checkout $Z{i}\n")).collect();
        let text = format!(
            "on: pull_request_target\njobs:\n  a:\n    env:\n{env}    steps:\n      - run: |\n{lines}            git checkout ${{H7}}\n"
        );
        assert_eq!(analyze(&text).pr_head_checkouts, vec![2 * n + 7]);
    }

    const SHA: &str = "11bd71901bbe5b1630ceea73d27597364c9af683";

    #[test]
    fn classifies_uses() {
        let text = format!(
            "jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/checkout@{SHA} # v4.2.2\n      - name: x\n        uses: \"some-org/tool/sub@main\"\n      - uses: ./.github/actions/local\n      - uses: docker://alpine:3.20\n      - uses: docker://alpine@sha256:abc\n      # - uses: evil/commented@v1\n"
        );
        let a = analyze(&text);
        assert_eq!(a.uses.len(), 6);
        assert!(matches!(&a.uses[0].1, Uses::Action { owner, pinned: false, .. } if owner == "actions"));
        assert!(matches!(&a.uses[1].1, Uses::Action { pinned: true, .. }));
        assert!(
            matches!(&a.uses[2].1, Uses::Action { owner, name, reference, pinned: false } if owner == "some-org" && name == "some-org/tool/sub" && reference == "main")
        );
        assert_eq!(a.uses[2].0, 7);
        assert_eq!(a.uses[3].1, Uses::Local);
        assert!(matches!(&a.uses[4].1, Uses::Docker { pinned: false, .. }));
        assert!(matches!(&a.uses[5].1, Uses::Docker { pinned: true, .. }));
    }

    #[test]
    fn finds_pwn_request() {
        let text = "on:\n  pull_request_target:\n    types: [opened]\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
        let a = analyze(text);
        assert!(a.pull_request_target);
        assert_eq!(a.pr_head_checkouts, vec![9]);
        // The same checkout under plain pull_request is not a finding.
        let safe = analyze(&text.replace("pull_request_target", "pull_request"));
        assert!(!safe.pull_request_target && safe.pr_head_checkouts.is_empty());
    }

    #[test]
    fn trigger_forms() {
        assert!(analyze("on: pull_request_target\n").pull_request_target);
        assert!(analyze("on: [push, pull_request_target]\n").pull_request_target);
        assert!(analyze("on:\n  - push\n  - pull_request_target\n").pull_request_target);
        assert!(analyze("\"on\":\n  pull_request_target:\n").pull_request_target);
        assert!(!analyze("on: [push, pull_request]\n").pull_request_target);
        assert!(!analyze("on: push\n# pull_request_target:\n").pull_request_target);
        assert!(!analyze("jobs:\n  x:\n    name: handles pull_request_target safely\n").pull_request_target);
    }

    #[test]
    fn finds_script_injection() {
        let text = "jobs:\n  c:\n    steps:\n      - run: echo \"${{ github.event.issue.title }}\"\n      - run: |\n          echo start\n          echo ${{ github.head_ref }}\n          echo ${{ github.sha }}\n      - name: after\n        run: echo ${{ secrets.TOKEN }}\n      - uses: actions/github-script@v7\n        with:\n          script: |\n            console.log(`${{ github.event.comment.body }}`)\n      - name: safe\n        env:\n          TITLE: ${{ github.event.pull_request.title }}\n        run: echo \"$TITLE\"\n";
        let a = analyze(text);
        let lines: Vec<usize> = a.injections.iter().map(|i| i.0).collect();
        assert_eq!(lines, vec![4, 7, 14]);
        assert_eq!(a.injections[0].1, "github.event.issue.title");
    }

    #[test]
    fn review_round_one_cases() {
        // Inline value on the trigger line.
        let a = analyze("on:\n  pull_request_target: {}\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.merge_commit_sha }}\n");
        assert!(a.pull_request_target);
        assert_eq!(a.pr_head_checkouts, vec![8]);
        // workflow_run is privileged too.
        let w = analyze("on:\n  workflow_run:\n    workflows: [CI]\njobs:\n  b:\n    steps:\n      - run: gh pr checkout 12\n");
        assert_eq!(w.pr_head_checkouts, vec![7]);
        let guarded = analyze("on:\n  workflow_run:\n    workflows: [CI]\njobs:\n  b:\n    if: github.event.workflow_run.head_repository.full_name == github.repository\n    steps:\n      - run: gh pr checkout 12\n");
        assert!(guarded.pr_head_checkouts.is_empty());
        // Script on the line after `run:`.
        let r = analyze("jobs:\n  c:\n    steps:\n      - run:\n          echo ${{ github.event.issue.title }}\n");
        assert_eq!(r.injections.len(), 1);
        // Comparisons and contains() are not injections.
        let safe = analyze(
            "jobs:\n  c:\n    steps:\n      - run: echo ${{ contains(github.event.issue.title, 'x') }} ${{ github.head_ref == 'main' }}\n",
        );
        assert!(safe.injections.is_empty());
        assert!(analyze("permissions: \"write-all\"\n").write_all);
        // One of two jobs declaring permissions does not cover the workflow.
        let half = analyze("jobs:\n  a:\n    permissions:\n      contents: read\n    steps: []\n  b:\n    steps: []\n");
        assert!(!half.has_permissions);
        let full = analyze("jobs:\n  a:\n    permissions:\n      contents: read\n  b:\n    permissions: {}\n");
        assert!(full.has_permissions);
        // An action input named permissions is not a permissions block.
        let input = analyze("jobs:\n  a:\n    steps:\n      - uses: x/y@v1\n        with:\n          permissions: all\n");
        assert!(!input.has_permissions);
        let sha256 = format!("jobs:\n  a:\n    steps:\n      - uses: x/y@{}\n", "a".repeat(64));
        assert!(matches!(&analyze(&sha256).uses[0].1, Uses::Action { pinned: true, .. }));
    }

    #[test]
    fn verification_round_cases() {
        let head = "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
        // A fork guard on another job, or on a later step, does not cover the checkout.
        let other_job = format!("on: pull_request_target\njobs:\n  comment:\n    if: github.event.pull_request.head.repo.fork == false\n    steps:\n      - run: echo hi\n  test:\n    steps:\n{head}");
        assert_eq!(analyze(&other_job).pr_head_checkouts.len(), 1);
        let later_step = format!("on: pull_request_target\njobs:\n  test:\n    steps:\n{head}      - name: deploy\n        if: github.event.pull_request.head.repo.full_name == github.repository\n        run: ./deploy.sh\n");
        assert_eq!(analyze(&later_step).pr_head_checkouts.len(), 1);
        // A multi-line job-level guard does.
        let folded = format!("on:\n  workflow_run:\n    workflows: [CI]\njobs:\n  fix:\n    if: >\n      github.event.workflow_run.conclusion == 'failure' &&\n      github.event.workflow_run.head_repository.full_name == github.repository\n    steps:\n{head}");
        assert!(analyze(&folded).pr_head_checkouts.is_empty());
        // Four-space indentation, issue_comment, git fetch of a pull ref, flow-style `with`.
        let four = "on:\n    workflow_run:\n        workflows: [CI]\njobs:\n    b:\n        steps:\n            - uses: actions/checkout@v4\n              with:\n                  ref: ${{ github.event.workflow_run.head_sha }}\n";
        assert_eq!(analyze(four).pr_head_checkouts, vec![9]);
        let comment = "on:\n  issue_comment:\n    types: [created]\njobs:\n  t:\n    steps:\n      - run: |\n          # never gh pr checkout here\n          git fetch origin pull/${{ github.event.issue.number }}/head:pr\n";
        assert_eq!(analyze(comment).pr_head_checkouts, vec![9]);
        let flow = "on: pull_request_target\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n        with: { ref: \"${{ github.event.pull_request.head.sha }}\", fetch-depth: 0 }\n      - {name: Lint, uses: reviewdog/action-eslint@v1}\n";
        let f = analyze(flow);
        assert_eq!(f.pr_head_checkouts, vec![6]);
        assert_eq!(f.uses.len(), 2);

        // Text inside another multi-line value is not workflow structure.
        let body = "jobs:\n  t:\n    runs-on: ubuntu-latest # moved off self-hosted\n    steps:\n      - uses: a/comment@v1\n        with:\n          body: |\n            permissions: write-all\n            runs-on: self-hosted\n            - uses: vendor/deploy@v1\n";
        let b = analyze(body);
        assert!(!b.write_all && !b.self_hosted);
        assert_eq!(b.uses.len(), 1);
        for runner in [
            "    runs-on: [self-hosted, linux]\n",
            "    runs-on:\n      - \"self-hosted\"\n",
            "    strategy:\n      matrix:\n        os: [ubuntu-latest, self-hosted]\n    runs-on: ${{ matrix.os }}\n",
        ] {
            assert!(analyze(&format!("jobs:\n  t:\n{runner}")).self_hosted, "{runner}");
        }

        // Injection through a value branch, a tainted env entry, toJSON, bracket access.
        for script in [
            "echo ${{ github.event.issue.title == '' && 'untitled' || github.event.issue.title }}",
            "echo ${{ toJSON(github.event) }}",
            "echo ${{ github.event['comment']['body'] }}",
            "echo ${{ github.event.workflow_run.display_title }}",
        ] {
            assert_eq!(analyze(&format!("jobs:\n  t:\n    steps:\n      - run: {script}\n")).injections.len(), 1, "{script}");
        }
        let env = "env:\n  BODY: ${{ github.event.comment.body }}\njobs:\n  t:\n    steps:\n      - run: echo ${{ env.BODY }}\n      - run: echo \"$BODY\"\n";
        assert_eq!(analyze(env).injections.len(), 1);
        assert!(analyze("jobs:\n  t:\n    steps:\n      - run: echo ${{ github.event.commits[0].id }}\n").injections.is_empty());
        let azure = "jobs:\n  t:\n    steps:\n      - uses: azure/cli@v2\n        with:\n          inlineScript: |\n            echo ${{ github.event.pull_request.title }}\n";
        assert_eq!(analyze(azure).injections.len(), 1);

        // Permissions: any indentation, quoted key, a job line with a trailing comment.
        assert!(analyze("jobs:\n    a:\n        permissions:\n            contents: read\n        steps: []\n").has_permissions);
        assert!(analyze("\"permissions\":\n  contents: read\njobs:\n  a:\n    steps: []\n").has_permissions);
        assert!(!analyze("jobs:\n  a:\n    permissions: {}\n  deploy: # ships it\n    steps: []\n").has_permissions);
    }

    #[test]
    fn permissions_and_runners() {
        let a = analyze("permissions: write-all\njobs:\n  d:\n    runs-on: [self-hosted, linux]\n");
        assert!(a.has_permissions && a.write_all && a.self_hosted);
        let b = analyze("permissions:\n  contents: read\njobs:\n  d:\n    runs-on:\n      - self-hosted\n");
        assert!(b.has_permissions && !b.write_all && b.self_hosted);
        let c = analyze("jobs:\n  d:\n    runs-on: ubuntu-latest\n");
        assert!(!c.has_permissions && !c.self_hosted);
    }

    #[test]
    fn head_checkout_through_env() {
        let checkout = "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ env.HEAD }}\n";
        let workflow_env = format!(
            "on: pull_request_target\nenv:\n  HEAD: ${{{{ github.event.pull_request.head.sha }}}}\njobs:\n  t:\n    steps:\n{checkout}"
        );
        assert_eq!(analyze(&workflow_env).pr_head_checkouts, vec![9]);
        let job_env = format!("on: pull_request_target\njobs:\n  t:\n    env:\n      HEAD: ${{{{ github.event.pull_request.head.sha }}}}\n    steps:\n{checkout}");
        assert_eq!(analyze(&job_env).pr_head_checkouts, vec![9]);
        // Defined later in the same step: env entries are read over the whole file.
        let step_env = format!("on: pull_request_target\njobs:\n  t:\n    steps:\n{checkout}        env:\n          head: ${{{{ github.event.pull_request.head.ref }}}}\n");
        assert_eq!(analyze(&step_env).pr_head_checkouts, vec![7]);
        assert!(analyze(&workflow_env.replace("pull_request_target", "pull_request")).pr_head_checkouts.is_empty());
        let base = workflow_env.replace("github.event.pull_request.head.sha", "github.sha");
        assert!(analyze(&base).pr_head_checkouts.is_empty());
        // Another name, or `env.` ending a longer name, is not that entry.
        assert!(analyze(&workflow_env.replace("env.HEAD", "env.BASE")).pr_head_checkouts.is_empty());
        assert!(analyze(&workflow_env.replace("env.HEAD", "inputs.myenv.HEAD")).pr_head_checkouts.is_empty());
        // Without actions/checkout the ref input is not a checkout.
        assert!(analyze(&workflow_env.replace("actions/checkout@v4", "some-org/tool@v1")).pr_head_checkouts.is_empty());
    }

    #[test]
    fn folded_ref_block() {
        let folded = "on: pull_request_target\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: >-\n            ${{ github.event.pull_request.head.sha }}\n          fetch-depth: 0\n";
        assert_eq!(analyze(folded).pr_head_checkouts, vec![8]);
        let literal = folded.replace(">-", "|");
        assert_eq!(analyze(&literal).pr_head_checkouts, vec![8]);
        assert!(analyze(&folded.replace("pull_request_target", "pull_request")).pr_head_checkouts.is_empty());
        // The ref of a step without actions/checkout is not a checkout.
        assert!(analyze(&folded.replace("actions/checkout@v4", "some-org/tool@v1")).pr_head_checkouts.is_empty());
    }

    #[test]
    fn escaped_quote_does_not_hide_comment() {
        let commented = "on: pull_request_target\njobs:\n  b:\n    if: github.actor != \"a\\\"b\" # && github.event.pull_request.head.repo.fork == false\n    steps:\n      - run: gh pr checkout 12\n";
        assert_eq!(analyze(commented).pr_head_checkouts.len(), 1);
        let real = "on: pull_request_target\njobs:\n  b:\n    if: github.event.pull_request.head.repo.fork == false && github.actor != \"a\\\"b\"\n    steps:\n      - run: gh pr checkout 12\n";
        assert!(analyze(real).pr_head_checkouts.is_empty());
        // An apostrophe inside a word does not open a quote.
        let apostrophe = "on: pull_request_target\njobs:\n  b:\n    if: github.actor != 'dependabot' && it's # && github.event.pull_request.head.repo.fork == false\n    steps:\n      - run: gh pr checkout 12\n";
        assert_eq!(analyze(apostrophe).pr_head_checkouts.len(), 1);
        assert_eq!(strip_comment("'it''s #1' # note"), "'it''s #1'");
        assert_eq!(strip_comment("\"a\\\"b #c\" # note"), "\"a\\\"b #c\"");
        assert_eq!(strip_comment("x=='a #b' # note"), "x=='a #b'");
        // A string right after an operator is quoted, so its ` #` cannot cut off a real `|| true`.
        let after_and = "on: pull_request_target\njobs:\n  b:\n    if: github.event.pull_request.head.repo.fork == false &&'a #b'||true\n    steps:\n      - run: gh pr checkout 12\n";
        assert_eq!(analyze(after_and).pr_head_checkouts.len(), 1);
        let after_gt = after_and.replace("&&'a #b'||true", "&& x >'a #b' || true");
        assert_eq!(analyze(&after_gt).pr_head_checkouts.len(), 1);
    }

    #[test]
    fn one_line_flow_collections() {
        let steps = analyze("jobs:\n  t:\n    steps: [ { uses: evil/act@v1 }, { run: echo hi } ]\n");
        assert_eq!(steps.uses.len(), 1, "{:?}", steps.uses);
        assert!(matches!(&steps.uses[0].1, Uses::Action { owner, pinned: false, .. } if owner == "evil"));
        let injection = analyze("jobs:\n  t:\n    steps: [{run: \"echo ${{ github.event.issue.title }}\"}]\n");
        assert_eq!(injection.injections.len(), 1, "{:?}", injection.injections);
        let nested = "on: pull_request_target\njobs:\n  t:\n    steps:\n      - { uses: actions/checkout@v4, with: { ref: \"${{ github.event.pull_request.head.sha }}\" } }\n";
        assert_eq!(analyze(nested).pr_head_checkouts, vec![5]);
        // A ref pairs only with the uses of its own step.
        let split = "on: pull_request_target\njobs:\n  t:\n    steps: [ { uses: actions/checkout@v4 }, { with: { ref: \"${{ github.event.pull_request.head.sha }}\" } } ]\n";
        assert!(analyze(split).pr_head_checkouts.is_empty());
        let same = "on: pull_request_target\njobs:\n  t:\n    steps: [ { uses: actions/checkout@v4, with: { ref: \"${{ github.event.pull_request.head.sha }}\" } } ]\n";
        assert_eq!(analyze(same).pr_head_checkouts, vec![4]);
        // A tainted env entry in a flow step.
        let env = "jobs:\n  t:\n    steps:\n      - { run: \"echo ${{ env.T }}\", env: { T: \"${{ github.event.issue.title }}\" } }\n";
        assert_eq!(analyze(env).injections.len(), 1);
        assert!(analyze("jobs:\n  t:\n    steps: []\n").uses.is_empty());
        // A matrix ref in a later job does not pair with the last step of the job before.
        let matrix = "on: pull_request_target\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n  b:\n    strategy:\n      matrix: { include: [ { ref: \"${{ github.event.pull_request.head.sha }}\" } ] }\n    steps:\n      - run: echo\n";
        assert!(analyze(matrix).pr_head_checkouts.is_empty());
        // An apostrophe inside a word does not swallow the comma after it.
        let apostrophe = analyze("jobs:\n  t:\n    steps: [ { run: echo it's here, uses: evil/x@v1 } ]\n");
        assert_eq!(apostrophe.uses.len(), 1, "{:?}", apostrophe.uses);
        assert_eq!(split_top("'it''s, here', b"), vec!["'it''s, here'", " b"]);
        assert!(analyze("jobs:\n  t:\n    runs-on: [self-hosted, linux]\n").self_hosted);
    }

    #[test]
    fn deeply_nested_flow_input() {
        for (open, close) in [("[", "]"), ("{", "}")] {
            let text = format!("jobs:\n  t:\n    steps: {}{}\n", open.repeat(10_000), close.repeat(10_000));
            let a = analyze(&text);
            assert!(a.uses.is_empty() && a.pr_head_checkouts.is_empty());
            let bare = format!("jobs:\n  t:\n    steps:\n      - {}{}\n", open.repeat(10_000), close.repeat(10_000));
            assert!(analyze(&bare).uses.is_empty());
        }
    }

    #[test]
    fn git_inside_quoted_shell_strings_and_after_long_options() {
        let prt = "on: pull_request_target\njobs:\n  t:\n    env:\n      HEAD: ${{ github.event.pull_request.head.sha }}\n    steps:\n      - uses: actions/checkout@v4\n      - run: SCRIPT\n";
        for script in [
            "bash -c \"git fetch origin pull/1/head && git checkout FETCH_HEAD && make\"",
            "sh -c 'git checkout ${{ github.event.pull_request.head.sha }}'",
            "sh -c \"git fetch origin ${{ github.event.pull_request.head.ref }} && make\"",
            "bash -c \"git checkout $HEAD\"",
            "eval \"git checkout ${{ github.event.pull_request.head.sha }}\"",
            "ssh host 'git fetch origin pull/1/head'",
            "!git checkout ${{ github.event.pull_request.head.sha }} || exit 0",
            "{ git checkout ${{ github.event.pull_request.head.sha }}; }",
            "git --git-dir .git fetch origin ${{ github.event.pull_request.head.sha }}",
            "git --work-tree src checkout ${{ github.event.pull_request.head.sha }}",
            "git reset --hard ${{ github.event.pull_request.head.sha }}",
            "git worktree add pr ${{ github.event.pull_request.head.sha }}",
            "git remote add fork https://github.com/${{ github.event.pull_request.head.repo.full_name }}",
            "gh repo clone ${{ github.event.pull_request.head.repo.full_name }}",
            "timeout 60 gh pr checkout 1",
        ] {
            assert_eq!(analyze(&prt.replace("SCRIPT", script)).pr_head_checkouts, vec![8], "{script}");
        }
        assert_eq!(git_subcommands("bash -c 'git fetch'"), vec!["fetch"]);
        assert_eq!(git_subcommands("git --namespace x -C d checkout y"), vec!["checkout"]);
        // A plain build is still not a checkout.
        assert!(analyze(&prt.replace("SCRIPT", "bash -c 'git log -n 5 && make'")).pr_head_checkouts.is_empty());
    }

    #[test]
    fn event_name_literal_must_be_the_exact_event() {
        let job = "on: pull_request_target\njobs:\n  t:\n    if: COND\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
        let step = "on: pull_request_target\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        if: COND\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
        for open in [
            "github.event_name != 'pull_request_target '",
            "github.event_name != 'pull_request _target'",
            "github.event_name != ' pull_request_target'",
            "github.event_name != 'pull_request\t_target'",
            "github.event_name != 'pull_request\u{a0}_target'",
            "\"github.event_name == 'pull_request\\x5ftarget'\"",
            "\"github.event_name == 'pull_request\\_target'\"",
            "github.event_name == 'not-an-event'",
        ] {
            assert_eq!(analyze(&job.replace("COND", open)).pr_head_checkouts, vec![9], "job: {open}");
            assert_eq!(analyze(&step.replace("COND", open)).pr_head_checkouts, vec![9], "step: {open}");
        }
        // A double-quoted condition folded over two lines adds a space inside the literal.
        let folded = job.replace("    if: COND\n", "    if: \"github.event_name != 'pull_request_target\n      '\"\n");
        assert_eq!(analyze(&folded).pr_head_checkouts, vec![10]);
        // Spaces outside the literal still mean nothing.
        assert!(analyze(&job.replace("COND", "github.event_name  ==  'push'")).pr_head_checkouts.is_empty());
    }

    #[test]
    fn guard_inside_a_call_or_inverted_comparison_is_not_a_guard() {
        let job = "on: pull_request_target\njobs:\n  t:\n    if: COND\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
        let step = "on: pull_request_target\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        if: COND\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
        let g = "github.event.pull_request.head.repo.fork == false";
        for weak in [
            format!("format('{{0}}', true && {g})"),
            format!("toJSON(true && {g})"),
            format!("join(fromJSON('[1]'), true && {g})"),
            format!("startsWith('false', true && {g})"),
            format!("contains('false', true && ({g} && true))"),
            format!("({g} && true) < 1"),
            format!("({g} && true) > 1"),
            "format('{0}', true && github.event_name == 'push')".to_string(),
            "(github.event_name != 'pull_request_target' && true) < 1".to_string(),
        ] {
            assert_eq!(analyze(&job.replace("COND", &weak)).pr_head_checkouts, vec![9], "job: {weak}");
            assert_eq!(analyze(&step.replace("COND", &weak)).pr_head_checkouts, vec![9], "step: {weak}");
        }
        // A long chain of guards is read in time linear in its length.
        let long = vec![g; 20_000].join(" && ");
        let start = std::time::Instant::now();
        assert!(analyze(&job.replace("COND", &long)).pr_head_checkouts.is_empty());
        assert!(start.elapsed() < std::time::Duration::from_secs(5), "{:?}", start.elapsed());
        for strong in [format!("({g}) && github.actor != 'x'"), format!("github.actor != 'x' && ({g} && true)"), format!("(({g}))")] {
            assert!(analyze(&job.replace("COND", &strong)).pr_head_checkouts.is_empty(), "job: {strong}");
            assert!(analyze(&step.replace("COND", &strong)).pr_head_checkouts.is_empty(), "step: {strong}");
        }
    }

    #[test]
    fn many_aliases_of_many_checkouts_stay_small() {
        // One anchored list of n checkouts, repeated by m jobs: reported once per alias,
        // without building n * m copies.
        let (n, m) = (3_000, 3_000);
        let mut text = String::from(
            "on: pull_request_target\njobs:\n  a:\n    if: github.event.pull_request.head.repo.fork == false\n    steps: &s\n",
        );
        for _ in 0..n {
            text.push_str("      - uses: actions/checkout@v4\n        with: { ref: \"${{ github.event.pull_request.head.sha }}\" }\n");
        }
        for j in 0..m {
            text.push_str(&format!("  j{j}:\n    steps: *s\n"));
        }
        // Updated for the YAML parser: expanded, these aliases go over its limits, so the file is
        // not assessed. The line reader, its fallback, still handles them in linear time.
        assert!(matches!(read(&text), Reading::Unread(Unread::Limits)));
        let start = std::time::Instant::now();
        let a = analyze_lines(&text, &|r| Some(r.to_string()));
        assert_eq!(a.pr_head_checkouts.len(), m);
        assert_eq!(a.pr_head_checkouts[0], 5 + 2 * n + 2);
        assert!(start.elapsed() < std::time::Duration::from_secs(5), "{:?}", start.elapsed());
    }

    #[test]
    fn flow_mapping_job_is_a_job_of_its_own() {
        let safe = "on: pull_request_target\njobs:\n  safe:\n    if: github.event.pull_request.head.repo.fork == false\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n";
        let evil = format!("{safe}  evil: {{runs-on: x, steps: [{{uses: actions/checkout@v4, with: {{ref: \"${{{{ github.event.pull_request.head.sha }}}}\"}}}}]}}\n");
        assert_eq!(analyze(&evil).pr_head_checkouts, vec![8]);
        let comment =
            format!("{}  evil: {{runs-on: x, steps: [{{run: gh pr checkout 1}}]}}\n", safe.replace("pull_request_target", "issue_comment"));
        assert_eq!(
            analyze(&comment.replace("github.event.pull_request.head.repo.fork == false", "github.event.issue.pull_request"))
                .pr_head_checkouts,
            vec![8]
        );
    }

    #[test]
    fn node_properties_before_a_key_belong_to_the_key() {
        // `- &r run: |` anchors the key `run`: the script's keys line up with the `&`.
        let script = analyze("on: issues\njobs:\n  t:\n    steps:\n      - &r run: |\n          echo ${{ github.event.issue.title }}\n");
        assert_eq!(script.injections.iter().map(|i| i.0).collect::<Vec<_>>(), vec![6]);
        let checkout = analyze("on: issue_comment\njobs:\n  t:\n    steps:\n      - &r run: |\n          gh pr checkout 1\n");
        assert_eq!(checkout.pr_head_checkouts, vec![6]);
        // A step-level guard after an anchored first key is the step's guard.
        let guarded = "on: pull_request_target\njobs:\n  t:\n    steps:\n      - &co uses: actions/checkout@v4 # v4.1.1\n        if: github.event.pull_request.head.repo.fork == false\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
        assert!(analyze(guarded).pr_head_checkouts.is_empty());
    }

    #[test]
    fn block_condition_is_not_unquoted() {
        let cond = "    if: >-\n      'a' != github.actor &&\n      'b&&github.event.pull_request.head.repo.fork == false&&c' != 'd'\n";
        let job = format!("on: pull_request_target\njobs:\n  t:\n{cond}    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{{{ github.event.pull_request.head.sha }}}}\n");
        assert_eq!(analyze(&job).pr_head_checkouts, vec![10]);
        let step = format!("on: pull_request_target\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n    {}        with:\n          ref: ${{{{ github.event.pull_request.head.sha }}}}\n", cond.replace("\n      ", "\n          "));
        assert_eq!(analyze(&step).pr_head_checkouts, vec![10]);
    }

    #[test]
    fn parenthesized_tests_yield_booleans() {
        for script in [
            "echo \"${{ (startsWith(github.head_ref, 'release/')) && 'rel' || 'dev' }}\"",
            "echo \"${{ !(github.head_ref == 'main') }}\"",
            "echo \"${{ (contains(github.event.pull_request.title, '[full]')) && 'full' || 'quick' }}\"",
            "echo \"${{ (github.event.pull_request.title == 'x') && 'a' || 'b' }}\"",
            "echo \"${{ format('{0}', github.event.pull_request.title == 'Release') }}\"",
        ] {
            let a = analyze(&format!("on: pull_request\njobs:\n  t:\n    steps:\n      - run: {script}\n"));
            assert!(a.injections.is_empty(), "{script}: {:?}", a.injections);
        }
        for script in [
            "echo \"${{ (github.event_name == 'pull_request' && github.head_ref) || github.ref_name }}\"",
            "echo \"${{ (github.head_ref) }}\"",
            "echo \"${{ format(github.event.pull_request.title) }}\"",
            "echo \"${{ format('{0}{1}', github.event.pull_request.title, github.ref == 'x') }}\"",
        ] {
            let a = analyze(&format!("on: pull_request\njobs:\n  t:\n    steps:\n      - run: {script}\n"));
            assert_eq!(a.injections.len(), 1, "{script}");
        }
    }

    #[test]
    fn small_structural_forms() {
        // A multi-line flow list of steps, items ending in a comma.
        let flow = "on: pull_request_target\njobs:\n  t:\n    steps: [\n      {uses: actions/checkout@v4, with: {ref: \"${{ github.event.pull_request.head.sha }}\"}},\n      {run: make},\n    ]\n";
        assert_eq!(analyze(flow).pr_head_checkouts, vec![5]);
        // The head sha on synchronize, and the commenter's fork on issue_comment.
        let after = "on: pull_request_target\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.after }}\n";
        assert_eq!(analyze(after).pr_head_checkouts, vec![7]);
        let issue = "on: issue_comment\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          repository: ${{ github.event.issue.user.login }}/${{ github.event.repository.name }}\n";
        assert_eq!(analyze(issue).pr_head_checkouts, vec![7]);
        // A reusable workflow handed the head commit from a privileged trigger.
        let reusable = "on: pull_request_target\njobs:\n  t:\n    uses: ./.github/workflows/test.yml\n    with:\n      ref: ${{ github.event.pull_request.head.sha }}\n";
        assert_eq!(analyze(reusable).pr_head_checkouts, vec![6]);
        // Line breaks written as a lone CR count as line breaks.
        let cr = "on: pull_request_target\rjobs:\r  t:\r    steps:\r      - run: gh pr checkout 1\r";
        assert_eq!(analyze(cr).pr_head_checkouts, vec![5]);
        let crlf = cr.replace('\r', "\r\n");
        assert_eq!(analyze(&crlf).pr_head_checkouts, vec![5]);
    }

    /// A privileged workflow with one script, which starts on line 6.
    fn script(lines: &[&str]) -> String {
        let body: String = lines.iter().map(|l| format!("          {l}\n")).collect();
        format!("on: issue_comment\njobs:\n  t:\n    steps:\n      - run: |\n{body}")
    }

    #[test]
    fn gh_repo_option_between_gh_and_checkout() {
        for command in [
            "gh pr -R o/r checkout 1",
            "gh pr -Ro/r checkout 1",
            "gh pr --repo o/r checkout 1",
            "gh pr --repo=o/r checkout 1",
            "gh pr -R ${{ github.repository }} checkout ${{ github.event.issue.number }}",
            "gh pr --repo \"$GITHUB_REPOSITORY\" checkout 1",
            "gh -R o/r pr checkout 1",
            "gh pr -R o/r co 1",
            "cd src && GH_TOKEN=x gh pr -R o/r checkout 1",
        ] {
            assert_eq!(analyze(&script(&[command])).pr_head_checkouts, vec![6], "{command}");
        }
        for text in [
            "gh pr -R o/r view 1",
            "gh pr -R o/r comment 1 --body 'gh pr -R o/r checkout 1'",
            "echo gh pr -R o/r checkout 1",
            "echo \"run gh pr --repo o/r checkout 1\"",
            "# gh pr -R o/r checkout 1",
            "gh pr comment 1",
            "gh pr",
            "gh -R",
        ] {
            assert!(analyze(&script(&[text])).pr_head_checkouts.is_empty(), "{text}");
        }
    }

    #[test]
    fn gh_inside_quoted_shell_strings() {
        for command in [
            "bash -c \"gh pr checkout 1\"",
            "sh -c 'gh pr checkout 1'",
            "zsh -c 'cd src && gh pr checkout 1'",
            "/bin/bash -euo pipefail -c 'gh pr checkout 1'",
            "bash -lc \"gh pr checkout 1 && make\"",
            "sudo -E bash -c \"gh pr checkout 1\"",
            "if bash -c 'gh pr -R o/r checkout 1'; then make; fi",
            "bash -c \"echo \\\"a b\\\" && gh pr checkout 1\"",
            "bash -c \"sh -c 'gh pr checkout 1'\"",
            "eval \"gh pr checkout 1\"",
            "eval gh pr checkout 1",
        ] {
            assert_eq!(analyze(&script(&[command])).pr_head_checkouts, vec![6], "{command}");
        }
        for text in [
            "echo 'run bash -c \"gh pr checkout 1\"'",
            "echo \"run bash -c 'gh pr checkout 1'\"",
            "echo bash -c \"gh pr checkout 1\"",
            "echo eval gh pr checkout 1",
            "make # bash -c \"gh pr checkout 1\"",
            "# bash -c \"gh pr checkout 1\"",
            "bash -c \"echo 'gh pr checkout 1'\"",
            "bash -c \"echo to test: gh pr checkout 1\"",
            "bash ./comment.sh \"gh pr checkout 1\"",
            "grep -c \"gh pr checkout 1\" README.md",
            "eval \"$SETUP\"; echo \"done; gh pr view 1 or gh pr checkout 1\"",
            "bash -c",
        ] {
            assert!(analyze(&script(&[text])).pr_head_checkouts.is_empty(), "{text}");
        }
        // A sentence in a heredoc that mentions the command is text.
        let heredoc = script(&["cat <<'EOF'", "To test it, run bash -c \"gh pr checkout 1\" \\", "or gh pr -R o/r checkout 1", "EOF"]);
        assert!(analyze(&heredoc).pr_head_checkouts.is_empty());
        // The pull request's own repository, cloned in a string.
        let clone = "on: pull_request_target\njobs:\n  t:\n    steps:\n      - run: bash -c \"gh repo clone ${{ github.event.pull_request.head.repo.full_name }}\"\n";
        assert_eq!(analyze(clone).pr_head_checkouts, vec![5]);
    }

    #[test]
    fn commands_continued_with_a_backslash() {
        // Reported once, at the first line of the command.
        for lines in [
            &["gh pr \\", "checkout 1"][..],
            &["gh \\", "  pr \\", "  checkout 1"],
            &["gh pr \\", "  --repo \"$GITHUB_REPOSITORY\" \\", "  checkout 1"],
            &["git fetch origin \\", "  pull/${{ github.event.issue.number }}/head"],
            &["git fetch origin \\", "  \"+refs/pull/${{ github.event.issue.number }}/head:pr\""],
            &["GIT_SSH_COMMAND=\"ssh -i key\" git fetch \\", "  --depth=1 \\", "  origin pull/1/head"],
            &["git fetch origin pull/1/head && \\", "  git checkout FETCH_HEAD"],
            &["bash -c \"git fetch origin \\", "  pull/1/head\""],
            &["bash -c \"gh pr \\", "  checkout 1\""],
            &["GH_TOKEN=x \\", "  gh pr checkout 1"],
            &["cd src &&\\", "gh pr checkout 1"],
        ] {
            assert_eq!(analyze(&script(lines)).pr_head_checkouts, vec![6], "{lines:?}");
        }
        let after = script(&["make", "", "git fetch origin \\", "  pull/1/head", "make"]);
        assert_eq!(analyze(&after).pr_head_checkouts, vec![8]);
        // Through a head value in an environment variable or an expression.
        let env = "on: pull_request_target\njobs:\n  t:\n    env:\n      HEAD: ${{ github.event.pull_request.head.sha }}\n    steps:\n      - run: |\n          git checkout \\\n            VALUE\n";
        for value in ["\"$HEAD\"", "${{ env.HEAD }}", "${{ github.event.pull_request.head.sha }}"] {
            assert_eq!(analyze(&env.replace("VALUE", value)).pr_head_checkouts, vec![8], "{value}");
        }
        for lines in [
            // Quoted text over several lines.
            &["echo \"to test it, run \\", "  gh pr checkout 1\""][..],
            &["echo \"run git fetch origin \\", "  pull/1/head to test it\""],
            &["gh pr comment 1 --body \"Fetch it with git fetch origin \\", "  pull/1/head && make\""],
            &["echo \\", "  'bash -c \"gh pr checkout 1\"'"],
            &["echo 'gh pr \\", "  checkout 1'"],
            &["echo gh pr \\", "  checkout 1"],
            // The second line is not part of the command.
            &["git fetch origin", "  echo pull/1/head"],
            &["git fetch origin \\\\", "  echo pull/1/head"],
            &["git fetch origin # all of it \\", "  echo pull/1/head"],
            &["# git fetch origin \\", "  echo pull/1/head"],
            &["git fetch origin \\", "# pull/1/head"],
            &["git fetch origin \\", "", "echo pull/1/head"],
            &["git fetch origin \\", "  main"],
            &["gh pr \\", "  view 1"],
        ] {
            assert!(analyze(&script(lines)).pr_head_checkouts.is_empty(), "{lines:?}");
        }
        // In PowerShell and cmd a backslash ends a path, and joins nothing.
        for next in ["gh pr checkout 1", "git fetch origin pull/1/head"] {
            assert_eq!(analyze(&script(&["cd src\\", next])).pr_head_checkouts, vec![7], "{next}");
        }
        assert!(analyze(&script(&["echo \"to test it, run:\\", "gh pr checkout 1\""])).pr_head_checkouts.is_empty());
        // The end of the script ends the command, with or without a backslash.
        let next = "on: issue_comment\njobs:\n  t:\n    steps:\n      - run: |\n          git fetch origin \\\n      - name: pull/1/head\n        run: make\n";
        assert!(analyze(next).pr_head_checkouts.is_empty());
        assert!(analyze(&script(&["git fetch origin \\"])).pr_head_checkouts.is_empty());
        // Injections stay on the line they are on.
        let injection = script(&["echo a \\", "  ${{ github.event.comment.body }}"]);
        assert_eq!(analyze(&injection).injections.iter().map(|i| i.0).collect::<Vec<_>>(), vec![7]);
    }

    #[test]
    fn a_chain_over_several_lines_is_several_commands() {
        let prt = |env: &str, lines: &[&str]| {
            script(lines).replace("issue_comment", "pull_request_target").replace("    steps:\n", &format!("{env}    steps:\n"))
        };
        let env = "    env:\n      HEAD_SHA: ${{ github.event.pull_request.head.sha }}\n";
        for lines in [
            &["git fetch origin main && \\", "  echo \"sha=${{ github.event.pull_request.head.sha }}\" >> \"$GITHUB_OUTPUT\""][..],
            &["git fetch origin main && \\", "  ./status.sh --sha ${{ github.event.pull_request.head.sha }}"],
            &["git fetch origin main \\", "  && ./status.sh --sha ${{ github.event.pull_request.head.sha }}"],
            &["git fetch origin main && ./status.sh \\", "  --sha ${{ github.event.pull_request.head.sha }}"],
            &["git fetch origin main&&\\", "  ./status.sh --sha ${{ github.event.pull_request.head.sha }}"],
            &["git fetch origin main || \\", "  ./status.sh --sha ${{ github.event.pull_request.head.sha }}"],
            &["git fetch origin main; \\", "  ./status.sh --sha ${{ github.event.pull_request.head.sha }}"],
            &["if git fetch origin main; then \\", "  ./status.sh --sha ${{ github.event.pull_request.head.sha }}; fi"],
            &["git fetch origin main 2>&1 | \\", "  ./log.sh ${{ github.event.pull_request.head.sha }}"],
            &["git pull origin main && \\", "  gh pr comment \"https://github.com/o/r/pull/1\" --body \"hi there\""],
            &[
                "git clone https://github.com/o/tools /tmp/tools && \\",
                "  /tmp/tools/label --sha=${{ github.event.pull_request.head.sha }}",
            ],
            &["gh repo clone o/tools && \\", "  tools/label --sha=${{ github.event.pull_request.head.sha }}"],
            &["git fetch origin main && \\", "  ./status.sh \"$HEAD_SHA\""],
            &["git fetch origin main && \\", "  ./status.sh ${{ env.HEAD_SHA }}"],
            // In a substitution, a group or a string for a shell.
            &["out=\"$(git fetch origin main && \\", "  ./status.sh ${{ github.event.pull_request.head.sha }})\""],
            &["( git fetch origin main && \\", "  ./status.sh ${{ github.event.pull_request.head.sha }} )"],
            &["bash -c \"git fetch origin main && \\", "  ./status.sh $HEAD_SHA\""],
        ] {
            let text = prt(env, lines);
            assert!(analyze(&text).pr_head_checkouts.is_empty(), "{lines:?}");
        }
        for lines in [
            &["git fetch origin main && \\", "  git checkout \\", "  ${{ github.event.pull_request.head.sha }}"][..],
            &["git fetch origin main; git checkout \\", "  \"$HEAD_SHA\" && make"],
            &["cd src && \\", "  gh repo clone \\", "  ${{ github.event.pull_request.head.repo.full_name }}"],
            &["cd src && \\", "  gh pr checkout 1"],
            // These separators are not the shell's.
            &["git checkout \\", "  ${{ inputs.ref || github.event.pull_request.head.sha }}"],
            &["git -c core.editor='a;b' \\", "  fetch \"a|b&&c\" \\", "  pull/1/head"],
            &["git fetch a\\;b \\", "  pull/1/head"],
            &["git checkout \"a$(date)||b\" \\", "  ${{ github.event.pull_request.head.sha }}"],
        ] {
            let text = prt(env, lines);
            assert_eq!(analyze(&text).pr_head_checkouts, vec![8], "{lines:?}");
        }
    }

    #[test]
    fn with_mapping_aliases() {
        let text = "on: pull_request_target\njobs:\n  a:\n    if: github.event.pull_request.head.repo.full_name == github.repository\n    steps:\n      - uses: actions/checkout@v4\n        with: &w\n          ref: ${{ github.event.pull_request.head.sha }}\n          fetch-depth: 0\n  b:\n    steps:\n      - uses: actions/checkout@v4\n        with: *w # the same\n";
        assert_eq!(analyze(text).pr_head_checkouts, vec![13]);
        // The other key order, a flow step, a flow mapping, the head repository, a head value in `env:`.
        let before = text.replace(
            "      - uses: actions/checkout@v4\n        with: *w # the same\n",
            "      - with: *w\n        uses: actions/checkout@v4\n",
        );
        assert_eq!(analyze(&before).pr_head_checkouts, vec![12]);
        let step = text.replace(
            "      - uses: actions/checkout@v4\n        with: *w # the same\n",
            "      - { uses: actions/checkout@v4, with: *w }\n",
        );
        assert_eq!(analyze(&step).pr_head_checkouts, vec![12]);
        let mapping = text.replace(
            "with: &w\n          ref: ${{ github.event.pull_request.head.sha }}\n          fetch-depth: 0\n",
            "with: &w { ref: \"${{ github.event.pull_request.head.sha }}\" }\n",
        );
        assert_eq!(analyze(&mapping).pr_head_checkouts, vec![11]);
        let fork = text
            .replace("ref: ${{ github.event.pull_request.head.sha }}", "repository: ${{ github.event.pull_request.head.repo.full_name }}");
        assert_eq!(analyze(&fork).pr_head_checkouts, vec![13]);
        let env = text
            .replace("github.event.pull_request.head.sha", "env.HEAD")
            .replace("jobs:\n", "env:\n  HEAD: ${{ github.event.pull_request.head.sha }}\njobs:\n");
        assert_eq!(analyze(&env).pr_head_checkouts, vec![15]);
        // Both steps open, in two jobs: both are reported.
        let open = text.replace("    if: github.event.pull_request.head.repo.full_name == github.repository\n", "");
        assert_eq!(analyze(&open).pr_head_checkouts, vec![7, 12]);
        // Only the last anchor of a name counts.
        let redefined = text
            .replace("  b:\n    steps:\n", "  b:\n    steps:\n      - uses: actions/checkout@v4\n        with: &w\n          ref: main\n");
        assert!(analyze(&redefined).pr_head_checkouts.is_empty());
        for other in ["      - run: make\n        env: &w\n          A: b\n", "      - &w\n        run: make\n"] {
            let redefined = text.replace("  b:\n    steps:\n", &format!("  b:\n    steps:\n{other}"));
            assert!(analyze(&redefined).pr_head_checkouts.is_empty(), "{other}");
        }

        // No head ref in the mapping, no actions/checkout in the step, a guard, or another mapping.
        for safe in [
            text.replace("github.event.pull_request.head.sha", "github.sha"),
            text.replace("          ref: ${{ github.event.pull_request.head.sha }}\n", ""),
            text.replace("- uses: actions/checkout@v4\n        with: *w", "- uses: some-org/tool@v1\n        with: *w"),
            text.replace(
                "with: *w # the same\n",
                "with: *w\n        if: github.event.pull_request.head.repo.full_name == github.repository\n",
            ),
            text.replace("with: *w", "with: *other"),
            text.replace("with: *w", "env: *w"),
            text.replace("pull_request_target", "pull_request"),
            // GitHub rejects merge keys, so the workflow does not run.
            text.replace("with: *w # the same", "with:\n          <<: *w"),
        ] {
            assert!(analyze(&safe).pr_head_checkouts.is_empty(), "{safe}");
        }
    }

    #[test]
    fn hostile_script_lines_stay_cheap() {
        let start = std::time::Instant::now();
        for line in
            ["eval if ".repeat(10_000), "gh -R ${{ ".repeat(10_000), "bash -c 'sh -c ".repeat(10_000), "gh pr -R \\\" ".repeat(10_000)]
        {
            analyze(&script(&[&line]));
            analyze(&script(&[&format!("{line}\\"), &line]));
        }
        let long: Vec<&str> = vec!["gh pr \\"; 10_000];
        analyze(&script(&long));
        assert!(start.elapsed() < std::time::Duration::from_secs(20), "{:?}", start.elapsed());
    }

    #[test]
    fn many_commands_on_a_line_stay_cheap() {
        let start = std::time::Instant::now();
        // Every word before a shell could belong to its command.
        analyze(&script(&[&"-x bash ".repeat(60_000)]));
        // A joined line is also split into commands.
        for words in ["-x bash ", "A=1 bash ", "sudo eval ", "git fetch $A; ", "\"$(git ", "'a`b ", "x && (${{ "] {
            let line = words.repeat(50_000 / words.len());
            analyze(&script(&[&line]));
            analyze(&script(&["make \\", &line]));
        }
        // Reading back to the start of the line each time would take minutes.
        assert!(start.elapsed() < std::time::Duration::from_secs(10), "{:?}", start.elapsed());
        // An ordinary command is nowhere near the limit.
        assert_eq!(analyze(&script(&["sudo -E env A=1 timeout 60 nice -n 10 bash -c 'gh pr checkout 1'"])).pr_head_checkouts, vec![6]);
    }

    #[test]
    fn fork_flag_is_not_trusted_for_types_that_outlive_the_fork() {
        let job = "ON\njobs:\n  t:\n    if: github.event.pull_request.head.repo.fork == false\n    steps:\n      - run: gh pr checkout 1\n";
        let reported = |on: &str| {
            let a = analyze(&job.replace("ON", on));
            assert!(a.pull_request_target, "{on}");
            assert_eq!(a.deleted_fork_checkouts, a.pr_head_checkouts, "{on}");
            !a.pr_head_checkouts.is_empty()
        };
        for on in [
            // Its author can delete the fork, then edit or close the pull request.
            "on:\n  pull_request_target:\n    types: [opened, edited]",
            "on:\n  pull_request_target:\n    types: [closed]",
            "on:\n  pull_request_target:\n    types: [labeled]",
            "on:\n  pull_request_target:\n    types: [opened, synchronize, labeled] # on a label too",
            "on:\n  pull_request_target:\n    types: [\"opened\", 'labeled']",
            "on:\n  pull_request_target:\n    types: labeled",
            "on:\n  pull_request_target:\n    types: 'labeled'",
            "on:\n  pull_request_target:\n    types:\n      - opened\n      # and\n      - labeled # later",
            "on:\n  pull_request_target:\n    types:\n    - opened\n    - \"labeled\"\n    branches: [main]",
            "on:\n  pull_request_target:\n    branches: [main]\n    types: [assigned]",
            "on:\n  pull_request_target:\n    types: [opened,\n      unlabeled]",
            "on:\n  pull_request_target:\n    types: [\n      opened,\n      unlocked,\n    ]",
            "on:\n  pull_request_target:\n    types:\n      [opened, labeled]",
            "on:\n  pull_request_target: { types: [labeled] }",
            "on:\n  pull_request_target:\n    { types: [opened, labeled] }",
            "on: { pull_request_target: { types: [labeled], branches: [main] } }",
            "on: {\n  pull_request_target: {\n    types: [labeled]\n  }\n}",
            "on:\n  push:\n    branches: [main]\n  pull_request_target:\n    types: [labeled]\n  schedule:\n    - cron: '0 0 * * *'",
            "\"on\":\n    \"pull_request_target\":\n        \"types\": [labeled]",
            "\u{feff}on:\r\n  pull_request_target:\r\n    types: [labeled]",
            "on:\n  pull_request_target:\n    types: &t [labeled]",
            "on:\n  pull_request:\n    types: &t [labeled]\n  pull_request_target:\n    types: *t",
            "on:\n  pull_request_target: {\"types\":[labeled]}",
            "on:\n  pull_request_target:\n    types: [opened,\n  labeled]",
            "on:\n  pull_request_target:\n    types: >-\n      labeled",
            "on:\n  ? pull_request_target\n  : types: [labeled]",
            "on:\n  pull_request_target:\n    ? types\n    : [labeled]",
        ] {
            assert!(reported(on), "{on}");
        }
        for on in [
            // No types: opened, synchronize and reopened.
            "on: pull_request_target",
            "on: [push, pull_request_target]",
            "on:\n  - push\n  - pull_request_target",
            "on:\n- pull_request_target",
            "on:\n  pull_request_target:",
            "on:\n  pull_request_target: {}",
            "on:\n  pull_request_target:\n    # types: [labeled]\n    branches: [main]",
            "on: { pull_request_target: }",
            "on:\n  pull_request_target: { branches: [main] }",
            "on:\n  pull_request_target: { branches: [my-types, types, 'types'] }",
            "on:\n  pull_request_target: { branches: [main,\n    types] }",
            // Types that need the fork to exist.
            "on:\n  pull_request_target:\n    types: [opened, synchronize, reopened]",
            "on:\n  pull_request_target:\n    types: opened # not labeled",
            "on:\n  pull_request_target:\n    types: \"opened\"",
            "on:\n  pull_request_target:\n    types:\n      - 'opened'\n      # - labeled\n      - synchronize",
            "on:\n  pull_request_target:\n    types:\n    - opened\n    - reopened\n    branches: [labeled]",
            "on:\n  pull_request_target:\n    types: [\n      opened, # first\n      synchronize,\n    ]",
            "on:\n  pull_request_target: { types: [opened, synchronize] }",
            "on: { pull_request_target: { types: [opened] }, issues: { types: [labeled] } }",
            // Updated for the YAML parser: an alias is read as what it names. The line reader
            // did not follow these and reported them.
            "on:\n  pull_request:\n    types: &t [opened]\n  pull_request_target:\n    types: *t",
            "on:\n  pull_request: &e\n    types: [opened]\n  pull_request_target: *e",
            "on:\n  pull_request_target: { 'types' : [opened] }",
            // Another event's types.
            "on:\n  issues:\n    types: [labeled]\n  pull_request_target:\n    branches: [main]\n  pull_request:\n    types: [labeled]",
            "on:\n  pull_request_target:\n  issues:\n    types: [labeled]",
            "name: types\non:\n  workflow_dispatch:\n    inputs:\n      types:\n        default: labeled\n  pull_request_target:\n    types: [opened]",
        ] {
            assert!(!reported(on), "{on}");
        }
    }

    #[test]
    fn guards_a_deleted_fork_does_not_get_past() {
        let labeled = "on:\n  pull_request_target:\n    types: [labeled]\njobs:\n  t:\n    if: COND\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
        for weak in [
            "github.event.pull_request.head.repo.fork == false",
            "github.event.pull_request.head.repo.fork != true",
            "${{ !github.event.pull_request.head.repo.fork }}",
            "github.event.label.name == 'safe' && false == github.event.pull_request.head.repo.fork",
        ] {
            let a = analyze(&labeled.replace("COND", weak));
            assert_eq!(a.pr_head_checkouts, vec![10], "{weak}");
            // The last form has never been read as a guard.
            assert_eq!(a.deleted_fork_checkouts.len(), usize::from(!weak.contains("label")), "{weak}");
        }
        for strong in [
            "github.event.pull_request.head.repo.full_name == github.repository",
            "github.event.pull_request.head.repo.fork == false && github.event.pull_request.head.repo.full_name == github.repository",
            "github.event.pull_request.head.repo.full_name == github.event.pull_request.base.repo.full_name",
            "github.event.pull_request.head.repo.full_name == 'Org/repo'",
            "github.event_name == 'push'",
        ] {
            let a = analyze(&labeled.replace("COND", strong));
            assert!(a.pr_head_checkouts.is_empty() && a.deleted_fork_checkouts.is_empty(), "{strong}");
        }
        // On a step, and on an aliased step.
        let step = "on:\n  pull_request_target:\n    types: [labeled]\njobs:\n  t:\n    steps:\n      - &co\n        if: github.event.pull_request.head.repo.fork == false\n        uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - *co\n";
        // Updated for the YAML parser: an aliased step in the same job is listed once, where it is written, when
        // it is listed there (the line reader listed the alias too).
        assert_eq!(analyze(step).deleted_fork_checkouts, vec![11]);
        // A checkout with no guard at all is an ordinary one, beside one with the flag.
        let both = step.replace("      - *co\n", "      - run: gh pr checkout 1\n");
        let a = analyze(&both);
        assert_eq!((a.pr_head_checkouts, a.deleted_fork_checkouts), (vec![11, 12], vec![11]));
        // A workflow run always names its head repository.
        let run = "on:\n  workflow_run:\n    workflows: [CI]\n    types: [completed]\njobs:\n  t:\n    if: COND\n    steps:\n      - run: gh pr checkout 1\n";
        for guard in [
            "github.event.workflow_run.head_repository.fork == false",
            "${{ !github.event.workflow_run.head_repository.fork }}",
            "github.event.workflow_run.event != 'pull_request'",
        ] {
            assert!(analyze(&run.replace("COND", guard)).pr_head_checkouts.is_empty(), "{guard}");
        }
        // With both triggers each needs its own guard, and only the flag for the pull request is weak.
        let mixed = run.replace("on:\n", "on:\n  pull_request_target:\n    types: [labeled]\n");
        let flags = "github.event.workflow_run.head_repository.fork == false && github.event.pull_request.head.repo.fork == false";
        assert_eq!(analyze(&mixed.replace("COND", flags)).deleted_fork_checkouts, vec![11]);
        let named = flags.replace("repo.fork == false", "repo.full_name == github.repository");
        assert!(analyze(&mixed.replace("COND", &named)).pr_head_checkouts.is_empty());
    }

    /// Whether a workflow of one checkout step has it reported as one that brings no fork code in.
    /// `with` is the step's inputs, separated by ` ; `.
    fn refused(on: &str, uses: &str, with: &str) -> bool {
        let inputs: String = with.split(" ; ").map(|i| format!("          {i}\n")).collect();
        let a = analyze(&format!("on: {on}\njobs:\n  t:\n    steps:\n      - uses: {uses}\n        with:\n{inputs}"));
        assert!(!a.pr_head_checkouts.is_empty(), "{on} {uses} {with}");
        a.refused_checkouts == a.pr_head_checkouts
    }

    #[test]
    fn checkout_releases_that_refuse_forks() {
        let sha = "ref: ${{ github.event.pull_request.head.sha }}";
        let v = |version: &str| refused("pull_request_target", &format!("actions/checkout@{version}"), sha);
        for yes in ["v2", "v4", "v7", "v2.8.0", "v3.7.0", "v4.4.0", "v5.1.0", "v6.1.0", "v7.0.0", "v7.0.1", "v7.3.2", "v8"] {
            assert!(v(yes), "{yes}");
        }
        for no in
            ["v1", "v1.2.0", "v2.7.0", "v3.6.0", "v4.3.1", "v5.0.1", "v6.0.3", "v4.4", "v6-beta", "main", "master", "releases/v4", "4"]
        {
            assert!(!v(no), "{no}");
        }
        for yes in REFUSING_COMMITS {
            assert!(v(yes), "{yes}");
        }
        assert!(v("11D5960A326750D5838078E36CF38B85AF677262"), "a commit id in capitals");
        // v4.2.2, and a version in a comment, which proves nothing.
        let old = "11bd71901bbe5b1630ceea73d27597364c9af683";
        assert!(!v(old));
        assert!(!v(&format!("{old} # v7.0.1")));
        // Other actions, and a reusable workflow handed the ref.
        assert!(!refused("pull_request_target", "acme/checks/.github/workflows/ci.yml@v7", sha));
    }

    #[test]
    fn refs_and_repositories_checkout_refuses() {
        let co = |on: &str, with: &str| refused(on, "actions/checkout@v7", with);
        let (pr, run) = ("pull_request_target", "workflow_run");
        let both = "[pull_request_target, workflow_run]";
        for (on, with) in [
            (pr, "ref: ${{ github.event.pull_request.merge_commit_sha }}"),
            (pr, "ref: \"${{ github.event.pull_request.head['sha'] || github.sha }}\""),
            (pr, "ref: refs/pull/${{ github.event.number }}/merge"),
            (pr, "ref: \"refs/pull/${{ github.event.pull_request.number }}/head\""),
            (pr, "repository: ${{ github.event.pull_request.head.repo.full_name }}"),
            (pr, "repository: ${{ github.event.pull_request.head.repo.full_name }} ; ref: ${{ github.head_ref }}"),
            (pr, "repository: ${{ github.repository }} ; ref: ${{ github.event.pull_request.head.sha }}"),
            (run, "ref: ${{ github.event.workflow_run.head_sha }}"),
            (run, "ref: ${{ github.event.workflow_run.head_commit.id }}"),
            (run, "repository: ${{ github.event.workflow_run.head_repository.full_name }} ; ref: x"),
            (both, "ref: ${{ github.event.pull_request.head.sha || github.event.workflow_run.head_sha }}"),
            // Empty on workflow_run, so the base repository's own code.
            (both, "repository: ${{ github.event.pull_request.head.repo.full_name }}"),
            (pr, "ref: ${{ github.event.pull_request.head.sha }} ; allow-unsafe-pr-checkout: false"),
            (pr, "ref: ${{ github.event.pull_request.head.sha }} # not allow-unsafe-pr-checkout: true"),
            ("{pull_request_target: {types: [opened, synchronize, reopened]}}", "ref: ${{ github.event.pull_request.head.sha }}"),
        ] {
            assert!(co(on, with), "{on} {with}");
        }
        for (on, with) in [
            ("issue_comment", "ref: refs/pull/${{ github.event.issue.number }}/merge"),
            ("[pull_request_target, issue_comment]", "ref: ${{ github.event.pull_request.head.sha }}"),
            // Values Shipshape cannot follow.
            (pr, "ref: ${{ github.event.after }}"),
            (pr, "ref: ${{ github.event.pull_request.head.sha || steps.x.outputs.sha }}"),
            (pr, "ref: ${{ github.event.pull_request.head.sha && steps.x.outputs.sha }}"),
            (pr, "ref: ${{ github.event.pull_request.head.sha }}~1"),
            (pr, "ref: refs/pull/${{ steps.x.outputs.number }}/merge"),
            (pr, "ref: refs/pull/${{ github.event.number }}/other"),
            (pr, "ref: format('refs/pull/{0}/merge', github.event.number)"),
            // The fork can have another name, and its owner a repository with this one.
            (pr, "repository: ${{ github.event.pull_request.head.user.login }}/app"),
            (pr, "repository: ${{ steps.x.outputs.repo }} ; ref: ${{ github.event.pull_request.head.sha }}"),
            (pr, "repository: ${{ steps.x.outputs.repo }} ; ref: ${{ github.head_ref }}"),
            (pr, "repository: ${{ github.event.workflow_run.head_repository.full_name || steps.x.outputs.repo }} ; ref: ${{ github.head_ref }}"),
            (both, "repository: ${{ github.event.pull_request.head.repo.full_name }} ; ref: ${{ steps.x.outputs.sha }}"),
            // Opted out, or possibly.
            (pr, "ref: ${{ github.event.pull_request.head.sha }} ; allow-unsafe-pr-checkout: true"),
            (pr, "ref: ${{ github.event.pull_request.head.sha }} ; Allow-Unsafe-PR-Checkout: 'true'"),
            (pr, "ref: ${{ github.event.pull_request.head.sha }} ; allow-unsafe-pr-checkout: ${{ inputs.allow }}"),
            (pr, "ref: ${{ github.event.pull_request.head.sha }} ; allow-unsafe-pr-checkout: |\n            true"),
            // actions/checkout does not refuse a pull request whose fork is gone.
            ("{pull_request_target: {types: [labeled]}}", "ref: ${{ github.event.pull_request.head.sha }}"),
            ("{pull_request_target: {types: [opened, closed]}}", "ref: ${{ github.event.pull_request.head.sha }}"),
            ("{pull_request_target: {types: [opened, edited]}}", "ref: ${{ github.event.pull_request.head.sha }}"),
        ] {
            assert!(!co(on, with), "{on} {with}");
        }
    }

    #[test]
    fn a_branch_name_alone_is_looked_up_in_the_base_repository() {
        for with in ["ref: ${{ github.head_ref }}", "ref: ${{ github.event.pull_request.head.ref || github.ref }}"] {
            for yes in ["v4", "v7", "v7.0.1", REFUSING_COMMITS[0]] {
                assert!(refused("pull_request_target", &format!("actions/checkout@{yes}"), with), "{yes} {with}");
            }
            // These trim a crafted branch name into the id of a fork's commit.
            for no in ["v1", "v4.3.1", "v7.0.0", V7_0_0] {
                assert!(!refused("pull_request_target", &format!("actions/checkout@{no}"), with), "{no} {with}");
            }
        }
        assert!(refused("workflow_run", "actions/checkout@v4", "ref: ${{ github.event.workflow_run.head_branch }}"));
    }

    #[test]
    fn one_checkout_that_is_let_in_is_not_hidden_by_one_that_is_refused() {
        let sha = "ref: ${{ github.event.pull_request.head.sha }}";
        let head = "on: pull_request_target\njobs:\n  t:\n";
        // Two steps on one line: the second is not refused.
        let line =
            format!("{head}    steps: [{{uses: actions/checkout@v4, with: {{{sha}}}}}, {{uses: actions/checkout@v1, with: {{{sha}}}}}]\n");
        let a = analyze(&line);
        assert_eq!((a.pr_head_checkouts, a.refused_checkouts), (vec![4], vec![]));
        let a = analyze(&line.replace("@v1", "@v5"));
        assert_eq!((a.pr_head_checkouts, a.refused_checkouts), (vec![4], vec![4]));
        // Step by step, and a script in between.
        let steps = format!("{head}    steps:\n      - uses: actions/checkout@v4\n        with:\n          {sha}\n      - run: gh pr checkout 1\n      - uses: actions/checkout@v4.1.0\n        with:\n          {sha}\n");
        let a = analyze(&steps);
        assert_eq!((a.pr_head_checkouts, a.refused_checkouts), (vec![7, 8, 11], vec![7]));
        // Updated for the YAML parser: inputs through an alias are followed, so the second
        // checkout is refused too, and is the same finding where `ref:` is written (the line
        // reader did not follow the alias and listed line 9 as not refused).
        let alias = format!("{head}    steps:\n      - uses: actions/checkout@v4\n        with: &w\n          {sha}\n      - uses: actions/checkout@v4\n        with: *w\n");
        let a = analyze(&alias);
        assert_eq!((a.pr_head_checkouts, a.refused_checkouts), (vec![7], vec![7]));
        // Handed to another release, it is a finding of its own, at the alias.
        let a = analyze(&alias.replacen("@v4", "@v1", 1));
        assert_eq!((a.pr_head_checkouts, a.refused_checkouts), (vec![7, 9], vec![9]));
        let a = analyze(&alias.replacen("@v4\n        with: *w", "@v1\n        with: *w", 1));
        assert_eq!((a.pr_head_checkouts, a.refused_checkouts), (vec![7, 9], vec![7]), "the alias is not hidden by the anchor");
        let alias =
            format!("{head}    steps:\n      - &co\n        uses: actions/checkout@v4\n        with:\n          {sha}\n      - *co\n");
        let a = analyze(&alias);
        // Updated for the YAML parser: an aliased step in the same job is listed once, where it is written.
        assert_eq!((a.pr_head_checkouts, a.refused_checkouts), (vec![8], vec![8]));
    }
}

#[cfg(test)]
mod artifact_tests {
    use super::*;

    const DOWNLOAD: &str = "      - uses: actions/download-artifact@v4\n        with:\n          name: preview\n          run-id: ${{ github.event.workflow_run.id }}\n          github-token: ${{ github.token }}\n";

    /// A job under `on:`, with an optional job-level `if:`: checkout, `step`, then `make deploy`.
    fn job(on: &str, guard: &str, step: &str) -> String {
        format!("on:\n  {on}\njobs:\n  publish:\n{guard}    steps:\n      - uses: actions/checkout@v4\n{step}      - run: make deploy\n")
    }

    fn found(text: &str) -> Vec<(usize, usize)> {
        analyze(text).artifact_downloads.iter().map(|d| (d.line, d.runs_at)).collect()
    }

    fn with_path(path: &str) -> String {
        DOWNLOAD.replace("          name: preview\n", &format!("          name: preview\n          path: {path}\n"))
    }

    #[test]
    fn workspace_downloads_are_found_and_temporary_directories_are_not() {
        let text = job("workflow_run:\n    workflows: [CI]", "", DOWNLOAD);
        assert_eq!(found(&text), vec![(8, 13)]);
        let d = &analyze(&text).artifact_downloads[0];
        assert_eq!((d.source, d.temp, d.zip_slip, d.literal_env), (ArtifactSource::DownloadArtifact, false, false, false));
        for path in ["artifacts", "./out", "${{ github.workspace }}/dist", "\"${{ github.workspace }}\""] {
            assert_eq!(found(&job("workflow_run:", "", &with_path(path))), vec![(7, 13)], "{path}");
        }
        for path in ["${{ runner.temp }}/artifacts", "${{runner.temp}}", "'${{ RUNNER.TEMP }}/a'", "/tmp/preview", "/tmp"] {
            assert!(found(&job("workflow_run:", "", &with_path(path))).is_empty(), "{path}");
        }
        // An action input does not expand `$RUNNER_TEMP`: that is a folder in the workspace.
        let literal = analyze(&job("workflow_run:", "", &with_path("$RUNNER_TEMP/a")));
        assert!(literal.artifact_downloads[0].literal_env);
        assert_eq!(found(&job("workflow_run:", "", &with_path("/tmpfiles"))), vec![(7, 13)]);
        // A folded path is read too.
        assert!(found(&job("workflow_run:", "", &with_path(">-\n            ${{ runner.temp }}/a"))).is_empty());
    }

    #[test]
    fn only_cross_run_downloads_under_privileged_triggers_count() {
        // Without a token, actions/download-artifact reads the run it is in.
        let same_run = DOWNLOAD.replace("          github-token: ${{ github.token }}\n", "");
        assert!(found(&job("pull_request_target:", "", &same_run)).is_empty());
        assert!(
            found(&job("workflow_run:", "", &DOWNLOAD.replace("          run-id: ${{ github.event.workflow_run.id }}\n", ""))).is_empty()
        );
        for on in ["pull_request:", "push:", "workflow_dispatch:"] {
            assert!(found(&job(on, "", DOWNLOAD)).is_empty(), "{on}");
        }
        for on in ["pull_request_target:", "issue_comment:", "[push, workflow_run]"] {
            assert_eq!(found(&job(on, "", DOWNLOAD)).len(), 1, "{on}");
        }
        let unpacked_later = DOWNLOAD.replace("          name: preview\n", "          skip-decompress: true\n");
        assert!(found(&job("workflow_run:", "", &unpacked_later)).is_empty());
    }

    #[test]
    fn fork_guards_count_and_branch_filters_do_not() {
        let guard = "    if: github.event.workflow_run.head_repository.full_name == github.repository\n";
        assert!(found(&job("workflow_run:", guard, DOWNLOAD)).is_empty());
        let push = "    if: github.event.workflow_run.event == 'push'\n";
        assert!(found(&job("workflow_run:", push, DOWNLOAD)).is_empty());
        // A step-level guard on the download.
        let step = DOWNLOAD.replace("        with:\n", "        if: ${{ github.event.workflow_run.event == 'push' }}\n        with:\n");
        assert!(found(&job("workflow_run:", "", &step)).is_empty());
        // `branches:` matches the head branch, whose name a fork chooses.
        assert_eq!(found(&job("workflow_run:\n    workflows: [CI]\n    branches: [main]", "", DOWNLOAD)).len(), 1);
        // A guard for the wrong trigger keeps nothing out.
        let wrong = "    if: github.event.pull_request.head.repo.fork == false\n";
        assert_eq!(found(&job("workflow_run:", wrong, DOWNLOAD)).len(), 1);
        // A fork test lets a deleted fork through on activity types that do not need the fork.
        let fork = "    if: github.event.pull_request.head.repo.fork == false\n";
        assert!(found(&job("pull_request_target:", fork, DOWNLOAD)).is_empty());
        assert_eq!(found(&job("pull_request_target:\n    types: [labeled]", fork, DOWNLOAD)).len(), 1);
    }

    #[test]
    fn something_must_run_after_the_download() {
        let last = "on: workflow_run\njobs:\n  a:\n    steps:\n      - run: make\n".to_string()
            + DOWNLOAD
            + "  b:\n    steps:\n      - run: make\n";
        assert!(found(&last).is_empty(), "an earlier step and another job do not count");
        // Into a subfolder, only a script or a local action runs from it.
        let sub = with_path("dist");
        let action = format!("on: workflow_run\njobs:\n  a:\n    steps:\n{sub}      - uses: some-org/publish@v1\n");
        assert!(found(&action).is_empty());
        let local = format!(
            "on: workflow_run\njobs:\n  a:\n    steps:\n{sub}      - uses: some-org/publish@v1\n      - uses: ./.github/actions/deploy\n"
        );
        assert_eq!(found(&local), vec![(5, 12)]);
        // Into the workspace root, any action can read its configuration from there.
        let root = format!("on: workflow_run\njobs:\n  a:\n    steps:\n{DOWNLOAD}      - uses: some-org/publish@v1\n");
        assert_eq!(found(&root), vec![(5, 10)]);
        // A guarded later step does not run for forks.
        let guarded = format!("on: workflow_run\njobs:\n  a:\n    steps:\n{DOWNLOAD}      - if: github.event.workflow_run.event == 'push'\n        run: make\n");
        assert!(found(&guarded).is_empty());
        let flow = format!("on: workflow_run\njobs:\n  a:\n    steps:\n{DOWNLOAD}      - {{ run: make }}\n");
        assert_eq!(found(&flow), vec![(5, 10)]);
    }

    #[test]
    fn zip_slip_releases_escape_the_temporary_directory() {
        let temp = with_path("${{ runner.temp }}/a");
        for pin in ["v4.1.2", "v4.0.0", "eaceaf801fd36c7dee90939fad912460b18a1ffe"] {
            let text = job("workflow_run:", "", &temp.replace("@v4\n", &format!("@{pin}\n")));
            let a = analyze(&text);
            assert_eq!(a.artifact_downloads.len(), 1, "{pin}");
            assert!(a.artifact_downloads[0].zip_slip && a.artifact_downloads[0].temp);
        }
        for pin in ["v4", "v4.1.3", "v5"] {
            assert!(found(&job("workflow_run:", "", &temp.replace("@v4\n", &format!("@{pin}\n")))).is_empty(), "{pin}");
        }
    }

    #[test]
    fn gh_run_download_is_read_where_it_runs() {
        let step = |script: &str| format!("      - run: {script}\n");
        assert_eq!(found(&job("workflow_run:", "", &step("gh run download ${{ github.event.workflow_run.id }} -n preview"))), vec![(7, 8)]);
        assert_eq!(found(&job("workflow_run:", "", &step("GH_TOKEN=x gh run download 1 --dir out"))), vec![(7, 8)]);
        for safe in [
            "echo gh run download 1",
            "echo 'run gh run download 1'",
            "gh run download 1 -D \"$RUNNER_TEMP/a\"",
            "gh run download 1 --dir=${RUNNER_TEMP}/a",
            "gh run download 1 -D/tmp/a; ls",
            "gh run download 1 -D /tmp/a; make -Dout",
            "cd \"$RUNNER_TEMP\" && gh run download 1",
            "# gh run download 1",
        ] {
            assert!(found(&job("workflow_run:", "", &step(safe))).is_empty(), "{safe}");
        }
        let block = "      - run: |\n          mkdir -p out\n          gh run download 1 -D out\n";
        assert_eq!(found(&job("workflow_run:", "", block)), vec![(9, 10)]);
        let workdir = "      - working-directory: ${{ runner.temp }}\n        run: gh run download 1\n";
        assert!(found(&job("workflow_run:", "", workdir)).is_empty());
        // Only a `cd` before the download moves it.
        let earlier = "      - run: |\n          cd \"$RUNNER_TEMP\"\n          gh run download 1\n";
        assert!(found(&job("workflow_run:", "", earlier)).is_empty());
        let later = "      - run: |\n          cd $GITHUB_WORKSPACE\n          gh run download 1\n          cd \"$RUNNER_TEMP\"\n";
        assert_eq!(found(&job("workflow_run:", "", later)), vec![(9, 11)]);
        assert_eq!(found(&job("workflow_run:", "", &step("gh run download 1 && cd $RUNNER_TEMP"))), vec![(7, 8)]);
        // A folder in the home directory is outside the workspace, its `work` folder is not.
        assert!(found(&job("workflow_run:", "", &step("gh run download 1 -D ~/out"))).is_empty());
        assert_eq!(found(&job("workflow_run:", "", &step("gh run download 1 -D ~/work/r/r/out"))), vec![(7, 8)]);
    }

    #[test]
    fn a_later_command_of_the_download_step_runs_from_where_it_unpacked() {
        let step = |script: &str| format!("      - run: {script}\n");
        let same = |text: &str| analyze(text).artifact_downloads.iter().map(|d| (d.line, d.runs_at, d.same_step)).collect::<Vec<_>>();
        assert_eq!(same(&job("workflow_run:", "", &step("gh run download 1 && ./out/run.sh"))), [(7, 7, true)]);
        assert_eq!(same(&job("workflow_run:", "", &step("cd out; gh run download 1; echo $(./x)"))), [(7, 7, true)]);
        // The last step of its job: only the same step can run it.
        let last = "on: workflow_run\njobs:\n  a:\n    steps:\n      - run: |\n          gh run download 1 -n tool\n          # a comment runs nothing\n          cd tool\n          make\n";
        assert_eq!(same(last), [(6, 9, true)]);
        // Commands that run no file leave it to a later step.
        assert_eq!(same(&job("workflow_run:", "", &step("gh run download 1 && cd out && echo done"))), [(7, 8, false)]);
        let quiet = "on: workflow_run\njobs:\n  a:\n    steps:\n      - run: |\n          gh run download 1\n          ls\n";
        assert!(same(quiet).is_empty());
        // A command before the download ran before it.
        let before = "on: workflow_run\njobs:\n  a:\n    steps:\n      - run: make && gh run download 1\n";
        assert!(same(before).is_empty());
        // Outside the workspace, and in a guarded step, nothing changes.
        assert!(found(&job("workflow_run:", "", &step("gh run download 1 -D /tmp/a && /tmp/a/run.sh"))).is_empty());
        let guarded = "on: workflow_run\njobs:\n  a:\n    steps:\n      - if: github.event.workflow_run.event == 'push'\n        run: gh run download 1 && make\n";
        assert!(found(guarded).is_empty());
        // A later step's script is not the download's step.
        let next =
            "on: workflow_run\njobs:\n  a:\n    steps:\n      - run: gh run download 1\n      - run: |\n          echo\n          make\n";
        assert_eq!(same(next), [(5, 6, false)]);
        // Another `gh run` command only downloads or reads; it runs nothing from the first.
        let twice = "on: workflow_run\njobs:\n  a:\n    steps:\n      - run: |\n          gh run download 1 -n a\n          gh run download 2 -n b\n";
        assert!(same(twice).is_empty());
        let view = "on: workflow_run\njobs:\n  a:\n    steps:\n      - run: gh run download 1 && gh run view 1 && ./a/run.sh\n";
        assert_eq!(same(view), [(5, 5, true)]);
    }

    #[test]
    fn home_and_parent_paths() {
        // actions/download-artifact expands `~`; dawidd6's action does not.
        assert!(found(&job("workflow_run:", "", &with_path("~/a"))).is_empty());
        let dawidd6 = dawidd("v6", "          run_id: ${{ github.event.workflow_run.id }}\n          path: ~/a\n");
        assert_eq!(found(&job("workflow_run:", "", &dawidd6)).len(), 1);
        // A `..` can lead back into the workspace.
        for path in ["${{ runner.temp }}/../work", "/tmp/../home/runner/work/r/r"] {
            assert_eq!(found(&job("workflow_run:", "", &with_path(path))).len(), 1, "{path}");
        }
        // The home directory holds the workspace, so unpacking into it is not outside.
        let step = |script: &str| format!("      - run: {script}\n");
        for path in ["~", "~/", "~/./work/r/r", "~//work/r/r", "$HOME", "/home/runner"] {
            assert_eq!(found(&job("workflow_run:", "", &with_path(path))).len(), 1, "{path}");
        }
        for run in ["gh run download 1 -D ~", "cd ~ && gh run download 1"] {
            assert_eq!(found(&job("workflow_run:", "", &step(run))).len(), 1, "{run}");
        }
        assert!(found(&job("workflow_run:", "", &with_path("~/out"))).is_empty());
        assert!(found(&job("workflow_run:", "", &step("gh run download 1 -D ~/out"))).is_empty());
    }

    #[test]
    fn three_ampersands_do_not_crash_the_analysis() {
        for line in ["make &&& make", "a &&&& b", "a &&& b && c"] {
            let text = format!("on: push\njobs:\n  a:\n    steps:\n      - run: {line}\n");
            analyze(&text);
        }
        assert_eq!(commands("a &&& b"), ["a", "& b"]);
        assert_eq!(commands("a &&&& b"), ["a", "b"]);
        analyze("on: push\njobs:\n  a:\n    steps:\n      - run: |\n          make &&& \\\n            make\n");
    }

    #[test]
    fn commented_out_steps_are_not_read() {
        let commented: String = DOWNLOAD.lines().map(|l| format!("#{l}\n")).collect();
        assert!(found(&job("workflow_run:", "", &commented)).is_empty());
    }

    fn dawidd(reference: &str, extra: &str) -> String {
        format!("      - uses: dawidd6/action-download-artifact@{reference}\n        with:\n          workflow: ci.yml\n{extra}")
    }

    fn forks(on: &str, step: &str) -> Vec<ForkArtifacts> {
        analyze(&job(on, "", step)).fork_artifacts.iter().map(|f| f.1).collect()
    }

    #[test]
    fn dawidd6_releases_that_take_fork_artifacts_are_listed_on_any_trigger() {
        assert_eq!(forks("push:", &dawidd("v3", "")), [ForkArtifacts::DefaultOn]);
        assert_eq!(forks("push:", &dawidd("v2.28.0", "")), [ForkArtifacts::DefaultOn]);
        assert!(forks("push:", &dawidd("v3.1.4", "          allow_forks: false\n")).is_empty());
        // Before v2.28.0 there is no input to turn it off.
        assert_eq!(forks("push:", &dawidd("v2.27.0", "          allow_forks: false\n")), [ForkArtifacts::NoInput]);
        for fixed in ["v4", "v5", "v6", "v12"] {
            assert!(forks("push:", &dawidd(fixed, "")).is_empty(), "{fixed}");
        }
        assert_eq!(forks("pull_request:", &dawidd("v6", "          allow_forks: true\n")), [ForkArtifacts::Allowed]);
        // The action reads a YAML boolean; anything else, such as an expression, is not worked out here.
        for value in ["${{ inputs.forks }}", "${{ false }}", "\"\"", "yes"] {
            let input = format!("          allow_forks: {value}\n");
            for release in ["v6", "v3", "bf251b5aa9c2f7eeb574a96ee720e24f801b7c11"] {
                assert_eq!(forks("push:", &dawidd(release, &input)), [ForkArtifacts::Unread], "{release} {value}");
            }
            assert_eq!(forks("push:", &dawidd("v2.27.0", &input)), [ForkArtifacts::NoInput], "{value}");
        }
        for value in ["False", "'false'", "\"FALSE\"", "false  # not from forks"] {
            assert!(forks("push:", &dawidd("v3", &format!("          allow_forks: {value}\n"))).is_empty(), "{value}");
        }
        let sha = "bf251b5aa9c2f7eeb574a96ee720e24f801b7c11";
        assert!(forks("push:", &dawidd(sha, "")).is_empty(), "a commit's release is not known");
        // A block scalar is not read either, whatever it holds.
        for block in ["|", ">-", "|-"] {
            for value in ["true", "false", "${{ inputs.forks }}"] {
                let input = format!("          allow_forks: {block}\n            {value}\n");
                for release in ["v6", "v3", sha] {
                    assert_eq!(forks("push:", &dawidd(release, &input)), [ForkArtifacts::Unread], "{release} {block} {value}");
                }
            }
        }
        // A block-scalar `run_id` is set: the action does not search this repository's runs.
        let run_id = "          run_id: >-\n            ${{ github.event.workflow_run.id }}\n";
        assert_eq!(found(&job("workflow_run:", "", &dawidd("v6", run_id))).len(), 1);
    }

    #[test]
    fn dawidd6_downloads_in_privileged_workflows() {
        let run_id = "          run_id: ${{ github.event.workflow_run.id }}\n";
        let a = analyze(&job("workflow_run:", "", &dawidd("v6", run_id)));
        assert_eq!(a.artifact_downloads.len(), 1);
        assert_eq!((a.artifact_downloads[0].source, a.artifact_downloads[0].version_unknown), (ArtifactSource::Dawidd6, false));
        let sha = analyze(&job("workflow_run:", "", &dawidd("bf251b5aa9c2f7eeb574a96ee720e24f801b7c11", "")));
        assert!(sha.artifact_downloads[0].version_unknown);
        let known =
            analyze(&job("workflow_run:", "", &dawidd("bf251b5aa9c2f7eeb574a96ee720e24f801b7c11", "          allow_forks: false\n")));
        assert!(!known.artifact_downloads[0].version_unknown);
        assert!(found(&job("workflow_run:", "", &dawidd("v6", &format!("{run_id}          path: ${{{{ runner.temp }}}}/x\n")))).is_empty());
        assert!(found(&job("workflow_run:", "", &dawidd("v6", &format!("{run_id}          skip_unpack: true\n")))).is_empty());
        // Without `run_id`, a release that leaves out forks searches only this repository's runs.
        assert!(found(&job("workflow_run:", "", &dawidd("v6", ""))).is_empty());
        assert!(found(&job("workflow_run:", "", &dawidd("v3.1.4", "          allow_forks: false\n"))).is_empty());
        assert_eq!(found(&job("workflow_run:", "", &dawidd("v6", "          allow_forks: true\n"))).len(), 1);
        assert_eq!(found(&job("workflow_run:", "", &dawidd("v3", ""))).len(), 1);
        // Without `run_id`, an unread `allow_forks` may still take a fork's run.
        assert_eq!(found(&job("workflow_run:", "", &dawidd("v6", "          allow_forks: ${{ inputs.forks }}\n"))).len(), 1);
    }

    #[test]
    fn many_downloads_in_one_step_stay_linear() {
        let lines: String = (0..20_000).map(|i| format!("          gh run download {i} -D out{i}\n")).collect();
        let workdirs: String = (0..20_000).map(|_| "        working-directory: w\n").collect();
        let text = format!("on: workflow_run\njobs:\n  a:\n    steps:\n      -\n{workdirs}        run: |\n{lines}      - run: make\n");
        // Updated for the YAML parser: over its size limit, so not assessed. The line reader, its
        // fallback, still reads it in linear time.
        assert!(matches!(read(&text), Reading::Unread(Unread::Limits)));
        let start = std::time::Instant::now();
        assert_eq!(analyze_lines(&text, &|r| Some(r.to_string())).artifact_downloads.len(), 20_000);
        assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
    }
}

#[cfg(test)]
mod reader_tests {
    use super::*;
    use crate::checks::{self, Status};
    use crate::model::WorkflowFile;

    const FLAT: &str = "on:\n  pull_request_target:\njobs:\n  a:\n    permissions:\n      contents: read\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - run: make\n";

    /// FLAT as one YAML document whose root mapping is indented by two spaces.
    fn indented() -> String {
        std::iter::once("---\n".to_string()).chain(FLAT.lines().map(|l| format!("  {l}\n"))).collect()
    }

    #[test]
    fn an_indented_root_mapping_reads_like_a_flush_one() {
        let text = indented();
        let a = analyze(&text);
        assert_eq!(a.privileged_triggers, ["pull_request_target"]);
        assert_eq!(a.pr_head_checkouts, [12]);
        assert!(a.has_permissions);
        // `paths::jobs::read` reads the same text: its own test.
        // A BOM, CRLF, comments and a directive before the first key change nothing.
        let noisy = format!("\u{feff}%YAML 1.2\r\n# header\r\n{}", text.replace('\n', "\r\n"));
        let a = analyze(&noisy);
        assert_eq!(
            (a.privileged_triggers.clone(), a.pr_head_checkouts.clone(), a.has_permissions),
            (vec!["pull_request_target"], vec![14], true)
        );
        // Lines keep their numbers, and a flush file is returned as it is.
        assert_eq!(dedent_root("---\n  on: push\n  jobs:\n").lines().collect::<Vec<_>>(), ["---", "on: push", "jobs:"]);
        assert_eq!(dedent_root(FLAT), FLAT);
    }

    #[test]
    fn an_indented_workflow_fails_act001_and_declares_permissions() {
        let mut snap = crate::demo::snapshot();
        let web = snap.repos.iter_mut().find(|r| r.name == "web-app").unwrap();
        web.workflows = Some(vec![WorkflowFile { path: ".github/workflows/x.yml".into(), text: indented() }]);
        let audit = checks::run(&snap);
        let find = |id: &str| audit.findings.iter().find(|f| f.id == id).unwrap();
        let act001 = find("ACT-001");
        assert_eq!(act001.status, Status::Fail);
        let item = act001.items.iter().find(|i| i.repo == "web-app").expect("web-app is listed");
        assert!(item.detail.starts_with("x.yml:12 "), "{}", item.detail);
        assert!(!find("ACT-009").items.iter().any(|i| i.repo == "web-app"), "x.yml declares permissions");
    }

    #[test]
    fn shell_keywords_and_builtins_run_nothing() {
        let same = |text: &str| analyze(text).artifact_downloads.iter().map(|d| (d.line, d.runs_at, d.same_step)).collect::<Vec<_>>();
        let retry = "on: workflow_run\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          for attempt in 1 2 3; do\n            gh run download 1 --dir out && break\n            sleep $((attempt * 5))\n          done\n";
        assert!(same(retry).is_empty(), "{:?}", same(retry));
        let check = "on: workflow_run\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n      - run: if gh run download 1 --dir out; then echo ok; fi\n";
        assert!(same(check).is_empty(), "{:?}", same(check));
        // What follows a keyword still runs, and so does a command substitution.
        for run in [
            "if gh run download 1 --dir out; then ./out/run.sh; fi",
            "gh run download 1 && rm -rf $(./out/x)",
            "gh run download 1; while true; do make; done",
        ] {
            let text = format!("on: workflow_run\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n      - run: {run}\n");
            assert_eq!(same(&text), [(6, 6, true)], "{run}");
        }
        assert!(!runs_something("sleep $((n * 2))") && runs_something("sleep $( (./x) )"));
        assert!(!runs_something("[[ -f out/x ]]") && !runs_something("then :") && runs_something("do ./build"));
    }

    #[test]
    fn workflow_run_and_head_repository_text_is_untrusted() {
        for (on, expr) in [
            ("workflow_run", "github.event.workflow_run.head_commit.author.name"),
            ("workflow_run", "github.event.workflow_run.head_commit.author.email"),
            ("workflow_run", "github.event.workflow_run.head_commit.committer.name"),
            ("workflow_run", "github.event.workflow_run.head_commit.committer.email"),
            ("workflow_run", "github.event.workflow_run.head_repository.description"),
            ("pull_request_target", "github.event.pull_request.head.repo.description"),
        ] {
            let a = analyze(&format!("on:\n  {on}:\njobs:\n  a:\n    steps:\n      - run: echo \"${{{{ {expr} }}}}\"\n"));
            assert_eq!(a.injections, [(6, expr.to_string())], "{expr}");
        }
    }

    #[test]
    fn a_self_repository_action_is_read_and_runs_after_a_download() {
        let text = |uses: &str| {
            format!("on: workflow_run\njobs:\n  a:\n    steps:\n      - run: echo\n      - uses: actions/download-artifact@v4\n        with:\n          run-id: ${{{{ github.event.workflow_run.id }}}}\n          github-token: ${{{{ github.token }}}}\n      - uses: {uses}\n")
        };
        let found = |t: &str| analyze(t).artifact_downloads.iter().map(|d| (d.line, d.runs_at)).collect::<Vec<_>>();
        assert_eq!(found(&text("./x")), [(6, 10)]);
        assert_eq!(found(&text("$/x")), [(6, 10)]);
        assert_eq!(analyze(&text("$/.github/actions/x")).uses.last(), Some(&(10, Uses::SelfRepo)));
        // ACT-004, ACT-017 and ACT-018 look at published actions only.
        assert!(!matches!(parse_uses("$/x"), Some(Uses::Action { .. } | Uses::Docker { .. })));
    }

    #[test]
    fn a_folded_uses_is_read_at_its_key() {
        let a = analyze(
            "on: push\njobs:\n  a:\n    steps:\n      - uses: >-\n          some-org_fictional/tool@v1\n        with:\n          x: y\n",
        );
        assert_eq!(
            a.uses,
            [(
                5,
                Uses::Action {
                    owner: "some-org_fictional".into(),
                    name: "some-org_fictional/tool".into(),
                    reference: "v1".into(),
                    pinned: false
                }
            )]
        );
        let checkout = analyze("on: pull_request_target\njobs:\n  a:\n    steps:\n      - uses: |\n          actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n");
        assert_eq!(checkout.pr_head_checkouts, [8]);
    }
}

/// What the YAML parser brings: shapes the line reader alone could not read, fictional throughout.
#[cfg(test)]
mod parsed_tests {
    use super::*;

    const SHA: &str = "${{ github.event.pull_request.head.sha }}";

    fn old(text: &str) -> Analysis {
        analyze_lines(text, &|r| Some(r.to_string()))
    }

    #[test]
    fn formatting_no_longer_hides_a_checkout() {
        let cases = [
            // A quoted one-line script.
            ("on: pull_request_target\npermissions: {}\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: \"gh pr checkout ${{ github.event.pull_request.number }} && make\"\n".to_string(), 7, true),
            // A command split by folding, and a plain value continued on the next line.
            ("on: pull_request_target\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: >\n          gh pr\n          checkout 1\n      - run: make\n".to_string(), 7, true),
            ("on: pull_request_target\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gh pr\n          checkout 1\n      - run: make\n".to_string(), 6, true),
            // Steps as a flow list over several lines.
            (format!("on: pull_request_target\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps: [\n      {{ uses: actions/checkout@v4,\n        with: {{\n          ref: \"{SHA}\"\n        }}\n      }},\n      {{ run: make }}\n    ]\n"), 8, true),
            // The trigger in a flow list over several lines.
            (format!("on: [\n  push,\n  pull_request_target\n]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: {SHA}\n"), 11, false),
            // A whole workflow written as JSON.
            (format!("{{\"on\": \"pull_request_target\",\n \"jobs\": {{\"build\": {{\"runs-on\": \"ubuntu-latest\",\n   \"steps\": [{{\"uses\": \"actions/checkout@v4\", \"with\": {{\"ref\": \"{SHA}\"}}}},\n             {{\"run\": \"make\"}}]}}}}}}\n"), 3, true),
            // A comment between a key and its value.
            (format!("on: pull_request_target\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: # the head\n            {SHA}\n      - run: make\n"), 9, true),
        ];
        for (text, line, missed) in cases {
            assert!(matches!(read(&text), Reading::Parsed(_)), "{text}");
            let a = analyze(&text);
            assert_eq!(a.pr_head_checkouts, vec![line], "{text}");
            assert!(a.privileged_triggers.contains(&"pull_request_target"), "{text}");
            assert_eq!(old(&text).pr_head_checkouts.is_empty(), missed, "{text}");
        }
    }

    #[test]
    fn escapes_explicit_keys_and_odd_indentation() {
        // `\u0024` is `$`: the script GitHub runs expands the issue title.
        let escaped = "on: issues\npermissions: {}\njobs:\n  triage:\n    runs-on: ubuntu-latest\n    steps:\n      - run: \"echo \\u0024{{ github.event.issue.title }}\"\n";
        assert_eq!(analyze(escaped).injections, vec![(7, "github.event.issue.title".to_string())]);
        assert!(old(escaped).injections.is_empty());
        let explicit = "on: push\n? permissions\n: write-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n";
        assert!(analyze(explicit).write_all && !old(explicit).write_all);
        let odd = format!("on:\n      pull_request_target:\n            types: [opened]\npermissions: {{}}\njobs:\n build:\n       runs-on: ubuntu-latest\n       steps:\n        -   uses: actions/checkout@v4\n            with:   {{ref: \"{SHA}\"}}\n        -   run: make\n");
        assert_eq!(analyze(&odd).pr_head_checkouts, vec![10]);
        assert_eq!(analyze(&odd).pr_head_checkouts, old(&odd).pr_head_checkouts, "read the same either way");
    }

    #[test]
    fn aliased_steps_and_values() {
        // In a guarded job the anchored step is not listed; its alias in an open job is, at the alias.
        let guarded = format!("on: pull_request_target\njobs:\n  safe:\n    if: github.event.pull_request.head.repo.full_name == github.repository\n    runs-on: ubuntu-latest\n    steps:\n      - &co\n        uses: actions/checkout@v4\n        with:\n          ref: {SHA}\n      - run: make\n  open:\n    runs-on: ubuntu-latest\n    steps:\n      - *co\n      - run: make\n");
        assert_eq!(analyze(&guarded).pr_head_checkouts, vec![15]);
        // In the same open job, it is listed once, where it is written; so is its action.
        let twice = format!("on: pull_request_target\njobs:\n  open:\n    runs-on: ubuntu-latest\n    steps:\n      - &co\n        uses: actions/checkout@v4\n        with:\n          ref: {SHA}\n      - *co\n");
        let a = analyze(&twice);
        assert_eq!((a.pr_head_checkouts, a.refused_checkouts), (vec![9], vec![9]));
        assert_eq!(a.uses.iter().map(|u| u.0).collect::<Vec<_>>(), vec![7]);
        // An action named only through an alias of an environment value is still listed, as a
        // step and as a job that calls a reusable workflow.
        let env = "on: push\nenv:\n  X: &u evil_fictional/act@main\n  W: &w evil_fictional/flows/.github/workflows/w.yml@main\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: *u\n  b:\n    uses: *w\n";
        let uses: Vec<(usize, String)> = analyze(env)
            .uses
            .into_iter()
            .filter_map(|(l, u)| match u {
                Uses::Action { owner, name, .. } => Some((l, format!("{owner}/{name}"))),
                _ => None,
            })
            .collect();
        assert_eq!(uses.iter().map(|u| u.0).collect::<Vec<_>>(), vec![9, 11], "{uses:?}");
        // An alias of a script reports what is in it at the alias.
        let script = "on: issues\njobs:\n  a:\n    runs-on: x\n    env:\n      S: &s echo ${{ github.event.issue.title }}\n    steps:\n      - run: *s\n";
        assert_eq!(analyze(script).injections, vec![(8, "github.event.issue.title".to_string())]);
    }

    #[test]
    fn an_alias_in_another_job_is_its_own_finding() {
        // The anchor in a job gated by an environment, the alias in an open, self-hosted job that
        // holds a secret: the other job can differ in every way that matters, so both are listed.
        let checkout = "on: issue_comment\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    environment: review\n    steps:\n      - &co\n        run: gh pr checkout ${{ github.event.issue.number }}\n  b:\n    runs-on: [self-hosted]\n    steps:\n      - *co\n      - run: make\n        env:\n          T: ${{ secrets.DEPLOY_FICTIONAL }}\n";
        assert_eq!(analyze(checkout).pr_head_checkouts, vec![9, 13]);
        assert_eq!(old(checkout).pr_head_checkouts, vec![9, 13], "as the line reader listed them");
        let target = format!("on: pull_request_target\npermissions: {{}}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    environment: review\n    steps:\n      - &co\n        uses: actions/checkout@v4\n        with:\n          ref: {SHA}\n  b:\n    runs-on: [self-hosted]\n    steps:\n      - *co\n      - run: make\n        env:\n          T: ${{{{ secrets.DEPLOY_FICTIONAL }}}}\n");
        assert_eq!(analyze(&target).pr_head_checkouts, vec![11, 15]);
        let a = analyze(&target);
        assert_eq!(a.uses.iter().map(|u| u.0).collect::<Vec<_>>(), vec![9, 15], "its action too");
        let injection = "on: issues\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    environment: review\n    steps:\n      - &s\n        run: echo ${{ github.event.issue.title }}\n  b:\n    runs-on: [self-hosted]\n    steps:\n      - *s\n      - run: make\n        env:\n          T: ${{ secrets.DEPLOY_FICTIONAL }}\n";
        let title = || "github.event.issue.title".to_string();
        assert_eq!(analyze(injection).injections, vec![(9, title()), (13, title())]);
        // A list of steps aliased into another job, and a whole job aliased: each job's own.
        let steps = "on: issues\njobs:\n  a:\n    runs-on: x\n    steps: &s\n      - run: echo ${{ github.event.issue.title }}\n  b:\n    runs-on: y\n    steps: *s\n";
        assert_eq!(analyze(steps).injections, vec![(6, title()), (9, title())]);
        let job = "on: issues\njobs:\n  a: &j\n    runs-on: x\n    steps:\n      - run: echo ${{ github.event.issue.title }}\n  b: *j\n";
        assert_eq!(analyze(job).injections, vec![(6, title()), (7, title())]);
        // In the same job it is still listed once, where it is written.
        let same = injection.replace("  b:\n    runs-on: [self-hosted]\n    steps:\n", "");
        assert_eq!(analyze(&same).injections, vec![(9, title())]);
    }

    #[test]
    fn a_script_with_an_invisible_character_is_read_as_written() {
        // A line or paragraph separator, NEL or DEL in a script cannot be written in the plain
        // form the line reader reads: the file is read line by line, as it is, and Coverage says so.
        for c in ['\u{2028}', '\u{2029}', '\u{85}', '\u{7f}', '\u{1}'] {
            let text = format!("on: issue_comment\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: |\n          # note{c}\n          gh pr checkout 1\n");
            assert!(matches!(read(&text), Reading::Lines), "{c:?}");
            assert_eq!(analyze(&text).pr_head_checkouts, vec![8], "{c:?}");
        }
        // The same under another key that is read as a script or a reference, and in any value
        // over several lines.
        for text in [
            "on: issue_comment\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: \"actions/checkout@v4\\u2028\"\n",
            "on: push\nenv:\n  A: \"one\\ntwo\\u2028\"\n",
        ] {
            assert!(matches!(read(text), Reading::Lines), "{text}");
        }
        // A one-line value of another key keeps its escape: nothing reads it as a script.
        let name = "on: push\njobs:\n  a:\n    name: \"x\\u2028\"\n    runs-on: x\n";
        assert!(matches!(read(name), Reading::Parsed(_)));
    }

    #[test]
    fn what_the_parser_refuses_or_limits() {
        // A key defined twice: GitHub refuses the file. It is read line by line, as before.
        let twice = "on: push\npermissions: read-all\npermissions: write-all\njobs:\n  a:\n    runs-on: x\n";
        assert!(matches!(read(twice), Reading::Lines));
        assert!(analyze(twice).write_all, "the line reader's findings still count");
        // JSON the parser refuses would be misread line by line: not assessed.
        let json = "{\"on\": \"push\", \"on\": \"pull_request_target\"}";
        assert!(matches!(read(json), Reading::Unread(Unread::Json)));
        assert!(analyze_read(json, &read(json), &|r| Some(r.to_string())).is_none());
        // So is one after a comment.
        let commented = format!("# generated\n{json}");
        assert!(matches!(read(&commented), Reading::Unread(Unread::Json)));
        // Over a limit, or a circular alias: not assessed, never read as clean.
        let circular = "on: push\njobs: &j\n  a: *j\n";
        assert!(matches!(read(circular), Reading::Unread(Unread::Limits)));
        let big = format!("on: push\nx: '{}'\n", "a".repeat(yaml::MAX_BYTES));
        assert!(matches!(read(&big), Reading::Unread(Unread::Limits)));
        // A condition cut short by a YAML comment guards nothing.
        let cut = format!("on: pull_request_target\njobs:\n  a:\n    if: github.event.pull_request.head.repo.fork == false && github.actor != 'x #y'\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: {SHA}\n");
        assert_eq!(analyze(&cut).pr_head_checkouts, vec![9]);
    }
}
