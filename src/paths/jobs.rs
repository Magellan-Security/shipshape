//! Which job a line of a workflow belongs to, and what that job is given.
//!
//! `workflows::analyze` reads a workflow file as a whole. An attack path needs more: the job that
//! runs a stranger's code must be the job that holds the token or runs on the shared machine. This
//! reads the structure by indentation alone, on the plain block form the YAML parser writes out
//! (`workflows::read`), and maps the lines back to the file's; a file the parser does not accept
//! is read as it is. A file whose jobs it cannot tell apart (two jobs written on one line, for
//! example) is `None`, and a path never rests on it. One pass over the lines, so a large file
//! costs no more than its size.

use crate::workflows::Reading;

/// What a `permissions:` key gives the job's token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Token {
    /// `write-all`.
    WriteAll,
    /// `contents: write` by name.
    Contents,
    /// Anything that cannot change the repository's code.
    NoWrite,
    /// A form that is not read (an alias, an expression).
    Unread,
}

/// Where `runs-on:` sends the job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Runner {
    /// One label of a standard GitHub-hosted runner.
    Hosted,
    /// The `self-hosted` label.
    SelfHosted,
    /// A custom label, a group, a matrix or an expression: may be either.
    Unknown,
}

#[derive(Debug)]
pub struct Job {
    /// First and last line, counted from 1.
    pub first: usize,
    pub last: usize,
    /// None when the job has no `permissions:` of its own.
    pub token: Option<Token>,
    pub runner: Runner,
    /// Names a secret other than `GITHUB_TOKEN`, or passes them all on.
    pub secrets: bool,
    /// Something in the job may decide who can start it: a condition, an environment, or another
    /// job it waits for. None of these is read further.
    pub gated: bool,
    /// Each step's first and last line, and whether it has its own `if:`.
    steps: Vec<(usize, usize, bool)>,
}

#[derive(Debug)]
pub struct File {
    /// The events under `on:`.
    pub triggers: Vec<String>,
    /// Only a label, which takes triage access to add, starts it.
    pub label_only: bool,
    /// The workflow's own `permissions:`.
    pub token: Option<Token>,
    /// In order of their first line.
    pub jobs: Vec<Job>,
}

/// Words in a job that suggest it checks who started it.
const GATES: &[&str] = &[
    "author_association",
    "github.actor",
    "triggering_actor",
    "sender.login",
    "user.login",
    "permission",
    "collaborator",
    "membership",
    "label",
];

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// A line that says nothing: blank, or only a comment.
fn empty(line: &str) -> bool {
    let t = line.trim();
    t.is_empty() || t.starts_with('#')
}

/// `key: value` at the start of a line, unquoted and without a trailing comment.
fn pair(line: &str) -> Option<(&str, &str)> {
    let (key, value) = line.trim().split_once(':')?;
    let value = value.split(" #").next().unwrap_or("").trim();
    Some((key.trim().trim_matches(['"', '\'']), value.trim_matches(['"', '\''])))
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-')).filter(|w| w.chars().any(|c| c.is_ascii_alphanumeric()))
}

/// Whether the text names a secret other than the job's own token.
fn names_secrets(line: &str) -> bool {
    let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_lowercase();
    if compact.contains("secrets:inherit") {
        return true;
    }
    // Outside an expression it is only text, such as a file name.
    if !compact.contains("${{") {
        return false;
    }
    if compact.contains("tojson(secrets)") || compact.contains("secrets[") {
        return true;
    }
    compact.match_indices("secrets.").any(|(i, _)| {
        let before = compact[..i].chars().next_back();
        let name: String = compact[i + 8..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        before.is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_' || c == '.')) && !name.is_empty() && name != "github_token"
    })
}

/// The end (exclusive) of the block under the key on line `at`: the deeper lines, and list items
/// level with it.
fn block_end(lines: &[&str], at: usize, end: usize) -> usize {
    let level = indent(lines[at]);
    (at + 1..end)
        .find(|&i| !empty(lines[i]) && (indent(lines[i]) < level || (indent(lines[i]) == level && !lines[i].trim().starts_with('-'))))
        .unwrap_or(end)
}

fn token(value: &str, under: &[&str]) -> Token {
    let flat: String = value.chars().filter(|c| !c.is_whitespace() && !matches!(c, '"' | '\'')).collect::<String>().to_ascii_lowercase();
    match flat.as_str() {
        "write-all" => Token::WriteAll,
        "read-all" => Token::NoWrite,
        "" => {
            let mut any = false;
            for line in under.iter().filter(|l| !empty(l)) {
                match pair(line) {
                    Some(("contents", v)) if v.eq_ignore_ascii_case("write") => return Token::Contents,
                    Some((k, v)) if !k.starts_with("<<") && !v.starts_with('*') && !v.contains("${{") => any = true,
                    _ => return Token::Unread,
                }
            }
            if any {
                Token::NoWrite
            } else {
                Token::Unread
            }
        }
        v if v.starts_with('{') && v.ends_with('}') && !v.contains("${{") => {
            if v[1..v.len() - 1].split(',').any(|p| p == "contents:write") {
                Token::Contents
            } else {
                Token::NoWrite
            }
        }
        _ => Token::Unread,
    }
}

/// `ubuntu-latest`, `windows-2025`, `macos-15`, `ubuntu-24.04-arm`.
fn hosted_label(label: &str) -> bool {
    let label = label.to_ascii_lowercase();
    let Some((os, rest)) = label.split_once('-') else { return false };
    let rest = ["-arm", "-arm64", "-intel", "-large", "-xlarge"].iter().find_map(|s| rest.strip_suffix(s)).unwrap_or(rest);
    matches!(os, "ubuntu" | "windows" | "macos")
        && (rest == "latest" || (rest.starts_with(|c: char| c.is_ascii_digit()) && rest.chars().all(|c| c.is_ascii_digit() || c == '.')))
}

/// The text with each `${{ }}` (or an unclosed `${{` to the end) replaced by a placeholder that
/// is no label, and whether there was one. One pass, however many there are.
fn without_expressions(text: &str) -> (String, bool) {
    let (mut out, mut rest, mut found) = (String::with_capacity(text.len()), text, false);
    while let Some(start) = rest.find("${{") {
        out.push_str(&rest[..start]);
        out.push('\u{1}');
        found = true;
        rest = rest[start..].find("}}").map_or("", |end| &rest[start + end + 2..]);
    }
    out.push_str(rest);
    (out, found)
}

fn runner(value: &str, under: &[&str]) -> Runner {
    let mut labels: Vec<String> = Vec::new();
    let mut other = false;
    let text = std::iter::once(value).chain(under.iter().filter(|l| !empty(l)).map(|l| l.split(" #").next().unwrap_or("")));
    for part in text {
        let part = part.trim().trim_start_matches('-').trim();
        // An expression may be any label, but the literal labels beside it still count.
        let (owned, expression) = without_expressions(part);
        other |= expression;
        let part = owned.as_str();
        if part.starts_with('*') || part.starts_with('&') {
            other = true;
        } else if let Some((key, rest)) = part.split_once(':') {
            // `group:` or `labels:` of the mapping form.
            other |= key.trim() != "labels";
            labels.extend(
                rest.split(|c: char| matches!(c, ',' | '[' | ']') || c.is_whitespace()).map(|l| l.trim_matches(['"', '\'']).to_string()),
            );
        } else {
            labels.extend(
                part.split(|c: char| matches!(c, ',' | '[' | ']') || c.is_whitespace()).map(|l| l.trim_matches(['"', '\'']).to_string()),
            );
        }
    }
    labels.retain(|l| !l.is_empty());
    if labels.iter().any(|l| l.eq_ignore_ascii_case("self-hosted")) {
        Runner::SelfHosted
    } else if !other && labels.len() == 1 && hosted_label(&labels[0]) {
        Runner::Hosted
    } else {
        Runner::Unknown
    }
}

/// [`read_with`] on a file not yet read.
#[cfg(test)]
pub fn read(text: &str) -> Option<File> {
    read_with(text, &crate::workflows::read(text))
}

/// None when the jobs cannot be told apart, or the file is not assessed.
pub fn read_with(text: &str, reading: &Reading) -> Option<File> {
    match reading {
        Reading::Parsed(n) => {
            let mut f = read_lines(&n.text)?;
            let at = |line: usize| n.origin(line).report;
            for job in f.jobs.iter_mut() {
                (job.first, job.last) = (at(job.first), at(job.last));
                // Steps written on one line become one step, conditional only if each of them is.
                let mut steps: Vec<(usize, usize, bool)> = Vec::with_capacity(job.steps.len());
                for &(first, last, own_if) in &job.steps {
                    let (first, last) = (at(first), at(last));
                    match steps.last_mut() {
                        Some(prev) if first <= prev.1 => *prev = (prev.0, prev.1.max(last), prev.2 && own_if),
                        _ => steps.push((first, last, own_if)),
                    }
                }
                job.steps = steps;
            }
            // Jobs that share a line cannot be told apart.
            if f.jobs.windows(2).any(|w| w[0].last >= w[1].first) {
                return None;
            }
            Some(f)
        }
        Reading::Lines => read_lines(text),
        Reading::Unread(_) => None,
    }
}

/// The reader itself, on text as it is.
fn read_lines(text: &str) -> Option<File> {
    let text = text.trim_start_matches('\u{feff}').replace("\r\n", "\n").replace('\r', "\n");
    let text = crate::workflows::dedent_root(&text);
    let lines: Vec<&str> = text.lines().collect();
    let end = lines.len();
    let mut tops: Vec<(usize, &str, &str)> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if indent(line) == 0 && !empty(line) {
            if let Some((k, v)) = pair(line) {
                tops.push((i, k, v));
            }
        }
    }
    let top = |want: &str| tops.iter().find(|(_, k, _)| *k == want).map(|&(i, _, v)| (i, v));

    // `on:`, in any of its three forms: a word, a list, or a mapping.
    let (on, inline) = top("on")?;
    let under = &lines[on + 1..block_end(&lines, on, end)];
    let first = under.iter().filter(|l| !empty(l)).map(|l| indent(l)).min();
    let mut triggers: Vec<String> = words(inline).map(str::to_string).collect();
    let at_first = |l: &&&str| !empty(l) && Some(indent(l)) == first;
    // In the mapping form only keys name events: `- cron:` can sit level with `schedule:`.
    let mapping = under.iter().filter(at_first).any(|l| !l.trim_start().starts_with('-'));
    for line in under.iter().filter(at_first).filter(|l| !mapping || !l.trim_start().starts_with('-')) {
        triggers.extend(words(line.split('#').next().unwrap_or("")).next().map(str::to_string));
    }
    let types: Vec<&str> = words(inline).chain(under.iter().filter(|l| !empty(l)).flat_map(|l| words(l))).collect();
    let label_only =
        types.contains(&"labeled") && !["opened", "synchronize", "reopened", "created", "edited"].iter().any(|t| types.contains(t));

    let file_token = top("permissions").map(|(i, v)| token(v, &lines[i + 1..block_end(&lines, i, end)]));
    let shared_secrets =
        top("env").is_some_and(|(i, _)| lines[i + 1..block_end(&lines, i, end)].iter().any(|l| !empty(l) && names_secrets(l)));

    let (at, value) = top("jobs")?;
    if !value.is_empty() {
        return None;
    }
    let stop = block_end(&lines, at, end);
    let level = (at + 1..stop).find(|&i| !empty(lines[i])).map(|i| indent(lines[i]))?;
    let starts: Vec<usize> = (at + 1..stop).filter(|&i| !empty(lines[i]) && indent(lines[i]) == level).collect();
    let mut jobs = Vec::new();
    for (n, &start) in starts.iter().enumerate() {
        // A job written on one line, or as an alias of another, is not read.
        if !pair(lines[start])?.1.is_empty() {
            return None;
        }
        let last = starts.get(n + 1).copied().unwrap_or(stop);
        let keys_at = (start + 1..last).find(|&i| !empty(lines[i])).map(|i| indent(lines[i]))?;
        let mut job =
            Job { first: start + 1, last, token: None, runner: Runner::Hosted, secrets: shared_secrets, gated: false, steps: Vec::new() };
        let mut has_runner = false;
        for i in start + 1..last {
            let line = lines[i];
            if empty(line) {
                continue;
            }
            let lower = line.to_ascii_lowercase();
            job.secrets |= names_secrets(line);
            // `permissions:` is in nearly every job and says nothing about who started it.
            job.gated |= pair(line).is_none_or(|(k, _)| k != "permissions") && GATES.iter().any(|g| lower.contains(g));
            if indent(line) != keys_at || line.trim().starts_with('-') {
                continue;
            }
            let Some((key, value)) = pair(line) else { continue };
            let under_end = block_end(&lines, i, last);
            let under = &lines[i + 1..under_end];
            match key {
                "permissions" => job.token = Some(token(value, under)),
                "runs-on" => {
                    has_runner = true;
                    job.runner = runner(value, under);
                }
                "if" | "needs" | "environment" => job.gated = true,
                "steps" => {
                    let dash = under.iter().find(|l| !empty(l)).map(|l| indent(l));
                    let items: Vec<usize> =
                        (i + 1..under_end).filter(|&j| Some(indent(lines[j])) == dash && lines[j].trim().starts_with('-')).collect();
                    for (k, &j) in items.iter().enumerate() {
                        let to = items.get(k + 1).copied().unwrap_or(under_end);
                        let own_if = lines[j..to].iter().any(|l| l.trim().trim_start_matches("- ").trim_start().starts_with("if:"));
                        job.steps.push((j + 1, to, own_if));
                    }
                }
                _ => {}
            }
        }
        // A job without `runs-on:` calls a reusable workflow, which decides where it runs.
        if !has_runner {
            job.runner = Runner::Unknown;
        }
        jobs.push(job);
    }
    Some(File { triggers, label_only, token: file_token, jobs })
}

impl File {
    pub fn has(&self, event: &str) -> bool {
        self.triggers.iter().any(|t| t == event)
    }

    /// Only `workflow_call` starts it: the caller decides what its token may do at most.
    pub fn called(&self) -> bool {
        !self.triggers.is_empty() && self.triggers.iter().all(|t| t == "workflow_call")
    }

    /// The index of the job a line belongs to.
    pub fn job_at(&self, line: usize) -> Option<usize> {
        let i = self.jobs.partition_point(|j| j.first <= line).checked_sub(1)?;
        (line <= self.jobs[i].last).then_some(i)
    }
}

impl Job {
    /// Whether the step a line belongs to has its own condition. True when the line is in no step.
    pub fn conditional_at(&self, line: usize) -> bool {
        let Some(i) = self.steps.partition_point(|s| s.0 <= line).checked_sub(1) else { return true };
        let (_, last, own_if) = self.steps[i];
        line > last || own_if
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TWO_JOBS: &str = r#"name: Two
on:
  pull_request_target:
    types: [opened]
permissions:
  contents: read
jobs:
  # the safe one
  first:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: |
          permissions: write-all
          make
  second:
    permissions: write-all
    runs-on: [self-hosted, linux]
    steps:
    - run: ./deploy
      env:
        KEY: ${{ secrets.DEPLOY_KEY }}
    - if: always()
      run: ./notify
"#;

    #[test]
    fn a_line_belongs_to_its_own_job() {
        let f = read(TWO_JOBS).unwrap();
        assert_eq!(f.triggers, ["pull_request_target"]);
        assert_eq!(f.token, Some(Token::NoWrite));
        let first = &f.jobs[f.job_at(14).unwrap()];
        assert_eq!(
            (first.token, first.runner, first.secrets, first.gated),
            (None, Runner::Hosted, false, false),
            "script text is not structure"
        );
        assert!(!first.conditional_at(14));
        let second = &f.jobs[f.job_at(22).unwrap()];
        assert_eq!((second.token, second.runner, second.secrets), (Some(Token::WriteAll), Runner::SelfHosted, true));
        assert!(!second.conditional_at(23) && second.conditional_at(26), "a list level with `steps:`, and a step's own `if:`");
        assert!(f.job_at(5).is_none());
    }

    #[test]
    fn tokens_runners_and_triggers() {
        let job = |p: &str| read(&format!("on: push\njobs:\n  a:\n{p}    runs-on: x\n")).unwrap().jobs[0].token;
        assert_eq!(job(""), None);
        assert_eq!(job("    permissions: {}\n"), Some(Token::NoWrite));
        assert_eq!(job("    permissions: { contents: write, issues: read }\n"), Some(Token::Contents));
        assert_eq!(job("    permissions:\n      issues: write\n      contents: read # write\n"), Some(Token::NoWrite));
        assert_eq!(job("    permissions:\n      contents: 'write'\n"), Some(Token::Contents));
        assert_eq!(job("    permissions: *shared\n"), Some(Token::Unread));
        assert_eq!(job("    permissions:\n      contents: *w\n"), Some(Token::Unread), "an alias is not read as read access");
        let runs =
            |r: &str| read(&format!("on: push\njobs:\n  a:\n    runs-on: {r}\n    steps:\n      - run: x\n")).unwrap().jobs[0].runner;
        assert_eq!(runs("ubuntu-24.04-arm"), Runner::Hosted);
        assert_eq!(runs("windows-latest"), Runner::Hosted);
        for unknown in ["build-farm", "${{ matrix.os }}", "[ubuntu-latest, gpu]", "\n      group: farm", "ubuntu-gpu"] {
            assert_eq!(runs(unknown), Runner::Unknown, "{unknown}");
        }
        assert_eq!(runs("\n      - self-hosted\n      - linux"), Runner::SelfHosted);
        assert_eq!(read("on: push\njobs:\n  a:\n    uses: ./.github/workflows/x.yml\n").unwrap().jobs[0].runner, Runner::Unknown);
        for on in ["on: [push, issues]", "'on':\n- push\n- issues", "on:\n  push:\n    branches: [issue_comment]\n  issues:"] {
            let f = read(&format!("{on}\njobs:\n  a:\n    runs-on: x\n")).unwrap();
            assert!(f.has("push") && f.has("issues") && !f.has("issue_comment"), "{on}: {:?}", f.triggers);
        }
        assert!(read("on:\n  pull_request_target:\n    types: [labeled]\njobs:\n  a:\n    runs-on: x\n").unwrap().label_only);
        assert!(read("on: workflow_call\njobs:\n  a:\n    runs-on: x\n").unwrap().called());
    }

    #[test]
    fn what_cannot_be_told_apart_is_none() {
        // Updated for the YAML parser: one job on a line is told apart, two are not.
        assert_eq!(read("on: push\njobs: { a: { runs-on: x } }\n").unwrap().jobs.len(), 1);
        assert!(read("on: push\njobs: { a: { runs-on: x }, b: { runs-on: y } }\n").is_none());
        // Updated for the YAML parser: a job written as an alias of another is read as that job.
        let f = read("on: push\njobs:\n  a: &a\n    runs-on: [self-hosted]\n  b: *a\n").unwrap();
        assert_eq!((f.jobs.len(), f.jobs[1].first, f.jobs[1].runner), (2, 5, Runner::SelfHosted));
        assert!(read("").is_none());
        assert!(read("{\"on\": \"push\", \"on\": \"push\"}").is_none(), "not assessed");
    }

    #[test]
    fn gates_and_secrets() {
        let job =
            |line: &str| read(&format!("on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: {line}\n")).unwrap().jobs.remove(0);
        assert!(!job("make").gated);
        assert!(job("test ${{ github.event.comment.author_association }} = OWNER").gated);
        assert!(!job("echo ${{ secrets.GITHUB_TOKEN }}").secrets);
        assert!(!job("cat my-secrets.txt").secrets, "a file name is not a secret");
        assert!(job("echo ${{ secrets.KEY }}").secrets);
        assert!(read("on: push\njobs:\n  a:\n    if: github.actor == 'x'\n    runs-on: x\n").unwrap().jobs[0].gated);
        assert!(read("on: push\nenv:\n  K: ${{ secrets.K }}\njobs:\n  a:\n    runs-on: x\n").unwrap().jobs[0].secrets);
    }
}

#[cfg(test)]
mod reader_tests {
    use super::*;

    #[test]
    fn an_indented_root_mapping_is_read() {
        let flat = "on:\n  pull_request_target:\njobs:\n  a:\n    permissions:\n      contents: read\n    runs-on: [self-hosted, linux]\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - run: make\n";
        let indented: String = std::iter::once("---\n".to_string()).chain(flat.lines().map(|l| format!("  {l}\n"))).collect();
        let f = read(&indented).expect("read");
        assert_eq!(f.triggers, ["pull_request_target"]);
        assert_eq!((f.jobs.len(), f.jobs[0].first, f.jobs[0].runner, f.jobs[0].token), (1, 5, Runner::SelfHosted, Some(Token::NoWrite)));
        assert_eq!(f.job_at(12), Some(0), "the checkout's line is placed in its job");
    }

    #[test]
    fn literal_labels_beside_an_expression_count() {
        let runs =
            |r: &str| read(&format!("on: push\njobs:\n  a:\n    runs-on: {r}\n    steps:\n      - run: x\n")).unwrap().jobs[0].runner;
        assert_eq!(runs("[self-hosted, \"job-${{ github.run_id }}\"]"), Runner::SelfHosted);
        assert_eq!(runs("\n      - self-hosted\n      - ${{ matrix.size }}"), Runner::SelfHosted);
        assert_eq!(runs("[ubuntu-latest, \"${{ matrix.x }}\"]"), Runner::Unknown, "the expression may name another label");
        assert_eq!(runs("${{ matrix.os }}"), Runner::Unknown);
        assert_eq!(runs("${{ 'self-hosted' }}"), Runner::Unknown, "text inside an expression is not a label");
        assert_eq!(without_expressions("a${{ x }}b${{ y"), ("a\u{1}b\u{1}".to_string(), true));
    }

    #[test]
    fn parsed_jobs_keep_the_file_s_lines() {
        // A list of steps given to another job through an alias brings its secrets with it.
        let text = "on: issue_comment\njobs:\n  a:\n    runs-on: x\n    steps: &s\n      - run: echo ${{ secrets.TOKEN_FICTIONAL }}\n\n  b:\n    runs-on: [self-hosted]\n    steps: *s\n";
        let f = read(text).unwrap();
        assert_eq!(f.jobs.iter().map(|j| (j.first, j.last, j.secrets)).collect::<Vec<_>>(), [(3, 6, true), (8, 10, true)]);
        assert!(!read_lines(text).unwrap().jobs[1].secrets, "the line reader alone missed it");
        assert_eq!(f.job_at(10), Some(1));
        // Steps on one line are one step, conditional only if each of them is.
        let flow = "on: push\njobs:\n  a:\n    runs-on: x\n    steps: [{run: a}, {if: x, run: b}]\n";
        let f = read(flow).unwrap();
        assert!(!f.jobs[0].conditional_at(5));
        let both = "on: push\njobs:\n  a:\n    runs-on: x\n    steps: [{if: y, run: a}, {if: x, run: b}]\n";
        assert!(read(both).unwrap().jobs[0].conditional_at(5));
        // A comment is not a condition.
        let comment = "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make # needs the label\n";
        assert!(!read(comment).unwrap().jobs[0].gated);
    }

    #[test]
    fn list_items_under_an_event_are_not_events() {
        let f = read("on:\n  schedule:\n  - cron: '0 0 * * *'\n  push:\njobs:\n  a:\n    runs-on: x\n").unwrap();
        assert_eq!(f.triggers, ["schedule", "push"]);
        let f = read("on:\n- push\n- issues\njobs:\n  a:\n    runs-on: x\n").unwrap();
        assert_eq!(f.triggers, ["push", "issues"], "the list form names events by its items");
    }
}
