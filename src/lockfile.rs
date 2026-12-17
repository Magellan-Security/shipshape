//! Workflow dependency lockfiles: `.github/workflows/actions.lock`, written by `gh actions-lock`.
//!
//! GitHub's documentation: "After a workflow is onboarded: Every action dependency the workflow
//! uses must be present in the lockfile. The locked commit is what runs when the workflow
//! executes". The file has a `workflows` section ("which dependencies each onboarded workflow
//! uses") and a `dependencies` section ("which commit each of those references resolves to").
//! A key is `OWNER/REPO@REF`: owner and repository are compared without case, the ref with it,
//! and a sub-action path (`actions/cache/save@v4`) is not part of it. Reusable workflow calls and
//! container images are not locked. The format is defined in `github/actions-lockfile`
//! (schema v0.0.3); this reads v0.0.2 and v0.0.3.
//!
//! This is not a YAML parser: it reads the block layout the extension writes, and anything else
//! (flow collections other than `[]` and `{}`, anchors, tags, escapes, multi-line scalars, an
//! unknown key) makes the whole file unreadable rather than half read. On what it reads it
//! applies the checks of the format's own parser (`go/pkg/lockfile` in `github/actions-lockfile`):
//! the pin and digest patterns, required fields, positive integer ids, `hostname` only in v0.0.3
//! and only as `github.com` or a GHE.com tenant, a ref that matches its key, safe workflow paths,
//! no cycle in `uses`, and keys that differ only in case only with equal entries. It is stricter
//! in places (a plain `null` value, an id not in plain decimal digits) and is meant never to be
//! looser. An unreadable lockfile is unknown, never a pin.

use std::collections::{BTreeMap, HashSet};

use crate::model::{ActionsLock, Repo};

/// Larger files are not read (the format's own parser stops at 1 MiB too).
const MAX_SIZE: usize = 1 << 20;

const UNREAD_FORMAT: &str = "it is not laid out the way `gh actions-lock` writes it";
const UNREAD_VERSION: &str = "its format version is not v0.0.2 or v0.0.3, the ones Shipshape reads";
const UNREAD_ENTRY: &str = "an entry is incomplete, malformed or does not match its key";

/// What a repository's lockfile means for its workflows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lock<'a> {
    /// There is none: every workflow runs what its `uses:` lines name.
    Absent,
    Read(&'a ActionsLock),
    /// There is one that was not read, or nobody looked: any workflow may run other commits.
    Unknown,
}

impl<'a> Lock<'a> {
    pub fn of(r: &'a Repo) -> Self {
        match r.files.as_ref().map(|f| (f.actions_lock, f.lockfile.as_ref())) {
            Some((Some(false), None)) => Lock::Absent,
            Some((Some(true), Some(l))) => Lock::Read(l),
            _ => Lock::Unknown,
        }
    }
}

/// What a lockfile says about one `uses:` reference in one workflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Locked<'a> {
    /// The workflow is not onboarded: it runs what `uses:` names.
    NotOnboarded,
    /// The workflow is onboarded and runs this commit.
    Commit(&'a str),
    /// The workflow is onboarded, but this reference is not locked for it, or is a reusable
    /// workflow call, which a lockfile does not lock.
    Missing,
}

impl ActionsLock {
    /// What runs for `uses: {name}@{reference}` (`name` is `owner/repo` or `owner/repo/path`) in
    /// the workflow at `workflow`.
    pub fn lookup(&self, workflow: &str, name: &str, reference: &str) -> Locked<'_> {
        let Some(pins) = self.workflows.get(workflow) else { return Locked::NotOnboarded };
        let mut parts = name.split('/');
        let (Some(owner), Some(repo)) = (parts.next(), parts.next()) else { return Locked::Missing };
        let rest: Vec<&str> = parts.collect();
        if rest.first().is_some_and(|p| p.eq_ignore_ascii_case(".github"))
            && rest.get(1).is_some_and(|p| p.eq_ignore_ascii_case("workflows"))
        {
            return Locked::Missing;
        }
        let pin = format!("{}/{}@{reference}", owner.to_ascii_lowercase(), repo.to_ascii_lowercase());
        match self.commits.get(&pin) {
            Some(commit) if pins.contains(&pin) => Locked::Commit(commit),
            _ => Locked::Missing,
        }
    }
}

/// `OWNER/REPO@REF` with owner and repository lowercased, or None when `s` is not one:
/// `^[^/@:]+/[^/@:]+@[^:]+$`, the format's pin pattern.
fn pin(s: &str) -> Option<String> {
    let (nwo, reference) = s.split_once('@')?;
    let (owner, repo) = nwo.split_once('/')?;
    let bad = |p: &str| p.is_empty() || p.contains(['/', ':']) || p.chars().any(char::is_control);
    if bad(owner) || bad(repo) || reference.is_empty() || reference.contains(':') || reference.chars().any(char::is_control) {
        return None;
    }
    Some(format!("{}/{}@{reference}", owner.to_ascii_lowercase(), repo.to_ascii_lowercase()))
}

/// The hex digits of an algo-prefixed digest (`sha1-` and 40, `sha256-` and 64), lowercased.
fn digest(s: &str) -> Option<String> {
    let (algo, hex) = s.split_once('-')?;
    let len = match algo.to_ascii_lowercase().as_str() {
        "sha1" => 40,
        "sha256" => 64,
        _ => return None,
    };
    (hex.len() == len && hex.bytes().all(|b| b.is_ascii_hexdigit())).then(|| hex.to_ascii_lowercase())
}

fn full_sha(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A repository-relative workflow path the format accepts as a key.
fn workflow_path(p: &str) -> bool {
    !p.is_empty() && !p.starts_with('/') && !p.chars().any(|c| c.is_control() || c == '\\' || c == ':') && !p.split('/').any(|s| s == "..")
}

/// What YAML reads a plain scalar as null: a lockfile string is never one.
fn null(s: &str) -> bool {
    matches!(s, "~" | "null" | "Null" | "NULL")
}

/// One scalar at the start of `s`, and what follows it. Quoted scalars may not span lines or
/// hold escapes; a plain one ends at ` #` or, as a key, at `: `, and may not be null.
fn scalar(s: &str, key: bool) -> Option<(Scalar, &str)> {
    if let Some(rest) = s.strip_prefix('\'') {
        let mut out = String::new();
        let mut chars = rest.char_indices();
        while let Some((i, c)) = chars.next() {
            if c == '\'' {
                if rest[i + 1..].starts_with('\'') {
                    out.push('\'');
                    chars.next();
                } else {
                    return Some((Scalar { text: out, quoted: true }, &rest[i + 1..]));
                }
            } else {
                out.push(c);
            }
        }
        return None;
    }
    if let Some(rest) = s.strip_prefix('"') {
        let end = rest.find('"')?;
        let value = &rest[..end];
        return (!value.contains('\\')).then(|| (Scalar { text: value.to_string(), quoted: true }, &rest[end + 1..]));
    }
    if s.is_empty() || s.starts_with(['[', ']', '{', '}', '&', '*', '!', '|', '>', '%', '@', '`', '#', ',', '?']) || s.starts_with("- ") {
        return None;
    }
    let end = if key { s.find(": ").or_else(|| s.ends_with(':').then(|| s.len() - 1))? } else { s.find(" #").unwrap_or(s.len()) };
    let value = s[..end].trim_end();
    if value.is_empty() || null(value) || (!key && value.contains(": ")) {
        return None;
    }
    Some((Scalar { text: value.to_string(), quoted: false }, &s[end..]))
}

/// A scalar's text, and whether it was quoted (YAML then reads it as a string, never a number).
#[derive(Debug, PartialEq)]
struct Scalar {
    text: String,
    quoted: bool,
}

/// Nothing but blanks and a comment.
fn done(rest: &str) -> bool {
    let rest = rest.trim_start();
    rest.is_empty() || rest.starts_with('#')
}

/// A full value: a scalar with nothing after it.
fn value(s: &str) -> Option<Scalar> {
    let (v, rest) = scalar(s, false)?;
    done(rest).then_some(v)
}

/// `key: value` or `key:`: the key and the value text, empty when there is none.
fn entry(s: &str) -> Option<(String, &str)> {
    let (k, rest) = scalar(s, true)?;
    let rest = rest.strip_prefix(':')?;
    if !(rest.is_empty() || rest.starts_with(' ')) {
        return None;
    }
    let rest = rest.trim_start();
    Some((k.text, if done(rest) { "" } else { rest }))
}

/// `- item` as a list item, or None.
fn item(s: &str) -> Option<&str> {
    s.strip_prefix("- ").map(str::trim_start).or_else(|| (s == "-").then_some(""))
}

/// What a key holds: a scalar on its own line, or the lines below it (none for `[]` and `{}`).
enum Node<'a> {
    Scalar(Scalar),
    /// `[]` or `{}`.
    Empty,
    Block(Vec<(usize, &'a str)>),
}

type Lines<'a> = [(usize, &'a str)];

/// A block mapping, in order. A key holds a scalar, `[]`, `{}`, or the lines below it.
fn mapping<'a>(body: &Lines<'a>) -> Result<Vec<(String, Node<'a>)>, &'static str> {
    let Some(&(indent, _)) = body.first() else { return Ok(Vec::new()) };
    let mut out: Vec<(String, Node<'a>)> = Vec::new();
    let mut keys = HashSet::new();
    for &(n, line) in body {
        // A list may sit at the same indent as its key.
        if n > indent || (n == indent && item(line).is_some()) {
            match out.last_mut() {
                Some((_, Node::Block(below))) => below.push((n, line)),
                _ => return Err(UNREAD_FORMAT),
            }
            continue;
        }
        if n < indent {
            return Err(UNREAD_FORMAT);
        }
        let (key, v) = entry(line).ok_or(UNREAD_FORMAT)?;
        if !keys.insert(key.clone()) {
            return Err(UNREAD_ENTRY);
        }
        let flow = v.split(" #").next().map(str::trim);
        let node = match v {
            "" => Node::Block(Vec::new()),
            _ if matches!(flow, Some("[]" | "{}")) => Node::Empty,
            _ => Node::Scalar(value(v).ok_or(UNREAD_FORMAT)?),
        };
        out.push((key, node));
    }
    Ok(out)
}

/// The items of a block list: each a scalar, all at one indent. A deeper `- x` line would be
/// part of the item above it in YAML, not an item of its own.
fn list(node: &Node) -> Result<Vec<String>, &'static str> {
    match node {
        Node::Empty => Ok(Vec::new()),
        Node::Scalar(_) => Err(UNREAD_FORMAT),
        Node::Block(lines) => {
            let indent = lines.first().map_or(0, |(n, _)| *n);
            lines
                .iter()
                .map(|(n, l)| if *n == indent { item(l).and_then(value).map(|v| v.text) } else { None }.ok_or(UNREAD_FORMAT))
                .collect()
        }
    }
}

/// Reads a lockfile. On error, why it could not be read, in words for the Coverage section; the
/// text never quotes the file.
pub fn parse(text: &str) -> Result<ActionsLock, &'static str> {
    if text.len() > MAX_SIZE {
        return Err("it is larger than 1 MiB");
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines: Vec<(usize, &str)> = Vec::new();
    for raw in text.split('\n') {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        let body = raw.trim_start_matches(' ');
        if body.trim().is_empty() || body.starts_with('#') {
            continue;
        }
        if body.starts_with('\t') || body.starts_with("---") || body.starts_with("...") {
            return Err(UNREAD_FORMAT);
        }
        lines.push((raw.len() - body.len(), body.trim_end()));
    }
    if lines.first().is_some_and(|(n, _)| *n != 0) {
        return Err(UNREAD_FORMAT);
    }
    let (mut version, mut workflows, mut deps) = (None, BTreeMap::new(), BTreeMap::new());
    for (key, node) in mapping(&lines)? {
        match (key.as_str(), node) {
            ("version", Node::Scalar(v)) => version = Some(v.text),
            ("workflows", Node::Block(body)) => {
                for (path, node) in mapping(&body)? {
                    let pins: Vec<String> = list(&node)?.iter().map(|p| pin(p).ok_or(UNREAD_ENTRY)).collect::<Result<_, _>>()?;
                    if !workflow_path(&path) {
                        return Err(UNREAD_ENTRY);
                    }
                    workflows.insert(path, pins);
                }
            }
            ("dependencies", Node::Block(body)) => {
                for (key, node) in mapping(&body)? {
                    let Node::Block(fields) = node else { return Err(UNREAD_FORMAT) };
                    let key = pin(&key).ok_or(UNREAD_ENTRY)?;
                    let dep = dependency(&fields)?;
                    match deps.get(&key) {
                        // Two spellings of one key: the format takes them as one when the entries agree.
                        Some(seen) if *seen != dep => return Err(UNREAD_ENTRY),
                        Some(_) => {}
                        None => {
                            deps.insert(key, dep);
                        }
                    }
                }
            }
            ("workflows" | "dependencies", Node::Empty) => {}
            _ => return Err(UNREAD_FORMAT),
        }
    }
    match version.as_deref() {
        Some("v0.0.2" | "v0.0.3") => {}
        None => return Err(UNREAD_FORMAT),
        Some(_) => return Err(UNREAD_VERSION),
    }
    let v2 = version.as_deref() == Some("v0.0.2");
    if cycle(&deps) {
        return Err(UNREAD_ENTRY);
    }
    let mut commits = BTreeMap::new();
    for (key, dep) in &deps {
        let f = |name: &str| dep.fields.get(name).map(String::as_str);
        // The ids were checked to be positive integers when read.
        let (Some(reference), Some(commit), Some(_), Some(_)) = (f("ref"), f("commit"), f("owner_id"), f("repo_id")) else {
            return Err(UNREAD_ENTRY);
        };
        let commit = digest(commit).ok_or(UNREAD_ENTRY)?;
        let key_ref = key.split_once('@').map_or("", |(_, r)| r);
        // The ref matches the key's, or the key is the commit itself.
        let matches = if full_sha(key_ref) { key_ref.eq_ignore_ascii_case(&commit) } else { reference == key_ref };
        // v0.0.2 has no `hostname`.
        let host = f("hostname").is_none_or(|h| !v2 && (h == "github.com" || ghe_tenant(h)));
        if reference.is_empty() || !matches || !host {
            return Err(UNREAD_ENTRY);
        }
        if workflows.values().any(|pins: &Vec<String>| pins.contains(key)) {
            commits.insert(key.clone(), commit);
        }
    }
    Ok(ActionsLock { workflows, commits })
}

/// One `dependencies` entry: its scalar fields, and the pins its `uses:` list names. Neither
/// leaves this module but the commit.
#[derive(Debug, Default, PartialEq)]
struct Dep {
    fields: BTreeMap<String, String>,
    uses: Vec<String>,
}

fn dependency(lines: &Lines) -> Result<Dep, &'static str> {
    let mut out = Dep::default();
    for (key, node) in mapping(lines)? {
        match (key.as_str(), node) {
            ("uses", node) => out.uses = list(&node)?.iter().map(|u| pin(u).ok_or(UNREAD_ENTRY)).collect::<Result<_, _>>()?,
            ("hostname" | "ref" | "commit", Node::Scalar(v)) => {
                out.fields.insert(key, v.text);
            }
            // A positive integer in plain decimal digits: a quoted id is a string, which the format
            // refuses, and YAML reads `010` or `0x10` in another base.
            ("owner_id" | "repo_id", Node::Scalar(v))
                if !v.quoted && !v.text.starts_with('0') && v.text.bytes().all(|b| b.is_ascii_digit()) && v.text.parse::<i64>().is_ok() =>
            {
                out.fields.insert(key, v.text);
            }
            _ => return Err(UNREAD_ENTRY),
        }
    }
    Ok(out)
}

/// True when the `uses:` lists loop back on themselves, which the format refuses. Depth-first,
/// with its own stack: a crafted file may chain thousands of entries.
fn cycle(deps: &BTreeMap<String, Dep>) -> bool {
    // On the current path (false) or done (true).
    let mut state: BTreeMap<&str, bool> = BTreeMap::new();
    for start in deps.keys() {
        if state.contains_key(start.as_str()) {
            continue;
        }
        state.insert(start, false);
        // Each entry on the path, and how many of its `uses` have been followed.
        let mut path: Vec<(&str, usize)> = vec![(start, 0)];
        while let Some((key, next)) = path.last_mut() {
            let uses = deps.get(*key).map_or(&[][..], |d| &d.uses[..]);
            let Some(used) = uses.get(*next) else {
                state.insert(key, true);
                path.pop();
                continue;
            };
            *next += 1;
            match state.get(used.as_str()) {
                Some(false) => return true,
                Some(true) => {}
                None => {
                    state.insert(used, false);
                    path.push((used, 0));
                }
            }
        }
    }
    false
}

/// A lowercase GHE.com tenant host name, `octocorp.ghe.com`.
pub(crate) fn ghe_tenant(h: &str) -> bool {
    h.strip_suffix(".ghe.com").is_some_and(|label| {
        let b = label.as_bytes();
        (1..=63).contains(&b.len())
            && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
            && b[0] != b'-'
            && b[b.len() - 1] != b'-'
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /// The layout `gh actions-lock` writes (GitHub's documented example), with fictional actions.
    fn written() -> String {
        format!(
            "# This file is machine-generated by `gh actions-lock`.\n# Do not edit by hand; run `gh actions-lock` to update.\n# Docs: https://gh.io/actions-lockfile\nversion: 'v0.0.3'\nworkflows:\n    '.github/workflows/ci.yml':\n        - 'Vendor_fictional/Deploy@v3.1.0'\n        - 'vendor_fictional/helper@v1'\n    '.github/workflows/empty.yml': []\ndependencies:\n    'vendor_fictional/deploy@v3.1.0':\n        ref: 'v3.1.0'\n        commit: 'sha1-{A}'\n        owner_id: 44036562\n        repo_id: 197814629\n        uses:\n            - 'vendor_fictional/helper@v1'\n    'vendor_fictional/helper@v1':\n        ref: 'v1'\n        commit: 'SHA1-{}'\n        owner_id: 5\n        repo_id: 6\n    'vendor_fictional/stale@v1':\n        ref: 'v1'\n        commit: 'sha1-{B}'\n        owner_id: 5\n        repo_id: 7\n",
            B.to_uppercase()
        )
    }

    #[test]
    fn reads_what_gh_actions_lock_writes_and_keeps_only_refs_and_commits() {
        let lock = parse(&written()).unwrap();
        let ci = ".github/workflows/ci.yml";
        assert_eq!(lock.workflows[ci], ["vendor_fictional/deploy@v3.1.0", "vendor_fictional/helper@v1"]);
        assert_eq!(lock.commits.len(), 2, "the stale entry no workflow lists is dropped: {:?}", lock.commits);
        assert_eq!(lock.lookup(ci, "VENDOR_fictional/deploy", "v3.1.0"), Locked::Commit(A));
        // A sub-action runs from its repository's locked commit.
        assert_eq!(lock.lookup(ci, "vendor_fictional/helper/sub", "v1"), Locked::Commit(B));
        // Refs are compared with case; a ref not locked for the workflow is not locked.
        assert_eq!(lock.lookup(ci, "vendor_fictional/deploy", "V3.1.0"), Locked::Missing);
        assert_eq!(lock.lookup(ci, "vendor_fictional/stale", "v1"), Locked::Missing);
        assert_eq!(lock.lookup(".github/workflows/empty.yml", "vendor_fictional/helper", "v1"), Locked::Missing);
        assert_eq!(lock.lookup(".github/workflows/other.yml", "vendor_fictional/deploy", "v3.1.0"), Locked::NotOnboarded);
        // A reusable workflow call is never locked, even where its repository has a locked action.
        assert_eq!(lock.lookup(ci, "vendor_fictional/helper/.github/workflows/build.yml", "v1"), Locked::Missing);
        // Nothing but the workflow paths, refs and commits is kept.
        let json = serde_json::to_string(&lock).unwrap();
        assert!(!json.contains("44036562") && !json.contains("197814629") && !json.contains("sha1"), "{json}");
    }

    #[test]
    fn reads_the_plain_two_space_layout_and_lists_level_with_their_key() {
        let text = format!("version: v0.0.2\ndependencies:\n  vendor_fictional/x@main:\n    ref: main # a branch\n    commit: sha1-{A}\n    owner_id: 1\n    repo_id: 2\n    uses: []\nworkflows:\n  .github/workflows/a.yml:\n  - vendor_fictional/x@main\n");
        let lock = parse(&text).unwrap();
        assert_eq!(lock.lookup(".github/workflows/a.yml", "vendor_fictional/x", "main"), Locked::Commit(A));
        // A key that is the commit itself.
        let sha = format!("version: v0.0.3\nworkflows:\n  w.yml:\n    - vendor_fictional/x@{A}\ndependencies:\n  vendor_fictional/x@{A}:\n    ref: v2\n    commit: sha1-{A}\n    owner_id: 1\n    repo_id: 2\n    hostname: github.com\n");
        assert_eq!(parse(&sha).unwrap().lookup("w.yml", "vendor_fictional/x", A), Locked::Commit(A));
        assert!(parse("version: v0.0.3\n").unwrap().workflows.is_empty());
        // Two spellings of one key with equal entries are one entry to the format.
        let twice = written().replace(
            "    'vendor_fictional/stale@v1':",
            &format!("    'VENDOR_fictional/Helper@v1':\n        ref: 'v1'\n        commit: 'SHA1-{}'\n        owner_id: 5\n        repo_id: 6\n    'vendor_fictional/stale@v1':", B.to_uppercase()),
        );
        assert_eq!(parse(&twice).unwrap().lookup(".github/workflows/ci.yml", "vendor_fictional/helper", "v1"), Locked::Commit(B));
        // A `uses` chain that does not loop, and a v0.0.2 file, which has no hostname.
        let chain = written()
            .replace("        repo_id: 7\n", "        repo_id: 7\n        uses:\n            - 'vendor_fictional/deploy@v3.1.0'\n");
        assert_eq!(parse(&chain).unwrap().commits.len(), 2);
        assert!(parse(&written().replace("'v0.0.3'", "v0.0.2")).is_ok());
        assert!(parse("version: v0.0.3\nworkflows: {}\ndependencies: {}\n").unwrap().commits.is_empty());
    }

    #[test]
    fn anything_else_is_unreadable_not_a_pin() {
        let good = written();
        let cases: Vec<(&str, String)> = vec![
            ("too large", format!("{good}#{}", " ".repeat(MAX_SIZE))),
            ("an older format", good.replace("'v0.0.3'", "'v0.0.1'")),
            ("a newer format", good.replace("'v0.0.3'", "v1.0.0")),
            ("no version", good.replace("version: 'v0.0.3'\n", "")),
            ("an unknown top-level key", format!("{good}extra: 1\n")),
            ("an unknown field", good.replace("        repo_id: 6\n", "        repo_id: 6\n        size: 3\n")),
            ("a missing commit", good.replace(&format!("        commit: 'sha1-{A}'\n"), "")),
            ("a missing id", good.replace("        owner_id: 5\n        repo_id: 6\n", "        owner_id: 5\n")),
            ("a zero id", good.replace("owner_id: 44036562", "owner_id: 0")),
            ("a short commit", good.replace(&format!("sha1-{A}"), "sha1-abc")),
            ("a commit without its algorithm", good.replace(&format!("sha1-{A}"), A)),
            ("a ref that is not the key's", good.replace("ref: 'v3.1.0'", "ref: 'v3'")),
            ("a commit that is not the key's", good.replace("'vendor_fictional/stale@v1'", &format!("'vendor_fictional/stale@{A}'"))),
            ("a key with a sub-action", good.replace("'vendor_fictional/stale@v1'", "'vendor_fictional/stale/sub@v1'")),
            (
                "a pin that is not one",
                good.replace("        - 'vendor_fictional/helper@v1'\n    '.github", "        - 'helper'\n    '.github"),
            ),
            ("a workflow path out of the repository", good.replace("'.github/workflows/empty.yml'", "'../x.yml'")),
            ("a host that is not GitHub", good.replace("        repo_id: 6\n", "        repo_id: 6\n        hostname: 'evil.example'\n")),
            ("a duplicate key", good.replace("'vendor_fictional/stale@v1'", "'vendor_fictional/helper@v1'")),
            (
                "two spellings of one key with different entries",
                good.replace("'vendor_fictional/stale@v1'", "'VENDOR_fictional/helper@v1'"),
            ),
            (
                "a hostname in v0.0.2",
                good.replace("'v0.0.3'", "v0.0.2").replace("        repo_id: 6\n", "        repo_id: 6\n        hostname: github.com\n"),
            ),
            ("a quoted id", good.replace("owner_id: 5\n        repo_id: 6", "owner_id: '5'\n        repo_id: 6")),
            ("a double-quoted id", good.replace("repo_id: 197814629", "repo_id: \"197814629\"")),
            ("an id that is not an integer", good.replace("owner_id: 44036562", "owner_id: 4.5")),
            ("an id with a sign", good.replace("owner_id: 44036562", "owner_id: +44036562")),
            ("an id YAML reads as octal", good.replace("owner_id: 44036562", "owner_id: 010")),
            ("an id YAML reads as hexadecimal", good.replace("owner_id: 44036562", "owner_id: 0x10")),
            ("a null ref", good.replace("ref: 'v1'", "ref: null")),
            ("a null ref written as ~", good.replace("ref: 'v1'", "ref: ~")),
            ("a null workflow path", good.replace("'.github/workflows/empty.yml'", "~")),
            (
                "an item deeper than the one above it, which YAML folds into it",
                good.replace(
                    "        - 'vendor_fictional/helper@v1'\n    '.github",
                    "          - 'vendor_fictional/helper@v1'\n    '.github",
                ),
            ),
            (
                "an item shallower than the one above it",
                good.replace("        - 'vendor_fictional/helper@v1'\n    '.github", "      - 'vendor_fictional/helper@v1'\n    '.github"),
            ),
            (
                "a uses cycle",
                good.replace("        repo_id: 6\n", "        repo_id: 6\n        uses:\n            - 'vendor_fictional/deploy@v3.1.0'\n"),
            ),
            (
                "an entry that uses itself",
                good.replace("        repo_id: 6\n", "        repo_id: 6\n        uses:\n          - vendor_fictional/helper@v1\n"),
            ),
            ("a flow mapping", good.replace("        ref: 'v1'\n        commit: 'SHA1", "        ref: {a: 1}\n        commit: 'SHA1")),
            ("an anchor", good.replace("'.github/workflows/ci.yml':", "'.github/workflows/ci.yml': &a")),
            ("an alias", good.replace("'.github/workflows/empty.yml': []", "'.github/workflows/empty.yml': *a")),
            ("an escape", good.replace("ref: 'v1'", "ref: \"v\\x31\"")),
            ("a tab", good.replace("        ref: 'v1'", "\tref: 'v1'")),
            ("an unclosed quote", good.replace("ref: 'v1'", "ref: 'v1")),
            ("a second document", format!("{good}---\nversion: v0.0.3\n")),
            ("text that is not a lockfile", "<html>not found</html>".into()),
            ("an indented start", good.replace("version:", "  version:")),
        ];
        for (name, text) in cases {
            assert!(parse(&text).is_err(), "{name}: {:?}", parse(&text));
        }
        // Plain, the over-indented item is one scalar: `a/b@v1 - c/d@v2`, not two pins.
        let folded = format!("version: v0.0.3\nworkflows:\n  w.yml:\n    - vendor_fictional/a@v1\n      - vendor_fictional/b@v1\ndependencies:\n  vendor_fictional/a@v1:\n    ref: v1\n    commit: sha1-{A}\n    owner_id: 1\n    repo_id: 2\n");
        assert_eq!(parse(&folded).map(|_| ()), Err(UNREAD_FORMAT));
        // The reasons never quote the file.
        assert_eq!(parse("version: '<b>'\n"), Err(UNREAD_VERSION));
    }

    #[test]
    fn a_repository_lock_is_unknown_unless_it_was_read_or_known_absent() {
        let mut r = Repo::default();
        assert_eq!(Lock::of(&r), Lock::Unknown, "files not read");
        let mut files = crate::model::Files::default();
        r.files = Some(files.clone());
        assert_eq!(Lock::of(&r), Lock::Unknown, "not looked for");
        files.actions_lock = Some(false);
        r.files = Some(files.clone());
        assert_eq!(Lock::of(&r), Lock::Absent);
        files.actions_lock = Some(true);
        r.files = Some(files.clone());
        assert_eq!(Lock::of(&r), Lock::Unknown, "found but not read");
        files.lockfile = Some(ActionsLock::default());
        r.files = Some(files);
        assert!(matches!(Lock::of(&r), Lock::Read(_)));
        // A snapshot written before the lockfile was read loads without it.
        let old: crate::model::Files = serde_json::from_str(r#"{"codeowners": true, "actions_lock": true}"#).unwrap();
        assert_eq!(old.lockfile, None);
    }
}
