//! The structure of a workflow file, read as YAML.
//!
//! [`structure`] parses the file with `saphyr-parser` (a YAML 1.2 parser) and writes the document
//! back out in one plain form: block style, two spaces per level, comments, anchors and core tags
//! dropped, aliases expanded where they stand, and each value either plain, single-quoted, a
//! literal block (`|-`) or, when it holds a character no other form can carry (a control
//! character, U+2028, U+2029, a byte order mark), double-quoted on one line. The line readers read
//! neither a double-quoted script or reference nor a double-quoted value over several lines, so
//! such a value is refused ([`ESCAPED`]) and the file is read as it is. The
//! readers in `workflows.rs` and `paths/jobs.rs` then run on that form, where flow collections,
//! quoting, folding, explicit keys, aliases and odd indentation no longer hide a pattern. Each line
//! written carries the line of the file it came from ([`Origin`]), so findings keep the line
//! numbers people see on GitHub.
//!
//! What GitHub's own workflow parser refuses is refused here too ([`Fail::Invalid`]): duplicate
//! keys (compared ignoring case, as GitHub does), a key that is not text, a custom tag, more than
//! one document, a root that is not a mapping, and a `%YAML` or `%TAG` directive (`%YAML 1.1`
//! changes how other parsers read booleans and `<<`, so no single reading is safe). `<<` merge keys
//! are refused because GitHub's workflow parser does not apply them in a YAML 1.2 document, the
//! default. It may in a `%YAML 1.1` one: the `yaml` library it uses enables merge keys by default
//! for versions before 1.2 ("Default: `false` for YAML 1.2, `true` for earlier versions", its
//! `src/options.ts`), and it passes no `merge` option. Such a file is read line by line, which
//! does not read `<<:`, and Coverage says parsers can differ. The reference parser is
//! the one GitHub publishes in `actions/languageservices` (`workflow-parser`), which expands
//! aliases and rejects a circular one. A file is refused as [`Fail::TooLarge`] when it goes over a
//! hard limit: its size, its depth, the number of nodes, or what its aliases expand to. Neither
//! is ever read as a pass: the callers fall back to the line reader or leave the repository
//! unassessed, and say so under Coverage.

use saphyr_parser::{Event, Parser, ScalarStyle, ScanError, Tag};
use std::collections::{HashMap, HashSet};

/// The largest file read. GitHub's largest workflows are a few hundred KB.
pub const MAX_BYTES: usize = 1 << 20;
/// How deeply collections may nest in the file, checked as each one opens.
pub const MAX_DEPTH: usize = 64;
/// Scalars, collections and aliases in the file.
pub const MAX_NODES: usize = 200_000;
/// Entries and items written out, aliases expanded.
pub const MAX_OUT_NODES: usize = 200_000;
/// Bytes written out, at most: the smaller of this and [`out_bytes`] of the input.
pub const MAX_OUT_BYTES: usize = 4 << 20;
/// How deeply what is written out may nest, aliases expanded.
pub const MAX_EXPANSION_DEPTH: usize = 128;
/// Re-parses for the saphyr-rs/saphyr#55 repair.
pub const MAX_REPAIRS: usize = 20;
/// Source lines searched for one line of a folded, quoted or multi-line plain value.
pub const MAP_WINDOW: usize = 64;
/// Bytes of source compared, for the whole file, while placing such lines.
pub const MAP_BUDGET: usize = 4 << 20;

/// The reason given for an alias of a node that holds it.
pub const CIRCULAR: &str = "circular alias";
/// The reason given for a script, reference or multi-line value with a character that only a
/// double-quoted value can hold.
pub const ESCAPED: &str = "a script, reference or multi-line value with a character the plain form cannot hold";

/// The output budget for an input of `len` bytes.
pub fn out_bytes(len: usize) -> usize {
    MAX_OUT_BYTES.min(len.saturating_mul(4).saturating_add(64 << 10))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fail {
    /// Not YAML that GitHub would run, or not YAML this parser reads.
    Invalid(String),
    /// Over a hard limit.
    TooLarge(String),
}

/// Where a line written out came from, as lines of the file counted from 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Origin {
    /// The line a finding on it is reported at: the alias, for what an alias brought in.
    pub report: usize,
    /// The line where its text is written in the file (the anchored node for an alias).
    pub written: usize,
    pub via_alias: bool,
}

#[derive(Debug, Clone)]
pub struct Normalized {
    pub text: String,
    /// `lines[i]` is where line `i + 1` of `text` came from.
    pub lines: Vec<Origin>,
}

impl Normalized {
    /// Where line `line` of `text` (counted from 1) came from. A line past the end is taken for the
    /// last one.
    pub fn origin(&self, line: usize) -> Origin {
        let at = line.saturating_sub(1).min(self.lines.len().saturating_sub(1));
        self.lines.get(at).copied().unwrap_or(Origin { report: line, written: line, via_alias: false })
    }
}

/// Parse a workflow file and write it out in the plain form. See the module documentation.
pub fn structure(text: &str) -> Result<Normalized, Fail> {
    // A last resort: no code path relies on it, and a panic is never read as a pass.
    std::panic::catch_unwind(|| structure_inner(text))
        .unwrap_or_else(|_| Err(Fail::TooLarge("the YAML parser stopped unexpectedly".into())))
}

fn invalid(why: impl Into<String>) -> Fail {
    Fail::Invalid(why.into())
}

fn structure_inner(text: &str) -> Result<Normalized, Fail> {
    if text.len() > MAX_BYTES {
        return Err(Fail::TooLarge(format!("{} bytes, over the limit of {MAX_BYTES}", text.len())));
    }
    // YAML breaks lines at CR, LF or CRLF; the line readers count lines the same way.
    let mut text = text.strip_prefix('\u{feff}').unwrap_or(text).replace("\r\n", "\n").replace('\r', "\n");
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if line.starts_with('%') {
            return Err(invalid("a %YAML or %TAG directive"));
        }
        break;
    }
    let mut repairs = 0;
    loop {
        match build(&text, MAX_NODES, MAX_DEPTH) {
            Ok(tree) => {
                let out = emit(&tree, &text)?;
                verify(&tree, &out.text)?;
                return Ok(out);
            }
            Err(Built::Fail(f)) => return Err(f),
            Err(Built::Scan(e)) if e.info() == "recursion limit exceeded" => {
                return Err(Fail::TooLarge("flow collections nested too deeply".into()))
            }
            Err(Built::Scan(e)) => {
                if repairs == MAX_REPAIRS {
                    return Err(invalid(format!("not valid YAML after {MAX_REPAIRS} repairs: {e}")));
                }
                repairs += 1;
                text = repair(&text, e.marker().line()).ok_or_else(|| invalid(format!("not valid YAML: {e}")))?;
            }
        }
    }
}

/// saphyr-parser 0.4.1 refuses a closing `]` or `}` on its own line at the indentation of the
/// key that holds the collection (saphyr-rs/saphyr#55), which other parsers and GitHub accept.
/// Indentation means nothing inside a flow collection, so when the line the error points at
/// starts with one, it is indented like the line before it (at least one space more than it was)
/// and the file is parsed again. Line numbers do not move. None when the repair does not apply.
fn repair(text: &str, line: usize) -> Option<String> {
    let mut lines: Vec<&str> = text.split('\n').collect();
    let at = line.checked_sub(1)?;
    let bad = *lines.get(at)?;
    let rest = bad.trim_start();
    if !rest.starts_with([']', '}']) {
        return None;
    }
    let own = bad.len() - rest.len();
    let before = lines[..at].iter().rev().find(|l| !l.trim().is_empty()).map_or(0, |l| l.len() - l.trim_start().len());
    let fixed = format!("{}{rest}", " ".repeat(before.max(own + 1)));
    lines[at] = &fixed;
    Some(lines.join("\n"))
}

enum Kind {
    Scalar { value: String, style: ScalarStyle, end: usize },
    Seq(Vec<usize>),
    Map(Vec<(usize, usize)>),
    Alias(usize),
}

struct Node {
    kind: Kind,
    /// The line it starts on.
    line: usize,
}

struct Tree {
    nodes: Vec<Node>,
    root: Option<usize>,
}

enum Built {
    Fail(Fail),
    Scan(ScanError),
}

impl From<Fail> for Built {
    fn from(f: Fail) -> Self {
        Built::Fail(f)
    }
}

/// An open collection: its node, a key waiting for its value, and the keys seen (uppercased).
struct Open {
    id: usize,
    key: Option<usize>,
    keys: HashSet<String>,
}

fn core_tag(tag: Option<&Tag>) -> Result<(), Fail> {
    match tag {
        Some(t) if !t.is_yaml_core_schema() => Err(invalid("a custom tag")),
        _ => Ok(()),
    }
}

/// Read the events into a tree. Iterative: the depth is checked before a collection opens.
fn build(text: &str, max_nodes: usize, max_depth: usize) -> Result<Tree, Built> {
    let mut nodes: Vec<Node> = Vec::new();
    let mut anchors: HashMap<usize, usize> = HashMap::new();
    let mut stack: Vec<Open> = Vec::new();
    let mut root = None;
    let mut documents = 0;
    for event in Parser::new_from_str(text) {
        let (event, span) = event.map_err(Built::Scan)?;
        let line = span.start.line();
        let (node, anchor, opens) = match event {
            Event::DocumentStart(_) => {
                documents += 1;
                if documents > 1 {
                    return Err(invalid("more than one document").into());
                }
                continue;
            }
            Event::Scalar(value, style, anchor, tag) => {
                core_tag(tag.as_deref())?;
                (Kind::Scalar { value: value.into_owned(), style, end: span.end.line() }, anchor, false)
            }
            Event::Alias(anchor) => {
                let target = *anchors.get(&anchor).ok_or_else(|| invalid("an alias with no anchor"))?;
                if stack.iter().any(|o| o.id == target) {
                    return Err(invalid(CIRCULAR).into());
                }
                (Kind::Alias(target), 0, false)
            }
            Event::SequenceStart(anchor, tag) => {
                core_tag(tag.as_deref())?;
                (Kind::Seq(Vec::new()), anchor, true)
            }
            Event::MappingStart(anchor, tag) => {
                core_tag(tag.as_deref())?;
                (Kind::Map(Vec::new()), anchor, true)
            }
            Event::SequenceEnd | Event::MappingEnd => {
                let open = stack.pop().ok_or_else(|| invalid("internal: a collection closed that was not open"))?;
                if open.key.is_some() {
                    return Err(invalid("internal: a key without a value").into());
                }
                continue;
            }
            Event::Nothing | Event::StreamStart | Event::StreamEnd | Event::DocumentEnd => continue,
        };
        if opens && stack.len() >= max_depth {
            return Err(Fail::TooLarge(format!("collections nested more than {max_depth} deep")).into());
        }
        if nodes.len() >= max_nodes {
            return Err(Fail::TooLarge(format!("more than {max_nodes} nodes")).into());
        }
        let id = nodes.len();
        nodes.push(Node { kind: node, line });
        if anchor > 0 {
            // A later anchor of the same name is a new anchor: saphyr gives it a new id.
            anchors.insert(anchor, id);
        }
        attach(&mut nodes, &mut stack, &mut root, id)?;
        if opens {
            stack.push(Open { id, key: None, keys: HashSet::new() });
        }
    }
    if !stack.is_empty() {
        return Err(invalid("internal: a collection was not closed").into());
    }
    Ok(Tree { nodes, root })
}

fn attach(nodes: &mut [Node], stack: &mut [Open], root: &mut Option<usize>, id: usize) -> Result<(), Fail> {
    let Some(open) = stack.last_mut() else {
        if root.is_some() {
            return Err(invalid("internal: two roots"));
        }
        *root = Some(id);
        return Ok(());
    };
    let parent = open.id;
    if matches!(nodes[parent].kind, Kind::Map(_)) && open.key.is_none() {
        let Kind::Scalar { value, .. } = &nodes[id].kind else {
            return Err(invalid("a key that is not text"));
        };
        if value == "<<" {
            return Err(invalid("a `<<` merge key"));
        }
        if value.chars().any(|c| c.is_control() || needs_escape(c)) {
            return Err(invalid("a key with a line break or a control character"));
        }
        if !open.keys.insert(value.to_uppercase()) {
            return Err(invalid(format!("the key '{}' is defined twice", value.chars().take(64).collect::<String>())));
        }
    }
    match &mut nodes[parent].kind {
        Kind::Seq(items) => items.push(id),
        Kind::Map(entries) => match open.key.take() {
            None => open.key = Some(id),
            Some(k) => entries.push((k, id)),
        },
        _ => return Err(invalid("internal: a value inside a scalar")),
    }
    Ok(())
}

/// A character that a plain, single-quoted or literal value cannot hold as it is.
fn needs_escape(c: char) -> bool {
    (c.is_control() && c != '\t' && c != '\n') || matches!(c, '\u{feff}' | '\u{fffe}' | '\u{ffff}' | '\u{2028}' | '\u{2029}')
}

/// A key written without quotes.
fn plain_key(k: &str) -> bool {
    let mut chars = k.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ' ' | '.' | '/' | '-'))
        && !k.ends_with(' ')
}

/// A one-line value written without quotes that reads back as the same text.
fn plain_value(v: &str) -> bool {
    !v.is_empty()
        && !v.starts_with([' ', '-', '?', ':', ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"', '%', '@', '`'])
        && !v.ends_with([' ', ':'])
        && !v.contains(": ")
        && !v.contains(" #")
        && !v.contains(['\t', '\n'])
        && !v.chars().any(needs_escape)
}

/// Keys whose one-line value is written as a literal block when it cannot be plain: the line
/// reader reads these as block scalars, without unquoting.
const BLOCK_KEYS: &[&str] = &["run", "script", "inlineScript", "if", "ref", "repository", "path", "uses"];

fn single_quoted(v: &str) -> String {
    format!("'{}'", v.replace('\'', "''"))
}

fn double_quoted(v: &str) -> String {
    let mut out = String::with_capacity(v.len() + 2);
    out.push('"');
    for c in v.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if needs_escape(c) && (c as u32) <= 0xff => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if needs_escape(c) => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

struct Emitter<'a> {
    nodes: &'a [Node],
    src: Vec<&'a str>,
    text: String,
    lines: Vec<Origin>,
    nodes_left: usize,
    bytes_left: usize,
    map_left: usize,
    /// Alias targets being written out.
    expanding: Vec<usize>,
}

fn emit(tree: &Tree, src: &str) -> Result<Normalized, Fail> {
    let mut e = Emitter {
        nodes: &tree.nodes,
        src: src.split('\n').collect(),
        text: String::new(),
        lines: Vec::new(),
        nodes_left: MAX_OUT_NODES,
        bytes_left: out_bytes(src.len()),
        map_left: MAP_BUDGET,
        expanding: Vec::new(),
    };
    let Some(root) = tree.root else {
        return Ok(Normalized { text: String::new(), lines: Vec::new() });
    };
    match &tree.nodes[root].kind {
        Kind::Map(entries) => {
            for &(k, v) in entries {
                e.entry(k, v, 0, false, None, 0)?;
            }
        }
        // An empty document: nothing to read.
        Kind::Scalar { value, style: ScalarStyle::Plain, .. } if matches!(value.as_str(), "" | "~" | "null") => {}
        _ => return Err(invalid("the document is not a mapping")),
    }
    Ok(Normalized { text: e.text, lines: e.lines })
}

impl Emitter<'_> {
    fn origin(natural: usize, at: Option<usize>) -> Origin {
        match at {
            Some(alias) => Origin { report: alias, written: natural, via_alias: true },
            None => Origin { report: natural, written: natural, via_alias: false },
        }
    }

    fn push(&mut self, line: &str, origin: Origin) -> Result<(), Fail> {
        let cost = line.len() + 1;
        if cost > self.bytes_left {
            return Err(Fail::TooLarge("aliases expand to more text than the limit".into()));
        }
        self.bytes_left -= cost;
        if self.lines.last().is_some_and(|l| l.report > origin.report) {
            return Err(invalid("internal: the line map went backwards"));
        }
        self.text.push_str(line);
        self.text.push('\n');
        self.lines.push(origin);
        Ok(())
    }

    fn spend(&mut self, depth: usize) -> Result<(), Fail> {
        if depth > MAX_EXPANSION_DEPTH {
            return Err(Fail::TooLarge("nested too deeply once aliases are expanded".into()));
        }
        self.nodes_left = self.nodes_left.checked_sub(1).ok_or_else(|| Fail::TooLarge("aliases expand to too many nodes".into()))?;
        Ok(())
    }

    /// Follow an alias: its target, and the line to report what it brings in at (the outermost
    /// alias's).
    fn resolve(&self, id: usize, at: Option<usize>) -> (usize, Option<usize>) {
        match self.nodes[id].kind {
            Kind::Alias(target) => (target, at.or(Some(self.nodes[id].line))),
            _ => (id, at),
        }
    }

    /// Write `id` (resolved) through `f`, refusing an alias of a node being written.
    fn expand(&mut self, id: usize, f: impl FnOnce(&mut Self) -> Result<(), Fail>) -> Result<(), Fail> {
        if self.expanding.contains(&id) {
            return Err(invalid(CIRCULAR));
        }
        self.expanding.push(id);
        let r = f(self);
        self.expanding.pop();
        r
    }

    /// `key: value` with the key at column `col`; with `dash`, the item's `- ` comes before it.
    fn entry(&mut self, k: usize, v: usize, col: usize, dash: bool, at: Option<usize>, depth: usize) -> Result<(), Fail> {
        self.spend(depth)?;
        let Kind::Scalar { value: key, .. } = &self.nodes[k].kind else {
            return Err(invalid("internal: a key that is not text"));
        };
        let key_line = self.nodes[k].line;
        let shown = if plain_key(key) { key.clone() } else { single_quoted(key) };
        let lead = if dash { format!("{}- ", " ".repeat(col.saturating_sub(2))) } else { " ".repeat(col) };
        let head = format!("{lead}{shown}:");
        let (vid, vat) = self.resolve(v, at);
        let key = key.clone();
        let aliased = vid != v;
        match &self.nodes[vid].kind {
            Kind::Scalar { .. } => {
                let one = if key == "uses" { key_line } else { self.nodes[vid].line };
                self.scalar(&head, &key, vid, col, Self::origin(key_line, at), (one, vat))
            }
            Kind::Seq(items) if items.is_empty() => self.push(&format!("{head} []"), Self::origin(key_line, at)),
            Kind::Map(entries) if entries.is_empty() => self.push(&format!("{head} {{}}"), Self::origin(key_line, at)),
            Kind::Seq(items) => {
                let items = items.clone();
                self.push(&head, Self::origin(key_line, at))?;
                let body = |e: &mut Self| items.iter().try_for_each(|&i| e.item(i, col + 2, vat, depth + 1));
                if aliased {
                    self.expand(vid, body)
                } else {
                    body(self)
                }
            }
            Kind::Map(entries) => {
                let entries = entries.clone();
                self.push(&head, Self::origin(key_line, at))?;
                let body = |e: &mut Self| entries.iter().try_for_each(|&(ck, cv)| e.entry(ck, cv, col + 2, false, vat, depth + 1));
                if aliased {
                    self.expand(vid, body)
                } else {
                    body(self)
                }
            }
            Kind::Alias(_) => Err(invalid("internal: an alias of an alias")),
        }
    }

    /// A list item whose dash is at column `col`.
    fn item(&mut self, id: usize, col: usize, at: Option<usize>, depth: usize) -> Result<(), Fail> {
        self.spend(depth)?;
        let (id, at) = self.resolve(id, at);
        let line = self.nodes[id].line;
        let dash = format!("{}-", " ".repeat(col));
        match &self.nodes[id].kind {
            Kind::Scalar { .. } => self.scalar(&dash, "", id, col, Self::origin(line, at), (line, at)),
            Kind::Map(entries) if entries.is_empty() => self.push(&format!("{dash} {{}}"), Self::origin(line, at)),
            Kind::Seq(items) if items.is_empty() => self.push(&format!("{dash} []"), Self::origin(line, at)),
            Kind::Map(entries) => {
                let entries = entries.clone();
                self.expand(id, |e| entries.iter().enumerate().try_for_each(|(n, &(k, v))| e.entry(k, v, col + 2, n == 0, at, depth + 1)))
            }
            Kind::Seq(items) => {
                let items = items.clone();
                self.push(&dash, Self::origin(line, at))?;
                self.expand(id, |e| items.iter().try_for_each(|&i| e.item(i, col + 2, at, depth + 1)))
            }
            Kind::Alias(_) => Err(invalid("internal: an alias of an alias")),
        }
    }

    /// A scalar after `head` (`key:` or `-`, at column `col`). `head_origin` places a head written
    /// alone; `(one, at)` places the value written on the head's line.
    fn scalar(
        &mut self,
        head: &str,
        key: &str,
        id: usize,
        col: usize,
        head_origin: Origin,
        (one, at): (usize, Option<usize>),
    ) -> Result<(), Fail> {
        let Kind::Scalar { value, style, end } = &self.nodes[id].kind else {
            return Err(invalid("internal: not a scalar"));
        };
        let (start, end, style) = (self.nodes[id].line, *end, *style);
        let on_head = Self::origin(one, at);
        let block_style = matches!(style, ScalarStyle::Literal | ScalarStyle::Folded);
        if value.is_empty() {
            return self.push(head, on_head);
        }
        let body = value.trim_end_matches('\n');
        // Only a double-quoted value can hold such a character, and the line reader does not read
        // one as a script or a reference, nor follow one over several lines: the file is read as
        // it is instead.
        if value.chars().any(needs_escape) && (BLOCK_KEYS.contains(&key) || value.contains('\n')) {
            return Err(invalid(ESCAPED));
        }
        if value.chars().any(needs_escape) || body.is_empty() {
            return self.push(&format!("{head} {}", double_quoted(value)), on_head);
        }
        if !block_style && !value.contains('\n') {
            if plain_value(value) {
                return self.push(&format!("{head} {value}"), on_head);
            }
            if !BLOCK_KEYS.contains(&key) {
                return self.push(&format!("{head} {}", single_quoted(value)), on_head);
            }
        }
        // A literal block. Its indentation is given when the first line with text starts with a
        // space, which would otherwise be read as indentation.
        let value = value.clone();
        let trailing = value.len() - body.len();
        let chomp = match trailing {
            0 => "-",
            1 => "",
            _ => "+",
        };
        let first = body.split('\n').find(|l| !l.is_empty()).unwrap_or("");
        let indicator = if first.starts_with(' ') { "2" } else { "" };
        self.push(&format!("{head} |{indicator}{chomp}"), head_origin)?;
        let pad = " ".repeat(col + 2);
        let naturals = self.place(&value[..body.len()], style, start, end);
        let mut last = start;
        for (l, natural) in body.split('\n').zip(naturals) {
            last = natural;
            let line = if l.is_empty() { String::new() } else { format!("{pad}{l}") };
            self.push(&line, Self::origin(natural, at))?;
        }
        for _ in 1..trailing {
            self.push("", Self::origin(last, at))?;
        }
        Ok(())
    }

    /// The source line of each line of a value that starts on line `start` and ends on `end`.
    /// A literal block keeps its lines, one to one, from the line after its indicator. Anything
    /// else is searched for, forward and a window at a time, within one budget for the file;
    /// a line not found keeps the line before it.
    fn place(&mut self, body: &str, style: ScalarStyle, start: usize, end: usize) -> Vec<usize> {
        let count = body.split('\n').count();
        if style == ScalarStyle::Literal {
            return (0..count).map(|i| (start + 1 + i).min(end.max(start))).collect();
        }
        if end <= start {
            return vec![start; count];
        }
        // A folded block's text starts on the line after its indicator.
        let mut cursor = if style == ScalarStyle::Folded { start + 1 } else { start };
        let mut out = Vec::with_capacity(count);
        for l in body.split('\n') {
            let t = l.trim();
            let probe = t.char_indices().nth(24).map_or(t, |(i, _)| &t[..i]);
            if !probe.is_empty() && self.map_left > 0 {
                for n in cursor..=end.min(cursor + MAP_WINDOW) {
                    let Some(src) = self.src.get(n - 1) else { break };
                    let cost = 2 * src.len() + 1;
                    if cost > self.map_left {
                        self.map_left = 0;
                        break;
                    }
                    self.map_left -= cost;
                    // Where folding starts a line, or where the line's first characters are.
                    let s = src.trim();
                    if (!s.is_empty() && t.starts_with(s)) || src.contains(probe) {
                        cursor = n;
                        break;
                    }
                }
            }
            out.push(cursor);
        }
        out
    }
}

/// Parse what was written out and check that it reads back as the file did, aliases expanded.
/// The line readers trust the written form, so a difference is refused rather than read.
fn verify(tree: &Tree, out: &str) -> Result<(), Fail> {
    // Each entry written is a key and a value, each item one node, and the root one more.
    let back = match build(out, 2 * MAX_OUT_NODES + 1, MAX_EXPANSION_DEPTH + 4) {
        Ok(t) => t,
        Err(Built::Fail(Fail::TooLarge(why))) => return Err(Fail::TooLarge(why)),
        Err(_) => return Err(invalid("internal: the parsed form does not read back")),
    };
    let same = match (tree.root, back.root) {
        (None, None) => true,
        (Some(a), None) => matches!(&tree.nodes[a].kind, Kind::Scalar { .. }),
        (Some(a), Some(b)) => same(tree, a, &back, b, 0),
        (None, Some(_)) => false,
    };
    if same {
        Ok(())
    } else {
        Err(invalid("internal: the parsed form does not read back the same"))
    }
}

fn same(a: &Tree, i: usize, b: &Tree, j: usize, depth: usize) -> bool {
    if depth > MAX_EXPANSION_DEPTH + 4 {
        return false;
    }
    let i = match a.nodes[i].kind {
        Kind::Alias(t) => t,
        _ => i,
    };
    match (&a.nodes[i].kind, &b.nodes[j].kind) {
        (Kind::Scalar { value: x, .. }, Kind::Scalar { value: y, .. }) => x == y,
        (Kind::Seq(x), Kind::Seq(y)) => x.len() == y.len() && x.iter().zip(y).all(|(&p, &q)| same(a, p, b, q, depth + 1)),
        (Kind::Map(x), Kind::Map(y)) => {
            x.len() == y.len()
                && x.iter().zip(y).all(|(&(k1, v1), &(k2, v2))| same(a, k1, b, k2, depth + 1) && same(a, v1, b, v2, depth + 1))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(text: &str) -> Normalized {
        structure(text).unwrap_or_else(|e| panic!("{e:?}\n{text}"))
    }

    fn reports(n: &Normalized) -> Vec<usize> {
        n.lines.iter().map(|o| o.report).collect()
    }

    #[test]
    fn writes_one_plain_form_with_source_lines() {
        let n = ok("on: [push,\n  pull_request_target]\njobs:\n  a: {runs-on: x, steps: [{run: \"gh pr checkout 1\"}]}\n");
        assert_eq!(
            n.text,
            "on:\n  - push\n  - pull_request_target\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: gh pr checkout 1\n"
        );
        assert_eq!(reports(&n), [1, 1, 2, 3, 4, 4, 4, 4]);
        // Folded, literal, quoted and plain values over several lines.
        let n = ok("a: >\n  gh pr\n  checkout 1\nb: |\n  x\n\n  y\nc: \"one\n  two\"\nd: plain\n  more\ne: |2-\n    lead\n  next\n");
        assert_eq!(n.text, "a: |\n  gh pr checkout 1\nb: |\n  x\n\n  y\nc: one two\nd: plain more\ne: |2-\n    lead\n  next\n");
        assert_eq!(reports(&n), [1, 2, 4, 5, 6, 7, 8, 10, 12, 13, 14]);
    }

    #[test]
    fn values_that_would_read_differently_are_quoted() {
        let n = ok("env:\n  \"- uses\": evil_fictional/x@main\n  A: 'a: b'\n  B: \"#x\"\n  C: \"\\x01\"\n  D: ''\n");
        assert_eq!(n.text, "env:\n  '- uses': evil_fictional/x@main\n  A: 'a: b'\n  B: '#x'\n  C: \"\\x01\"\n  D:\n");
        // A script that cannot be plain is a literal block, as the line reader reads scripts.
        let n = ok("x:\n  run: \"echo a: b #c\"\n  if: \"  x\"\n");
        assert_eq!(n.text, "x:\n  run: |-\n    echo a: b #c\n  if: |2-\n      x\n");
    }

    #[test]
    fn carriage_returns_and_a_byte_order_mark() {
        let n = ok("\u{feff}on: push\r\njobs:\r\n  a:\r\n    run: |\r\n      x\r\n");
        assert_eq!(n.text, "on: push\njobs:\n  a:\n    run: |\n      x\n");
        assert_eq!(reports(&n), [1, 2, 3, 4, 5]);
        assert_eq!(ok("on: push\rjobs: {}\r").lines[1].report, 2, "a lone CR breaks a line");
    }

    #[test]
    fn a_closing_bracket_at_its_key_indentation_is_repaired() {
        // saphyr-rs/saphyr#55: refused as invalid indentation; GitHub accepts it.
        let text = "on: push\njobs:\n  a:\n    steps:\n      - with:\n          list: [\n            'text',\n          ]\n";
        assert!(build(text, MAX_NODES, MAX_DEPTH).is_err(), "the shape saphyr refuses");
        let n = ok(text);
        assert!(n.text.contains("list:\n            - text\n"), "{}", n.text);
        assert_eq!(repair("a\n  ]", 2), Some("a\n   ]".to_string()));
        assert_eq!(repair("a\n  x", 2), None, "only a line that starts with a closing bracket");
        assert_eq!(repair("a", 0), None);
    }

    #[test]
    fn what_github_refuses_is_invalid() {
        let bad = [
            ("on: push\npermissions: read-all\npermissions: write-all\n", "defined twice"),
            ("on: push\njobs:\n  build:\n    runs-on: x\n  Build:\n    runs-on: y\n", "defined twice"),
            ("on: push\nx: &a {k: v}\ny:\n  <<: *a\n", "merge key"),
            ("on: push\n? [a, b]\n: c\n", "not text"),
            ("on: !custom push\n", "custom tag"),
            ("%YAML 1.1\n---\non: push\n", "directive"),
            ("# a comment\n%TAG ! tag:example.com,2000:\n---\non: push\n", "directive"),
            ("on: push\n---\non: push\n", "more than one document"),
            ("- on: push\n", "not a mapping"),
            ("on: [push\n", "not valid YAML"),
            ("on: push\njobs: &j\n  a: *j\n", CIRCULAR),
            ("on: push\n\"a\\nb\": c\n", "line break"),
            ("on: push\njobs:\n  a:\n    steps:\n      - run: |\n          # x\u{2028}\n          make\n", ESCAPED),
            ("on: push\njobs:\n  a:\n    steps:\n      - run: \"make \\x7f\"\n", ESCAPED),
            ("on: push\njobs:\n  a:\n    if: \"x\\u0085\"\n", ESCAPED),
            ("on: push\nenv:\n  A: \"a\\nb\\x01\"\n", ESCAPED),
        ];
        for (text, why) in bad {
            match structure(text) {
                Err(Fail::Invalid(w)) => assert!(w.contains(why), "{text:?}: {w}"),
                other => panic!("{text:?}: {other:?}"),
            }
        }
        assert!(structure("on: !!str push\n").is_ok(), "a core tag is fine");
        assert_eq!(ok("# nothing\n").text, "");
        assert_eq!(ok("").text, "");
    }

    #[test]
    fn each_limit_is_too_large() {
        let too_large = |text: &str| matches!(structure(text), Err(Fail::TooLarge(_)));
        assert!(too_large(&format!("on: push\nx: '{}'\n", "a".repeat(MAX_BYTES))));
        assert!(structure(&format!("on: push\nx: '{}'\n", "a".repeat(MAX_BYTES - 32))).is_ok());
        let flow = |n: usize| format!("on: push\nx: {}{}\n", "[".repeat(n), "]".repeat(n));
        assert!(too_large(&flow(MAX_DEPTH + 1)));
        assert!(structure(&flow(MAX_DEPTH - 2)).is_ok());
        assert!(too_large(&flow(300)), "past saphyr's own flow limit too");
        let block = |n: usize| {
            let mut t = String::from("on: push\n");
            for i in 0..n {
                t.push_str(&format!("{}k{i}:\n", "  ".repeat(i)));
            }
            t
        };
        assert!(too_large(&block(MAX_DEPTH + 1)));
        assert!(structure(&block(MAX_DEPTH - 1)).is_ok());
        let many = |n: usize| format!("on: push\nx: [{}]\n", vec!["a"; n].join(","));
        assert!(too_large(&many(MAX_NODES)));
        // A large file under every limit reads, and reads back.
        let keys: String = (0..85_000).map(|i| format!("  k{i}: v\n")).collect();
        assert!(structure(&format!("on: push\nx:\n{keys}")).is_ok());
        // Nested aliases: nine of nine of nine ...
        let mut bomb = String::from("on: push\nx0: &a0 [l,l,l,l,l,l,l,l,l]\n");
        for i in 1..7 {
            bomb.push_str(&format!("x{i}: &a{i} [{}]\n", vec![format!("*a{}", i - 1); 9].join(",")));
        }
        let start = std::time::Instant::now();
        assert!(too_large(&bomb));
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        // Few nodes, large text: one 100 KB value aliased a thousand times.
        let mut wide = format!("on: push\nenv:\n  A: &a \"{}\"\nx:\n", "x".repeat(100_000));
        wide.push_str(&"  - *a\n".repeat(1000));
        assert!(too_large(&wide), "the byte budget");
        // Deep once expanded: each alias nests the one before.
        let mut deep = String::from("on: push\nd0: &d0 [x]\n");
        for i in 1..=70 {
            deep.push_str(&format!("d{i}: &d{i} [[[*d{}]]]\n", i - 1));
        }
        assert!(too_large(&deep), "the expansion depth");
    }

    #[test]
    fn too_many_repairs_is_invalid() {
        let mut t = String::from("on: push\njobs:\n  a:\n    with:\n");
        for i in 0..=MAX_REPAIRS {
            t.push_str(&format!("      l{i}: [\n        \"x\",\n      ]\n"));
        }
        match structure(&t) {
            Err(Fail::Invalid(w)) => assert!(w.contains("repairs"), "{w}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn aliases_report_at_the_alias_and_remember_the_anchor() {
        let text = "on: push\nenv:\n  X: &u evil_fictional/act@main\njobs:\n  a:\n    steps:\n      - &co\n        uses: actions/checkout@v4\n        with:\n          ref: x\n  b:\n    steps:\n      - *co\n      - uses: *u\n";
        let n = ok(text);
        let at = |needle: &str| n.text.lines().enumerate().filter(|(_, l)| l.contains(needle)).map(|(i, _)| n.lines[i]).collect::<Vec<_>>();
        let checkout = at("uses: actions/checkout@v4");
        assert_eq!(checkout[0], Origin { report: 8, written: 8, via_alias: false });
        assert_eq!(checkout[1], Origin { report: 13, written: 8, via_alias: true });
        assert_eq!(at("ref: x")[1], Origin { report: 13, written: 10, via_alias: true });
        assert_eq!(at("uses: evil_fictional/act@main"), [Origin { report: 14, written: 14, via_alias: true }]);
    }

    #[test]
    fn line_placement_has_a_budget() {
        // 20,000 escaped lines in one double-quoted value: no line is found, each costs a window.
        let mut t = String::from("on: push\njobs:\n  j:\n    steps:\n      - run: \"");
        for _ in 0..20_000 {
            t.push_str("\\x41\\n\\\n          ");
        }
        t.push_str("\"\n");
        let start = std::time::Instant::now();
        let n = ok(&t);
        assert!(start.elapsed() < std::time::Duration::from_secs(10), "{:?}", start.elapsed());
        assert_eq!(n.lines.len(), 5 + 20_000);
        assert!(n.lines.windows(2).all(|w| w[0].report <= w[1].report));
    }

    /// The cases the line reader could not read, and the shapes this module refuses or limits.
    pub(crate) const SYNTHETIC: &[&str] = &[
        "on: pull_request_target\npermissions: {}\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: \"gh pr checkout ${{ github.event.pull_request.number }} && make\"\n",
        "on: pull_request_target\njobs:\n  build:\n    runs-on: ubuntu-latest\n    permissions: {}\n    steps:\n      - run: >\n          gh pr\n          checkout 1\n      - run: make\n",
        "on: pull_request_target\npermissions: {}\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps: [\n      { uses: actions/checkout@v4,\n        with: {\n          ref: \"${{ github.event.pull_request.head.sha }}\"\n        }\n      },\n      { run: make }\n    ]\n",
        "on: [\n  push,\n  pull_request_target\n]\npermissions: {}\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n",
        "on: issues\npermissions: {}\njobs:\n  triage:\n    runs-on: ubuntu-latest\n    steps:\n      - run: \"echo \\u0024{{ github.event.issue.title }}\"\n",
        "on: push\n? permissions\n: write-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n",
        "{\"on\": \"pull_request_target\", \"permissions\": {},\n \"jobs\": {\"build\": {\"runs-on\": \"ubuntu-latest\",\n   \"steps\": [{\"uses\": \"actions/checkout@v4\", \"with\": {\"ref\": \"${{ github.event.pull_request.head.sha }}\"}},\n             {\"run\": \"make\"}]}}}\n",
        "on: pull_request_target\npermissions: {}\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gh pr\n          checkout 1\n      - run: make\n",
        "on:\n      pull_request_target:\n            types: [opened]\npermissions: {}\njobs:\n build:\n       runs-on: ubuntu-latest\n       steps:\n        -   uses: actions/checkout@v4\n            with:   {ref: \"${{ github.event.pull_request.head.sha }}\"}\n        -   run: make\n",
        "on: pull_request_target\npermissions: {}\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: # the PR head\n            ${{ github.event.pull_request.head.sha }}\n      - run: make\n",
        "on: pull_request_target\npermissions: {}\njobs:\n  safe:\n    if: github.event.pull_request.head.repo.full_name == github.repository\n    runs-on: ubuntu-latest\n    steps:\n      - &co\n        uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - run: make\n  open:\n    runs-on: ubuntu-latest\n    steps:\n      - *co\n      - run: make\n",
        "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: |+\n          keep\n\n\n      - run: \"\\n\\n\"\n      - run: \"  \\t lead\\nx\"\n        env: {E: \"\\u2028x\\u0085\"}\n      - name: \"\\\"q\\\" 'q' \\\\\"\n        with: {a: [], b: {}, c: [[x], [], {}], d: ~, e: '', f: '- x', g: 'x:', h: ' #x'}\n",
    ];

    #[test]
    fn every_case_reads_back_the_same() {
        for text in SYNTHETIC {
            let n = ok(text);
            // `verify` ran inside `structure`; check it again from the outside.
            let tree = match build(text, MAX_NODES, MAX_DEPTH) {
                Ok(t) => t,
                Err(_) => continue, // the repaired shape
            };
            verify(&tree, &n.text).unwrap_or_else(|e| panic!("{e:?}\n{text}\n{}", n.text));
            assert!(n.lines.windows(2).all(|w| w[0].report <= w[1].report), "{text}");
        }
    }

    #[test]
    fn mutated_files_never_panic_and_read_back_the_same() {
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut rnd = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let alphabet = b"[]{}:,-?&*!|>'\"#\n \t%@`\\";
        for _ in 0..3_000 {
            let mut b = SYNTHETIC[(rnd() as usize) % SYNTHETIC.len()].as_bytes().to_vec();
            for _ in 0..(1 + rnd() % 6) {
                let at = (rnd() as usize) % b.len().max(1);
                let c = alphabet[(rnd() as usize) % alphabet.len()];
                match rnd() % 3 {
                    0 => b[at] = c,
                    1 => b.insert(at, c),
                    _ => {
                        b.remove(at);
                    }
                }
            }
            let Ok(text) = String::from_utf8(b) else { continue };
            // `structure` refuses anything whose written form reads back differently.
            if let Ok(n) = structure_inner(&text) {
                assert!(n.lines.windows(2).all(|w| w[0].report <= w[1].report), "{text}");
                assert_eq!(n.lines.len(), n.text.lines().count(), "{text}");
            }
        }
    }
}
