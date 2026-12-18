//! A small read-only GitHub API client.
//!
//! Shipshape only sends GET requests to the REST API and queries (never
//! mutations) to the GraphQL API. Failures are returned as values, not errors,
//! so the collector can record what it could not see and carry on.

use std::collections::HashSet;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread::sleep;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Result};
use serde_json::{json, Value};

const API_VERSION: &str = "2022-11-28";
/// Never wait longer than this for a rate limit to clear.
const MAX_WAIT_SECS: u64 = 90;
/// Tries per request, the first one included.
const ATTEMPTS: u64 = 4;
/// The message for an answer whose body is not JSON: a web page, or not GitHub's API at all.
pub const NOT_JSON: &str = "the response was not valid JSON";
/// How long GraphQL is left alone after GitHub says its budget is used up in a 200 answer
/// (`errors[].type` `RATE_LIMITED`), which carries no wait of its own.
const GRAPHQL_RATE_LIMIT_WAIT_SECS: u64 = 60;

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// On a terminal the progress counter is a `\r` line that a message must break out of;
/// in a log (CI) each progress line already ends with a newline.
fn line_break() -> &'static str {
    if std::io::IsTerminal::is_terminal(&std::io::stderr()) {
        "\n"
    } else {
        ""
    }
}

/// `HH:MM` (UTC) of an epoch time, clamped so a hostile reset header cannot overflow.
fn utc_hhmm(epoch: u64) -> String {
    let at = crate::dates::iso(epoch.min(253_402_300_799) as i64); // 9999-12-31T23:59:59Z
    at.get(11..16).unwrap_or(&at).to_string()
}

/// How long to wait before retrying a response, when a retry could help.
///
/// A plain 403 (such as "Resource not accessible by integration") is a
/// permission gap and is never retried. A secondary rate limit, or a 429
/// without timing headers, gets the one minute GitHub's documentation asks for.
fn retry_wait(status: u16, message: &str, retry_after: Option<u64>, remaining: Option<i64>, reset: Option<u64>, now: u64) -> Option<u64> {
    match status {
        500 | 502 | 503 | 504 => Some(2),
        403 | 429 => {
            if let Some(s) = retry_after {
                Some(s)
            } else if remaining == Some(0) {
                reset.map(|r| r.saturating_sub(now).saturating_add(1))
            } else if message.to_lowercase().contains("secondary rate limit") || status == 429 {
                Some(60)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// The outcome of one API call.
#[derive(Debug, Clone)]
pub struct Resp {
    pub status: u16,
    pub data: Value,
    pub message: String,
    /// The `X-Accepted-OAuth-Scopes` header: which scopes would have allowed the call.
    pub needed_scopes: String,
    /// The `X-Accepted-GitHub-Permissions` header, normalised by [`normalise_permissions`]:
    /// which fine-grained permissions would have allowed the call.
    pub needed_permissions: String,
    /// True when a list was cut off at the caller's limit.
    pub truncated: bool,
    next: Option<String>,
}

impl Resp {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// Whether GitHub linked a next page from this answer. A single `get` never follows it.
    pub fn has_next(&self) -> bool {
        self.next.is_some()
    }

    pub(crate) fn failed(message: String) -> Self {
        Resp {
            status: 0,
            data: Value::Null,
            message,
            needed_scopes: String::new(),
            needed_permissions: String::new(),
            truncated: false,
            next: None,
        }
    }

    /// An answer as if GitHub had sent it, for tests of what is made of one.
    #[cfg(test)]
    pub(crate) fn answer(status: u16, data: Value, message: &str) -> Self {
        Resp { status, data, message: message.into(), ..Resp::failed(String::new()) }
    }

    /// The same answer with a next-page link, for tests.
    #[cfg(test)]
    pub(crate) fn with_next(mut self, url: &str) -> Self {
        self.next = Some(url.to_string());
        self
    }
}

/// `scheme://host[:port]` of an https URL, lowercased. None for anything else,
/// including a URL that carries credentials.
fn origin(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let hostlike =
        !authority.is_empty() && authority.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'));
    hostlike.then(|| format!("https://{}", authority.to_ascii_lowercase()))
}

#[cfg(test)]
mod origin_tests {
    use super::origin;

    #[test]
    fn pagination_stays_on_the_api_origin() {
        let api = origin("https://ghe.example.com/api/v3");
        assert_eq!(api, origin("https://GHE.example.com/api/v3/orgs/x/repos?page=2"));
        assert_ne!(api, origin("https://ghe.example.com.evil.test/api/v3/orgs"));
        assert_ne!(api, origin("https://ghe.example.com@evil.test/api/v3"));
        assert_eq!(origin("http://ghe.example.com/api/v3"), None);
        assert_eq!(origin("https://user:pw@ghe.example.com/"), None);
    }
}

/// Find a token in the environment, then from the `gh` CLI. Tokens are never
/// accepted as command-line arguments, which leak into process listings. Returns the
/// token and where it came from: the environment variable's name, or `gh`.
///
/// The `gh` lookup always names the host, in both directions: without `--hostname`, gh
/// answers for its default host (`GH_HOST`, or the only host it is signed in to), which
/// could send another server's token to github.com. For another host (GitHub Enterprise
/// Server), `GH_TOKEN` and `GITHUB_TOKEN` are also ignored, so a github.com token is not
/// sent to that server by accident.
pub fn discover_token(api_url: &str) -> Result<(String, &'static str), NoToken> {
    discover_token_with(api_url, &|name| std::env::var(name).ok(), &run_gh)
}

/// The environment variables [`discover_token`] reads for this API root, in order.
fn token_names(api_url: &str) -> &'static [&'static str] {
    if is_dotcom(api_url) {
        &["SHIPSHAPE_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"]
    } else {
        &["SHIPSHAPE_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"]
    }
}

/// [`discover_token`] with the environment and the GitHub CLI passed in, so tests never run
/// the real `gh` or read the real environment.
fn discover_token_with(
    api_url: &str,
    env: &dyn Fn(&str) -> Option<String>,
    gh: &dyn Fn(&[&str]) -> GhAnswer,
) -> Result<(String, &'static str), NoToken> {
    let mut empty = Vec::new();
    for name in token_names(api_url) {
        match env(name) {
            Some(v) if !v.trim().is_empty() => return Ok((v.trim().to_string(), name)),
            Some(_) => empty.push(*name),
            None => {}
        }
    }
    let host = if is_dotcom(api_url) { "github.com" } else { gh_host(api_url) };
    let answer = match gh(&["auth", "token", "--hostname", host]) {
        GhAnswer::Token(token) if !token.trim().is_empty() => return Ok((token.trim().to_string(), "gh")),
        GhAnswer::Token(_) => GhAnswer::NoToken(String::new()),
        other => other,
    };
    // Set for github.com, which this host never gets.
    let elsewhere = if is_dotcom(api_url) {
        Vec::new()
    } else {
        ["GH_TOKEN", "GITHUB_TOKEN"].into_iter().filter(|n| env(n).is_some_and(|v| !v.trim().is_empty())).collect()
    };
    let in_actions = env("GITHUB_ACTIONS").as_deref() == Some("true");
    Err(NoToken { api_url: api_url.to_string(), empty, elsewhere, gh: answer, in_actions })
}

/// What `gh auth token` gave.
#[derive(Debug, PartialEq)]
pub enum GhAnswer {
    Token(String),
    /// `gh` is not on PATH.
    NotInstalled,
    /// It ran and printed no token, with the first line it wrote to stderr: usually not
    /// signed in to that host or the sign-in expired, but also a config it could not read,
    /// or a gh too old to have `auth token`.
    NoToken(String),
    /// It could not be started for another reason.
    Failed(String),
}

fn run_gh(args: &[&str]) -> GhAnswer {
    gh_answer(Command::new("gh").args(args).output())
}

fn gh_answer(result: std::io::Result<std::process::Output>) -> GhAnswer {
    match result {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => GhAnswer::NotInstalled,
        Err(e) => GhAnswer::Failed(e.to_string()),
        Ok(out) if out.status.success() => GhAnswer::Token(String::from_utf8_lossy(&out.stdout).trim().to_string()),
        Ok(out) => GhAnswer::NoToken(first_line(&String::from_utf8_lossy(&out.stderr))),
    }
}

/// The first line with text in it, cut to 200 characters, with control characters
/// replaced: it is printed in the terminal.
fn first_line(text: &str) -> String {
    let line = text.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or_default();
    let line = match line.char_indices().nth(200) {
        Some((cut, _)) => format!("{}…", &line[..cut]),
        None => line.to_string(),
    };
    crate::terminal_text(&line)
}

/// Why no token was found, for a message that says what to do next.
#[derive(Debug)]
pub struct NoToken {
    api_url: String,
    /// Variables that are set but empty or blank, so they were skipped.
    empty: Vec<&'static str>,
    /// `GH_TOKEN` or `GITHUB_TOKEN` set while scanning another host.
    elsewhere: Vec<&'static str>,
    gh: GhAnswer,
    /// Running in GitHub Actions, where `gh auth login` is not the way to give a step a token.
    in_actions: bool,
}

/// "A", "A and B", "A, B and C".
fn and_list(names: &[&str]) -> String {
    match names {
        [] => String::new(),
        [one] => one.to_string(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

impl NoToken {
    /// Lines for the terminal: what was looked at, what was missing, and the next step.
    pub fn message(&self, org: &str) -> String {
        let dotcom = is_dotcom(&self.api_url);
        let host = if dotcom { "github.com" } else { gh_host(&self.api_url) };
        let login = if dotcom { "gh auth login".to_string() } else { format!("gh auth login --hostname {host}") };
        let mut lines = vec![if dotcom { "no GitHub token found.".to_string() } else { format!("no token found for {host}.") }];
        let plural = |n: &[&str], one: &'static str, many: &'static str| if n.len() == 1 { one } else { many };

        let unset: Vec<&str> = token_names(&self.api_url).iter().copied().filter(|n| !self.empty.contains(n)).collect();
        if !unset.is_empty() {
            lines.push(format!("{} {} not set.", and_list(&unset), plural(&unset, "is", "are")));
        }
        if !self.empty.is_empty() {
            let (verb, skipped) = if self.empty.len() == 1 { ("is", "it was") } else { ("are", "they were") };
            lines.push(format!("{} {verb} set but empty, so {skipped} skipped.", and_list(&self.empty)));
        }
        if !self.elsewhere.is_empty() {
            lines.push(format!(
                "{} {} set, but Shipshape only sends GH_TOKEN and GITHUB_TOKEN to github.com.",
                and_list(&self.elsewhere),
                plural(&self.elsewhere, "is", "are")
            ));
        }
        lines.push(match &self.gh {
            GhAnswer::NotInstalled => "The GitHub CLI (gh) was not found on PATH.".to_string(),
            GhAnswer::NoToken(said) => {
                let said = if said.is_empty() { String::new() } else { format!(" (gh said: {said})") };
                format!(
                    "The GitHub CLI (gh) is installed but gave no token for {host}{said}. Usually it is not signed in there, or its sign-in has expired."
                )
            }
            GhAnswer::Token(_) => format!("The GitHub CLI (gh) is installed but gave no token for {host}."),
            GhAnswer::Failed(e) => format!("The GitHub CLI (gh) could not be run: {e}."),
        });

        if self.in_actions {
            // A secret that does not exist, or is not passed to this run, expands to nothing.
            lines.push(
                "Next step: give this step a token in `env:`, for example `SHIPSHAPE_TOKEN: ${{ secrets.SHIPSHAPE_TOKEN }}`, \
                 and check that the secret exists. An Actions secret that does not exist is an empty value, secrets \
                 are not passed to runs triggered from a fork, and runs triggered by Dependabot get Dependabot \
                 secrets instead of Actions secrets."
                    .to_string(),
            );
            return lines.join("\n");
        }
        let org = if crate::advice::is_github_login(org) { org } else { "ORG" };
        // The prefilled link is for github.com only.
        let hint = if dotcom { format!(" (`shipshape token {org}` prints a link that prefills a read-only one)") } else { String::new() };
        let variable = format!("set SHIPSHAPE_TOKEN to a token{hint}");
        let step = match (&self.gh, self.empty.first()) {
            (_, Some(&"SHIPSHAPE_TOKEN")) => format!("put a token in SHIPSHAPE_TOKEN{hint}"),
            (_, Some(name)) => format!("put a token in {name}, or {variable}"),
            (GhAnswer::NotInstalled, None) => {
                format!("{variable}, or install the GitHub CLI from https://cli.github.com and run `{login}`")
            }
            (GhAnswer::Failed(_), None) => variable,
            (_, None) => format!("run `{login}` (`gh auth status` shows what gh has), or {variable}"),
        };
        lines.push(format!("Next step: {step}."));
        lines.join("\n")
    }
}

/// The host part of an API root, e.g. `api.github.com` or `ghe.example.com`.
pub(crate) fn api_host(api_url: &str) -> &str {
    api_url.trim_start_matches("https://").split('/').next().unwrap_or("")
}

/// The host the GitHub CLI knows this API root by, for `--hostname`: the API host for
/// GitHub Enterprise Server, and `octocorp.ghe.com` for a GHE.com (data residency) API root
/// `api.octocorp.ghe.com`.
pub(crate) fn gh_host(api_url: &str) -> &str {
    let host = api_host(api_url);
    match host.strip_prefix("api.") {
        Some(rest) if rest.to_ascii_lowercase().ends_with(".ghe.com") => rest,
        _ => host,
    }
}

/// Whether this API root is github.com's; [`discover_token`] and the token messages agree on it.
pub fn is_dotcom(api_url: &str) -> bool {
    api_host(api_url) == "api.github.com"
}

/// Whether this API root is a GHE.com (data residency) tenant's, `api.octocorp.ghe.com`. Every
/// enterprise there uses Enterprise Managed Users.
pub fn is_ghe_com(api_url: &str) -> bool {
    api_host(api_url).to_ascii_lowercase().strip_prefix("api.").is_some_and(crate::lockfile::ghe_tenant)
}

/// Where [`discover_token`] looks for a token for this API root, in words for the
/// no-token and 401 messages.
pub fn token_sources(api_url: &str) -> String {
    if is_dotcom(api_url) {
        return "SHIPSHAPE_TOKEN, GH_TOKEN or GITHUB_TOKEN, or run `gh auth login`".to_string();
    }
    format!(
        "SHIPSHAPE_TOKEN, GH_ENTERPRISE_TOKEN or GITHUB_ENTERPRISE_TOKEN, or run `gh auth login --hostname {}` (GH_TOKEN and GITHUB_TOKEN are only used for github.com)",
        gh_host(api_url)
    )
}

pub struct GitHub {
    agent: ureq::Agent,
    api_url: String,
    token: String,
    /// Where the token came from (see [`discover_token`]); empty when not known.
    token_source: &'static str,
    calls: AtomicUsize,
    scopes: Mutex<Option<String>>,
    quiet: bool,
    /// Epoch seconds until which every worker holds off, after one was asked to wait.
    paused_until: AtomicU64,
    /// Epoch seconds until which the REST budget is used up; calls are not sent.
    rest_exhausted_until: AtomicU64,
    /// The same for GraphQL, which has its own budget.
    graphql_exhausted_until: AtomicU64,
    /// Whether the "rate limit is used up" message was printed.
    told_exhausted: AtomicBool,
}

impl GitHub {
    pub fn new(token: String, api_url: &str) -> Result<Self> {
        let api_url = api_url.trim_end_matches('/').to_string();
        if !api_url.starts_with("https://") {
            bail!("the API URL must use https");
        }
        // Redirects are not followed. ureq drops the Authorization header on every
        // redirect, so a followed redirect would be read anonymously, or from another host,
        // and pass for the answer that was asked for. A 3xx is an answer that was not read.
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .http_status_as_error(false)
            .https_only(true)
            .max_redirects(0)
            .user_agent(concat!("shipshape/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        Ok(GitHub {
            agent,
            api_url,
            token,
            token_source: "",
            calls: AtomicUsize::new(0),
            scopes: Mutex::new(None),
            quiet: false,
            paused_until: AtomicU64::new(0),
            rest_exhausted_until: AtomicU64::new(0),
            graphql_exhausted_until: AtomicU64::new(0),
            told_exhausted: AtomicBool::new(false),
        })
    }

    /// A client whose rate limits are used up, so it sends nothing and every
    /// call is refused. For tests of what the collector asks for.
    #[cfg(test)]
    pub(crate) fn offline() -> Self {
        Self::offline_at("https://api.github.com")
    }

    /// The same, for another API root.
    #[cfg(test)]
    pub(crate) fn offline_at(api_url: &str) -> Self {
        let gh = GitHub::new("t".into(), api_url).unwrap().quiet(true);
        gh.rest_exhausted_until.store(u64::MAX, Ordering::Relaxed);
        gh.graphql_exhausted_until.store(u64::MAX, Ordering::Relaxed);
        gh
    }

    /// Record where the token came from, which tells the workflow's `GITHUB_TOKEN` from a
    /// GitHub App's token; see [`token_kind`].
    pub fn token_source(mut self, source: &'static str) -> Self {
        self.token_source = source;
        self
    }

    /// Keep rate-limit notices off stderr.
    pub fn quiet(mut self, quiet: bool) -> Self {
        self.quiet = quiet;
        self
    }

    pub fn api_url(&self) -> &str {
        &self.api_url
    }

    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }

    /// The OAuth scopes of the token (classic tokens only).
    pub fn scopes(&self) -> Option<String> {
        self.scopes.lock().unwrap().clone()
    }

    /// What kind of token this is, from its prefix and where it came from; see [`token_kind`].
    pub fn token_kind(&self) -> Option<&'static str> {
        token_kind(&self.token, std::env::var("GITHUB_ACTIONS").is_ok_and(|v| v == "true"), self.token_source)
    }

    fn graphql_url(&self) -> String {
        match self.api_url.strip_suffix("/v3") {
            Some(base) => format!("{base}/graphql"), // GitHub Enterprise Server
            None => format!("{}/graphql", self.api_url),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}/{}", self.api_url, path.trim_start_matches('/'))
    }

    fn send_once(&self, url: &str, body: Option<&str>) -> (Resp, Option<u64>) {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let auth = format!("Bearer {}", self.token);
        let result = match body {
            None => self
                .agent
                .get(url)
                .header("Authorization", &auth)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", API_VERSION)
                .call(),
            Some(b) => self
                .agent
                .post(url)
                .header("Authorization", &auth)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", API_VERSION)
                .header("Content-Type", "application/json")
                .send(b),
        };
        let mut resp = match result {
            Ok(r) => r,
            Err(e) => return (Resp::failed(format!("network error: {e}")), Some(1)),
        };
        let status = resp.status().as_u16();
        let header = |name: &str| -> Option<String> { resp.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string) };
        // Every Link header: a server may send the relations in more than one.
        let links: Vec<String> = resp.headers().get_all("link").iter().filter_map(|v| v.to_str().ok()).map(str::to_string).collect();
        let scopes = header("x-oauth-scopes");
        let needed = header("x-accepted-oauth-scopes").unwrap_or_default();
        let permissions = header("x-accepted-github-permissions").map(|h| normalise_permissions(&h)).unwrap_or_default();
        let remaining = header("x-ratelimit-remaining").and_then(|v| v.parse::<i64>().ok());
        let reset = header("x-ratelimit-reset").and_then(|v| v.parse::<u64>().ok());
        let retry_after = header("retry-after").and_then(|v| v.parse::<u64>().ok());

        if let Some(s) = scopes {
            *self.scopes.lock().unwrap() = Some(s);
        }

        // A body that cannot be read or parsed must not pass for an empty answer.
        let (data, unreadable) = match resp.body_mut().read_to_string() {
            Ok(text) if text.is_empty() => (Value::Null, None),
            Ok(text) => match serde_json::from_str(&text) {
                Ok(v) => (v, None),
                Err(_) => (Value::Null, Some(NOT_JSON)),
            },
            // ureq reads at most 10 MB into a string.
            Err(ureq::Error::BodyExceedsLimit(_)) => (Value::Null, Some("the answer was larger than 10 MB, more than Shipshape reads")),
            Err(_) => (Value::Null, Some("the response body could not be read")),
        };
        if let Some(why) = unreadable.filter(|_| (200..300).contains(&status)) {
            return (Resp::failed(why.into()), None);
        }
        let ok = (200..300).contains(&status);
        let message = if ok {
            String::new()
        } else if (300..400).contains(&status) {
            format!("GitHub answered with a redirect (HTTP {status}), which Shipshape does not follow")
        } else {
            match (data.get("message").and_then(Value::as_str), unreadable) {
                (Some(m), _) => m.to_string(),
                (None, Some(why)) => why.to_string(),
                (None, None) => "request failed".to_string(),
            }
        };

        let wait = retry_wait(status, &message, retry_after, remaining, reset, now_secs());
        let next = next_link(&links);
        (Resp { status, data, message, needed_scopes: needed, needed_permissions: permissions, truncated: false, next }, wait)
    }

    /// The answer for a call on a budget that is used up, without sending it.
    fn exhausted(budget: &AtomicU64, now: u64) -> Option<Resp> {
        let until = budget.load(Ordering::Relaxed);
        (until > now).then(|| Resp {
            status: 403,
            data: Value::Null,
            // No countdown in the text, so the same refused area groups into one Coverage line.
            message: format!("API rate limit exceeded until {} UTC (request not sent)", utc_hhmm(until)),
            needed_scopes: String::new(),
            needed_permissions: String::new(),
            truncated: false,
            next: None,
        })
    }

    fn send(&self, url: &str, body: Option<&str>) -> Resp {
        // REST and GraphQL are limited separately; only queries carry a body.
        let budget = if body.is_some() { &self.graphql_exhausted_until } else { &self.rest_exhausted_until };
        let mut last = Resp::failed("request not sent".into());
        for attempt in 0..ATTEMPTS {
            // Hold off while another worker has been asked to wait.
            loop {
                let (now, until) = (now_secs(), self.paused_until.load(Ordering::Relaxed));
                if now >= until {
                    break;
                }
                sleep(Duration::from_secs(until - now));
            }
            if let Some(resp) = Self::exhausted(budget, now_secs()) {
                return resp;
            }
            let (resp, wait) = self.send_once(url, body);
            let now = now_secs();
            match wait {
                None => return resp,
                Some(secs) if secs > MAX_WAIT_SECS => {
                    let until = now.saturating_add(secs);
                    budget.fetch_max(until, Ordering::Relaxed);
                    let until = budget.load(Ordering::Relaxed);
                    if !self.quiet && !self.told_exhausted.swap(true, Ordering::Relaxed) {
                        eprintln!(
                            "{}  GitHub's rate limit is used up until {} UTC; the remaining requests are listed under Coverage.",
                            line_break(),
                            utc_hhmm(until)
                        );
                    }
                    let mut resp = resp;
                    resp.message = format!("{} (rate limited until {} UTC)", resp.message, utc_hhmm(until));
                    return resp;
                }
                Some(secs) => {
                    // Every worker pauses, not only the one that was told to.
                    let until = now.saturating_add(secs);
                    let before = self.paused_until.fetch_max(until, Ordering::Relaxed);
                    if attempt == ATTEMPTS - 1 {
                        // No retry follows, so do not sleep for one.
                        return resp;
                    }
                    last = resp;
                    if secs > 5 && before < until && !self.quiet {
                        eprintln!("{}  GitHub asked us to slow down; waiting {secs}s before retrying", line_break());
                    }
                    sleep(Duration::from_secs(secs.max(1) + attempt));
                }
            }
        }
        last
    }

    /// GET one REST path, e.g. `orgs/acme/members?role=admin`.
    pub fn get(&self, path: &str) -> Resp {
        self.send(&self.url(path), None)
    }

    /// GET every page of a list endpoint. `key` unwraps `{"key": [...]}` bodies.
    /// On success `data` is one JSON array.
    pub fn paginate(&self, path: &str, key: Option<&str>, limit: usize) -> Resp {
        let sep = if path.contains('?') { '&' } else { '?' };
        let first = self.url(&format!("{path}{sep}per_page=100"));
        paginate_pages(&first, &self.api_url, key, limit, |u| self.send(u, None))
    }

    /// Run one GraphQL query. Mutations are refused.
    pub fn graphql(&self, query: &str, variables: Value) -> Resp {
        if !query.trim_start().starts_with("query") {
            return Resp::failed("shipshape only sends GraphQL queries".into());
        }
        let body = json!({ "query": query, "variables": variables }).to_string();
        let resp = self.send(&self.graphql_url(), Some(&body));
        self.graphql_answer(resp, now_secs())
    }

    /// What a GraphQL answer means. A 200 with `errors` is not data.
    fn graphql_answer(&self, mut resp: Resp, now: u64) -> Resp {
        if resp.ok() {
            let errors = resp.data.get("errors").and_then(Value::as_array).cloned().unwrap_or_default();
            let has_data = resp.data.get("data").map(|d| !d.is_null()).unwrap_or(false);
            // Errors beside partial data mean some fields came back null for a
            // reason other than "not there": treat the whole answer as unread.
            if !errors.is_empty() || !has_data {
                resp.status = 422;
                resp.message =
                    errors.first().and_then(|e| e.get("message")).and_then(Value::as_str).unwrap_or("GraphQL returned no data").to_string();
            }
            // GitHub reports a used-up GraphQL budget as a 200 with an error of this type.
            // Hold the remaining queries back, as for a 403 rate limit, instead of sending each.
            if errors.iter().any(|e| e.get("type").and_then(Value::as_str) == Some("RATE_LIMITED")) {
                let until = now.saturating_add(GRAPHQL_RATE_LIMIT_WAIT_SECS);
                self.graphql_exhausted_until.fetch_max(until, Ordering::Relaxed);
                resp.status = 403;
                resp.message = format!("GraphQL rate limit exceeded (rate limited until {} UTC)", utc_hhmm(until));
                if !self.quiet && !self.told_exhausted.swap(true, Ordering::Relaxed) {
                    eprintln!(
                        "{}  GitHub's GraphQL rate limit is used up until {} UTC; the remaining queries are listed under Coverage.",
                        line_break(),
                        utc_hhmm(until)
                    );
                }
            }
        }
        resp
    }
}

/// Follow a list's next-page links from `first_url`, with `fetch` sending each request.
///
/// A list that cannot be read in full fails as a whole, since a partial list would read as a
/// complete one: a page that is not a list, a link to another host, a link back to a page
/// already read, or an empty page that still links to a next one (either would loop for
/// ever). At most `limit` items and `limit / 100 + 2` pages are read; a list that goes on
/// past either comes back `truncated`.
fn paginate_pages(first_url: &str, api_url: &str, key: Option<&str>, limit: usize, mut fetch: impl FnMut(&str) -> Resp) -> Resp {
    let max_pages = limit.div_ceil(100) + 2;
    let mut url = Some(first_url.to_string());
    let mut followed: HashSet<String> = HashSet::new();
    let mut items: Vec<Value> = Vec::new();
    let mut first: Option<Resp> = None;
    let mut truncated = false;
    while let Some(u) = url.take() {
        if origin(&u).is_none() || origin(&u) != origin(api_url) {
            // Never follow a pagination link to another host.
            return Resp::failed("pagination link pointed outside the API host".into());
        }
        if followed.len() >= max_pages {
            truncated = true;
            break;
        }
        if !followed.insert(u.clone()) {
            return Resp::failed("pagination did not advance: the next-page link pointed at a page already read".into());
        }
        let resp = fetch(&u);
        if !resp.ok() {
            // A partial list would read as a complete one, so fail the whole call.
            return resp;
        }
        let page = match key {
            Some(k) => resp.data.get(k).cloned().unwrap_or(Value::Null),
            None => resp.data.clone(),
        };
        url = resp.next.clone();
        if first.is_none() {
            first = Some(resp);
        }
        match page {
            Value::Array(a) if a.is_empty() && url.is_some() => {
                return Resp::failed("pagination did not advance: an empty page linked to a next one".into());
            }
            Value::Array(mut a) => items.append(&mut a),
            // Not a list: do not hand back a short list as if it were complete.
            _ => return Resp::failed("the response was not the list that was asked for".into()),
        }
        if items.len() >= limit && url.is_some() {
            truncated = true;
            break;
        }
    }
    let mut out = first.unwrap_or_else(|| Resp::failed("no response".into()));
    out.truncated = truncated;
    out.data = Value::Array(items);
    out.next = None;
    out
}

/// What kind of token this is, from the prefix GitHub gives each kind. Only the kind is
/// kept, never the token. None for a token without a known prefix.
///
/// `actions` is an installation token read from `GITHUB_TOKEN` or `GH_TOKEN` (or their
/// Enterprise Server names) inside a GitHub Actions run, which is where a workflow passes
/// its own `GITHUB_TOKEN`. It is still only a likelihood: a GitHub App's installation token
/// has the same prefix, and the advice for `actions` says so. An installation token from
/// `SHIPSHAPE_TOKEN`, where the README tells CI to put a dedicated token, or from the
/// GitHub CLI is taken to be an App's.
pub fn token_kind(token: &str, in_actions: bool, source: &str) -> Option<&'static str> {
    const KINDS: [(&str, &str); 5] =
        [("ghp_", "classic"), ("github_pat_", "fine-grained"), ("gho_", "oauth"), ("ghu_", "app-user"), ("ghs_", "installation")];
    const WORKFLOW_VARS: [&str; 4] = ["GITHUB_TOKEN", "GH_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"];
    let kind = KINDS.iter().find(|(prefix, _)| token.starts_with(prefix)).map(|(_, kind)| *kind)?;
    Some(if kind == "installation" && in_actions && WORKFLOW_VARS.contains(&source) { "actions" } else { kind })
}

/// One fine-grained permission: GitHub's name for it (`organization_administration`) and
/// the access it needs (`read`, `write` or `admin`).
pub type Permission = (String, String);

/// Parse an `X-Accepted-GitHub-Permissions` value. Each set of permissions would do on its
/// own; sets are separated by `;`, the permissions in a set by `,`, each as `name=access`
/// (<https://docs.github.com/en/rest/using-the-rest-api/troubleshooting-the-rest-api>).
/// The header is not trusted: a set with anything malformed in it is left out whole, since
/// part of a set would understate what is needed.
pub fn parse_permissions(header: &str) -> Vec<Vec<Permission>> {
    if header.len() > 2048 {
        return Vec::new();
    }
    let name_ok = |n: &str| !n.is_empty() && n.len() <= 64 && n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    let mut sets: Vec<Vec<Permission>> = Vec::new();
    for set in header.split(';') {
        let parsed: Option<Vec<Permission>> = set
            .split(',')
            .map(|p| {
                let (name, access) = p.split_once('=')?;
                let (name, access) = (name.trim().to_ascii_lowercase(), access.trim().to_ascii_lowercase());
                (name_ok(&name) && matches!(access.as_str(), "read" | "write" | "admin")).then_some((name, access))
            })
            .collect();
        if let Some(set) = parsed.filter(|s| !s.is_empty()) {
            if !sets.contains(&set) {
                sets.push(set);
            }
        }
    }
    sets.truncate(8);
    sets
}

/// The header as Shipshape keeps it: only what [`parse_permissions`] accepted, written back
/// as `a=read,b=read; c=read`. Empty when nothing was usable.
pub fn normalise_permissions(header: &str) -> String {
    parse_permissions(header)
        .iter()
        .map(|set| set.iter().map(|(name, access)| format!("{name}={access}")).collect::<Vec<_>>().join(","))
        .collect::<Vec<_>>()
        .join("; ")
}

/// The `rel="next"` URL from the `Link` header values of one answer (RFC 8288): in any of
/// the values, among several links in one value, with the relation quoted or not, and as one
/// of several space-separated relations (`rel="next last"`).
fn next_link<S: AsRef<str>>(values: &[S]) -> Option<String> {
    for value in values {
        let mut rest = value.as_ref();
        while let Some(start) = rest.find('<') {
            let after = &rest[start + 1..];
            let end = after.find('>')?;
            let url = after[..end].trim();
            let tail = &after[end + 1..];
            // The parameters run up to the next link.
            let params_end = tail.find('<').unwrap_or(tail.len());
            let is_next = tail[..params_end].split([';', ',']).any(|param| {
                param.split_once('=').is_some_and(|(name, value)| {
                    name.trim().eq_ignore_ascii_case("rel")
                        && value.trim().trim_matches('"').split_ascii_whitespace().any(|r| r.eq_ignore_ascii_case("next"))
                })
            });
            if is_next && !url.is_empty() {
                return Some(url.to_string());
            }
            rest = &tail[params_end..];
        }
    }
    None
}

#[cfg(test)]
mod token_tests {
    use super::{discover_token_with, gh_answer, gh_host, is_dotcom, is_ghe_com, token_sources, GhAnswer};
    use std::cell::RefCell;

    const DOTCOM: &str = "https://api.github.com";

    /// Token discovery with these variables set and this answer from a stand-in for `gh`,
    /// which records the arguments it was given. The real `gh` is never run.
    fn discover(api_url: &str, vars: &[(&str, &str)], answer: GhAnswer) -> (Result<(String, &'static str), String>, Vec<String>) {
        let calls = RefCell::new(Vec::new());
        let answer = RefCell::new(Some(answer));
        let env = |name: &str| vars.iter().find(|(n, _)| *n == name).map(|(_, v)| v.to_string());
        let gh = |args: &[&str]| {
            calls.borrow_mut().push(args.join(" "));
            answer.borrow_mut().take().expect("gh is asked once")
        };
        let found = discover_token_with(api_url, &env, &gh).map_err(|e| e.message("acme"));
        (found, calls.into_inner())
    }

    #[test]
    fn a_variable_wins_and_gh_is_not_asked() {
        let (found, calls) = discover(DOTCOM, &[("GH_TOKEN", " t1 "), ("GITHUB_TOKEN", "t2")], GhAnswer::NotInstalled);
        assert_eq!(found, Ok(("t1".to_string(), "GH_TOKEN")));
        assert!(calls.is_empty());
        let (found, calls) = discover(DOTCOM, &[("GITHUB_TOKEN", "")], GhAnswer::Token("from-gh\n".into()));
        assert_eq!(found, Ok(("from-gh".to_string(), "gh")));
        // Always with the host: without it gh answers for GH_HOST or its only signed-in host,
        // which may be another server.
        assert_eq!(calls, ["auth token --hostname github.com"]);
    }

    #[test]
    fn gh_not_installed_says_how_to_get_a_token() {
        let (found, _) = discover(DOTCOM, &[], GhAnswer::NotInstalled);
        let msg = found.unwrap_err();
        let lines: Vec<&str> = msg.lines().collect();
        assert_eq!(lines[0], "no GitHub token found.");
        assert_eq!(lines[1], "SHIPSHAPE_TOKEN, GH_TOKEN and GITHUB_TOKEN are not set.");
        assert_eq!(lines[2], "The GitHub CLI (gh) was not found on PATH.");
        assert!(lines[3].starts_with("Next step: set SHIPSHAPE_TOKEN to a token (`shipshape token acme` prints"), "{msg}");
        assert!(lines[3].ends_with("install the GitHub CLI from https://cli.github.com and run `gh auth login`."), "{msg}");
        assert!(!msg.contains("installed but"), "{msg}");
    }

    #[test]
    fn gh_without_a_sign_in_is_told_apart_from_no_gh() {
        for answer in [GhAnswer::NoToken(String::new()), GhAnswer::Token("  ".into())] {
            let (found, _) = discover(DOTCOM, &[], answer);
            let msg = found.unwrap_err();
            assert!(msg.contains("gh) is installed but gave no token for github.com."), "{msg}");
            assert!(!msg.contains("gh said"), "{msg}");
            assert!(msg.contains("Next step: run `gh auth login` (`gh auth status` shows what gh has), or set SHIPSHAPE_TOKEN"), "{msg}");
            assert!(!msg.contains("not found on PATH") && !msg.contains("cli.github.com"), "{msg}");
        }
        // What gh said is passed on, since the usual reasons are not the only ones.
        let (found, _) = discover(DOTCOM, &[], GhAnswer::NoToken("failed to read configuration".into()));
        let msg = found.unwrap_err();
        assert!(
            msg.contains("gave no token for github.com (gh said: failed to read configuration). Usually it is not signed in there"),
            "{msg}"
        );
        let (found, _) = discover(DOTCOM, &[], GhAnswer::Failed("permission denied".into()));
        let msg = found.unwrap_err();
        assert!(msg.contains("could not be run: permission denied.") && !msg.contains("gh auth login"), "{msg}");
    }

    #[test]
    fn an_empty_variable_is_named_as_empty_not_unset() {
        let (found, _) = discover(DOTCOM, &[("GITHUB_TOKEN", " ")], GhAnswer::NoToken(String::new()));
        let msg = found.unwrap_err();
        assert!(msg.contains("SHIPSHAPE_TOKEN and GH_TOKEN are not set."), "{msg}");
        assert!(msg.contains("GITHUB_TOKEN is set but empty, so it was skipped."), "{msg}");
        assert!(msg.contains("Next step: put a token in GITHUB_TOKEN, or set SHIPSHAPE_TOKEN"), "{msg}");
        let (found, _) = discover(DOTCOM, &[("SHIPSHAPE_TOKEN", ""), ("GH_TOKEN", "")], GhAnswer::NotInstalled);
        let msg = found.unwrap_err();
        assert!(msg.contains("SHIPSHAPE_TOKEN and GH_TOKEN are set but empty, so they were skipped."), "{msg}");
        assert!(msg.contains("Next step: put a token in SHIPSHAPE_TOKEN (`shipshape token acme`"), "{msg}");
        assert_eq!(msg.matches("SHIPSHAPE_TOKEN").count(), 2, "{msg}");
    }

    #[test]
    fn in_github_actions_the_next_step_is_the_workflow() {
        let vars = [("GITHUB_ACTIONS", "true"), ("SHIPSHAPE_TOKEN", "")];
        let (found, _) = discover(DOTCOM, &vars, GhAnswer::NoToken(String::new()));
        let msg = found.unwrap_err();
        assert!(msg.contains("SHIPSHAPE_TOKEN is set but empty"), "{msg}");
        assert!(msg.contains("Next step: give this step a token in `env:`") && msg.contains("from a fork"), "{msg}");
        assert!(msg.contains("triggered by Dependabot get Dependabot secrets"), "{msg}");
        assert!(!msg.contains("gh auth login"), "{msg}");
    }

    #[test]
    fn another_host_asks_gh_for_that_host_and_names_its_variables() {
        let ghes = "https://ghe.example.com/api/v3";
        let (found, calls) = discover(ghes, &[("GH_TOKEN", "dotcom-token")], GhAnswer::NoToken(String::new()));
        assert_eq!(calls, ["auth token --hostname ghe.example.com"]);
        let msg = found.unwrap_err();
        assert!(
            msg.starts_with(
                "no token found for ghe.example.com.\nSHIPSHAPE_TOKEN, GH_ENTERPRISE_TOKEN and GITHUB_ENTERPRISE_TOKEN are not set."
            ),
            "{msg}"
        );
        assert!(msg.contains("GH_TOKEN is set, but Shipshape only sends GH_TOKEN and GITHUB_TOKEN to github.com."), "{msg}");
        assert!(msg.contains("run `gh auth login --hostname ghe.example.com`"), "{msg}");
        assert!(!msg.contains("shipshape token"), "the prefilled link is for github.com: {msg}");
    }

    #[test]
    fn an_org_that_is_not_a_login_is_not_pasted_into_the_hint() {
        let env = |_: &str| None;
        let msg = discover_token_with(DOTCOM, &env, &|_| GhAnswer::NotInstalled).unwrap_err().message("a b; rm -rf");
        assert!(msg.contains("`shipshape token ORG`") && !msg.contains("rm -rf"), "{msg}");
    }

    #[cfg(unix)]
    #[test]
    fn what_gh_printed_is_read_by_its_exit_status() {
        use std::os::unix::process::ExitStatusExt as _;
        let output = |code: i32, stdout: &str, stderr: &str| {
            let status = std::process::ExitStatus::from_raw(code << 8);
            Ok(std::process::Output { status, stdout: stdout.into(), stderr: stderr.into() })
        };
        // A refreshable token comes with a warning on stderr; the exit status decides.
        assert_eq!(gh_answer(output(0, "token-x\n", "! This token will expire\n")), GhAnswer::Token("token-x".into()));
        assert_eq!(gh_answer(output(1, "", "")), GhAnswer::NoToken(String::new()));
        assert_eq!(
            gh_answer(output(1, "", "\n  no oauth token found for github.com\nmore\n")),
            GhAnswer::NoToken("no oauth token found for github.com".into())
        );
        let GhAnswer::NoToken(said) = gh_answer(output(1, "", &format!("\u{1b}[31m{}", "x".repeat(300)))) else { panic!() };
        assert!(said.starts_with('\u{FFFD}') && said.ends_with('…') && said.chars().count() == 201, "{said}");
        assert_eq!(gh_answer(Err(std::io::ErrorKind::NotFound.into())), GhAnswer::NotInstalled);
        assert!(matches!(gh_answer(Err(std::io::ErrorKind::PermissionDenied.into())), GhAnswer::Failed(_)));
    }

    #[test]
    fn the_cli_host_drops_api_for_ghe_com_only() {
        assert_eq!(gh_host("https://ghe.example.com/api/v3"), "ghe.example.com");
        assert_eq!(gh_host("https://api.octocorp.ghe.com"), "octocorp.ghe.com");
        assert_eq!(gh_host("https://api.example.com/api/v3"), "api.example.com");
        assert!(token_sources("https://api.octocorp.ghe.com").contains("--hostname octocorp.ghe.com"));
        assert!(is_ghe_com("https://api.octocorp.ghe.com") && is_ghe_com("https://API.Octocorp.GHE.com/"));
        for other in [
            "https://api.github.com",
            "https://ghe.example.com/api/v3",
            "https://api.ghe.com",
            "https://api.a.b.ghe.com",
            "https://x.ghe.com",
        ] {
            assert!(!is_ghe_com(other), "{other}");
        }
    }

    #[test]
    fn github_com_is_recognised_by_host_not_by_the_whole_url() {
        // The no-token wording used to compare the whole URL, so these got the GHES wording
        // with the github.com variable list.
        for url in ["https://api.github.com", "https://api.github.com/", "https://api.github.com/x"] {
            assert!(is_dotcom(url), "{url}");
            assert!(token_sources(url).contains("GH_TOKEN or GITHUB_TOKEN"), "{url}");
        }
        assert!(!is_dotcom("https://ghe.example.com/api/v3"));
        assert!(super::is_ghe_com("https://api.octocorp.ghe.com") && super::is_ghe_com("https://API.Octocorp.GHE.com/"));
        for other in [
            "https://api.github.com",
            "https://ghe.example.com/api/v3",
            "https://api.octocorp.ghe.com.evil.example",
            "https://api.ghe.com",
            "https://api..ghe.com",
            "https://api.a.b.ghe.com",
        ] {
            assert!(!super::is_ghe_com(other), "{other}");
        }
        assert!(!is_dotcom("https://api.github.com.evil.example/api/v3"));
    }

    #[test]
    fn token_advice_names_what_is_read_for_the_host() {
        // Q6: a GitHub Enterprise Server user was told to check GH_TOKEN, which is never read there.
        let dotcom = token_sources("https://api.github.com");
        assert!(dotcom.contains("GH_TOKEN or GITHUB_TOKEN") && dotcom.contains("`gh auth login`"), "{dotcom}");
        let ghes = token_sources("https://ghe.example.com/api/v3");
        assert!(ghes.contains("GH_ENTERPRISE_TOKEN") && ghes.contains("GITHUB_ENTERPRISE_TOKEN"), "{ghes}");
        assert!(ghes.contains("`gh auth login --hostname ghe.example.com`"), "{ghes}");
        assert!(ghes.contains("only used for github.com"), "{ghes}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_next_link() {
        let h = "<https://api.github.com/x?page=2>; rel=\"next\", <https://api.github.com/x?page=9>; rel=\"last\"";
        assert_eq!(next_link(&[h]).as_deref(), Some("https://api.github.com/x?page=2"));
        assert_eq!(next_link(&["<https://api.github.com/x?page=1>; rel=\"prev\""]), None);
        // The advisory list pages with cursors; the next link is followed as it is.
        let cursor = "<https://api.github.com/advisories?ecosystem=actions&per_page=100&after=Y3Vyc29y%3D%3D>; rel=\"next\"";
        assert_eq!(
            next_link(&[cursor]).as_deref(),
            Some("https://api.github.com/advisories?ecosystem=actions&per_page=100&after=Y3Vyc29y%3D%3D")
        );
    }

    #[test]
    fn next_link_reads_every_link_header_form() {
        let want = Some("https://api.github.com/x?page=2".to_string());
        // Unquoted, upper case, among several relations, with other parameters.
        assert_eq!(next_link(&["<https://api.github.com/x?page=2>; rel=next"]), want);
        assert_eq!(next_link(&["<https://api.github.com/x?page=2>; REL=\"Next\""]), want);
        assert_eq!(next_link(&["<https://api.github.com/x?page=2>; rel=\"next last\""]), want);
        assert_eq!(next_link(&["<https://api.github.com/x?page=2>; title=\"a\"; rel=\"next\""]), want);
        // In a second Link header, or after another link in the same one.
        assert_eq!(
            next_link(&["<https://api.github.com/x?page=1>; rel=\"prev\"", "<https://api.github.com/x?page=2>; rel=\"next\""]),
            want
        );
        assert_eq!(next_link(&["<https://api.github.com/x?page=1>; rel=\"prev\",<https://api.github.com/x?page=2>;rel=next"]), want);
        // A relation that only contains the word is not `next`.
        assert_eq!(next_link(&["<https://api.github.com/x?page=2>; rel=\"nextpage\""]), None);
        assert_eq!(next_link(&["<https://api.github.com/x?page=2>; anchor=\"next\""]), None);
        assert_eq!(next_link::<&str>(&[]), None);
        assert_eq!(next_link(&["garbage; rel=next"]), None);
    }

    /// A page as GitHub would send it: a list of `n` items, with an optional next link.
    fn page(n: usize, next: Option<&str>) -> Resp {
        Resp { next: next.map(str::to_string), ..Resp::answer(200, Value::Array(vec![json!({}); n]), "") }
    }

    #[test]
    fn pagination_stops_when_the_next_link_repeats_a_page() {
        // A server whose next link points at the page itself used to be followed for ever.
        let api = "https://api.github.com";
        let mut calls = 0;
        let r = paginate_pages("https://api.github.com/x?per_page=100", api, None, 5000, |u| {
            calls += 1;
            page(100, Some(u))
        });
        assert_eq!((r.status, calls), (0, 1));
        assert!(!r.ok() && r.message.starts_with("pagination did not advance"), "{}", r.message);

        // A cycle over two pages.
        let mut calls = 0;
        let r = paginate_pages("https://api.github.com/x?page=1", api, None, 5000, |u| {
            calls += 1;
            page(100, Some(if u.ends_with("page=1") { "https://api.github.com/x?page=2" } else { "https://api.github.com/x?page=1" }))
        });
        assert_eq!((r.ok(), calls), (false, 2));
        assert!(r.message.starts_with("pagination did not advance"), "{}", r.message);
    }

    #[test]
    fn pagination_fails_on_an_empty_page_that_links_on() {
        let mut n = 0;
        let r = paginate_pages("https://api.github.com/x", "https://api.github.com", None, 5000, |_| {
            n += 1;
            page(0, Some(&format!("https://api.github.com/x?page={}", n + 1)))
        });
        assert_eq!((r.ok(), n), (false, 1));
        assert!(r.message.contains("empty page"), "{}", r.message);
        // An empty last page is an empty list, not a failure.
        let r = paginate_pages("https://api.github.com/x", "https://api.github.com", None, 5000, |_| page(0, None));
        assert!(r.ok() && !r.truncated && r.data.as_array().unwrap().is_empty());
    }

    #[test]
    fn pagination_is_capped_in_pages_and_says_it_was_cut_off() {
        // Pages of 10 when 100 were asked for: limit 1000 allows 12 pages, then stops.
        let mut n = 0;
        let r = paginate_pages("https://api.github.com/x", "https://api.github.com", None, 1000, |_| {
            n += 1;
            page(10, Some(&format!("https://api.github.com/x?page={}", n + 1)))
        });
        assert_eq!(n, 12);
        assert!(r.ok() && r.truncated, "{} {}", r.status, r.message);
        assert_eq!(r.data.as_array().unwrap().len(), 120);
        // A list that ends within the cap is whole.
        let mut n = 0;
        let r = paginate_pages("https://api.github.com/x", "https://api.github.com", Some("items"), 1000, |_| {
            n += 1;
            let next = (n < 3).then(|| format!("https://api.github.com/x?page={}", n + 1));
            Resp { next, ..Resp::answer(200, json!({"items": [1, 2]}), "") }
        });
        assert!(r.ok() && !r.truncated);
        assert_eq!(r.data, json!([1, 2, 1, 2, 1, 2]));
        // The item limit still applies first.
        let mut n = 0;
        let r = paginate_pages("https://api.github.com/x", "https://api.github.com", None, 150, |_| {
            n += 1;
            page(100, Some(&format!("https://api.github.com/x?page={}", n + 1)))
        });
        assert!(r.ok() && r.truncated && n == 2);
        // Full pages with no link after the last: whole, whatever the length.
        let mut n = 0;
        let r = paginate_pages("https://api.github.com/x", "https://api.github.com", None, 5000, |_| {
            n += 1;
            page(100, (n < 2).then(|| format!("https://api.github.com/x?page={}", n + 1)).as_deref())
        });
        assert!(r.ok() && !r.truncated && n == 2);
        assert_eq!(r.data.as_array().unwrap().len(), 200);
    }

    #[test]
    fn pagination_never_leaves_the_api_host() {
        let mut calls = 0;
        let r = paginate_pages("https://api.github.com/x", "https://api.github.com", None, 1000, |_| {
            calls += 1;
            page(100, Some("https://elsewhere.example/x?page=2"))
        });
        assert_eq!((r.ok(), calls), (false, 1));
        assert!(r.message.contains("outside the API host"), "{}", r.message);
    }

    #[test]
    fn redirects_are_not_followed() {
        // ureq drops the Authorization header on a redirect, so a followed one would be read
        // anonymously or from another host. With none followed, a 3xx is a failed answer.
        let gh = GitHub::new("t".into(), "https://api.github.com").unwrap();
        assert_eq!(gh.agent.config().max_redirects(), 0);
    }

    #[test]
    fn a_graphql_rate_limit_in_a_200_holds_back_later_queries() {
        let gh = GitHub::new("t".into(), "https://api.github.com").unwrap().quiet(true);
        let now = now_secs();
        let limited = Resp::answer(
            200,
            json!({"data": null, "errors": [{"type": "RATE_LIMITED", "message": "API rate limit exceeded for user ID 1."}]}),
            "",
        );
        let r = gh.graphql_answer(limited, now);
        assert!(!r.ok());
        assert!(r.message.contains("rate limit"), "{}", r.message);
        assert!(gh.graphql_exhausted_until.load(Ordering::Relaxed) >= now + 60);
        // The next query is not sent; REST is not affected.
        let next = gh.graphql("query { viewer { login } }", json!({}));
        assert_eq!((next.status, gh.calls()), (403, 0));
        assert!(GitHub::exhausted(&gh.rest_exhausted_until, now_secs()).is_none());
        // Another GraphQL error does not touch the budget.
        let other = GitHub::new("t".into(), "https://api.github.com").unwrap();
        let r = other.graphql_answer(Resp::answer(200, json!({"data": null, "errors": [{"type": "NOT_FOUND", "message": "x"}]}), ""), now);
        assert_eq!((r.status, r.message.as_str()), (422, "x"));
        assert_eq!(other.graphql_exhausted_until.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn refuses_http_and_mutations() {
        assert!(GitHub::new("t".into(), "http://example.com").is_err());
        let gh = GitHub::new("t".into(), "https://api.github.com").unwrap();
        assert_eq!(gh.graphql("mutation { x }", json!({})).status, 0);
        assert_eq!(gh.calls(), 0);
        let ghes = GitHub::new("t".into(), "https://ghe.example.com/api/v3/").unwrap();
        assert_eq!(ghes.graphql_url(), "https://ghe.example.com/api/graphql");
    }

    #[test]
    fn retry_wait_policy() {
        let now = 1_800_000_000;
        assert_eq!(retry_wait(403, "You have exceeded a secondary rate limit", None, Some(4000), None, now), Some(60));
        assert_eq!(retry_wait(429, "", None, None, None, now), Some(60));
        assert_eq!(retry_wait(403, "Resource not accessible by integration", None, Some(4000), None, now), None);
        assert_eq!(retry_wait(403, "API rate limit exceeded", None, Some(0), Some(now + 30), now), Some(31));
        assert_eq!(retry_wait(403, "x", Some(7), None, None, now), Some(7));
        assert_eq!(retry_wait(502, "", None, None, None, now), Some(2));
        assert_eq!(retry_wait(404, "Not Found", None, None, None, now), None);
        // A reset already in the past still waits a second rather than underflowing.
        assert_eq!(retry_wait(403, "API rate limit exceeded", None, Some(0), Some(now - 5), now), Some(1));
        // Primary limit used up but no reset header: nothing to wait for.
        assert_eq!(retry_wait(403, "API rate limit exceeded", None, Some(0), None, now), None);
    }

    #[test]
    fn exhausted_budget_short_circuits_without_a_call() {
        let gh = GitHub::new("t".into(), "https://api.github.com").unwrap();
        gh.rest_exhausted_until.store(now_secs() + 600, Ordering::Relaxed);
        let r = gh.get("orgs/x");
        assert_eq!(gh.calls(), 0);
        assert_eq!(r.status, 403);
        assert!(r.message.contains("rate limit"), "{}", r.message);
        assert!(!r.ok());
        let p = gh.paginate("orgs/x/repos", None, 100);
        assert_eq!((p.status, gh.calls()), (403, 0));

        // GraphQL has its own budget and its own flag.
        let gq = GitHub::new("t".into(), "https://api.github.com").unwrap();
        gq.graphql_exhausted_until.store(now_secs() + 600, Ordering::Relaxed);
        let r = gq.graphql("query { viewer { login } }", json!({}));
        assert_eq!(gq.calls(), 0);
        assert_eq!(r.status, 403);
        assert!(r.message.contains("rate limit"), "{}", r.message);
        // The GraphQL flag says nothing about REST, and vice versa.
        assert!(GitHub::exhausted(&gq.rest_exhausted_until, now_secs()).is_none());
        assert!(GitHub::exhausted(&gh.graphql_exhausted_until, now_secs()).is_none());
    }

    #[test]
    fn refused_message_is_stable_and_survives_hostile_resets() {
        // The same refusal a few seconds apart reads the same, so Coverage groups it.
        let until = 1_800_000_000 + 600;
        let budget = AtomicU64::new(until);
        let a = GitHub::exhausted(&budget, until - 600).unwrap().message;
        let b = GitHub::exhausted(&budget, until - 595).unwrap().message;
        assert_eq!(a, b);
        assert!(a.contains("rate limit") && a.contains(" UTC"), "{a}");
        // A reset header of u64::MAX neither overflows nor panics.
        assert_eq!(utc_hhmm(u64::MAX), "23:59");
        let budget = AtomicU64::new(u64::MAX);
        assert!(GitHub::exhausted(&budget, now_secs()).is_some());
        assert_eq!(retry_wait(403, "x", None, Some(0), Some(u64::MAX), 0), Some(u64::MAX));
    }

    #[test]
    fn accepted_permissions_header_is_parsed_strictly() {
        let p = |n: &str, a: &str| (n.to_string(), a.to_string());
        assert_eq!(parse_permissions("members=read"), vec![vec![p("members", "read")]]);
        // Alternatives with `;`, several permissions in one set with `,`, spaces tolerated.
        assert_eq!(
            parse_permissions("pull_requests=read,contents=read; issues=read, contents=read"),
            vec![vec![p("pull_requests", "read"), p("contents", "read")], vec![p("issues", "read"), p("contents", "read")]]
        );
        assert_eq!(
            parse_permissions("repository_projects=write; organization_projects=admin"),
            vec![vec![p("repository_projects", "write")], vec![p("organization_projects", "admin")]]
        );
        // A malformed set is dropped whole; the well-formed alternative stays.
        assert_eq!(parse_permissions("contents=read,metadata; members=read"), vec![vec![p("members", "read")]]);
        for bad in ["", ";", "members", "=read", "members=", "members=owner", "mem<b>ers=read", "members=read=write", "x y=read"] {
            assert!(parse_permissions(bad).is_empty(), "{bad:?}");
        }
        assert!(parse_permissions(&"a=read,".repeat(1000)).is_empty());
        // Stored in one normal form, so hostile text never reaches the snapshot.
        assert_eq!(
            normalise_permissions(" Members=READ ;contents=read ,metadata=read;junk<script>"),
            "members=read; contents=read,metadata=read"
        );
        assert_eq!(normalise_permissions("members=read; members=read"), "members=read");
        assert_eq!(normalise_permissions("nonsense"), "");
    }

    #[test]
    fn token_kind_comes_from_the_prefix() {
        assert_eq!(token_kind("ghp_abc", false, "GH_TOKEN"), Some("classic"));
        assert_eq!(token_kind("github_pat_abc", true, "GITHUB_TOKEN"), Some("fine-grained"));
        assert_eq!(token_kind("gho_abc", false, "gh"), Some("oauth"));
        assert_eq!(token_kind("ghu_abc", false, "SHIPSHAPE_TOKEN"), Some("app-user"));
        assert_eq!(token_kind("ghs_abc", false, "GITHUB_TOKEN"), Some("installation"));
        // An installation token passed in GITHUB_TOKEN or GH_TOKEN inside an Actions run:
        // most likely the workflow's own token.
        assert_eq!(token_kind("ghs_abc", true, "GITHUB_TOKEN"), Some("actions"));
        assert_eq!(token_kind("ghs_abc", true, "GH_TOKEN"), Some("actions"));
        // A GitHub App's installation token minted in a workflow and passed the way the
        // README says (SHIPSHAPE_TOKEN), or one from the GitHub CLI: the App's.
        assert_eq!(token_kind("ghs_abc", true, "SHIPSHAPE_TOKEN"), Some("installation"));
        assert_eq!(token_kind("ghs_abc", true, "gh"), Some("installation"));
        assert_eq!(token_kind("ghs_abc", true, ""), Some("installation"));
        assert_eq!(token_kind("0123456789abcdef", false, "GH_TOKEN"), None);
    }

    #[test]
    fn quiet_builder_sets_the_flag() {
        assert!(!GitHub::new("t".into(), "https://api.github.com").unwrap().quiet);
        assert!(GitHub::new("t".into(), "https://api.github.com").unwrap().quiet(true).quiet);
    }
}
