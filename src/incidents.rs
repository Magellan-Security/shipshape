//! Seen in the wild: public supply-chain incidents in which the pattern behind a check
//! played a part. A static table, no API calls and no new checks. The report shows an
//! incident on a failing finding and in the Overview, findings.json lists the ids, and
//! `shipshape checks --incidents --markdown` writes docs/incidents.md.
//!
//! The text is plain, with `backticked` spans for names: the report escapes it and turns
//! those spans into `<code>`, and the Markdown keeps them. Nothing here is HTML.
//!
//! An entry is context for why a finding matters, never a claim about what Shipshape would
//! have done. Each one needs a primary source (the project, the registry, the advisory or a
//! vendor's analysis), copy that matches it, and no personal names (CONTRIBUTING.md).

use std::fmt::Write as _;

use crate::checks::{self, Finding, Status};

pub struct Incident {
    /// Stable id, used in findings.json and as an anchor.
    pub id: &'static str,
    pub name: &'static str,
    /// When it happened, `YYYY-MM`.
    pub date: &'static str,
    /// What happened, in one plain sentence.
    pub summary: &'static str,
    pub sources: &'static [&'static str],
    /// Each related check, with how its pattern relates to the incident and the index in
    /// `sources` of the source that supports that line.
    pub checks: &'static [(&'static str, &'static str, usize)],
    /// What Shipshape does not see about it.
    pub caveat: Option<&'static str>,
}

pub const INCIDENTS: &[Incident] = &[
    Incident {
        id: "ultralytics",
        name: "Ultralytics",
        date: "2024-12",
        summary: "Pull requests with crafted branch names set off a workflow that expanded the branch name into a shell script; from there the attacker poisoned the GitHub Actions cache used by the build, and malicious versions 8.3.41, 8.3.42, 8.3.45 and 8.3.46 reached PyPI, first through the project's own release workflow and then with a PyPI API token that had not been revoked.",
        sources: &[
            "https://blog.pypi.org/posts/2024-12-11-ultralytics-attack-analysis/",
            "https://www.wiz.io/blog/ultralytics-ai-library-hacked-via-github-for-cryptomining",
        ],
        checks: &[("ACT-002", "The same pattern as the entry point: a branch name (`github.head_ref`) expanded into a script.", 1)],
        caveat: Some(
            "Shipshape finds this pattern in the files in `.github/workflows` on the default branch; the same injection inside an action that a workflow calls, composite actions included, does not show.",
        ),
    },
    Incident {
        id: "tj-actions-changed-files",
        name: "tj-actions/changed-files",
        date: "2025-03",
        summary: "Attackers pointed the version tags of the `tj-actions/changed-files` action, and before that the `v1` tag of `reviewdog/action-setup`, at malicious commits that printed the calling workflow's secrets into its build log, so workflows that used the actions by tag during the attack ran that code; the chain began in another project, where a `pull_request_target` workflow leaked a maintainer's token.",
        sources: &[
            "https://github.com/advisories/GHSA-mrrh-fwg8-r2c3",
            "https://github.com/advisories/GHSA-qmg3-hpqr-gqvc",
            "https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-github-action-cve-2025-30066",
            "https://unit42.paloaltonetworks.com/github-actions-supply-chain-attack/",
        ],
        checks: &[
            ("ACT-004", "The entry point used: workflows referenced the actions by a tag, and the tags were moved to malicious commits.", 0),
            (
                "ACT-001",
                "The chain began with the same pattern in another project: a `pull_request_target` workflow ran a build file changed by a pull request and leaked a maintainer's token.",
                3,
            ),
        ],
        caveat: Some(
            "Shipshape reads the `uses:` lines of your own workflows, not the code of the actions they call. An action can itself use another action by tag: the reviewdog advisory lists actions that were affected however they were pinned, because they used `reviewdog/action-setup@v1`.",
        ),
    },
    Incident {
        id: "nx-s1ngularity",
        name: "Nx (s1ngularity)",
        date: "2025-08",
        summary: "A `pull_request_target` workflow in the Nx repository expanded pull request titles into a bash script; through it an attacker took a read and write workflow token, ran the publish workflow on a branch whose script sent them the npm token, and published malicious Nx versions to npm.",
        sources: &["https://nx.dev/blog/s1ngularity-postmortem"],
        checks: &[
            ("ACT-002", "The entry point used: a pull request title expanded into a workflow script.", 0),
            (
                "ACT-005",
                "A setting that played a part: the repository's default workflow token could read and write, which let the attacker push a branch and start the publish workflow.",
                0,
            ),
        ],
        caveat: Some(
            "`pull_request_target` runs the copy of the workflow on the branch a pull request targets, so a vulnerable workflow left on an older branch can still be started after it is fixed on the default branch. Shipshape reads workflow files on the default branch only, so fix or remove such a workflow on every branch.",
        ),
    },
    Incident {
        id: "posthog-shai-hulud",
        name: "PostHog (Shai-Hulud 2.0)",
        date: "2025-11",
        summary: "A `pull_request_target` workflow checked out a pull request's code and ran a script that the pull request had changed, which sent the secrets available to it, including a bot account's personal access token, to the attacker, who later used that token to collect the repository's other secrets and publish malicious PostHog packages to npm.",
        sources: &["https://posthog.com/handbook/company/post-mortems/2025-11-26-shai-hulud-attack"],
        checks: &[("ACT-001", "The entry point used: a `pull_request_target` workflow that checked out and ran code from the pull request.", 0)],
        caveat: Some("This entry covers how the attacker first got into PostHog's repository, not how the wider Shai-Hulud 2.0 worm spread."),
    },
];

/// The incidents related to a check, with how they relate and the source for that line.
pub fn for_check(id: &str) -> impl Iterator<Item = (&'static Incident, &'static str, &'static str)> + '_ {
    INCIDENTS.iter().filter_map(move |i| i.checks.iter().find(|(c, ..)| *c == id).map(|(_, rel, src)| (i, *rel, i.sources[*src])))
}

/// The incidents shown on a finding: only when it fails.
pub fn for_finding(f: &Finding) -> Vec<(&'static Incident, &'static str, &'static str)> {
    if f.status == Status::Fail {
        for_check(f.id).collect()
    } else {
        Vec::new()
    }
}

/// The ids for findings.json: empty unless the finding fails.
pub fn ids(f: &Finding) -> Vec<&'static str> {
    for_finding(f).into_iter().map(|(i, ..)| i.id).collect()
}

/// docs/incidents.md.
pub fn markdown() -> String {
    let all = checks::all();
    let title = |id: &str| all.iter().find(|c| c.id == id).map(|c| c.title).unwrap_or_default();
    let mut s = String::from(
        "# Seen in the wild\n\n\
         <!-- Generated by `shipshape checks --incidents --markdown` from src/incidents.rs. Do not edit by hand. -->\n\n\
         Public supply-chain incidents in which the pattern behind a Shipshape check played a part. The report shows one on a \
         failing finding and lists, in its Overview, the incidents with a failing check. They are context for why a finding \
         matters, not a claim that Shipshape would have changed the outcome.\n\n\
         Shipshape reads the workflow files in `.github/workflows` on each repository's default branch. It does not read \
         other branches, or the code of the actions a workflow calls, composite actions included.\n\n\
         | Incident | Date | Related checks |\n|---|---|---|\n",
    );
    for i in INCIDENTS {
        let ids: Vec<&str> = i.checks.iter().map(|(c, ..)| *c).collect();
        let _ = writeln!(s, "| [{}](#{}) | {} | {} |", i.name, i.id, i.date, ids.join(", "));
    }
    for i in INCIDENTS {
        let _ = write!(s, "\n<a id=\"{}\"></a>\n\n## {}, {}\n\n{}\n\n", i.id, i.name, i.date, i.summary);
        for (id, rel, src) in i.checks {
            let _ = writeln!(s, "- **{id} · {}.** {rel} ([source]({}))", title(id), i.sources[*src]);
        }
        if let Some(c) = i.caveat {
            let _ = write!(s, "\n{c}\n");
        }
        s.push_str("\nSources:\n\n");
        for u in i.sources {
            let _ = writeln!(s, "- <{u}>");
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(i: &Incident) -> Vec<&'static str> {
        let mut v = vec![i.id, i.name, i.date, i.summary];
        v.extend(i.checks.iter().map(|(_, r, _)| *r));
        v.extend(i.caveat);
        v
    }

    #[test]
    fn the_table_is_well_formed() {
        let ids: Vec<&str> = checks::all().iter().map(|c| c.id).collect();
        assert!(INCIDENTS.windows(2).all(|w| w[0].date <= w[1].date), "oldest first");
        let mut seen = std::collections::HashSet::new();
        for i in INCIDENTS {
            assert!(seen.insert(i.id), "duplicate incident id {}", i.id);
            assert!(i.id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'), "{}: id is an anchor", i.id);
            let d = i.date.as_bytes();
            assert!(
                d.len() == 7 && d[4] == b'-' && d.iter().enumerate().all(|(n, b)| n == 4 || b.is_ascii_digit()),
                "{}: date {} is not YYYY-MM",
                i.id,
                i.date
            );
            assert!(matches!(i.date[5..].parse::<u8>(), Ok(1..=12)), "{}: month", i.id);
            assert!(!i.sources.is_empty() && i.sources.iter().all(|u| u.starts_with("https://")), "{}: sources", i.id);
            assert!(!i.checks.is_empty(), "{}: no checks", i.id);
            for (c, rel, src) in i.checks {
                assert!(ids.contains(c), "{}: unknown check {c}", i.id);
                assert!(!rel.is_empty());
                assert!(*src < i.sources.len(), "{}: {c} cites source {src}, which is not in the list", i.id);
            }
            // One sentence, and nothing that breaks a Markdown table cell.
            assert_eq!(i.summary.matches(". ").count(), 0, "{}: summary is one sentence", i.id);
            for t in texts(i) {
                assert!(!t.contains('|') && !t.contains('\n') && !t.contains('<'), "{}: {t}", i.id);
            }
        }
    }

    /// The published demo shows these sources, and it must not link to a real account's pages:
    /// a source on github.com may only be an advisory in GitHub's database.
    #[test]
    fn sources_do_not_link_to_accounts_on_github() {
        for i in INCIDENTS {
            for u in i.sources {
                let host = u.trim_start_matches("https://").split('/').next().unwrap_or_default();
                assert!(host != "github.com" || u.starts_with("https://github.com/advisories/GHSA-"), "{}: {u}", i.id);
                assert!(!host.ends_with(".github.com") && !host.ends_with(".github.io"), "{}: {u}", i.id);
            }
        }
    }

    #[test]
    fn copy_makes_no_claims() {
        for i in INCIDENTS {
            for t in texts(i) {
                let t = t.to_lowercase();
                for banned in ["prevent", "would have caught", "would have stopped", "100%", "guarantee"] {
                    assert!(!t.contains(banned), "{}: {banned:?} in {t:?}", i.id);
                }
            }
        }
        assert!(!markdown().to_lowercase().contains("prevent"));
    }

    /// A check's own text that names an incident must agree with the table.
    #[test]
    fn incidents_named_in_check_text_are_in_the_table() {
        // Public incidents a check's text might name; add to this list when one does.
        let known = ["tj-actions", "reviewdog", "s1ngularity", "Nx", "Ultralytics", "PostHog", "Shai-Hulud", "Codecov", "SolarWinds"];
        let words = |t: &str| t.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')).map(str::to_string).collect::<Vec<_>>();
        for c in checks::all() {
            let text = words(&format!("{} {} {}", c.title, c.why, c.fix));
            for k in known.iter().filter(|k| text.iter().any(|w| w == *k)) {
                let mapped = for_check(c.id).any(|(i, ..)| texts(i).iter().any(|t| t.contains(k)));
                assert!(mapped, "{} names {k}, but no incident in the table for {} does", c.id, c.id);
            }
        }
    }

    #[test]
    fn only_failing_findings_carry_incidents() {
        let mut audit = checks::run(&crate::demo::snapshot());
        let f = audit.findings.iter_mut().find(|f| f.id == "ACT-004").unwrap();
        assert_eq!(f.status, Status::Fail);
        assert_eq!(ids(f), ["tj-actions-changed-files"]);
        for s in [Status::Pass, Status::Unknown, Status::NotApplicable] {
            f.status = s;
            assert!(ids(f).is_empty(), "{s:?}");
        }
    }

    #[test]
    fn docs_are_current() {
        assert_eq!(markdown(), include_str!("../docs/incidents.md"), "run: cargo run -- checks --incidents --markdown > docs/incidents.md");
    }

    #[test]
    fn the_readme_lists_every_incident() {
        let readme = include_str!("../README.md");
        for i in INCIDENTS {
            assert!(readme.contains(i.name), "README.md does not list {}", i.name);
        }
        assert!(readme.contains("docs/incidents.md"));
    }
}
