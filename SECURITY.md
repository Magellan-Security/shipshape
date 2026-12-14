# Security policy

Shipshape reads a GitHub organization with a token that can see a lot, and writes a report that
describes the organization's weak points. We take problems in it seriously and would rather hear
about them privately first.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Report it privately through GitHub: on this repository's **Security** tab, choose
**Report a vulnerability** (GitHub's private vulnerability reporting). Only the maintainers can
see the report, and we can discuss and fix it there before anything is public.

Please include:

- the whole line `shipshape --version` prints (it names the commit when Shipshape was built
  from a Git checkout; otherwise add the commit or ref you built from), and your operating
  system;
- what you did, what happened and what you expected;
- the smallest input that shows it: a snippet of a workflow file, a crafted repository name or
  description, or a `snapshot.json` built for the purpose.

**Never attach a report, `findings.json`, `findings.csv` or `snapshot.json` from a real
organization**, yours or anyone else's. They list that organization's weak points. Reproduce the
problem with `shipshape demo`, a hand-made snapshot or a redacted snippet instead.

We aim to acknowledge a report within a few working days and to keep you informed while we work
on it. We will credit you in the advisory unless you would rather not be named.

## Supported versions

Shipshape has not had a release yet. Fixes go to `main` and to the next `0.1.x`.

| Version | Supported |
|---|---|
| `main` | Yes |
| `0.1.x` | Yes |

## What is in scope

These are the promises Shipshape makes. A way to break any of them is a vulnerability:

- **The report is safe to open.** Everything that comes from GitHub (repository names,
  descriptions, alert titles, workflow contents, URLs) is escaped before it goes into the HTML,
  links are only made for `https://` URLs, and the page carries a strict Content-Security-Policy:
  no external resources, no inline `style=` attributes, no `eval`, only its own style and script
  by hash. Script running in the report, a link to a non-`https` URL, or content that escapes its
  place in the page is in scope. So is the same in `report.pdf`, the terminal output,
  `--summary-md` and `findings.csv` (cells a spreadsheet would run as a formula are prefixed).
- **The token stays where it belongs.** Tokens are read from the environment or the GitHub
  CLI, never from the command line, and are only sent to the API host being scanned. For a host
  other than github.com, `GH_TOKEN` and `GITHUB_TOKEN` are not used. A token that reaches another
  host, a file, the report or the terminal is in scope.
- **Shipshape is read-only.** The client sends `GET` requests and GraphQL queries and refuses
  mutations. Any way to make it change something in an organization is in scope.
- **Its files are private.** A new output directory is created owner-only (`0700`) and the files
  in it are written `0600`. A report, findings or snapshot file that other users on the machine
  can read is in scope.
- **It does not keep what it does not need.** Secret values are never requested, and webhook URLs
  are cut to scheme and host before they are stored. Any of these ending up in a snapshot, report
  or findings file is in scope.

## What is not in scope

- Findings Shipshape reports about your organization: those are the tool working. A check that
  is wrong (a false positive or a missed problem) is a bug; please open an issue with the
  "False positive or missed finding" form.
- Problems in GitHub itself, or in the browser Shipshape uses to make `report.pdf`. Please
  report those to GitHub or the browser's maintainers.
- Someone with access to your machine or your token reading the files Shipshape wrote.
