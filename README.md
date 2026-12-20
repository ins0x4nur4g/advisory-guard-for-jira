# Advisory Guard for Jira

Security-advisory triage for software teams, built on Atlassian Forge.
Codegeist 2026 entry. Category: Apps for Software Teams. Bonus targets:
Best Agents (Rovo) and Teamwork Graph / Atlassian MCP.

## The problem it solves

Security advisories are published in open databases, but the tickets that
need them sit in Jira. Teams hand-triage every "upgrade X" ticket, most of
it noise, and the one critical advisory hiding behind a vague title gets
missed. When two reporters file the same vulnerability under different
issue keys, nobody notices until two engineers fix the same thing twice.

## What it does

- One-click project triage: reads the project's issues, extracts every
  package and dependency mention from titles and descriptions (pinned
  versions like `left-pad@1.2.3`, `flask==2.0.0`, dependency language like
  "upgrade lodash", "bump flask"), across npm, PyPI, Go, crates.io, Maven,
  Packagist and RubyGems.
- Queries OSV.dev (open, free, no API key) for known advisories on each
  package. Queries are deduplicated across the whole project: fifty issues
  touching the same library cost one lookup, capped at 40 unique
  package/ecosystem pairs per scan.
- Ranks findings by severity (CVSS-aware), shows advisory id, affected
  package, summary and the fixed-in version right on each issue's card.
- Duplicate detection: an advisory surfaced by more than one issue is
  flagged as a likely duplicate report, alias-aware, so a CVE and its
  alternate ids collapse into one finding.
- One-click fix tickets: turn a real finding into a labeled Jira Task
  (severity in the title, advisory and fixed-in version in the description).
- Quick check: look up any single package against OSV.dev from the dashboard.

## The Rovo agent

The same triage engine runs as a Rovo agent. Ask it to scan the project and
it answers in plain language: what's affected, worst first, fixed-in
versions, and which advisories show up across multiple issues (likely
duplicates). Ask about a single package and it answers on the spot.

## Architecture

- `manifest.yml`: `jira:projectPage` module + `rovo:agent` with two actions
  (`triage-project`, `check-package`) and three functions.
- `src/resolvers/index.js`: the engine. Package extraction, ecosystem
  guessing, deduped OSV queries, severity ranking, ADF-to-text flattening
  for Jira descriptions, duplicate assembly, fix-ticket creation.
- `src/resolvers/rovo-agent.js`: Rovo action handlers sharing the same
  engine via `runTriage`.
- `src/frontend/index.jsx`: UI Kit dashboard (scan results with severity
  lozenges, duplicates panel, quick check, per-row fix-ticket button).

## Testing

18 tests, three suites, all runnable offline:
- `tests/engine.test.mjs`: pure helpers (extraction, ecosystems, severity,
  summaries, ADF flattening), self-generating stubbed engine module.
- `tests/wiring.test.mjs`: the real `@forge/resolver` dispatch path,
  exercised with the exact function keys the frontend invokes.
- `tests/rovo.test.mjs`: the full triage pipeline over stubbed Jira + OSV,
  including deduped query counts and alias-aware duplicate merging.

## Stack

Forge (UI Kit, resolver, Rovo agent), Node 22, OSV.dev REST API,
Jira REST API v3 via `api.asUser()`.

## Status

Live and installed. Deployed to the Forge production environment (v2.0.0)
and installed on the demo site `advisoryguard2026.atlassian.net`
(Standard Jira trial). Project KAN "My Kanban Space" is the demo board:
open a project's sidebar tab "Advisory Guard" to run triage, or ask the
"Advisory Guard" Rovo agent. Submitted to Codegeist 2026 (deadline Dec 22,
2026, 12:00 pm PT).
