# Demo dataset — Advisory Guard for Jira

Twelve seeded issues for the pitch video and Devpost screenshots. Advisory
ids, severities and fixed-in versions below were verified live against the
OSV.dev API on Dec 14, 2026, so the demo shows real findings, not mocked
ones. Create the issues in this order so the duplicates panel has data.

## Seeded issues

1. "Upgrade lodash to 4.17.21" — description: "Our lockfile pins lodash
   4.17.20 in two services. Security asked for an upgrade." Expected:
   GHSA-35jh-r3h4-6jhm (CVE-2021-23337, HIGH, fixed in 4.17.21) and
   GHSA-29mw-wpgm-hmr9 (CVE-2020-28500, MODERATE, fixed in 4.17.21).
2. "Prototype pollution risk from lodash in report scripts" — description:
   "The reporting job runs a vendored copy of lodash; check whether the
   CVE-2021-23337 prototype pollution bug affects us." Expected: the same
   lodash advisories, so the duplicates panel flags issue 1 and this one
   as likely duplicate reports.
3. "Flask session cookie handling" — description: "The billing API runs
   flask==2.0.0 behind the proxy." Expected: GHSA-m2qf-hxjv-5gpq
   (CVE-2023-30861, HIGH, fixed in 2.3.2) and GHSA-68rp-wp8r-4726
   (CVE-2026-27205, LOW, fixed in 3.1.3).
4. "Bump golang.org/x/crypto" — description: "Vendored x/crypto is from
   2020; pull in a current release before the next container build."
   Expected: GHSA-3vm4-22fp-5rfm (CVE-2020-29652, HIGH).
5. "Update left-pad to latest" — description: "Trivial left-pad 1.3.0
   bump." Expected: no advisories. Deliberately clean, to show the app
   does not manufacture findings and stays quiet on noise.

## Notes for recording

- Run one scan with all five issues: 4 unique package/ecosystem queries
  (lodash, flask, golang.org/x/crypto, left-pad), showing the deduped
  query cache on a 5-issue board.
- Create issue 2 after the first scan of issues 1, 3, 4, 5, then scan
  again: the duplicates panel appears only on the second pass, which is
  the cleanest way to film it.
- The agent demo uses the same board: "Scan this project" then
  "Is flask affected?".
