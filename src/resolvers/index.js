import ResolverPkg from '@forge/resolver';

const Resolver = ResolverPkg.default || ResolverPkg;
import forgeApi from '@forge/api';

const { api } = forgeApi;

const resolver = new Resolver();

const ECOSYSTEM_HINTS = [
  { re: /\.whl|pip install|python|django|flask|pandas|numpy/i, ecosystem: 'PyPI' },
  { re: /go\.mod|golang|go get/i, ecosystem: 'Go' },
  { re: /crate|cargo\.toml|rust/i, ecosystem: 'crates.io' },
  { re: /maven|pom\.xml|groupId/i, ecosystem: 'Maven' },
  { re: /composer|php|laravel/i, ecosystem: 'Packagist' },
  { re: /ruby|gemfile|rails/i, ecosystem: 'RubyGems' },
];

const STOP_NAMES = /^(http|https|jira|issue|fix|bug|the|and|for|with|from|this|that|version|upgrade|update|security|vulnerability|docs|homepage|test|tests|repo|project|service|site|team|build|release|patch|to|into|onto|via|after|before|between|through|during|because|since|until|when|while|also|only|even|more|most|less|least|very|quite|rather|again|then|once|than|these|those|they|them|their|there|here|where|which|what|who|how|why|our|its|your|was|were|are|been|being|have|has|had|having|will|would|can|could|may|might|shall|should|must|does|did|doing|not|nor|but|yet|or|as|at|by|in|of|on|up|down|out|off|over|under|about|above|below|among|against|without|within|all|both|each|every|any|some|none|other|another|same|such|so|if|else)$/i;

// Package-name candidates pulled from issue text: npm-style names, version
// bumps like "left-pad@1.2.3", and quoted dependency names.
export function extractPackages(text) {
  if (!text) return [];
  const found = new Set();
  // Versioned mentions: "left-pad@1.2.3", "flask==2.0.0", "foo v1.2.0".
  const pinned = text.matchAll(/([a-zA-Z0-9@/._-]{2,60})[=@]{1,2}\s*v?[0-9]+\.[0-9]+/g);
  for (const m of pinned) found.add(m[1].replace(/[.,;:)]+$/, ''));
  // Versioned mentions: "left-pad@1.2.3", "foo v1.2.0" next to word boundary.
  const npmish = text.matchAll(/(?:^|[\s"'`(])(@?[a-z0-9][a-z0-9._/-]{1,60})(?:@|\s+v?\d+\.\d+)/gi);
  for (const m of npmish) {
    const name = m[1].replace(/[.,;:)]+$/, '');
    if (name.length >= 2 && !STOP_NAMES.test(name)) found.add(name);
  }
  // Bare names only in dependency context, to keep false positives low:
  // "upgrade lodash", "flask package", "the requests library", "dependency on axios".
  const contextual = text.matchAll(
    /(?:\b(?:upgrade|update|pin|bump|downgrade|audit|replace|depend(?:s|ency|encies)?(?:\s+on)?|uses?)\s+)(?:the\s+)?([a-z][a-z0-9@/._-]{1,60})/gi
  );
  for (const m of contextual) {
    const name = m[1].replace(/[.,;:)]+$/, '').replace(/^v(?=\d)/, '');
    if (name.length >= 2 && name.length <= 60 && !STOP_NAMES.test(name) && !name.includes('.com')) found.add(name);
  }
  const trailing = text.matchAll(/([a-z][a-z0-9@/._-]{1,60})\s+(?:packages?|librar(?:y|ies)|modules?)/gi);
  for (const m of trailing) {
    const name = m[1].replace(/[.,;:)]+$/, '');
    if (name.length >= 2 && !STOP_NAMES.test(name)) found.add(name);
  }
  return [...found].slice(0, 25);
}

export function guessEcosystems(text) {
  const hits = ECOSYSTEM_HINTS.filter((h) => h.re.test(text || '')).map((h) => h.ecosystem);
  return hits.length ? [...new Set(hits)] : ['npm'];
}

export async function queryOsv(ecosystem, name) {
  try {
    const res = await fetch('https://api.osv.dev/v1/query', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ package: { name, ecosystem }, page: { per_page: 5 } }),
    });
    if (!res.ok) return null;
    const data = await res.json();
    return data.vulns || null;
  } catch (e) {
    return null;
  }
}

export function severityRank(v) {
  const db = v && v.database_specific && v.database_specific.severity;
  if (db) {
    const str = String(db).toUpperCase();
    if (str.includes('CRITICAL')) return 4;
    if (str.includes('HIGH')) return 3;
    if (str.includes('MODERATE') || str.includes('MEDIUM')) return 2;
    if (str.includes('LOW')) return 1;
  }
  const sevEntry = v && v.severity && v.severity[0];
  if (sevEntry && typeof sevEntry.score === 'number') {
    const n = sevEntry.score;
    if (n >= 9) return 4;
    if (n >= 7) return 3;
    if (n >= 4) return 2;
    return 1;
  }
  if (sevEntry && typeof sevEntry.score === 'string') {
    const m = sevEntry.score.match(/^([0-9]+(?:\.[0-9]+)?)/);
    if (m) {
      const n = parseFloat(m[1]);
      if (n >= 9) return 4;
      if (n >= 7) return 3;
      if (n >= 4) return 2;
      return 1;
    }
  }
  return 2;
}

export function summarizeVuln(v) {
  return {
    id: v.id,
    summary: (v.summary || v.details || '').slice(0, 220),
    severity: (v.database_specific && v.database_specific.severity) || 'unknown',
    published: v.published || null,
    aliases: (v.aliases || []).slice(0, 3),
    fixed: [
      ...new Set(
        (v.affected || [])
          .flatMap((a) => (a.ranges || []).flatMap((r) => (r.events || []).filter((e) => e.fixed).map((e) => e.fixed)))
      ),
    ].slice(0, 3),
    rank: severityRank(v),
  };
}

// Jira descriptions come back as ADF; flatten to plain text for matching.
// The recursive walker is raw; the exported entry collapses whitespace runs so
// repeated text nodes ("Upgrade " + "lodash") match like normal prose.
export function adfToText(node) {
  return adfToTextRaw(node).replace(/\s+/g, ' ').trim();
}

function adfToTextRaw(node) {
  if (!node) return '';
  if (typeof node === 'string') return node;
  if (Array.isArray(node)) return node.map(adfToText).join(' ');
  if (node.text) return node.text;
  if (node.content) return adfToText(node.content);
  return '';
}

async function fetchProjectIssues(jql, maxResults) {
  const res = await api.asUser().requestJira(
    `/rest/api/3/search/jql?jql=${encodeURIComponent(jql)}&maxResults=${maxResults}&fields=summary,description,labels`
  );
  if (!res.ok) {
    const err = new Error(`Jira API ${res.status}`);
    err.status = res.status;
    throw err;
  }
  const data = await res.json();
  return data.issues || [];
}

resolver.define('getTriage', async ({ context }) => {
  const projectKey =
    (context && context.extension && context.extension.project && context.extension.project.key) || '';
  if (!projectKey) return { ok: false, error: 'No project context' };
  const siteUrl = context.siteUrl || (context.extension && context.extension.siteUrl) || '';
  return runTriage(projectKey, siteUrl);
});

// Core triage shared by the UI resolver and the Rovo agent action.
export async function runTriage(projectKey, siteUrl) {
  try {

const jql = `project = ${projectKey} ORDER BY updated DESC`;
const issues = await fetchProjectIssues(jql, 50);

// Pass 1: per-issue package extraction, one deduped OSV query per
// (package, ecosystem) pair across the whole project.
const perIssueRaw = [];
const osvCache = new Map(); // `${eco}::${name}` -> summarized vulns
const advisoryIssues = new Map(); // advisory id -> Set(issue keys)
const aliasCanonical = new Map(); // alias id -> canonical advisory id
const vulnById = new Map(); // advisory id -> summarized vuln

for (const issue of issues) {
  const f = issue.fields || {};
  const text = `${f.summary || ''} ${adfToText(f.description)}`;
  perIssueRaw.push({ key: issue.key, summary: f.summary, text });
}

const wanted = [];
for (const row of perIssueRaw) {
  const pkgs = extractPackages(row.text);
  const ecos = guessEcosystems(row.text);
  row.packages = pkgs;
  row.ecosystems = ecos;
  for (const pkg of pkgs) {
    for (const eco of ecos) {
      const cacheKey = `${eco}::${pkg}`;
      if (!osvCache.has(cacheKey)) {
        osvCache.set(cacheKey, null); // reserve
        wanted.push({ eco, pkg, cacheKey });
      }
    }
  }
}

const cap = 40;
const sliced = wanted.slice(0, cap);
await Promise.all(
  sliced.map(async ({ eco, pkg, cacheKey }) => {
    const hits = await queryOsv(eco, pkg);
    osvCache.set(cacheKey, hits ? hits.slice(0, 5).map(summarizeVuln) : null);
  })
);

// Pass 2: assemble per-issue advisory lists + advisory -> issues map.
const perIssue = [];
for (const row of perIssueRaw) {
  const vulns = [];
  const seen = new Set();
  for (const pkg of row.packages || []) {
    for (const eco of row.ecosystems || []) {
      const hits = osvCache.get(`${eco}::${pkg}`);
      if (!hits) continue;
      for (const v of hits) {
        if (seen.has(v.id)) continue;
        seen.add(v.id);
        vulns.push({ ...v, package: pkg, ecosystem: eco });
        if (!advisoryIssues.has(v.id)) advisoryIssues.set(v.id, new Set());
        advisoryIssues.get(v.id).add(row.key);
        if (!vulnById.has(v.id)) vulnById.set(v.id, v);
        for (const alias of v.aliases || []) {
          if (!advisoryIssues.has(alias)) advisoryIssues.set(alias, new Set());
          advisoryIssues.get(alias).add(row.key);
          if (!aliasCanonical.has(alias)) aliasCanonical.set(alias, v.id);
        }
      }
    }
  }
  if (vulns.length) {
    vulns.sort((a, b) => b.rank - a.rank);
    perIssue.push({
      key: row.key,
      summary: row.summary,
      url: siteUrl ? `${siteUrl}/browse/${row.key}` : '',
      packages: row.packages,
      advisories: vulns.slice(0, 8),
    });
  }
}
perIssue.sort((a, b) => b.advisories[0].rank - a.advisories[0].rank);

// Duplicates: advisories surfaced by more than one issue. CVE aliases merge
// into their canonical advisory so the panel lists each advisory once.
const dupMap = new Map(); // canonical advisory id -> { advisory, issues:Set }
for (const [advisoryId, issueKeys] of advisoryIssues) {
  if (issueKeys.size < 2) continue;
  const canonical = aliasCanonical.get(advisoryId) || advisoryId;
  if (!dupMap.has(canonical) && dupMap.size >= 20) continue;
  let entry = dupMap.get(canonical);
  if (!entry) {
    const adv = vulnById.get(canonical);
    entry = {
      advisory: adv ? { id: canonical, summary: adv.summary, severity: adv.severity, package: adv.package } : { id: canonical },
      issues: new Set(),
    };
    dupMap.set(canonical, entry);
  }
  for (const k of issueKeys) entry.issues.add(k);
}
const duplicates = [...dupMap.values()].map((e) => ({ advisory: e.advisory, issues: [...e.issues] }));
duplicates.sort((a, b) => b.issues.length - a.issues.length);

return {
  ok: true,
  project: projectKey,
  triaged: perIssue,
  duplicates,
  scanned: issues.length,
  queries: sliced.length,
};
  } catch (e) {
    return { ok: false, error: String((e && e.message) || e) };
  }
}

resolver.define('checkPackage', async ({ payload }) => {
  const { name } = payload || {};
  if (!name) return { ok: false, error: 'name required' };
  // Guess the ecosystem from the input text ("flask==2.0.0" -> PyPI);
  // bare names fall back to npm.
  const ecosystem = (payload && payload.ecosystem) || guessEcosystems(String(name))[0];
  const hits = await queryOsv(ecosystem, name);
  return { ok: true, vulns: (hits || []).map(summarizeVuln) };
});

resolver.define('createFixTicket', async ({ payload, context }) => {
  const { summary, description } = payload || {};
  const projectKey =
    (payload && payload.projectKey) ||
    (context && context.extension && context.extension.project && context.extension.project.key) ||
    '';
  if (!projectKey || !summary) return { ok: false, error: 'projectKey and summary required' };
  try {
    const body = {
      fields: {
        project: { key: projectKey },
        summary: String(summary).slice(0, 250),
        issuetype: { name: 'Task' },
        labels: ['advisory-guard'],
        description: {
          type: 'doc',
          version: 1,
          content: [
            {
              type: 'paragraph',
              content: [{ type: 'text', text: String(description || 'Fix ticket created by Advisory Guard.').slice(0, 4000) }],
            },
          ],
        },
      },
    };
    const res = await api.asUser().requestJira('/rest/api/3/issue', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(body),
    });
    if (!res.ok) return { ok: false, error: `Jira API ${res.status}` };
    const data = await res.json();
    return { ok: true, key: data.key, id: data.id };
  } catch (e) {
    return { ok: false, error: String((e && e.message) || e) };
  }
});

export const handler = resolver.getDefinitions();
