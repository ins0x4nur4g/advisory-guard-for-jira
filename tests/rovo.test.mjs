// Unit tests for the Rovo agent action handlers over the REAL engine pipeline,
// with Jira and OSV both stubbed. Exercises pass-1/pass-2 triage, dedup,
// duplicates assembly, rovo formatting, and the createFixTicket success path.
import { readFileSync, writeFileSync } from 'node:fs';
import assert from 'node:assert/strict';

// Stub Jira in the engine module, then point rovo-agent at the stubbed engine.
const src = readFileSync(new URL('../src/resolvers/index.js', import.meta.url), 'utf8');
const stripped = src.replace(
  /^import forgeApi from '@forge\/api';$/m,
  "import forgeApi from './forge-api-stub-jira.mjs';"
);
writeFileSync(new URL('./engine-live-jira.mjs', import.meta.url), stripped);
const rovoSrc = readFileSync(new URL('../src/resolvers/rovo-agent.js', import.meta.url), 'utf8');
writeFileSync(
  new URL('./rovo-under-test.mjs', import.meta.url),
  rovoSrc.replace(/^import \{ runTriage, queryOsv, summarizeVuln \} from '\.\/index\.js';$/m,
    "import { runTriage, queryOsv, summarizeVuln } from './engine-live-jira.mjs';")
);

// OSV mock, installed before any handler runs.
const OSV = {
  'npm::lodash': [
    { id: 'GHSA-TEST-1', summary: 'Prototype pollution in lodash', database_specific: { severity: 'CRITICAL' }, aliases: ['CVE-2020-8203'], affected: [{ ranges: [{ events: [{ fixed: '4.17.21' }] }] }] },
    { id: 'GHSA-TEST-2', summary: 'ReDoS in lodash', database_specific: { severity: 'MODERATE' }, aliases: [], affected: [{ ranges: [{ events: [{ fixed: '4.17.21' }] }] }] },
  ],
  'npm::axios': [
    { id: 'GHSA-TEST-3', summary: 'SSRF in axios', database_specific: { severity: 'HIGH' }, aliases: ['CVE-2021-3749'], affected: [{ ranges: [{ events: [{ fixed: '0.21.4' }] }] }] },
  ],
};
globalThis.fetch = async (url, opts = {}) => {
  if (String(url).includes('api.osv.dev')) {
    const body = JSON.parse(opts.body || '{}');
    const name = body.package && body.package.name;
    const eco = body.package && body.package.ecosystem;
    return { ok: true, json: async () => ({ vulns: OSV[`${eco}::${name}`] || [] }) };
  }
  return { ok: false, status: 404, json: async () => ({}) };
};

const { handler } = await import('./engine-live-jira.mjs');
const { triageProject, checkPackage } = await import('./rovo-under-test.mjs');

// 1. No project key: the agent must ask for one, not crash.
assert.deepEqual(
  await triageProject({ payload: {}, context: {} }),
  { error: 'No project key. Ask which Jira project to scan, then retry.' }
);

// 2. Full triage through the pipeline: ranking, deduped queries, duplicates.
const t = await triageProject({
  payload: { projectKey: 'TEST' },
  context: { siteUrl: 'https://x.atlassian.net' },
});
assert.equal(t.ok, undefined, 'rovo result carries no ok field');
assert.match(t.summary, /Scanned 3 issues in TEST/);
assert.match(t.summary, /2 advisory queries/);
assert.match(t.summary, /3 issues touched by known advisories/);
assert.equal(t.rankedIssues.length, 3);
assert.match(t.rankedIssues[0], /^TEST-1: CRITICAL GHSA-TEST-1 affects lodash/);
assert.match(t.rankedIssues[1], /^TEST-3: CRITICAL GHSA-TEST-1 affects lodash \(\+1 more\)/);
assert.match(t.rankedIssues[2], /^TEST-2: HIGH GHSA-TEST-3 affects axios/);
// Both lodash advisories surface in TEST-1 and TEST-3; the CVE alias of the
// first must merge into its canonical row, not appear as a third entry.
assert.equal(t.crossIssueDuplicates.length, 2);
assert.match(t.crossIssueDuplicates[0], /^GHSA-TEST-1 appears in 2 issues: TEST-1, TEST-3$/);
assert.match(t.crossIssueDuplicates[1], /^GHSA-TEST-2 appears in 2 issues: TEST-1, TEST-3$/);
assert.ok(!t.data.duplicates.some((d) => d.advisory.id.startsWith('CVE-')), 'CVE alias must not create a second row');
assert.equal(t.data.queries, 2, 'deduped OSV cache must collapse lodash across TEST-1/TEST-3');
assert.equal(t.data.triaged[0].url, 'https://x.atlassian.net/browse/TEST-1');

// 3. checkPackage with results.
const c = await checkPackage({ payload: { name: 'lodash', ecosystem: 'npm' } });
assert.equal(c.summary, 'lodash (npm): 2 known advisories, worst severity CRITICAL.');
assert.equal(c.advisories.length, 2);
assert.equal(c.advisories[0].id, 'GHSA-TEST-1');

// 4. checkPackage with no name: graceful error.
assert.deepEqual(await checkPackage({ payload: {} }), { error: 'Package name required, e.g. lodash.' });

// 5. createFixTicket success path through the real dispatch handler.
const fix = await handler(
  { call: { functionKey: 'createFixTicket', payload: { projectKey: 'TEST', summary: 'Fix lodash', description: 'bump to 4.17.21' }, jobId: 't' }, context: { extension: { project: { key: 'TEST' } } } },
  {}
);
assert.deepEqual(fix, { ok: true, key: 'TEST-99', id: '10001' });

console.log('rovo.test.mjs: all assertions passed');
