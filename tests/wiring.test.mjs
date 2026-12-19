// Functional wiring check: exercise the REAL dispatch path. In @forge/resolver v2,
// resolver.getDefinitions() returns the wire handler that the Forge runtime calls
// with { call: { functionKey, payload } } - exactly what frontend invoke(name, body)
// becomes on the wire. We call that handler directly for each invoke name.
import { readFileSync, writeFileSync } from 'node:fs';
import assert from 'node:assert/strict';

const src = readFileSync(new URL('../src/resolvers/index.js', import.meta.url), 'utf8');
const stripped = src.replace(
  /^import forgeApi from '@forge\/api';$/m,
  "import forgeApi from './forge-api-stub.mjs';"
);
writeFileSync(new URL('./engine-live.mjs', import.meta.url), stripped);
writeFileSync(
  new URL('./forge-api-stub.mjs', import.meta.url),
  `const api = { asUser: () => ({ requestJira: async () => { const e = new Error('no Jira in test'); e.status = 401; throw e; } }) };\nexport default { api };\n`
);

const { handler } = await import('./engine-live.mjs');
assert.equal(typeof handler, 'function', 'getDefinitions() must return the dispatch handler');

const call = (functionKey, payload = {}, context = {}) =>
  handler({ call: { functionKey, payload, jobId: 'test' }, context }, {});

// 1. getTriage with no project context: same path the UI's Scan button hits first.
const tri = await call('getTriage');
console.log('getTriage(no context) ->', JSON.stringify(tri));
assert.deepEqual(tri, { ok: false, error: 'No project context' });

// 2. getTriage with a project key: dispatch reaches the Jira stub and fails with the API error.
let triJira;
try {
  triJira = await call('getTriage', {}, { extension: { project: { key: 'TEST' } } });
} catch (e) {
  triJira = { threw: e.message, status: e.status };
}
console.log('getTriage(TEST) ->', JSON.stringify(triJira));
assert.ok(triJira.ok === false || triJira.threw, 'expected the Jira-backed path to fail without Jira');

// 3. createFixTicket with no context: must return a graceful error, not throw.
const fix = await call('createFixTicket', { summary: '[HIGH] TEST-1: update lodash', description: 'x' });
console.log('createFixTicket(no context) ->', JSON.stringify(fix).slice(0, 160));
assert.equal(fix.ok, false, 'createFixTicket must fail gracefully without context');

// 4. checkPackage('lodash','npm'): the exact invoke the frontend check-package field makes,
//    running against the live OSV.dev API end to end.
const pkg = await call('checkPackage', { name: 'lodash', ecosystem: 'npm' });
console.log(
  'checkPackage(lodash, npm) ->',
  pkg.vulns ? `${pkg.vulns.length} advisories, top ${pkg.vulns[0].id} (${pkg.vulns[0].severity}, rank ${pkg.vulns[0].rank})` : JSON.stringify(pkg).slice(0, 160)
);
assert.ok(Array.isArray(pkg.vulns), 'checkPackage must return a vulns array');
assert.ok(pkg.vulns.length >= 1, 'lodash has known advisories; got none');

// 5. Rovo agent action handlers export cleanly and run the same engine.
const rovo = await import('../src/resolvers/rovo-agent.js');
assert.equal(typeof rovo.triageProject, 'function');
assert.equal(typeof rovo.checkPackage, 'function');
const rovoPkg = await rovo.checkPackage({ payload: { name: 'lodash' } });
console.log('rovo checkPackage(lodash) ->', rovoPkg.summary);
assert.ok(rovoPkg.advisories.length >= 1, 'rovo checkPackage must surface advisories');

console.log('WIRING OK: all three frontend invoke names dispatch through the real resolver');
