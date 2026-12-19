// Build a plain-Node ESM module out of src/resolvers/index.js by stubbing the
// two Forge imports and the resolver binding, so the pure helpers are testable.
import { readFileSync, writeFileSync } from 'node:fs';

const src = readFileSync(new URL('../src/resolvers/index.js', import.meta.url), 'utf8');
const stripped = src
  .replace(/^import ResolverPkg from '@forge\/resolver';$/m, '')
  .replace(/^import forgeApi from '@forge\/api';$/m, '')
  .replace(/^const Resolver = ResolverPkg\.default \|\| ResolverPkg;$/m, '')
  .replace(/^const \{ api \} = forgeApi;$/m, 'const api = { asUser: () => ({ requestJira: async () => { throw new Error("stub"); } }) };')
  .replace(/^const resolver = new Resolver\(\);$/m, 'const resolver = { define: () => {}, getDefinitions: () => ({}) };');
writeFileSync(new URL('./engine-under-test.mjs', import.meta.url), stripped);
