// Jira-capable Forge API stub: GET search returns canned issues, POST issue
// returns a canned created ticket. Used by rovo.test.mjs to exercise the full
// triage pipeline without a live Jira site.
const ISSUES = [
  {
    key: 'TEST-1',
    fields: {
      summary: 'Upgrade lodash for security',
      description: {
        type: 'doc',
        version: 1,
        content: [{ type: 'paragraph', content: [{ type: 'text', text: 'Upgrade the lodash dependency from 4.17.20 to 4.17.21' }] }],
      },
      labels: [],
    },
  },
  {
    key: 'TEST-2',
    fields: {
      summary: 'Pin axios version',
      description: {
        type: 'doc',
        version: 1,
        content: [{ type: 'paragraph', content: [{ type: 'text', text: 'Keep axios pinned to 0.21.2 to avoid the SSRF bug' }] }],
      },
      labels: [],
    },
  },
  {
    key: 'TEST-3',
    fields: {
      summary: 'Same lodash advisory again',
      description: {
        type: 'doc',
        version: 1,
        content: [{ type: 'paragraph', content: [{ type: 'text', text: 'bump lodash to 4.17.21 as well' }] }],
      },
      labels: [],
    },
  },
];

export default {
  api: {
    asUser: () => ({
      requestJira: async (url, opts = {}) => {
        if (url.startsWith('/rest/api/3/search/jql')) {
          return { ok: true, json: async () => ({ issues: ISSUES }) };
        }
        if (url.startsWith('/rest/api/3/issue') && (opts.method || 'GET') === 'POST') {
          return { ok: true, json: async () => ({ key: 'TEST-99', id: '10001' }) };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    }),
  },
};
