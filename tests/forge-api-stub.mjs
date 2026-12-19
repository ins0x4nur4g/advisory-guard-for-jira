const api = { asUser: () => ({ requestJira: async () => { const e = new Error('no Jira in test'); e.status = 401; throw e; } }) };
export default { api };
