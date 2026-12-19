import { runTriage, queryOsv, summarizeVuln } from './index.js';

// Rovo action handlers. Per Atlassian docs the action function may return any
// string or JSON object; Rovo turns it into a natural-language answer.

function projectKeyFrom(payload, context) {
  return (
    (payload && payload.projectKey) ||
    (context && context.extension && context.extension.project && context.extension.project.key) ||
    ''
  );
}

function siteUrlFrom(context) {
  return (context && context.siteUrl) || (context && context.extension && context.extension.siteUrl) || '';
}

export const triageProject = async ({ payload, context }) => {
  const projectKey = projectKeyFrom(payload, context);
  if (!projectKey) {
    return { error: 'No project key. Ask which Jira project to scan, then retry.' };
  }
  const result = await runTriage(projectKey, siteUrlFrom(context));
  if (!result.ok) return { error: result.error };

  const top = result.triaged.slice(0, 10);
  const lines = top.map((row) => {
    const a = row.advisories[0];
    const rest = row.advisories.length > 1 ? ` (+${row.advisories.length - 1} more)` : '';
    return `${row.key}: ${a.severity} ${a.id} affects ${a.package}${rest} - ${a.summary || 'advisory'}${row.url ? ` (${row.url})` : ''}`;
  });
  const dupLines = result.duplicates.slice(0, 5).map(
    (d) => `${d.advisory.id || d.advisory.summary || 'advisory'} appears in ${d.issues.length} issues: ${d.issues.join(', ')}`
  );

  return {
    summary:
      top.length === 0
        ? `Scanned ${result.scanned} issues in ${projectKey}: no dependency advisories matched.`
        : `Scanned ${result.scanned} issues in ${projectKey} (${result.queries} advisory queries). ${result.triaged.length} issues touched by known advisories.`,
    rankedIssues: lines,
    crossIssueDuplicates: dupLines,
    data: result,
  };
};

export const checkPackage = async ({ payload }) => {
  const name = (payload && (payload.name || payload.package)) || '';
  const ecosystem = (payload && payload.ecosystem) || 'npm';
  if (!name) return { error: 'Package name required, e.g. lodash.' };
  const hits = await queryOsv(ecosystem, name);
  const vulns = (hits || []).map(summarizeVuln);
  return {
    summary: vulns.length
      ? `${name} (${ecosystem}): ${vulns.length} known advisories, worst severity ${vulns[0].severity}.`
      : `${name} (${ecosystem}): no known advisories.`,
    advisories: vulns,
  };
};
