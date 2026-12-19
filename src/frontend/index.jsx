import React, { useEffect, useState } from 'react';
import { render, Text, Section, Heading, Button, Textfield, Lozenge } from '@forge/react';
import { invoke } from '@forge/bridge';

const sevLozenge = (s) => {
  const t = String(s || '').toUpperCase();
  if (t.includes('CRITICAL')) return { label: 'CRITICAL', appearance: 'removed' };
  if (t.includes('HIGH')) return { label: 'HIGH', appearance: 'removed' };
  if (t.includes('MODERATE') || t.includes('MEDIUM')) return { label: 'MEDIUM', appearance: 'moved' };
  if (t.includes('LOW')) return { label: 'LOW', appearance: 'success' };
  return { label: 'UNKNOWN', appearance: 'default' };
};

const App = () => {
  const [state, setState] = useState({ loading: true, triaged: [], duplicates: [], scanned: 0, error: null });
  const [pkg, setPkg] = useState('');
  const [pkgResult, setPkgResult] = useState(null);
  const [pkgBusy, setPkgBusy] = useState(false);
  const [ticketMsg, setTicketMsg] = useState({});

  const load = async () => {
    setState({ loading: true, triaged: [], duplicates: [], scanned: 0, error: null });
    try {
      const res = await invoke('getTriage', {});
      if (res.ok)
        setState({
          loading: false,
          triaged: res.triaged || [],
          duplicates: res.duplicates || [],
          scanned: res.scanned || 0,
          error: null,
        });
      else setState({ loading: false, triaged: [], duplicates: [], scanned: 0, error: res.error });
    } catch (e) {
      setState({ loading: false, triaged: [], duplicates: [], scanned: 0, error: String(e) });
    }
  };

  useEffect(() => { load(); }, []);

  const checkPkg = async () => {
    if (!pkg.trim()) return;
    setPkgBusy(true);
    setPkgResult(null);
    try {
      const res = await invoke('checkPackage', { name: pkg.trim() });
      setPkgResult(res);
    } catch (e) {
      setPkgResult({ ok: false, error: String(e) });
    }
    setPkgBusy(false);
  };

  const makeTicket = async (row) => {
    const top = row.advisories && row.advisories[0];
    const summary = top
      ? `[${top.severity}] ${row.key}: update ${top.package} (${top.id})`
      : `Security cleanup for ${row.key}`;
    const description = top
      ? `Advisory Guard flagged ${top.id} (${top.severity}) affecting ${top.package} in ${row.key} "${row.summary}". Fixed in: ${top.fixed && top.fixed.length ? top.fixed.join(', ') : 'no fixed version published'}. Details: ${top.summary}`
      : `Advisory Guard flagged security advisories in ${row.key} "${row.summary}".`;
    setTicketMsg((m) => ({ ...m, [row.key]: 'Creating...' }));
    try {
      const res = await invoke('createFixTicket', { summary, description });
      setTicketMsg((m) => ({ ...m, [row.key]: res.ok ? `Created ${res.key}` : `Failed: ${res.error}` }));
    } catch (e) {
      setTicketMsg((m) => ({ ...m, [row.key]: `Failed: ${String(e)}` }));
    }
  };

  return (
    <Section>
      <Heading>Advisory Guard</Heading>
      <Text>Security-advisory triage for this project's issues.</Text>
      {state.loading && <Text>Scanning project issues against the OSV advisory database...</Text>}
      {state.error && <Text>{`Something went wrong: ${state.error}`}</Text>}
      {!state.loading && !state.error && (
        <Section>
          <Text>{`${state.scanned} issues scanned, ${state.triaged.length} have advisory matches`}</Text>
          <Button onClick={load}>Rescan</Button>
          {state.duplicates.length > 0 && (
            <Section>
              <Heading>Potential duplicate reports</Heading>
              {state.duplicates.map((d) => (
                <Section key={d.advisory.id}>
                  <Text>
                    <Lozenge appearance={d.advisory.severity && String(d.advisory.severity).toUpperCase().includes('HIGH') ? 'removed' : 'moved'}>
                      {d.advisory.severity || 'ADVISORY'}
                    </Lozenge>
                    {` ${d.advisory.id}${d.advisory.package ? ` (${d.advisory.package})` : ''} reported in ${d.issues.length} issues: ${d.issues.join(', ')}`}
                  </Text>
                  {d.advisory.summary && <Text>{d.advisory.summary}</Text>}
                </Section>
              ))}
            </Section>
          )}
          {state.triaged.map((row) => (
            <Section key={row.key}>
              <Heading>{row.summary}</Heading>
              <Text>{`Issue ${row.key} | packages: ${row.packages.join(', ') || 'none detected'}`}</Text>
              {row.advisories.map((a) => {
                const l = sevLozenge(a.severity);
                return (
                  <Section key={a.id}>
                    <Text>
                      <Lozenge appearance={l.appearance}>{l.label}</Lozenge>
                      {` ${a.id} ${a.aliases && a.aliases.length ? `(${a.aliases.join(', ')})` : ''}`}
                    </Text>
                    <Text>{a.summary}</Text>
                    {a.fixed && a.fixed.length > 0 && <Text>{`Fixed in: ${a.fixed.join(', ')}`}</Text>}
                  </Section>
                );
              })}
              {row.advisories.length > 0 && (
                <Button onClick={() => makeTicket(row)} appearance="primary">Create fix ticket</Button>
              )}
              {ticketMsg[row.key] && <Text>{ticketMsg[row.key]}</Text>}
            </Section>
          ))}
          {!state.triaged.length && <Text>No advisory matches found in this project's issues.</Text>}
        </Section>
      )}
      <Section>
        <Heading>Quick package check</Heading>
        <Textfield name="pkg" label="Package name" value={pkg} onChange={(e) => setPkg(e.value)} />
        <Button onClick={checkPkg} appearance="primary">{pkgBusy ? 'Checking...' : 'Check OSV'}</Button>
        {pkgResult && pkgResult.ok && (
          <Text>{`${(pkgResult.vulns || []).length} advisories on record for ${pkg}`}</Text>
        )}
        {pkgResult && !pkgResult.ok && <Text>{`Lookup failed: ${pkgResult.error}`}</Text>}
      </Section>
    </Section>
  );
};

export const run = render(<App />);
