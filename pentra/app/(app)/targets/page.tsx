'use client';

import { useEffect, useMemo, useState } from 'react';
import { api, ApiRun, relativeTime, runTarget } from '@/lib/api';
import styles from './targets.module.css';

export default function TargetsPage() {
  const [runs, setRuns] = useState<ApiRun[]>([]);
  const [counts, setCounts] = useState<Record<string, number>>({});
  const [search, setSearch] = useState('');
  const [error, setError] = useState('');
  useEffect(() => { let live = true; const load = async () => { try { const next = await api.listRuns(); const findingSets = await Promise.all(next.map((run) => api.findings(run.id))); if (!live) return; setRuns(next); setCounts(next.reduce<Record<string, number>>((all, run, index) => { all[run.id] = findingSets[index].length; return all; }, {})); setError(''); } catch (err) { if (live) setError(err instanceof Error ? err.message : 'API unavailable'); } }; load(); return () => { live = false; }; }, []);
  const targets = useMemo(() => { const byTarget = new Map<string, { target: string; last: ApiRun; runs: number; findings: number }>(); runs.forEach((run) => { const target = runTarget(run); const existing = byTarget.get(target); if (!existing) byTarget.set(target, { target, last: run, runs: 1, findings: counts[run.id] ?? 0 }); else { existing.runs += 1; existing.findings += counts[run.id] ?? 0; } }); return [...byTarget.values()].filter((item) => item.target.toLowerCase().includes(search.toLowerCase())); }, [runs, counts, search]);
  return <div><div className="screen-header"><div className="screen-title">Targets</div></div><div className="section-card"><div className={styles.toolbar}><input type="search" placeholder="Search targets..." value={search} onChange={(e) => setSearch(e.target.value)} className={styles.search} /><span style={{ fontSize: 12, color: 'var(--tm)' }}>{targets.length} targets from run history</span></div>
    {error && <div style={{ color: 'var(--crit)', padding: 12 }}>{error}</div>}{!error && !targets.length ? <div style={{ color: 'var(--tm)', padding: 12 }}>Targets appear here after a scan is created.</div> : <table><thead><tr><th>Target</th><th>Type</th><th>Last Scan</th><th>Runs</th><th>Findings</th><th>Status</th></tr></thead><tbody>{targets.map((item) => <tr key={item.target}><td><div className={styles.targetName}><span className={styles.typeIcon}>🌐</span><span style={{ fontWeight: 500 }}>{item.target}</span></div></td><td>web app</td><td>{relativeTime(item.last.created_at)}</td><td>{item.runs}</td><td>{item.findings || '—'}</td><td><span className={`badge ${['queued', 'provisioning', 'running', 'finalizing'].includes(item.last.status) ? 'badge-running' : 'badge-info'}`}>{item.last.status.toUpperCase()}</span></td></tr>)}</tbody></table>}</div></div>;
}
