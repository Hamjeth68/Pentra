'use client';

import { useEffect, useState } from 'react';
import { api, ApiFinding, ApiRun, relativeTime, runTarget, statusBadge } from '@/lib/api';
import styles from './dashboard.module.css';

type DisplayFinding = ApiFinding & { runId: string; target: string };

export default function DashboardPage() {
  const [runs, setRuns] = useState<ApiRun[]>([]);
  const [findings, setFindings] = useState<DisplayFinding[]>([]);
  const [health, setHealth] = useState<'loading' | 'online' | 'offline'>('loading');
  const [error, setError] = useState('');
  useEffect(() => {
    let live = true;
    const load = async () => {
      try {
        const [healthResult, nextRuns] = await Promise.all([api.health(), api.listRuns()]);
        if (!live) return;
        setHealth(healthResult.status === 'ok' ? 'online' : 'offline'); setRuns(nextRuns);
        const batches = await Promise.all(nextRuns.slice(0, 10).map(async (run) => (await api.findings(run.id)).map((finding) => ({ ...finding, runId: run.id, target: runTarget(run) }))));
        if (live) setFindings(batches.flat());
        setError('');
      } catch (err) { if (live) { setHealth('offline'); setError(err instanceof Error ? err.message : 'API unavailable'); } }
    };
    load(); const timer = window.setInterval(load, 4000);
    return () => { live = false; clearInterval(timer); };
  }, []);
  const active = runs.filter((run) => ['queued', 'provisioning', 'running', 'finalizing'].includes(run.status));
  const critical = findings.filter((f) => f.severity === 'critical').length;
  const high = findings.filter((f) => f.severity === 'high').length;
  return <div><div className="screen-header"><div className="screen-title">Dashboard</div><span className={`badge badge-${health === 'online' ? 'done' : health === 'loading' ? 'running' : 'fail'}`}>API {health.toUpperCase()}</span></div>
    {error && <div className="section-card" style={{ color: 'var(--crit)' }}>Backend unavailable: {error}. Start it with <span className="mono">make dev</span>.</div>}
    <div className="stats-row"><div className="stat-tile"><div className="stat-label">Active Scans</div><div className="stat-value" style={{ color: 'var(--brand)' }}>{active.length}</div><div className="stat-sub">queued or processing</div></div><div className="stat-tile"><div className="stat-label">Critical</div><div className="stat-value" style={{ color: 'var(--crit)' }}>{critical}</div><div className="stat-sub">persisted findings</div></div><div className="stat-tile"><div className="stat-label">High</div><div className="stat-value" style={{ color: 'var(--high)' }}>{high}</div><div className="stat-sub">persisted findings</div></div><div className="stat-tile"><div className="stat-label">Total Runs</div><div className="stat-value">{runs.length}</div><div className="stat-sub">all time</div></div></div>
    <div className={styles.grid}><div className="section-card"><div className="section-head"><h2>Recent Runs</h2><a href="/runs" className="link-sm">View all</a></div>{!runs.length ? <div style={{ color: 'var(--tm)', padding: 12 }}>No runs yet.</div> : <table><thead><tr><th>Run</th><th>Target</th><th>Status</th><th>Mode</th><th>Created</th></tr></thead><tbody>{runs.slice(0, 6).map((run) => <tr key={run.id}><td className="mono" style={{ color: 'var(--brand)' }}>{run.id.slice(0, 10)}</td><td>{runTarget(run)}</td><td><span className={`badge badge-${statusBadge(run.status)}`}>{run.status.toUpperCase()}</span></td><td>{run.scan_mode}</td><td>{relativeTime(run.created_at)}</td></tr>)}</tbody></table>}</div>
    <div className="section-card"><div className="section-head"><h2>Recent Findings</h2><a href="/findings" className="link-sm">View all</a></div>{!findings.length ? <div style={{ color: 'var(--tm)', padding: 12 }}>No findings persisted yet.</div> : <table><thead><tr><th>Severity</th><th>Title</th><th>Target</th></tr></thead><tbody>{findings.slice(0, 6).map((f) => <tr key={f.id}><td><span className={`badge badge-${f.severity === 'critical' ? 'crit' : f.severity === 'medium' ? 'med' : f.severity}`}>{f.severity.toUpperCase()}</span></td><td>{f.title}</td><td>{f.target}</td></tr>)}</tbody></table>}</div></div></div>;
}
