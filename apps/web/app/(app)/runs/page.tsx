'use client';

import { useCallback, useEffect, useMemo, useState } from 'react';
import { api, ApiFinding, ApiRun, relativeTime, runTarget, statusBadge } from '@/lib/api';
import styles from './runs.module.css';

const ACTIVE = new Set(['queued', 'provisioning', 'running', 'finalizing']);

function phases(run: ApiRun) {
  const names = ['Queued', 'Provisioning', 'Scanning', 'Finalizing', 'Complete'];
  const activeIndex = run.status === 'queued' ? 0 : run.status === 'provisioning' ? 1 : run.status === 'running' ? 2 : run.status === 'finalizing' ? 3 : 4;
  return names.map((name, index) => ({ name, state: run.status === 'completed' || index < activeIndex ? 'done' : index === activeIndex ? 'active' : 'pending' }));
}

function RunDetail({ run, findings, refresh }: { run: ApiRun; findings: ApiFinding[]; refresh: () => void }) {
  const counts = findings.reduce<Record<string, number>>((all, item) => { all[item.severity] = (all[item.severity] ?? 0) + 1; return all; }, {});
  const max = run.params.max_budget_usd ?? 0;
  const spent = run.cost_cents / 100;
  const [cancelError, setCancelError] = useState('');
  const cancel = async () => {
    setCancelError('');
    try { await api.cancelRun(run.id); refresh(); }
    catch (err) { setCancelError(err instanceof Error ? err.message : 'Cancel failed'); }
  };
  return <div className={styles.detail}>
    <div className={styles.detailHeader}><div><div className={styles.detailTitle}>{run.id}</div><div className={styles.detailSub}>{runTarget(run)} · {run.scan_mode} mode · created {relativeTime(run.created_at)}</div></div><span className={`badge badge-${statusBadge(run.status)}`}>{run.status.toUpperCase()}</span></div>
    <div className={styles.phases}>{phases(run).map((phase) => <div key={phase.name} className={`${styles.phase} ${styles[`phase-${phase.state}`]}`}><div className={styles.phaseCircle} /><div className={styles.phaseName}>{phase.name}</div></div>)}<div className={styles.phaseLine} /></div>
    <div className={styles.findRow}>{(['critical', 'high', 'medium', 'low', 'info'] as const).map((severity) => counts[severity] ? <span key={severity} className={`badge badge-${severity === 'critical' ? 'crit' : severity === 'medium' ? 'med' : severity}`}>{counts[severity]} {severity.toUpperCase()}</span> : null)}{!findings.length && <span style={{ color: 'var(--tm)', fontSize: 12 }}>No persisted findings yet</span>}</div>
    <div className={styles.budgetRow}><span style={{ fontSize: 12, color: 'var(--tm)' }}>LLM Cost</span><span style={{ fontSize: 12, fontWeight: 600 }}>${spent.toFixed(2)}{max ? ` / $${max.toFixed(2)}` : ''}</span></div>
    <div className={styles.budgetTrack}><div className={styles.budgetFill} style={{ width: `${max ? Math.min(spent / max * 100, 100) : 0}%` }} /></div>
    {run.error && <div style={{ marginTop: 16, color: 'var(--crit)', whiteSpace: 'pre-wrap', fontSize: 12 }}>{run.error}</div>}
    {cancelError && <div style={{ marginTop: 8, color: 'var(--crit)', fontSize: 12 }}>Cancel failed: {cancelError}</div>}
    <div className={styles.actions}><button className="btn-sm btn-ghost" onClick={refresh}>Refresh</button>{ACTIVE.has(run.status) && <button className="btn-sm btn-danger" onClick={cancel}>Cancel</button>}</div>
  </div>;
}

export default function RunsPage() {
  const [requested, setRequested] = useState<string | null>(null);
  const [runs, setRuns] = useState<ApiRun[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [findings, setFindings] = useState<ApiFinding[]>([]);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  useEffect(() => { setRequested(new URLSearchParams(window.location.search).get('run')); }, []);
  const load = useCallback(async () => { try { const next = await api.listRuns(); setRuns(next); setSelectedId((current) => current && next.some((r) => r.id === current) ? current : requested && next.some((r) => r.id === requested) ? requested : next[0]?.id ?? null); setError(''); } catch (err) { setError(err instanceof Error ? err.message : 'API unavailable'); } finally { setLoading(false); } }, [requested]);
  useEffect(() => { load(); const timer = window.setInterval(load, 3000); return () => clearInterval(timer); }, [load]);
  const selected = useMemo(() => runs.find((run) => run.id === selectedId) ?? null, [runs, selectedId]);
  useEffect(() => { if (!selectedId) { setFindings([]); return; } api.findings(selectedId).then(setFindings).catch(() => setFindings([])); }, [selectedId, selected?.status]);
  return <div className={styles.split}><div className={styles.list}><div className={styles.listHeader}><span style={{ fontSize: 14, fontWeight: 700 }}>Runs</span><span style={{ fontSize: 12, color: 'var(--tm)' }}>{runs.length} total</span></div>
    {error && <div style={{ padding: 12, color: 'var(--crit)', fontSize: 12 }}>API error: {error}</div>}{loading && <div style={{ padding: 12, color: 'var(--tm)' }}>Loading runs…</div>}{!loading && !runs.length && !error && <div style={{ padding: 12, color: 'var(--tm)' }}>No scans yet. Use New Scan to create one.</div>}
    {runs.map((run) => <div key={run.id} className={`${styles.runRow} ${selectedId === run.id ? styles.runRowActive : ''}`} onClick={() => setSelectedId(run.id)}><div className={styles.runRowTop}><span className="mono" style={{ color: 'var(--brand)', fontSize: 12 }}>{run.id.slice(0, 12)}</span><span className={`badge badge-${statusBadge(run.status)}`}>{run.status.toUpperCase()}</span></div><div style={{ fontSize: 12, marginTop: 3 }}>{runTarget(run)}</div><div style={{ fontSize: 11, color: 'var(--tm)', marginTop: 2 }}>{run.scan_mode} · {relativeTime(run.created_at)}</div></div>)}</div>
    <div className={styles.right}>{selected ? <RunDetail run={selected} findings={findings} refresh={load} /> : <div className={styles.empty}>Select a run to view details</div>}</div></div>;
}
