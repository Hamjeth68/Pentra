'use client';

import { useEffect, useMemo, useState } from 'react';
import { api, ApiFinding, runTarget } from '@/lib/api';
import styles from './findings.module.css';

type Finding = ApiFinding & { runId: string; target: string };
const SEV_CLASS: Record<string, string> = { critical: 'crit', high: 'high', medium: 'med', low: 'low', info: 'info' };

function FindingDetail({ finding }: { finding: Finding }) {
  return <div className={styles.detail}><div className={styles.detailTop}><span className={`badge badge-${SEV_CLASS[finding.severity]}`}>{finding.severity.toUpperCase()}</span><span className="mono" style={{ fontSize: 11, color: 'var(--tm)' }}>{finding.cwe ?? finding.owasp ?? 'Unclassified'}</span></div>
    <h2 className={styles.findingTitle}>{finding.title}</h2><div className={styles.findingMeta}>{finding.target} · {finding.runId}</div>
    <div className={styles.section}><div className={styles.sectionLabel}>Status</div><p className={styles.sectionBody}>{finding.status}</p></div>
    <div className={styles.section}><div className={styles.sectionLabel}>Persisted evidence</div><p className={styles.sectionBody}>The current API exposes the finding summary, severity, CWE/OWASP and status. Detailed evidence and remediation are not yet persisted by the control plane.</p></div>
  </div>;
}

export default function FindingsPage() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [filter, setFilter] = useState('all');
  const [error, setError] = useState('');
  useEffect(() => { let live = true; const load = async () => { try { const runs = await api.listRuns(); const batches = await Promise.all(runs.map(async (run) => (await api.findings(run.id)).map((finding) => ({ ...finding, runId: run.id, target: runTarget(run) })))); const next = batches.flat(); if (live) { setFindings(next); setSelectedId((current) => current && next.some((item) => item.id === current) ? current : next[0]?.id ?? null); setError(''); } } catch (err) { if (live) setError(err instanceof Error ? err.message : 'API unavailable'); } }; load(); const timer = window.setInterval(load, 5000); return () => { live = false; clearInterval(timer); }; }, []);
  const filtered = filter === 'all' ? findings : findings.filter((item) => item.severity === filter);
  const selected = useMemo(() => findings.find((item) => item.id === selectedId) ?? null, [findings, selectedId]);
  return <div className={styles.split}><div className={styles.list}><div className={styles.listHeader}><span style={{ fontSize: 14, fontWeight: 700 }}>Findings</span><select value={filter} onChange={(e) => setFilter(e.target.value)} style={{ fontSize: 11, padding: '4px 8px' }}><option value="all">All</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option><option value="info">Info</option></select></div>
    {error && <div style={{ color: 'var(--crit)', padding: 12 }}>{error}</div>}{!error && !filtered.length && <div style={{ color: 'var(--tm)', padding: 12 }}>No findings persisted yet.</div>}
    {filtered.map((finding) => <div key={finding.id} className={`${styles.findRow} ${selectedId === finding.id ? styles.findRowActive : ''}`} onClick={() => setSelectedId(finding.id)}><div className={styles.findRowTop}><span className={`badge badge-${SEV_CLASS[finding.severity]}`}>{finding.severity.toUpperCase()}</span><span className="mono" style={{ fontSize: 10, color: 'var(--tm)' }}>{finding.cwe ?? finding.owasp}</span></div><div style={{ fontSize: 12, marginTop: 4, fontWeight: 500 }}>{finding.title}</div><div style={{ fontSize: 11, color: 'var(--tm)', marginTop: 2 }}>{finding.target}</div></div>)}</div>
    <div className={styles.right}>{selected ? <FindingDetail finding={selected} /> : <div className={styles.empty}>Select a finding to view details</div>}</div></div>;
}
