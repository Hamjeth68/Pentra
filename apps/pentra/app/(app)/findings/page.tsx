'use client';

import { useEffect, useState, useCallback } from 'react';
import { api, ApiFinding, AttackStep, BlastRadius, FixAction, severityBadge } from '@/lib/api';
import styles from './findings.module.css';

// ── Attack Path ───────────────────────────────────────────────────────────────

function AttackPathPanel({ steps }: { steps: AttackStep[] }) {
  if (!steps.length) return null;
  return (
    <div className={styles.panel}>
      <div className={styles.panelTitle}>Attack Path</div>
      <div className={styles.chain}>
        {steps.map((s) => (
          <div key={s.step} className={styles.chainStep}>
            <div className={styles.chainDot}>{s.step}</div>
            <div className={styles.chainBody}>
              <div className={styles.chainHost}>{s.host}</div>
              <div className={styles.chainAction}>{s.action}</div>
              <div className={styles.chainResult}>{s.result}</div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

// ── Blast Radius ──────────────────────────────────────────────────────────────

function BlastRadiusPanel({ blast }: { blast: BlastRadius }) {
  const groups = [
    { label: 'Reachable Hosts', items: blast.reachable_hosts ?? [] },
    { label: 'Exposed Credentials', items: blast.exposed_creds ?? [] },
    { label: 'Data Stores', items: blast.data_stores ?? [] },
  ].filter((g) => g.items.length > 0);

  if (!groups.length) return null;
  return (
    <div className={styles.panel}>
      <div className={styles.panelTitle}>Blast Radius</div>
      {groups.map((g) => (
        <div key={g.label} className={styles.blastGroup}>
          <div className={styles.blastLabel}>{g.label}</div>
          {g.items.map((item, i) => (
            <div key={i} className={styles.blastItem}>{item}</div>
          ))}
        </div>
      ))}
    </div>
  );
}

// ── Fix Action Card ───────────────────────────────────────────────────────────

const STATUS_NEXT: Record<string, string | null> = {
  open: 'triaged', triaged: 'fixed', fixed: 'verified', verified: null,
};

const STATUS_LABEL: Record<string, string> = {
  open: 'Mark Triaged', triaged: 'Mark Fixed', fixed: 'Mark Verified',
};

function FixActionCard({
  finding,
  onStatusChange,
  onVerifyRun,
}: {
  finding: ApiFinding;
  onStatusChange: (id: string, status: string) => void;
  onVerifyRun: (runId: string) => void;
}) {
  const nextStatus = STATUS_NEXT[finding.status];
  const fa: FixAction | undefined = finding.fix_actions?.[0];

  return (
    <div className={styles.panel}>
      <div className={styles.panelTitle}>Remediation</div>
      <div className={styles.fixDesc}>{finding.remediation || 'No remediation details.'}</div>

      {fa && (
        <div className={styles.fixAction}>
          <span className="badge badge-info">{fa.fix_type}</span>
          <div className={styles.fixActionDesc}>{fa.description}</div>
          {fa.references.length > 0 && (
            <div className={styles.fixRefs}>
              {fa.references.map((r, i) =>
                /^https?:\/\//i.test(r) ? (
                  <a key={i} href={r} target="_blank" rel="noopener noreferrer" className={styles.fixRef}>{r}</a>
                ) : (
                  <span key={i} className={styles.fixRef}>{r}</span>
                ),
              )}
            </div>
          )}
        </div>
      )}

      <div className={styles.fixActions}>
        {nextStatus && (
          <button
            className="btn-sm btn-brand"
            onClick={() => onStatusChange(finding.id, nextStatus)}
          >
            {STATUS_LABEL[finding.status] ?? `→ ${nextStatus}`}
          </button>
        )}
        {finding.status === 'fixed' && (
          <button
            className="btn-sm btn-ghost"
            onClick={() => onVerifyRun(finding.run_id)}
          >
            ▶ Run Verify Scan
          </button>
        )}
      </div>
    </div>
  );
}

// ── Main Page ─────────────────────────────────────────────────────────────────

export default function FindingsPage() {
  const [findings, setFindings] = useState<ApiFinding[]>([]);
  const [selected, setSelected] = useState<ApiFinding | null>(null);
  const [loading, setLoading] = useState(true);
  const [demo, setDemo] = useState(false);
  const [sevFilter, setSevFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');

  const load = useCallback(async () => {
    try {
      const [health, data] = await Promise.all([
        api.health(),
        api.listFindings({ severity: sevFilter || undefined, status: statusFilter || undefined }),
      ]);
      setDemo(health.status === 'demo');
      setFindings(data);
    } catch {
      setDemo(true);
    } finally {
      setLoading(false);
    }
  }, [sevFilter, statusFilter]);

  useEffect(() => { load(); }, [load]);

  const handleStatusChange = async (id: string, status: string) => {
    try {
      const updated = await api.patchFinding(id, { status });
      setFindings((prev) => prev.map((f) => f.id === id ? updated : f));
      if (selected?.id === id) setSelected(updated);
    } catch (e) {
      alert(e instanceof Error ? e.message : 'Update failed');
    }
  };

  const handleVerifyRun = async (runId: string) => {
    try {
      const verifyRun = await api.verifyRun(runId);
      window.location.href = `/runs?run=${verifyRun.id}`;
    } catch (e) {
      alert(e instanceof Error ? e.message : 'Verify run failed');
    }
  };

  const counts = {
    critical: findings.filter((f) => f.severity === 'critical').length,
    high: findings.filter((f) => f.severity === 'high').length,
    medium: findings.filter((f) => f.severity === 'medium').length,
    low: findings.filter((f) => f.severity === 'low').length,
  };

  return (
    <div className={styles.page}>
      <div className={styles.pageHead}>
        <div>
          <h1 style={{ margin: 0, fontSize: 20, fontWeight: 700, color: 'var(--t1)' }}>Findings</h1>
          <div className={styles.sevCounts}>
            {counts.critical > 0 && <span className="badge badge-crit">{counts.critical} CRIT</span>}
            {counts.high > 0     && <span className="badge badge-high">{counts.high} HIGH</span>}
            {counts.medium > 0   && <span className="badge badge-warn">{counts.medium} MED</span>}
            {counts.low > 0      && <span className="badge badge-ok">{counts.low} LOW</span>}
          </div>
        </div>
        <div className={styles.filters}>
          <select value={sevFilter} onChange={(e) => setSevFilter(e.target.value)} className={styles.filter}>
            <option value="">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>
          <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} className={styles.filter}>
            <option value="">All statuses</option>
            <option value="open">Open</option>
            <option value="triaged">Triaged</option>
            <option value="fixed">Fixed</option>
            <option value="verified">Verified</option>
          </select>
        </div>
      </div>

      {demo && (
        <div className={styles.demoBanner}>Demo mode — showing example findings.</div>
      )}

      <div className={styles.split}>
        {/* List */}
        <div className={styles.list}>
          {loading ? (
            <div className={styles.empty}>Loading…</div>
          ) : findings.length === 0 ? (
            <div className={styles.empty}>No findings match the current filters.</div>
          ) : (
            findings.map((f) => (
              <button
                key={f.id}
                className={`${styles.findingRow} ${selected?.id === f.id ? styles.findingActive : ''}`}
                onClick={() => setSelected(f)}
              >
                <div style={{ display: 'flex', gap: 6, alignItems: 'center', marginBottom: 4 }}>
                  <span className={severityBadge(f.severity)}>{f.severity.toUpperCase()}</span>
                  {f.status !== 'open' && (
                    <span className="badge badge-info" style={{ fontSize: 10 }}>{f.status}</span>
                  )}
                </div>
                <div className={styles.findingTitle}>{f.title}</div>
              </button>
            ))
          )}
        </div>

        {/* Detail */}
        <div className={styles.detail}>
          {selected ? (
            <>
              <div className={styles.detailHead}>
                <span className={severityBadge(selected.severity)}>{selected.severity.toUpperCase()}</span>
                <h2 className={styles.detailTitle}>{selected.title}</h2>
                <p className={styles.detailDesc}>{selected.description}</p>
              </div>

              <AttackPathPanel steps={selected.attack_steps} />
              <BlastRadiusPanel blast={selected.blast_radius} />
              <FixActionCard
                finding={selected}
                onStatusChange={handleStatusChange}
                onVerifyRun={handleVerifyRun}
              />
            </>
          ) : (
            <div className={styles.empty} style={{ margin: 'auto' }}>
              Select a finding to see details.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
