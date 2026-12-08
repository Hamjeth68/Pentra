'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { api, ApiFinding, ApiRun, relativeTime, runTarget, statusBadge } from '@/lib/api';
import styles from './dashboard.module.css';

type DisplayFinding = ApiFinding & { runId: string; target: string };

export default function DashboardPage() {
  const [runs, setRuns] = useState<ApiRun[]>([]);
  const [findings, setFindings] = useState<DisplayFinding[]>([]);
  const [health, setHealth] = useState<'loading' | 'online' | 'demo' | 'offline'>('loading');
  const [error, setError] = useState('');

  useEffect(() => {
    let live = true;
    const load = async () => {
      try {
        const [healthResult, nextRuns] = await Promise.all([api.health(), api.listRuns()]);
        if (!live) return;
        setHealth(healthResult.status === 'ok' ? 'online' : healthResult.status === 'demo' ? 'demo' : 'offline');
        setRuns(nextRuns);
        const batches = await Promise.all(
          nextRuns.slice(0, 10).map(async (run) =>
            (await api.findings(run.id)).map((finding) => ({
              ...finding,
              runId: run.id,
              target: runTarget(run),
            }))
          )
        );
        if (live) setFindings(batches.flat());
        setError('');
      } catch (err) {
        if (live) {
          setHealth('demo');
          setError('');
        }
      }
    };
    load();
    const timer = window.setInterval(load, 5000);
    return () => {
      live = false;
      clearInterval(timer);
    };
  }, []);

  const active = runs.filter((run) => ['queued', 'provisioning', 'running', 'finalizing'].includes(run.status));
  const critical = findings.filter((f) => f.severity === 'critical').length;
  const high = findings.filter((f) => f.severity === 'high').length;

  return (
    <div>
      <div className="screen-header">
        <div className="screen-title">Dashboard</div>
        <span
          className={`badge badge-${
            health === 'online' ? 'done' : health === 'demo' ? 'info' : health === 'loading' ? 'running' : 'fail'
          }`}
        >
          API {health.toUpperCase()}
        </span>
      </div>

      {health === 'demo' && (
        <div
          className="section-card"
          style={{
            borderLeft: '4px solid var(--brand)',
            fontSize: 13,
            color: 'var(--t2)',
            padding: '12px 16px',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            marginBottom: 20,
          }}
        >
          <span>
            Previewing Pentra in <strong>Demo Mode</strong>. Start the FastAPI backend with{' '}
            <span className="mono">make dev</span> to execute live agentic scans.
          </span>
          <span className="badge badge-info">DEMO ACTIVE</span>
        </div>
      )}

      {error && (
        <div className="section-card" style={{ color: 'var(--crit)', marginBottom: 20 }}>
          Backend unavailable: {error}. Start it with <span className="mono">make dev</span>.
        </div>
      )}

      <div className="stats-row">
        <div className="stat-tile">
          <div className="stat-label">Active Scans</div>
          <div className="stat-value" style={{ color: 'var(--brand)' }}>
            {active.length}
          </div>
          <div className="stat-sub">queued or processing</div>
        </div>
        <div className="stat-tile">
          <div className="stat-label">Critical Findings</div>
          <div className="stat-value" style={{ color: 'var(--crit)' }}>
            {critical}
          </div>
          <div className="stat-sub">persisted vulnerabilities</div>
        </div>
        <div className="stat-tile">
          <div className="stat-label">High Severity</div>
          <div className="stat-value" style={{ color: 'var(--high)' }}>
            {high}
          </div>
          <div className="stat-sub">actionable issues</div>
        </div>
        <div className="stat-tile">
          <div className="stat-label">Total Runs</div>
          <div className="stat-value">{runs.length}</div>
          <div className="stat-sub">across all targets</div>
        </div>
      </div>

      <div className={styles.grid}>
        <div className="section-card">
          <div className="section-head">
            <h2>Recent Runs</h2>
            <Link href="/runs" className="link-sm">
              View all
            </Link>
          </div>
          {!runs.length ? (
            <div style={{ color: 'var(--tm)', padding: 12 }}>No runs yet.</div>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Run</th>
                  <th>Target</th>
                  <th>Status</th>
                  <th>Mode</th>
                  <th>Created</th>
                </tr>
              </thead>
              <tbody>
                {runs.slice(0, 6).map((run) => (
                  <tr key={run.id}>
                    <td>
                      <Link href={`/runs?run=${run.id}`} className="mono" style={{ color: 'var(--brand)' }}>
                        {run.id.slice(0, 10)}
                      </Link>
                    </td>
                    <td>{runTarget(run)}</td>
                    <td>
                      <span className={`badge badge-${statusBadge(run.status)}`}>
                        {run.status.toUpperCase()}
                      </span>
                    </td>
                    <td>{run.scan_mode}</td>
                    <td>{relativeTime(run.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        <div className="section-card">
          <div className="section-head">
            <h2>Recent Findings</h2>
            <Link href="/findings" className="link-sm">
              View all
            </Link>
          </div>
          {!findings.length ? (
            <div style={{ color: 'var(--tm)', padding: 12 }}>No findings persisted yet.</div>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Title</th>
                  <th>Target</th>
                </tr>
              </thead>
              <tbody>
                {findings.slice(0, 6).map((f) => (
                  <tr key={`${f.runId}:${f.id}`}>
                    <td>
                      <span
                        className={`badge badge-${
                          f.severity === 'critical' ? 'crit' : f.severity === 'medium' ? 'med' : f.severity
                        }`}
                      >
                        {f.severity.toUpperCase()}
                      </span>
                    </td>
                    <td style={{ fontWeight: 500 }}>{f.title}</td>
                    <td style={{ color: 'var(--tm)', fontSize: 12 }}>{f.target}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}
