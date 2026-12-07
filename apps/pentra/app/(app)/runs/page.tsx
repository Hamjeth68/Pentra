'use client';

export const dynamic = 'force-dynamic';

import { Suspense, useEffect, useRef, useState, useCallback } from 'react';
import { useSearchParams, useRouter } from 'next/navigation';
import { api, ApiRun } from '@/lib/api';
import styles from './runs.module.css';

/* ── types ─────────────────────────────────────────────────── */

interface LogLine {
  id: number;
  type: 'log' | 'phase' | 'status' | 'finding' | 'done' | 'error' | 'heartbeat';
  text: string;
  ts: number;
}

/* ── helpers ────────────────────────────────────────────────── */

const PHASES = ['init', 'recon', 'exploit', 'report'];

function phaseIndex(phase: string) {
  const p = phase.toLowerCase();
  return PHASES.findIndex(x => p.includes(x));
}

function statusBadge(s: string) {
  const map: Record<string, string> = {
    pending: styles.badgePending,
    running: styles.badgeRunning,
    completed: styles.badgeDone,
    failed: styles.badgeFailed,
    cancelled: styles.badgeFailed,
  };
  return map[s] ?? styles.badgePending;
}

function fmtDuration(startedAt: string | null, finishedAt: string | null) {
  if (!startedAt) return '—';
  const end = finishedAt ? new Date(finishedAt) : new Date();
  const secs = Math.round((end.getTime() - new Date(startedAt).getTime()) / 1000);
  if (secs < 60) return `${secs}s`;
  return `${Math.floor(secs / 60)}m ${secs % 60}s`;
}

function fmtDate(d: string) {
  return new Date(d).toLocaleString(undefined, {
    month: 'short', day: 'numeric',
    hour: '2-digit', minute: '2-digit',
  });
}

/* ── PhaseStepper ───────────────────────────────────────────── */

function PhaseStepper({ currentPhase }: { currentPhase: number }) {
  return (
    <div className={styles.stepper}>
      {PHASES.map((p, i) => (
        <div
          key={p}
          className={[
            styles.stepItem,
            i < currentPhase ? styles.stepDone : '',
            i === currentPhase ? styles.stepActive : '',
          ].join(' ')}
        >
          <div className={styles.stepDot}>
            {i < currentPhase ? '✓' : i + 1}
          </div>
          <div className={styles.stepLabel}>{p}</div>
          {i < PHASES.length - 1 && <div className={styles.stepLine} />}
        </div>
      ))}
    </div>
  );
}

/* ── LiveLog ────────────────────────────────────────────────── */

function LiveLog({ runId, onPhase }: { runId: string; onPhase: (p: number) => void }) {
  const [lines, setLines] = useState<LogLine[]>([]);
  const [connected, setConnected] = useState(false);
  const bottomRef = useRef<HTMLDivElement>(null);
  const seqRef = useRef(0);

  useEffect(() => {
    // Same-origin, through the /api/backend proxy, so the stream reaches the
    // API with the viewer's Clerk cookie — identical to every other call.
    // EventSource can't attach an Authorization header, so it must not hit the
    // backend directly.
    const es = new EventSource(`/api/backend/v1/runs/${runId}/stream`);

    es.onopen = () => setConnected(true);

    const push = (type: LogLine['type'], text: string) => {
      setLines(prev => [...prev, { id: seqRef.current++, type, text, ts: Date.now() }]);
      bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
    };

    // Each event's data is a JSON payload like {type, ts, msg?/status?}.
    const text = (raw: string | undefined, fallback = ''): string => {
      if (!raw) return fallback;
      try {
        const p = JSON.parse(raw);
        return p.msg ?? p.status ?? p.phase ?? raw;
      } catch {
        return raw;
      }
    };

    es.addEventListener('log',     e => push('log', text(e.data)));
    es.addEventListener('phase',   e => {
      const label = text(e.data);
      push('phase', label);
      const idx = phaseIndex(label);
      if (idx >= 0) onPhase(idx);
    });
    es.addEventListener('status',  e => push('status', text(e.data)));
    es.addEventListener('finding', e => push('finding', text(e.data)));
    es.addEventListener('done',    e => { push('done', text(e.data, 'done')); es.close(); });
    es.addEventListener('error',   e => {
      // Fires for a server-sent error event (has data) and for a dropped
      // connection (no data).
      push('error', text((e as MessageEvent).data, 'stream disconnected'));
      es.close();
    });

    es.onerror = () => setConnected(false);

    return () => es.close();
  }, [runId, onPhase]);

  return (
    <div className={styles.log}>
      <div className={styles.logHeader}>
        <span>Live Output</span>
        <span className={connected ? styles.dotGreen : styles.dotGray} />
      </div>
      <div className={styles.logBody}>
        {lines.length === 0 && (
          <span className={styles.logEmpty}>Waiting for output…</span>
        )}
        {lines.map(l => (
          <div key={l.id} className={[styles.logLine, styles[`logLine_${l.type}`]].join(' ')}>
            <span className={styles.logTs}>
              {new Date(l.ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
            </span>
            <span className={styles.logText}>{l.text}</span>
          </div>
        ))}
        <div ref={bottomRef} />
      </div>
    </div>
  );
}

/* ── RunDetail ──────────────────────────────────────────────── */

function RunDetail({ run, onVerify }: { run: ApiRun; onVerify: () => void }) {
  const [phase, setPhase] = useState(-1);
  const handlePhase = useCallback((p: number) => setPhase(p), []);
  const isLive = ['queued', 'provisioning', 'running', 'verifying', 'finalizing'].includes(run.status);
  const [verifying, setVerifying] = useState(false);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const router = useRouter();

  async function handleVerify() {
    setVerifying(true);
    setVerifyError(null);
    try {
      const r = await api.verifyRun(run.id);
      router.push(`/runs?run=${r.id}`);
    } catch (e) {
      setVerifyError(e instanceof Error ? e.message : 'Could not start the verify scan.');
    } finally {
      setVerifying(false);
    }
  }

  const targets: string[] = run.params?.targets ?? [];
  const engType: string = run.engagement_type ?? 'standard';

  return (
    <div className={styles.detail}>
      {/* header */}
      <div className={styles.detailHeader}>
        <div>
          <div className={styles.detailTitle}>Run {run.id.slice(0, 8)}</div>
          <div className={styles.detailMeta}>
            <span className={[styles.badge, statusBadge(run.status)].join(' ')}>
              {run.status}
            </span>
            <span className={styles.metaItem}>{engType}</span>
            <span className={styles.metaItem}>{fmtDate(run.created_at)}</span>
            <span className={styles.metaItem}>⏱ {fmtDuration(run.started_at ?? null, run.ended_at ?? null)}</span>
          </div>
        </div>
        {run.status === 'completed' && !run.verify_of_run_id && (
          <button
            className={styles.verifyBtn}
            onClick={handleVerify}
            disabled={verifying}
          >
            {verifying ? 'Starting…' : '▶ Run Verify Scan'}
          </button>
        )}
      </div>

      {/* targets */}
      {targets.length > 0 && (
        <div className={styles.targets}>
          {targets.map(t => (
            <span key={t} className={styles.targetChip}>{t}</span>
          ))}
        </div>
      )}

      {/* phase stepper for live runs */}
      {isLive && <PhaseStepper currentPhase={phase} />}

      {/* live log */}
      {isLive && <LiveLog runId={run.id} onPhase={handlePhase} />}

      {/* completed — show summary */}
      {run.status === 'completed' && (
        <div className={styles.completedNote}>
          Scan completed. View findings on the{' '}
          <a href="/findings">Findings</a> page.
        </div>
      )}

      {verifyError && (
        <div className={styles.errorBox} role="alert">{verifyError}</div>
      )}

      {/* error state */}
      {run.status === 'failed' && run.error && (
        <div className={styles.errorBox}>{run.error}</div>
      )}
    </div>
  );
}

/* ── RunRow ─────────────────────────────────────────────────── */

function RunRow({
  run,
  active,
  onClick,
}: {
  run: ApiRun;
  active: boolean;
  onClick: () => void;
}) {
  return (
    <button
      className={[styles.runRow, active ? styles.runRowActive : ''].join(' ')}
      onClick={onClick}
    >
      <div className={styles.runRowTop}>
        <span className={[styles.badge, statusBadge(run.status)].join(' ')}>
          {run.status}
        </span>
        {run.verify_of_run_id && (
          <span className={styles.verifyTag}>verify</span>
        )}
      </div>
      <div className={styles.runId}>{run.id.slice(0, 8)}</div>
      <div className={styles.runMeta}>
        {(run.engagement_type ?? 'standard')} · {fmtDate(run.created_at)}
      </div>
      {(run.params?.targets as string[] | undefined)?.slice(0, 1).map(t => (
        <div key={t} className={styles.runTarget}>{t}</div>
      ))}
    </button>
  );
}

/* ── Page ───────────────────────────────────────────────────── */

function RunsView() {
  const searchParams = useSearchParams();
  const router = useRouter();
  const selectedId = searchParams.get('run');

  const [runs, setRuns] = useState<ApiRun[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let live = true;
    async function load() {
      try {
        const data = await api.listRuns();
        if (live) setRuns(data);
      } finally {
        if (live) setLoading(false);
      }
    }
    load();
    const t = setInterval(load, 8000);
    return () => { live = false; clearInterval(t); };
  }, []);

  const selected = runs.find(r => r.id === selectedId) ?? runs[0] ?? null;

  function select(id: string) {
    router.push(`/runs?run=${id}`);
  }

  return (
    <div className={styles.page}>
      {/* sidebar */}
      <aside className={styles.sidebar}>
        <div className={styles.sidebarHeader}>Runs</div>
        {loading && <div className={styles.sidebarEmpty}>Loading…</div>}
        {!loading && runs.length === 0 && (
          <div className={styles.sidebarEmpty}>No runs yet.</div>
        )}
        {runs.map(r => (
          <RunRow
            key={r.id}
            run={r}
            active={r.id === (selected?.id ?? '')}
            onClick={() => select(r.id)}
          />
        ))}
      </aside>

      {/* main */}
      <main className={styles.main}>
        {selected ? (
          <RunDetail key={selected.id} run={selected} onVerify={() => {}} />
        ) : (
          <div className={styles.empty}>Select a run to view details.</div>
        )}
      </main>
    </div>
  );
}

// useSearchParams() needs a Suspense boundary or the production build fails.
export default function RunsPage() {
  return (
    <Suspense>
      <RunsView />
    </Suspense>
  );
}
