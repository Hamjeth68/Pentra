'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { api } from '@/lib/api';
import styles from './NewScanModal.module.css';

interface Props { onClose: () => void }

export default function NewScanModal({ onClose }: Props) {
  const [target, setTarget] = useState('');
  const [mode, setMode] = useState('standard');
  const [budget, setBudget] = useState(2);
  const [authorized, setAuthorized] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const router = useRouter();

  const handleStart = async () => {
    if (!target.trim() || !authorized || submitting) return;
    setSubmitting(true);
    setError('');
    try {
      const run = await api.createRun({
        target: target.trim(),
        scanMode: mode as 'quick' | 'standard' | 'deep',
        maxBudgetUsd: budget,
      });
      window.dispatchEvent(new CustomEvent('pentra:run-created', { detail: run }));
      onClose();
      router.push(`/runs?run=${run.id}`);
      router.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not start scan');
      setSubmitting(false);
    }
  };

  return (
    <div className="modal-overlay open" onClick={(e) => e.target === e.currentTarget && onClose()}>
      <div className="modal">
        <div className="modal-title">New Scan</div>

        <div className={styles.warning}>
          ⚠ Only scan targets you are authorized to test. Unauthorized scanning is prohibited.
        </div>

        <div className="form-field">
          <label>Target</label>
          <input
            type="text"
            placeholder="https://example.com, 10.0.0.1, or /path/to/code"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && handleStart()}
            autoFocus
          />
        </div>

        <div className="form-field">
          <label>Scan Mode</label>
          <select value={mode} onChange={(e) => setMode(e.target.value)}>
            <option value="quick">Quick — fast coverage, ~5 min</option>
            <option value="standard">Standard — balanced depth, ~20 min</option>
            <option value="deep">Deep — thorough, 1–2 hours</option>
          </select>
        </div>

        <div className="form-field">
          <label>Max Budget ($)</label>
          <input type="number" value={budget} min="0.1" max="100" step="0.1"
            onChange={(e) => setBudget(Number(e.target.value))} />
        </div>

        <label style={{ display: 'flex', gap: 8, alignItems: 'flex-start', fontSize: 12, color: 'var(--t2)', marginBottom: 12 }}>
          <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
          I confirm I own this target or have explicit authorization to test it.
        </label>

        {error && <div style={{ color: 'var(--crit)', fontSize: 12, marginBottom: 12 }}>{error}</div>}

        <div className="modal-foot">
          <button className="btn-sm btn-ghost" onClick={onClose}>Cancel</button>
          <button className="btn-sm btn-brand" disabled={!target.trim() || !authorized || submitting} onClick={handleStart}>
            {submitting ? 'Starting…' : 'Start Scan'}
          </button>
        </div>
      </div>
    </div>
  );
}
