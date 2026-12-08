'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { api } from '@/lib/api';
import styles from './NewScanModal.module.css';

interface Props { onClose: () => void }

const ENGAGEMENT_TYPES = [
  { value: 'standard',          label: 'Standard',            desc: 'Full-spectrum web / API / network assessment' },
  { value: 'continuous',        label: 'Continuous',          desc: 'Ongoing re-scan as target changes' },
  { value: 'ad_password_audit', label: 'AD Password Audit',   desc: 'Active Directory credential hygiene check' },
  { value: 'phishing_impact',   label: 'Phishing Impact',     desc: 'Simulate post-phish lateral movement' },
  { value: 'network_seg',       label: 'Network Segmentation',desc: 'Verify firewall rules and VLAN isolation' },
  { value: 'insider_threat',    label: 'Insider Threat',      desc: 'Assess damage from a compromised internal account' },
];

export default function NewScanModal({ onClose }: Props) {
  const [target, setTarget]           = useState('');
  const [mode, setMode]               = useState('standard');
  const [engagement, setEngagement]   = useState('standard');
  const [budget, setBudget]           = useState(5);
  const [instruction, setInstruction] = useState('');
  const [authorized, setAuthorized]   = useState(false);
  const [submitting, setSubmitting]   = useState(false);
  const [error, setError]             = useState('');
  const router = useRouter();

  const handleStart = async () => {
    if (!target.trim() || !authorized || submitting) return;
    setSubmitting(true);
    setError('');
    try {
      const run = await api.createRun({
        target: target.trim(),
        scanMode: mode as 'quick' | 'standard' | 'deep',
        engagementType: engagement,
        instruction: instruction.trim() || undefined,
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
      <div className="modal" style={{ maxWidth: 520, width: '100%' }}>
        <div className="modal-title">New Scan</div>

        <div className={styles.warning}>
          ⚠ Only scan targets you are authorized to test. Unauthorized scanning is prohibited and may be illegal.
        </div>

        <div className="form-field">
          <label>Target</label>
          <input
            type="text"
            placeholder="https://example.com, 10.0.0.1/24, or /path/to/code"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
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
          <label>Engagement Type</label>
          <select value={engagement} onChange={(e) => setEngagement(e.target.value)}>
            {ENGAGEMENT_TYPES.map((et) => (
              <option key={et.value} value={et.value}>{et.label}</option>
            ))}
          </select>
          <div className={styles.hint}>
            {ENGAGEMENT_TYPES.find((et) => et.value === engagement)?.desc}
          </div>
        </div>

        <div className="form-field">
          <label>Custom Instructions <span style={{ fontWeight: 400, color: 'var(--t3)' }}>(optional)</span></label>
          <textarea
            rows={2}
            placeholder="e.g. Focus on authentication endpoints and JWT handling"
            value={instruction}
            onChange={(e) => setInstruction(e.target.value)}
            style={{ resize: 'vertical', fontFamily: 'inherit', fontSize: 13 }}
          />
        </div>

        <div className="form-field">
          <label>Max Budget ($)</label>
          <input
            type="number"
            value={budget}
            min="0.1"
            max="200"
            step="0.5"
            onChange={(e) => setBudget(Number(e.target.value))}
          />
        </div>

        <label style={{ display: 'flex', gap: 8, alignItems: 'flex-start', fontSize: 12, color: 'var(--t2)', marginBottom: 12 }}>
          <input
            type="checkbox"
            checked={authorized}
            onChange={(e) => setAuthorized(e.target.checked)}
            style={{ marginTop: 2 }}
          />
          I confirm I own this target or have explicit written authorization to perform security testing on it.
        </label>

        {error && (
          <div style={{ color: 'var(--crit)', fontSize: 12, marginBottom: 12 }}>{error}</div>
        )}

        <div className="modal-foot">
          <button className="btn-sm btn-ghost" onClick={onClose}>Cancel</button>
          <button
            className="btn-sm btn-brand"
            disabled={!target.trim() || !authorized || submitting}
            onClick={handleStart}
          >
            {submitting ? 'Starting…' : 'Start Scan'}
          </button>
        </div>
      </div>
    </div>
  );
}
