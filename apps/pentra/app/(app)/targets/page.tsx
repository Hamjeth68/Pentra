'use client';

import { useEffect, useState, useCallback } from 'react';
import { api, ApiTarget } from '@/lib/api';
import styles from './targets.module.css';

const ASSET_ICONS: Record<string, string> = {
  web_app: '🌐', network: '🔌', repo: '📦', ad: '🏢', cloud: '☁️', mobile: '📱',
};

export default function TargetsPage() {
  const [targets, setTargets] = useState<ApiTarget[]>([]);
  const [loading, setLoading] = useState(true);
  const [addValue, setAddValue] = useState('');
  const [adding, setAdding] = useState(false);
  const [addError, setAddError] = useState('');
  const [demo, setDemo] = useState(false);

  const load = useCallback(async () => {
    try {
      const [health, data] = await Promise.all([api.health(), api.listTargets()]);
      setDemo(health.status === 'demo');
      setTargets(data);
    } catch {
      setDemo(true);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  const handleAdd = async () => {
    const v = addValue.trim();
    if (!v || adding) return;
    setAdding(true);
    setAddError('');
    try {
      const t = await api.createTarget({ value: v });
      setTargets((prev) => [t, ...prev]);
      setAddValue('');
    } catch (e) {
      setAddError(e instanceof Error ? e.message : 'Failed to add target');
    } finally {
      setAdding(false);
    }
  };

  const handleVerify = async (id: string) => {
    try {
      const updated = await api.verifyTarget(id);
      setTargets((prev) => prev.map((t) => t.id === id ? updated : t));
    } catch (e) {
      alert(e instanceof Error ? e.message : 'Verify failed');
    }
  };

  const handleDelete = async (id: string, value: string) => {
    if (!confirm(`Delete target "${value}"? This cannot be undone.`)) return;
    try {
      await api.deleteTarget(id);
      setTargets((prev) => prev.filter((t) => t.id !== id));
    } catch (e) {
      alert(e instanceof Error ? e.message : 'Delete failed');
    }
  };

  return (
    <div className={styles.page}>
      <div className="screen-header">
        <h1>Targets</h1>
        <p>Assets in scope for security testing. Only verified targets can be used in production scans.</p>
      </div>

      {demo && (
        <div className={styles.demoBanner}>Demo mode — showing example targets.</div>
      )}

      {/* Add target */}
      <div className={styles.addCard}>
        <input
          type="text"
          placeholder="https://example.com, 10.0.0.1/24, /path/to/repo, or domain.com"
          value={addValue}
          onChange={(e) => setAddValue(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && handleAdd()}
          className={styles.addInput}
        />
        <button
          className="btn-sm btn-brand"
          disabled={!addValue.trim() || adding}
          onClick={handleAdd}
        >
          {adding ? 'Adding…' : '+ Register Target'}
        </button>
      </div>
      {addError && <div className={styles.addError}>{addError}</div>}

      {/* Table */}
      {loading ? (
        <div className={styles.empty}>Loading…</div>
      ) : targets.length === 0 ? (
        <div className={styles.empty}>No targets yet. Register one above.</div>
      ) : (
        <div className={styles.tableWrap}>
          <table className={styles.table}>
            <thead>
              <tr>
                <th>Target</th>
                <th>Type</th>
                <th>Ownership</th>
                <th>Runs</th>
                <th>Added</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {targets.map((t) => (
                <tr key={t.id}>
                  <td>
                    <span className={styles.targetValue}>
                      {ASSET_ICONS[t.asset_type] ?? '🎯'} {t.value}
                    </span>
                  </td>
                  <td>
                    <span className="badge badge-info">{t.asset_type.replace('_', ' ')}</span>
                  </td>
                  <td>
                    {t.verified ? (
                      <span className={styles.verified}>✓ Verified</span>
                    ) : (
                      <button
                        className={styles.verifyBtn}
                        onClick={() => handleVerify(t.id)}
                      >
                        Verify ownership
                      </button>
                    )}
                  </td>
                  <td className={styles.runCount}>{t.run_count}</td>
                  <td className={styles.date}>
                    {new Date(t.created_at).toLocaleDateString()}
                  </td>
                  <td>
                    <button
                      className={styles.deleteBtn}
                      onClick={() => handleDelete(t.id, t.value)}
                      title="Delete target"
                    >
                      ✕
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
