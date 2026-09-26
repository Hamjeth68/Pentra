'use client';

import { useEffect, useState } from 'react';
import { members } from '@/lib/data';
import { api, LlmModel } from '@/lib/api';
import styles from './settings.module.css';

const TABS = ['General', 'API Keys', 'Members', 'Integrations', 'Billing', 'AI Model'];

const INTEGRATIONS = [
  { name: 'GitHub', desc: 'Sync findings to GitHub Issues', connected: true },
  { name: 'Slack', desc: 'Send scan notifications to Slack', connected: true },
  { name: 'Jira', desc: 'Create Jira tickets from findings', connected: false },
  { name: 'PagerDuty', desc: 'Alert on critical findings', connected: false },
  { name: 'Splunk', desc: 'Export findings to Splunk SIEM', connected: false },
];

export default function SettingsPage() {
  const [tab, setTab] = useState('General');
  const [selectedModel, setSelectedModel] = useState('');
  const [models, setModels] = useState<LlmModel[]>([]);
  const [modelMessage, setModelMessage] = useState('');
  const [savingModel, setSavingModel] = useState(false);
  const [apiKeyVisible, setApiKeyVisible] = useState(false);

  useEffect(() => {
    Promise.all([api.llmModels(), api.llmConfig()])
      .then(([catalogue, config]) => { setModels(catalogue); setSelectedModel(config.model_id); })
      .catch((error) => setModelMessage(`Could not load model configuration: ${error.message}`));
  }, []);

  const saveModel = async () => {
    const model = models.find((item) => item.model_id === selectedModel);
    if (!model) return;
    setSavingModel(true); setModelMessage('');
    try {
      const provider = model.tier === 'free' ? 'platform' : model.provider;
      await api.updateLlmConfig(provider, model.model_id);
      setModelMessage('Model configuration saved.');
    } catch (error) { setModelMessage(error instanceof Error ? error.message : 'Could not save model'); }
    finally { setSavingModel(false); }
  };

  return (
    <div>
      <div className="screen-header">
        <div className="screen-title">Settings</div>
      </div>

      <div className={styles.tabRow}>
        {TABS.map((t) => (
          <button
            key={t}
            className={`${styles.tabBtn} ${tab === t ? styles.tabActive : ''}`}
            onClick={() => setTab(t)}
          >
            {t}
          </button>
        ))}
      </div>

      {/* GENERAL */}
      {tab === 'General' && (
        <div className="section-card">
          <div className="section-head"><h2>Organization</h2></div>
          <div className="form-field">
            <label>Organization Name</label>
            <input type="text" defaultValue="Acme Corp" />
          </div>
          <div className="form-field">
            <label>Slug</label>
            <input type="text" defaultValue="acme-corp" />
          </div>
          <div className="form-field">
            <label>Primary Contact Email</label>
            <input type="email" defaultValue="security@acme-corp.com" />
          </div>
          <div style={{ marginTop: 8 }}>
            <button className="btn-sm btn-brand">Save Changes</button>
          </div>
        </div>
      )}

      {/* API KEYS */}
      {tab === 'API Keys' && (
        <div className="section-card">
          <div className="section-head">
            <h2>API Keys</h2>
            <button className="btn-sm btn-brand">+ New Key</button>
          </div>
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Key</th>
                <th>Created</th>
                <th>Last Used</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td style={{ color: 'var(--t1)', fontWeight: 500 }}>CI/CD Pipeline</td>
                <td>
                  <span className="mono" style={{ fontSize: 11 }}>
                    {apiKeyVisible ? 'ptk_live_7xk9mN2pQr4wHv8jLs3tYu5a' : 'ptk_live_••••••••••••••••••••'}
                  </span>
                  <button
                    style={{ marginLeft: 8, fontSize: 11, color: 'var(--brand)', background: 'none' }}
                    onClick={() => setApiKeyVisible(!apiKeyVisible)}
                  >
                    {apiKeyVisible ? 'Hide' : 'Show'}
                  </button>
                </td>
                <td style={{ fontSize: 12 }}>2024-03-15</td>
                <td style={{ fontSize: 12 }}>2 hours ago</td>
                <td>
                  <button className="btn-sm btn-danger" style={{ fontSize: 11 }}>Revoke</button>
                </td>
              </tr>
              <tr>
                <td style={{ color: 'var(--t1)', fontWeight: 500 }}>Local Dev</td>
                <td>
                  <span className="mono" style={{ fontSize: 11 }}>ptk_live_••••••••••••••••••••</span>
                </td>
                <td style={{ fontSize: 12 }}>2024-06-01</td>
                <td style={{ fontSize: 12 }}>1 week ago</td>
                <td>
                  <button className="btn-sm btn-danger" style={{ fontSize: 11 }}>Revoke</button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      )}

      {/* MEMBERS */}
      {tab === 'Members' && (
        <div className="section-card">
          <div className="section-head">
            <h2>Members ({members.length})</h2>
            <button className="btn-sm btn-brand">Invite Member</button>
          </div>
          <table>
            <thead>
              <tr>
                <th>Member</th>
                <th>Role</th>
                <th>Joined</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {members.map((m, i) => (
                <tr key={i}>
                  <td>
                    <div className={styles.memberCell}>
                      <div className={styles.memberAvatar}>{m.initials}</div>
                      <div>
                        <div style={{ fontWeight: 500, color: 'var(--t1)', fontSize: 13 }}>{m.name}</div>
                        <div style={{ fontSize: 11, color: 'var(--tm)' }}>{m.email}</div>
                      </div>
                    </div>
                  </td>
                  <td>
                    <span className={`badge ${m.role === 'Admin' ? 'badge-running' : m.role === 'Viewer' ? 'badge-info' : 'badge-done'}`}>
                      {m.role.toUpperCase()}
                    </span>
                  </td>
                  <td style={{ fontSize: 12 }}>{m.joined}</td>
                  <td>
                    <button className="btn-sm btn-ghost" style={{ fontSize: 11 }}>
                      {m.role === 'Admin' ? 'Demote' : 'Promote'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* INTEGRATIONS */}
      {tab === 'Integrations' && (
        <div className="section-card">
          <div className="section-head"><h2>Integrations</h2></div>
          <div className={styles.integList}>
            {INTEGRATIONS.map((intg) => (
              <div key={intg.name} className={styles.integRow}>
                <div className={styles.integIcon}>{intg.name[0]}</div>
                <div className={styles.integInfo}>
                  <div style={{ fontWeight: 600, color: 'var(--t1)', fontSize: 13 }}>{intg.name}</div>
                  <div style={{ fontSize: 12, color: 'var(--tm)' }}>{intg.desc}</div>
                </div>
                <button className={`btn-sm ${intg.connected ? 'btn-ghost' : 'btn-brand'}`}>
                  {intg.connected ? 'Disconnect' : 'Connect'}
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* BILLING */}
      {tab === 'Billing' && (
        <div>
          <div className="section-card">
            <div className="section-head"><h2>Current Plan</h2></div>
            <div className={styles.planCard}>
              <div className={styles.planBadge}>Enterprise</div>
              <div className={styles.planName}>Enterprise Plan</div>
              <div className={styles.planPrice}>$2,400<span>/mo</span></div>
              <div className={styles.planFeatures}>
                <div className={styles.planFeature}>✓ Unlimited scans</div>
                <div className={styles.planFeature}>✓ Up to 25 team members</div>
                <div className={styles.planFeature}>✓ PDF/DOCX reports</div>
                <div className={styles.planFeature}>✓ Priority support</div>
                <div className={styles.planFeature}>✓ SSO / SAML</div>
              </div>
              <button className="btn-sm btn-ghost">Manage Billing</button>
            </div>
          </div>

          <div className="section-card">
            <div className="section-head"><h2>Usage This Month</h2></div>
            <div className="stats-row" style={{ gridTemplateColumns: 'repeat(3,1fr)' }}>
              <div className="stat-tile">
                <div className="stat-label">Scans Run</div>
                <div className="stat-value">47</div>
                <div className="stat-sub">of unlimited</div>
              </div>
              <div className="stat-tile">
                <div className="stat-label">LLM Cost</div>
                <div className="stat-value">$214</div>
                <div className="stat-sub">plan-included</div>
              </div>
              <div className="stat-tile">
                <div className="stat-label">Findings</div>
                <div className="stat-value">312</div>
                <div className="stat-sub">this month</div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* AI MODEL */}
      {tab === 'AI Model' && (
        <div className="section-card">
          <div className="section-head"><h2>AI Model Selection</h2></div>
          <p style={{ fontSize: 13, color: 'var(--t2)', marginBottom: 16, lineHeight: 1.6 }}>
            Choose the LLM that powers Pentra&apos;s pentesting agents. Different models offer
            different trade-offs between speed, cost, and reasoning quality.
          </p>

          <div className={styles.modelGrid}>
            {models.map((m) => (
              <div
                key={m.model_id}
                className={`${styles.modelCard} ${selectedModel === m.model_id ? styles.modelCardActive : ''}`}
                onClick={() => setSelectedModel(m.model_id)}
              >
                <div className={styles.modelRadio}>
                  {selectedModel === m.model_id ? '●' : '○'}
                </div>
                <div>
                  <div style={{ fontWeight: 600, color: 'var(--t1)', fontSize: 13 }}>{m.display_name}</div>
                  <div style={{ fontSize: 11, color: 'var(--tm)', marginTop: 2 }}>
                    {m.provider} · {m.tier} · {m.context_k}k context
                  </div>
                </div>
              </div>
            ))}
          </div>
          {modelMessage && <div style={{ marginTop: 12, color: modelMessage.includes('saved') ? 'var(--low)' : 'var(--crit)', fontSize: 12 }}>{modelMessage}</div>}
          <div style={{ marginTop: 16 }}>
            <button className="btn-sm btn-brand" disabled={!selectedModel || savingModel} onClick={saveModel}>{savingModel ? 'Saving…' : 'Save Model'}</button>
          </div>
        </div>
      )}
    </div>
  );
}
