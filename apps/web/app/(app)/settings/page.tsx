'use client';

import { Show, UserProfile } from '@clerk/nextjs';
import { useEffect, useState } from 'react';
import { api, LlmModel } from '@/lib/api';
import styles from './settings.module.css';

const TABS = ['Account', 'AI Model', 'Platform'];

export default function SettingsPage() {
  const [tab, setTab] = useState('Account');
  const [selectedModel, setSelectedModel] = useState('');
  const [models, setModels] = useState<LlmModel[]>([]);
  const [message, setMessage] = useState('');
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (tab !== 'AI Model' || models.length) return;
    Promise.all([api.llmModels(), api.llmConfig()])
      .then(([catalogue, config]) => {
        setModels(catalogue);
        setSelectedModel(config.model_id);
        setMessage('');
      })
      .catch((error: Error) => setMessage(`Could not load model configuration: ${error.message}`));
  }, [tab, models.length]);

  const saveModel = async () => {
    const model = models.find((item) => item.model_id === selectedModel);
    if (!model) return;
    setSaving(true);
    setMessage('');
    try {
      await api.updateLlmConfig(model.tier === 'free' ? 'platform' : model.provider, model.model_id);
      setMessage('Model configuration saved.');
    } catch (error) {
      setMessage(error instanceof Error ? error.message : 'Could not save model');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div>
      <div className="screen-header"><div className="screen-title">Settings</div></div>
      <div className={styles.tabRow}>
        {TABS.map((item) => (
          <button key={item} className={`${styles.tabBtn} ${tab === item ? styles.tabActive : ''}`} onClick={() => setTab(item)}>{item}</button>
        ))}
      </div>

      {tab === 'Account' && (
        <Show when="signed-in">
          <UserProfile routing="hash" appearance={{ elements: { rootBox: { width: '100%' }, cardBox: { width: '100%' } } }} />
        </Show>
      )}

      {tab === 'AI Model' && (
        <div className="section-card">
          <div className="section-head"><h2>AI model</h2></div>
          <p style={{ fontSize: 13, color: 'var(--t2)', marginBottom: 16, lineHeight: 1.6 }}>
            Choose the model used by the scan worker. Provider credentials remain server-side.
          </p>
          <div className={styles.modelGrid}>
            {models.map((model) => (
              <button key={model.model_id} type="button" className={`${styles.modelCard} ${selectedModel === model.model_id ? styles.modelCardActive : ''}`} onClick={() => setSelectedModel(model.model_id)}>
                <div className={styles.modelRadio}>{selectedModel === model.model_id ? '●' : '○'}</div>
                <div><div style={{ fontWeight: 600, color: 'var(--t1)', fontSize: 13 }}>{model.display_name}</div><div style={{ fontSize: 11, color: 'var(--tm)', marginTop: 2 }}>{model.provider} · {model.tier} · {model.context_k}k context</div></div>
              </button>
            ))}
          </div>
          {message && <div style={{ marginTop: 12, color: message.includes('saved') ? 'var(--low)' : 'var(--crit)', fontSize: 12 }}>{message}</div>}
          <div style={{ marginTop: 16 }}><button className="btn-sm btn-brand" disabled={!selectedModel || saving} onClick={saveModel}>{saving ? 'Saving…' : 'Save model'}</button></div>
        </div>
      )}

      {tab === 'Platform' && (
        <div className="section-card">
          <div className="section-head"><h2>Platform status</h2></div>
          <p style={{ fontSize: 13, color: 'var(--t2)', lineHeight: 1.7 }}>
            Pentra is currently a private beta. Team management, API keys, billing, and third-party integrations are not enabled in this build. Authentication and account security are managed by Clerk.
          </p>
        </div>
      )}
    </div>
  );
}
