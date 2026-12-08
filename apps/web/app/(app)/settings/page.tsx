'use client';

import { Show, UserProfile } from '@clerk/nextjs';
import { useEffect, useState } from 'react';
import { api, LlmBalance, LlmConfig, LlmModel, PlatformApiKey } from '@/lib/api';
import styles from './settings.module.css';

const TABS = ['Account', 'AI Model', 'API Keys', 'Platform'];

const PROVIDERS = [
  { id: 'openrouter', label: 'OpenRouter', placeholder: 'sk-or-v1-…', hint: 'One key for models from many vendors.' },
  { id: 'anthropic', label: 'Anthropic', placeholder: 'sk-ant-…', hint: 'Claude models, billed by Anthropic.' },
  { id: 'openai', label: 'OpenAI', placeholder: 'sk-…', hint: 'GPT models, billed by OpenAI.' },
  { id: 'google', label: 'Google', placeholder: 'AIza…', hint: 'Gemini models, billed by Google AI Studio.' },
  { id: 'groq', label: 'Groq', placeholder: 'gsk_…', hint: 'Fast open models with a free tier. Get a key at console.groq.com.' },
] as const;

type Notice = { ok: boolean; text: string } | null;

export default function SettingsPage() {
  const [tab, setTab] = useState('Account');
  const [models, setModels] = useState<LlmModel[]>([]);
  const [config, setConfig] = useState<LlmConfig | null>(null);
  const [provider, setProvider] = useState<string>('openrouter');
  const [keyVal, setKeyVal] = useState('');
  const [busy, setBusy] = useState<'' | 'key' | 'model' | 'test'>('');
  const [notice, setNotice] = useState<Notice>(null);
  const [balance, setBalance] = useState<LlmBalance | null>(null);

  useEffect(() => {
    if (tab !== 'AI Model' || models.length) return;
    Promise.all([api.llmModels(), api.llmConfig()])
      .then(([catalogue, cfg]) => {
        setModels(catalogue);
        setConfig(cfg);
        if (cfg.provider !== 'platform') setProvider(cfg.provider);
      })
      .catch((error: Error) => setNotice({ ok: false, text: `Could not load model configuration: ${error.message}` }));
  }, [tab, models.length]);

  const meta = PROVIDERS.find((p) => p.id === provider)!;
  const hasKey = config?.saved_key_providers?.includes(provider) ?? false;
  const isActive = config?.provider === provider;
  const activeModel = models.find((m) => m.model_id === config?.model_id);
  const activeLabel = PROVIDERS.find((p) => p.id === config?.provider)?.label ?? 'Platform';
  const providerModels = models.filter((m) => m.provider === provider);

  useEffect(() => {
    setBalance(null);
    if (tab !== 'AI Model' || provider !== 'openrouter' || !hasKey) return;
    api.llmBalance(provider).then(setBalance).catch(() => setBalance(null));
  }, [tab, provider, hasKey]);

  const removeKey = async () => {
    if (!window.confirm(`Remove the saved ${meta.label} key?`)) return;
    setBusy('key');
    setNotice(null);
    try {
      setConfig(await api.removeLlmKey(provider));
      setNotice({ ok: true, text: `${meta.label} key removed.` });
    } catch (error) {
      setNotice({ ok: false, text: error instanceof Error ? error.message : 'Could not remove key' });
    } finally {
      setBusy('');
    }
  };

  const runTest = async () => {
    setBusy('test');
    try {
      const r = await api.testLlmKey();
      setNotice({ ok: true, text: `Connected to ${r.provider} (${r.response_ms} ms). Scans will use ${r.model_id}.` });
    } catch (error) {
      setNotice({ ok: false, text: error instanceof Error ? error.message : 'Test failed' });
    } finally {
      setBusy('');
    }
  };

  const saveKey = async () => {
    const key = keyVal.trim();
    if (!key) return;
    setBusy('key');
    setNotice(null);
    try {
      setConfig(await api.saveLlmKey(provider, key));
      setKeyVal('');
    } catch (error) {
      setNotice({ ok: false, text: error instanceof Error ? error.message : 'Could not save key' });
      setBusy('');
      return;
    }
    await runTest();
  };

  const selectModel = async (modelId: string) => {
    setBusy('model');
    setNotice(null);
    try {
      setConfig(await api.updateLlmConfig(provider, modelId));
      setNotice({ ok: true, text: 'Model saved.' });
    } catch (error) {
      setNotice({ ok: false, text: error instanceof Error ? error.message : 'Could not save model' });
    } finally {
      setBusy('');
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
          <div className="section-head"><h2>AI provider</h2></div>
          <p style={{ fontSize: 13, color: 'var(--t2)', marginBottom: 16, lineHeight: 1.6 }}>
            Scans run on <strong>{activeModel?.display_name ?? config?.model_id ?? '—'}</strong> via {activeLabel}
            {config?.has_key ? ` · key ${config.key_preview}` : ' · no key saved'}
          </p>

          <div className={styles.tabRow} style={{ marginBottom: 16 }}>
            {PROVIDERS.map((p) => (
              <button
                key={p.id}
                className={`${styles.tabBtn} ${provider === p.id ? styles.tabActive : ''}`}
                onClick={() => { setProvider(p.id); setKeyVal(''); setNotice(null); }}
              >
                {p.label}
                {config?.saved_key_providers?.includes(p.id) ? ' ✓' : ''}
                {config?.provider === p.id ? ' (active)' : ''}
              </button>
            ))}
          </div>

          <div style={{ fontWeight: 600, color: 'var(--t1)', fontSize: 13, marginBottom: 4 }}>{meta.label} API key</div>
          <p style={{ fontSize: 12, color: 'var(--t2)', marginBottom: 8, lineHeight: 1.6 }}>
            {meta.hint}{' '}
            {hasKey ? 'A key is saved. Paste a new one to replace it.' : 'Paste your key and save — it becomes the active provider.'}{' '}
            Keys are encrypted at rest.
          </p>
          <div style={{ display: 'flex', gap: 8, marginBottom: 8 }}>
            <input
              type="password"
              placeholder={meta.placeholder}
              value={keyVal}
              onChange={(e) => setKeyVal(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && saveKey()}
              autoComplete="off"
              style={{ flex: 1, minWidth: 0, padding: '8px 10px', borderRadius: 8, border: '1px solid var(--border, #333)', background: 'transparent', color: 'var(--t1)', fontSize: 13 }}
            />
            <button className="btn-sm btn-brand" disabled={!keyVal.trim() || busy !== ''} onClick={saveKey}>
              {busy === 'key' ? 'Saving…' : 'Save key'}
            </button>
            {isActive && hasKey && (
              <button className="btn-sm" disabled={busy !== ''} onClick={runTest}>
                {busy === 'test' ? 'Testing…' : 'Test'}
              </button>
            )}
            {hasKey && <button className="btn-sm" disabled={busy !== ''} onClick={removeKey}>Remove</button>}
          </div>
          {balance?.supported && (
            <div style={{ fontSize: 12, marginBottom: 8, color: (balance.remaining_usd ?? 0) > 0 ? 'var(--t2)' : 'var(--crit)' }}>
              Balance: ${balance.remaining_usd?.toFixed(2)} remaining (${balance.total_usage_usd?.toFixed(2)} used of ${balance.total_credits_usd?.toFixed(2)})
              {balance.is_free_tier ? ' · free tier' : ''}
              {(balance.remaining_usd ?? 0) <= 0 && ' — add credits at openrouter.ai/settings/credits before scanning.'}
            </div>
          )}
          {notice && <div style={{ marginBottom: 12, color: notice.ok ? 'var(--low)' : 'var(--crit)', fontSize: 12 }}>{notice.text}</div>}

          <div style={{ fontWeight: 600, color: 'var(--t1)', fontSize: 13, margin: '16px 0 4px' }}>{meta.label} models</div>
          <p style={{ fontSize: 12, color: 'var(--t2)', marginBottom: 8 }}>
            {hasKey ? 'Pick the model scans should use.' : `Save a ${meta.label} key above to use these models.`}
          </p>
          <div className={styles.modelGrid}>
            {providerModels.map((model) => {
              const active = isActive && config?.model_id === model.model_id;
              const price = model.cost_per_1m_input === 0 ? 'free' : `$${model.cost_per_1m_input}/$${model.cost_per_1m_output} per 1M`;
              return (
                <button
                  key={model.model_id}
                  type="button"
                  className={`${styles.modelCard} ${active ? styles.modelCardActive : ''}`}
                  onClick={() => !active && selectModel(model.model_id)}
                  disabled={!hasKey || busy !== ''}
                  title={model.description}
                >
                  <div className={styles.modelRadio}>{active ? '●' : '○'}</div>
                  <div><div style={{ fontWeight: 600, color: 'var(--t1)', fontSize: 13 }}>{model.display_name}</div><div style={{ fontSize: 11, color: 'var(--tm)', marginTop: 2 }}>{model.context_k}k context · {price}</div></div>
                </button>
              );
            })}
          </div>
        </div>
      )}

      {tab === 'API Keys' && <ApiKeysPanel />}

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

function ApiKeysPanel() {
  const [keys, setKeys] = useState<PlatformApiKey[] | null>(null);
  const [name, setName] = useState('');
  const [role, setRole] = useState('member');
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<Notice>(null);
  const [created, setCreated] = useState<string | null>(null);

  const load = () =>
    api.listApiKeys()
      .then(setKeys)
      .catch((error: Error) => { setKeys([]); setNotice({ ok: false, text: error.message }); });

  useEffect(() => { load(); }, []);

  const create = async () => {
    if (!name.trim()) return;
    setBusy(true);
    setNotice(null);
    setCreated(null);
    try {
      const key = await api.createApiKey(name.trim(), role);
      setCreated(key.key);
      setName('');
      await load();
    } catch (error) {
      setNotice({ ok: false, text: error instanceof Error ? error.message : 'Could not create key' });
    } finally {
      setBusy(false);
    }
  };

  const revoke = async (key: PlatformApiKey) => {
    if (!window.confirm(`Revoke "${key.name}"? Anything using it will stop working immediately.`)) return;
    setBusy(true);
    setNotice(null);
    try {
      await api.revokeApiKey(key.id);
      setNotice({ ok: true, text: `Revoked "${key.name}".` });
      await load();
    } catch (error) {
      setNotice({ ok: false, text: error instanceof Error ? error.message : 'Could not revoke key' });
    } finally {
      setBusy(false);
    }
  };

  const inputStyle = { padding: '8px 10px', borderRadius: 8, border: '1px solid var(--border, #333)', background: 'transparent', color: 'var(--t1)', fontSize: 13 } as const;

  return (
    <div className="section-card">
      <div className="section-head"><h2>API keys</h2></div>
      <p style={{ fontSize: 13, color: 'var(--t2)', marginBottom: 16, lineHeight: 1.6 }}>
        Let CI/CD pipelines and scripts call the Pentra API with <code>Authorization: Bearer pk_…</code>. Only a hash is stored — each key is shown once.
      </p>
      <div style={{ display: 'flex', gap: 8, marginBottom: 8, flexWrap: 'wrap' }}>
        <input style={{ ...inputStyle, flex: 1, minWidth: 160 }} placeholder="Key name, e.g. GitHub Actions" value={name} maxLength={80} onChange={(e) => setName(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && create()} />
        <select style={inputStyle} value={role} onChange={(e) => setRole(e.target.value)}>
          <option value="viewer">Viewer (read-only)</option>
          <option value="member">Member (run scans)</option>
          <option value="admin">Admin (manage keys)</option>
        </select>
        <button className="btn-sm btn-brand" disabled={!name.trim() || busy} onClick={create}>{busy ? 'Working…' : 'Create key'}</button>
      </div>
      {created && (
        <div style={{ padding: 12, borderRadius: 8, border: '1px solid var(--low)', margin: '8px 0 12px' }}>
          <div style={{ fontSize: 12, marginBottom: 6, color: 'var(--t1)' }}>Copy this key now — you won&apos;t see it again.</div>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <code style={{ flex: 1, wordBreak: 'break-all', fontSize: 12 }}>{created}</code>
            <button className="btn-sm" onClick={() => navigator.clipboard?.writeText(created)}>Copy</button>
            <button className="btn-sm" onClick={() => setCreated(null)}>Done</button>
          </div>
        </div>
      )}
      {notice && <div style={{ marginBottom: 12, color: notice.ok ? 'var(--low)' : 'var(--crit)', fontSize: 12 }}>{notice.text}</div>}
      {keys === null ? (
        <div style={{ fontSize: 13, color: 'var(--tm)' }}>Loading…</div>
      ) : keys.length === 0 ? (
        <div style={{ fontSize: 13, color: 'var(--tm)' }}>No API keys yet.</div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          {keys.map((key) => (
            <div key={key.id} className={styles.modelCard} style={{ cursor: 'default' }}>
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ fontWeight: 600, color: 'var(--t1)', fontSize: 13 }}>{key.name}</div>
                <div style={{ fontSize: 11, color: 'var(--tm)', marginTop: 2 }}>
                  <code>{key.prefix}</code> · {key.role} · created {key.created_at ? new Date(key.created_at).toLocaleDateString() : '—'} · {key.last_used_at ? `last used ${new Date(key.last_used_at).toLocaleString()}` : 'never used'}
                </div>
              </div>
              <button className="btn-sm" disabled={busy} onClick={() => revoke(key)}>Revoke</button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
