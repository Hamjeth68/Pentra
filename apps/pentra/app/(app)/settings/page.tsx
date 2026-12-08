'use client';

import { useEffect, useState } from 'react';
import { UserProfile } from '@clerk/nextjs';
import { api, LlmBalance, LlmConfig, LlmModel, PlatformApiKey, relativeTime } from '@/lib/api';
import styles from './settings.module.css';

type Tab = 'account' | 'ai' | 'api_keys' | 'platform';

export default function SettingsPage() {
  const [tab, setTab] = useState<Tab>('ai');

  return (
    <div className={styles.page}>
      <div className="screen-header" style={{ paddingBottom: 0 }}>
        <h1>Settings</h1>
      </div>

      <div className={styles.tabs}>
        {(['account', 'ai', 'api_keys', 'platform'] as Tab[]).map((t) => (
          <button
            key={t}
            className={`${styles.tab} ${tab === t ? styles.tabActive : ''}`}
            onClick={() => setTab(t)}
          >
            {t === 'account' ? 'Account' : t === 'ai' ? 'AI Model' : t === 'api_keys' ? 'API Keys' : 'Platform'}
          </button>
        ))}
      </div>

      <div className={styles.body}>
        {tab === 'account'  && <AccountTab />}
        {tab === 'ai'       && <AiModelTab />}
        {tab === 'api_keys' && <ApiKeysTab />}
        {tab === 'platform' && <PlatformTab />}
      </div>
    </div>
  );
}

function AccountTab() {
  return (
    <div className={styles.section}>
      <UserProfile routing="hash" />
    </div>
  );
}

const PROVIDERS = [
  { id: 'openrouter', label: 'OpenRouter', placeholder: 'sk-or-v1-…', hint: 'One key for models from many vendors.' },
  { id: 'anthropic',  label: 'Anthropic',  placeholder: 'sk-ant-…',   hint: 'Claude models, billed by Anthropic.' },
  { id: 'openai',     label: 'OpenAI',     placeholder: 'sk-…',       hint: 'GPT models, billed by OpenAI.' },
  { id: 'google',     label: 'Google',     placeholder: 'AIza…',      hint: 'Gemini models, billed by Google AI Studio.' },
  { id: 'groq',       label: 'Groq',       placeholder: 'gsk_…',      hint: 'Fast open models with a free tier. Get a key at console.groq.com.' },
] as const;

type Notice = { ok: boolean; text: string } | null;

/** Turn `502: {"detail":"…"}` from the API client into just the detail text. */
function errText(e: unknown): string {
  const msg = e instanceof Error ? e.message : String(e);
  const body = msg.replace(/^\d+:\s*/, '');
  try {
    const detail = JSON.parse(body).detail;
    if (typeof detail === 'string') return detail;
    if (Array.isArray(detail)) return detail.map((d) => d.msg).join('; ');
  } catch {}
  return body;
}

function AiModelTab() {
  const [models, setModels]     = useState<LlmModel[]>([]);
  const [config, setConfig]     = useState<LlmConfig | null>(null);
  const [provider, setProvider] = useState<string>('openrouter');
  const [keyVal, setKeyVal]     = useState('');
  const [busy, setBusy]         = useState<'' | 'key' | 'model' | 'test'>('');
  const [notice, setNotice]     = useState<Notice>(null);
  const [balance, setBalance]   = useState<LlmBalance | null>(null);

  useEffect(() => {
    Promise.all([api.llmModels(), api.llmConfig()]).then(([m, c]) => {
      setModels(m);
      setConfig(c);
      if (c && c.provider !== 'platform') setProvider(c.provider);
    });
  }, []);

  const meta = PROVIDERS.find((p) => p.id === provider)!;
  const hasKey = config?.saved_key_providers?.includes(provider) ?? false;

  useEffect(() => {
    setBalance(null);
    if (provider !== 'openrouter' || !hasKey) return;
    api.llmBalance(provider).then(setBalance).catch(() => setBalance(null));
  }, [provider, hasKey]);

  const removeKey = async () => {
    if (!window.confirm(`Remove the saved ${meta.label} key?`)) return;
    setBusy('key'); setNotice(null);
    try {
      setConfig(await api.removeLlmKey(provider));
      setNotice({ ok: true, text: `${meta.label} key removed.` });
    } catch (e) {
      setNotice({ ok: false, text: errText(e) });
    } finally { setBusy(''); }
  };
  const isActive = config?.provider === provider;
  const activeModel = models.find((m) => m.model_id === config?.model_id);
  const activeLabel = PROVIDERS.find((p) => p.id === config?.provider)?.label ?? 'Platform';

  const runTest = async () => {
    setBusy('test');
    try {
      const r = await api.testLlmKey();
      setNotice({ ok: true, text: `✓ Connected to ${r.provider} (${r.response_ms} ms). Scans will use ${r.model_id}.` });
    } catch (e) {
      setNotice({ ok: false, text: errText(e) });
    } finally { setBusy(''); }
  };

  const saveKey = async () => {
    const key = keyVal.trim();
    if (!key) return;
    setBusy('key'); setNotice(null);
    try {
      setConfig(await api.saveLlmKey(provider, key));
      setKeyVal('');
    } catch (e) {
      setNotice({ ok: false, text: errText(e) });
      setBusy('');
      return;
    }
    await runTest();
  };

  const selectModel = async (modelId: string) => {
    setBusy('model'); setNotice(null);
    try {
      setConfig(await api.updateLlmConfig(provider, modelId));
      setNotice({ ok: true, text: '✓ Model saved' });
    } catch (e) {
      setNotice({ ok: false, text: errText(e) });
    } finally { setBusy(''); }
  };

  const providerModels = models.filter((m) => m.provider === provider);

  return (
    <div className={styles.section}>
      <h2 className={styles.sectionTitle}>AI Provider</h2>
      <p className={styles.sectionSub}>
        Scans run on: <strong>{activeModel?.display_name ?? config?.model_id ?? '—'}</strong> via {activeLabel}
        {config?.has_key ? ` · key ${config.key_preview}` : ' · no key saved'}
      </p>

      <div className={styles.tabs} style={{ marginBottom: 16 }}>
        {PROVIDERS.map((p) => (
          <button
            key={p.id}
            className={`${styles.tab} ${provider === p.id ? styles.tabActive : ''}`}
            onClick={() => { setProvider(p.id); setKeyVal(''); setNotice(null); }}
          >
            {p.label}
            {config?.saved_key_providers?.includes(p.id) ? ' ✓' : ''}
            {config?.provider === p.id ? ' (active)' : ''}
          </button>
        ))}
      </div>

      <h2 className={styles.sectionTitle}>{meta.label} API key</h2>
      <p className={styles.sectionSub}>
        {meta.hint}{' '}
        {hasKey
          ? 'A key is saved. Paste a new one to replace it.'
          : 'Paste your key and save — it becomes the active provider.'}{' '}
        Keys are encrypted at rest.
      </p>
      <div style={{ display: 'flex', gap: 8, marginBottom: 8 }}>
        <input
          type="password"
          placeholder={meta.placeholder}
          value={keyVal}
          onChange={(e) => setKeyVal(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && saveKey()}
          className={styles.keyInput}
          autoComplete="off"
        />
        <button className="btn-sm btn-brand" disabled={!keyVal.trim() || busy !== ''} onClick={saveKey}>
          {busy === 'key' ? 'Saving…' : 'Save key'}
        </button>
        {isActive && hasKey && (
          <button className="btn-sm" disabled={busy !== ''} onClick={runTest}>
            {busy === 'test' ? 'Testing…' : 'Test'}
          </button>
        )}
        {hasKey && (
          <button className="btn-sm" disabled={busy !== ''} onClick={removeKey}>
            Remove
          </button>
        )}
      </div>
      {balance?.supported && (
        <div style={{ fontSize: 12, marginBottom: 8, color: (balance.remaining_usd ?? 0) > 0 ? 'var(--t2)' : 'var(--crit)' }}>
          Balance: ${balance.remaining_usd?.toFixed(2)} remaining
          {' '}(${balance.total_usage_usd?.toFixed(2)} used of ${balance.total_credits_usd?.toFixed(2)})
          {balance.is_free_tier ? ' · free tier' : ''}
          {(balance.remaining_usd ?? 0) <= 0 && ' — add credits at openrouter.ai/settings/credits before scanning.'}
        </div>
      )}
      {notice && (
        <div style={{ fontSize: 12, marginBottom: 8, color: notice.ok ? 'var(--low)' : 'var(--crit)' }}>
          {notice.text}
        </div>
      )}

      <hr className={styles.divider} />

      <h2 className={styles.sectionTitle}>{meta.label} models</h2>
      <p className={styles.sectionSub}>
        {hasKey ? 'Pick the model scans should use.' : `Save a ${meta.label} key above to use these models.`}
      </p>
      <div className={styles.modelGrid}>
        {providerModels.map((m) => {
          const active = isActive && config?.model_id === m.model_id;
          const price = m.cost_per_1m_input === 0
            ? 'free'
            : `$${m.cost_per_1m_input}/$${m.cost_per_1m_output} per 1M`;
          return (
            <button
              key={m.model_id}
              className={`${styles.modelCard} ${active ? styles.modelActive : ''}`}
              onClick={() => !active && selectModel(m.model_id)}
              disabled={!hasKey || busy !== ''}
              title={m.description}
            >
              <div className={styles.modelName}>{m.display_name}</div>
              <div className={styles.modelMeta}>{m.context_k}K ctx · {price}</div>
              {active && <div className={styles.activePip}>✓ Active</div>}
            </button>
          );
        })}
      </div>
    </div>
  );
}

function ApiKeysTab() {
  const [keys, setKeys]       = useState<PlatformApiKey[] | null>(null);
  const [name, setName]       = useState('');
  const [role, setRole]       = useState('member');
  const [busy, setBusy]       = useState(false);
  const [notice, setNotice]   = useState<Notice>(null);
  const [created, setCreated] = useState<string | null>(null);

  const load = () =>
    api.listApiKeys()
      .then((k) => setKeys(k))
      .catch((e) => { setKeys([]); setNotice({ ok: false, text: errText(e) }); });

  useEffect(() => { load(); }, []);

  const create = async () => {
    if (!name.trim()) return;
    setBusy(true); setNotice(null); setCreated(null);
    try {
      const k = await api.createApiKey(name.trim(), role);
      setCreated(k.key);
      setName('');
      await load();
    } catch (e) {
      setNotice({ ok: false, text: errText(e) });
    } finally { setBusy(false); }
  };

  const revoke = async (k: PlatformApiKey) => {
    if (!window.confirm(`Revoke "${k.name}"? Anything using it will stop working immediately.`)) return;
    setBusy(true); setNotice(null);
    try {
      await api.revokeApiKey(k.id);
      setNotice({ ok: true, text: `Revoked "${k.name}".` });
      await load();
    } catch (e) {
      setNotice({ ok: false, text: errText(e) });
    } finally { setBusy(false); }
  };

  return (
    <div className={styles.section}>
      <h2 className={styles.sectionTitle}>API Keys</h2>
      <p className={styles.sectionSub}>
        Let CI/CD pipelines and scripts call the Pentra API. Send the key as{' '}
        <code className="mono">Authorization: Bearer pk_…</code>. Only a hash is stored — the key is shown once.
      </p>

      <div style={{ display: 'flex', gap: 8, marginBottom: 8 }}>
        <input
          className={styles.keyInput}
          placeholder="Key name, e.g. GitHub Actions"
          value={name}
          maxLength={80}
          onChange={(e) => setName(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && create()}
        />
        <select className={styles.providerSelect} value={role} onChange={(e) => setRole(e.target.value)}>
          <option value="viewer">Viewer (read-only)</option>
          <option value="member">Member (run scans)</option>
          <option value="admin">Admin (manage keys)</option>
        </select>
        <button className="btn-sm btn-brand" disabled={!name.trim() || busy} onClick={create}>
          {busy ? 'Working…' : 'Create key'}
        </button>
      </div>

      {created && (
        <div style={{ padding: 12, borderRadius: 8, border: '1px solid var(--low)', marginBottom: 12 }}>
          <div style={{ fontSize: 12, marginBottom: 6 }}>Copy this key now — you won't see it again.</div>
          <div style={{ display: 'flex', gap: 8 }}>
            <code className="mono" style={{ flex: 1, wordBreak: 'break-all', fontSize: 12 }}>{created}</code>
            <button className="btn-sm" onClick={() => navigator.clipboard?.writeText(created)}>Copy</button>
            <button className="btn-sm" onClick={() => setCreated(null)}>Done</button>
          </div>
        </div>
      )}
      {notice && (
        <div style={{ fontSize: 12, marginBottom: 8, color: notice.ok ? 'var(--low)' : 'var(--crit)' }}>{notice.text}</div>
      )}

      {keys === null ? (
        <div className={styles.placeholder}>Loading…</div>
      ) : keys.length === 0 ? (
        <div className={styles.placeholder}>No API keys yet.</div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          {keys.map((k) => (
            <div key={k.id} className={styles.modelCard} style={{ display: 'flex', alignItems: 'center', gap: 12, cursor: 'default' }}>
              <div style={{ flex: 1, minWidth: 0 }}>
                <div className={styles.modelName}>{k.name}</div>
                <div className={styles.modelMeta}>
                  <span className="mono">{k.prefix}</span> · {k.role} · created {relativeTime(k.created_at)} ·{' '}
                  {k.last_used_at ? `last used ${relativeTime(k.last_used_at)}` : 'never used'}
                </div>
              </div>
              <button className="btn-sm" disabled={busy} onClick={() => revoke(k)}>Revoke</button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function PlatformTab() {
  return (
    <div className={styles.section}>
      <h2 className={styles.sectionTitle}>Platform</h2>
      <p className={styles.sectionSub}>
        Org-level settings: scan concurrency, default budget caps, notification webhooks.
      </p>
      <div className={styles.placeholder}>Platform configuration coming soon.</div>
    </div>
  );
}
