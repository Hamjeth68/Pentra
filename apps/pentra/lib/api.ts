import { findings as mockFindings } from './data';

export type RunStatus =
  | 'queued'
  | 'provisioning'
  | 'running'
  | 'verifying'
  | 'finalizing'
  | 'completed'
  | 'failed'
  | 'cancelled'
  | 'timed_out';

export interface ApiRun {
  id: string;
  org_id: string;
  status: RunStatus;
  scan_mode: 'quick' | 'standard' | 'deep';
  engagement_type: string;
  instruction: string;
  verify_of_run_id: string | null;
  params: {
    targets?: string[];
    model?: string | null;
    max_budget_usd?: number | null;
    max_turns?: number | null;
  };
  tokens_in: number;
  tokens_out: number;
  cost_cents: number;
  error: string | null;
  created_at: string;
  started_at: string | null;
  ended_at: string | null;
}

export interface ApiFinding {
  id: string;
  run_id: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  status: 'open' | 'triaged' | 'fixed' | 'verified' | 'false_positive' | 'regressed';
  description: string;
  remediation: string;
  references: string[];
  attack_steps: AttackStep[];
  blast_radius: BlastRadius;
  fix_actions: FixAction[];
  created_at: string;
  updated_at: string;
}

export interface AttackStep {
  step: number;
  host: string;
  action: string;
  result: string;
}

export interface BlastRadius {
  reachable_hosts?: string[];
  exposed_creds?: string[];
  data_stores?: string[];
}

export interface FixAction {
  fix_type: string;
  description: string;
  references: string[];
}

export interface ApiTarget {
  id: string;
  org_id: string;
  kind: string;
  asset_type: string;
  value: string;
  scope_json: Record<string, unknown>;
  verified: boolean;
  verified_at: string | null;
  created_at: string;
  run_count: number;
}

export interface LlmModel {
  provider: string;
  model_id: string;
  display_name: string;
  tier: 'free' | 'openrouter' | 'direct';
  context_k: number;
  cost_per_1m_input: number;
  cost_per_1m_output: number;
  description: string;
  requires_key: boolean;
}

export interface LlmConfig {
  provider: string;
  model_id: string;
  has_key: boolean;
  key_preview: string | null;
  saved_key_providers: string[];
}

export interface LlmBalance {
  provider: string;
  supported: boolean;
  total_credits_usd: number | null;
  total_usage_usd: number | null;
  remaining_usd: number | null;
  is_free_tier: boolean | null;
  note: string | null;
}

export interface PlatformApiKey {
  id: string;
  name: string;
  role: 'owner' | 'admin' | 'member' | 'viewer';
  prefix: string;
  created_at: string | null;
  last_used_at: string | null;
}

export interface LlmTestResult {
  ok: boolean;
  provider: string;
  model_id: string;
  response_ms: number;
}

// ── Helpers ────────────────────────────────────────────────────────────────────

export function runTarget(run: ApiRun): string {
  const targets = run.params?.targets;
  if (Array.isArray(targets) && targets.length > 0) return targets[0];
  return run.id.slice(0, 8);
}

export function relativeTime(iso: string | null): string {
  if (!iso) return '—';
  const diff = Date.now() - new Date(iso).getTime();
  const mins = Math.floor(diff / 60000);
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}

export function statusBadge(status: RunStatus): string {
  const map: Record<string, string> = {
    queued: 'badge badge-info',
    provisioning: 'badge badge-info',
    running: 'badge badge-warn',
    verifying: 'badge badge-warn',
    finalizing: 'badge badge-warn',
    completed: 'badge badge-ok',
    failed: 'badge badge-crit',
    cancelled: 'badge badge-info',
    timed_out: 'badge badge-crit',
  };
  return map[status] ?? 'badge badge-info';
}

export function severityBadge(severity: string): string {
  const map: Record<string, string> = {
    critical: 'badge badge-crit',
    high: 'badge badge-high',
    medium: 'badge badge-warn',
    low: 'badge badge-ok',
    info: 'badge badge-info',
  };
  return map[severity] ?? 'badge badge-info';
}

// ── Demo data ─────────────────────────────────────────────────────────────────

const demoTargets: ApiTarget[] = [
  {
    id: 'tgt-demo-1', org_id: 'demo', kind: 'domain', asset_type: 'web_app',
    value: 'https://demo.example.com', scope_json: {}, verified: true,
    verified_at: new Date(Date.now() - 86400000).toISOString(),
    created_at: new Date(Date.now() - 86400000).toISOString(), run_count: 3,
  },
  {
    id: 'tgt-demo-2', org_id: 'demo', kind: 'cidr', asset_type: 'network',
    value: '10.0.1.0/24', scope_json: {}, verified: false, verified_at: null,
    created_at: new Date(Date.now() - 3600000).toISOString(), run_count: 0,
  },
];

const demoFindings: ApiFinding[] = (mockFindings ?? []).map((f: any) => ({
  ...f,
  // Demo data uses `runId`; the API shape is `run_id`.
  run_id: f.run_id ?? f.runId,
  status: f.status ?? 'open',
  references: f.references ?? [],
  created_at: f.created_at ?? new Date(Date.now() - 86400000).toISOString(),
  updated_at: f.updated_at ?? new Date(Date.now() - 86400000).toISOString(),
  attack_steps: f.attack_steps ?? [],
  blast_radius: f.blast_radius ?? {},
  fix_actions: f.fix_actions ?? [],
}));

// Sample runs. Their ids match the runId values of the sample findings.
const demoRun = (
  id: string, host: string, status: RunStatus, mode: ApiRun['scan_mode'],
  hoursAgo: number, minutes: number,
): ApiRun => {
  const started = Date.now() - hoursAgo * 3600000;
  return {
    id, org_id: 'demo', status, scan_mode: mode, engagement_type: 'standard',
    instruction: 'Sample run', verify_of_run_id: null,
    params: { targets: [`https://${host}.example.com`] },
    tokens_in: 0, tokens_out: 0, cost_cents: 0,
    error: status === 'failed' ? 'Sample failure: target did not respond.' : null,
    created_at: new Date(started).toISOString(),
    started_at: new Date(started).toISOString(),
    ended_at: new Date(started + minutes * 60000).toISOString(),
  };
};

const demoRuns: ApiRun[] = [
  demoRun('R-1241', 'api', 'completed', 'deep', 2, 64),
  demoRun('R-1240', 'app', 'completed', 'standard', 24, 42),
  demoRun('R-1239', 'admin', 'completed', 'deep', 72, 78),
  demoRun('R-1238', 'staging', 'failed', 'quick', 120, 8),
];

// ── API client ────────────────────────────────────────────────────────────────

const BASE = '/api/backend';

// Demo data is shown ONLY when NEXT_PUBLIC_PENTRA_DEMO=1. Otherwise API errors
// surface as errors, so a failed call is never presented as a real result.
const DEMO_MODE = process.env.NEXT_PUBLIC_PENTRA_DEMO === '1';
// True once any call has returned sample data instead of real data.
let sampleDataShown = false;
const sampleListeners = new Set<() => void>();
export function subscribeSampleData(listener: () => void): () => void {
  sampleListeners.add(listener);
  return () => { sampleListeners.delete(listener); };
}
export function isSampleDataShown(): boolean { return sampleDataShown; }

function demoOr<T>(err: unknown, fallback: () => T): T {
  if (!DEMO_MODE) throw err instanceof Error ? err : new Error(String(err));
  if (!sampleDataShown) {
    sampleDataShown = true;
    sampleListeners.forEach((l) => l());
  }
  return fallback();
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
    ...init,
  });
  if (!res.ok) {
    const text = await res.text().catch(() => res.statusText);
    throw new Error(`${res.status}: ${text}`);
  }
  if (res.status === 204) return undefined as T;
  return res.json();
}

export const api = {
  health: async (): Promise<{ status: string }> => {
    try { return await req<{ status: string }>('/healthz'); }
    catch (err) { return demoOr(err, () => ({ status: 'demo' })); }
  },

  // Runs
  listRuns: async (): Promise<ApiRun[]> => {
    try { return await req<ApiRun[]>('/v1/runs'); }
    catch (err) { return demoOr(err, () => demoRuns); }
  },
  createRun: (body: {
    target: string; scanMode: 'quick' | 'standard' | 'deep';
    engagementType?: string; instruction?: string;
    maxBudgetUsd?: number; model?: string;
  }) =>
    req<ApiRun>('/v1/runs', {
      method: 'POST',
      body: JSON.stringify({
        targets: [body.target],
        scan_mode: body.scanMode,
        engagement_type: body.engagementType ?? 'standard',
        instruction: body.instruction,
        max_budget_usd: body.maxBudgetUsd,
        model: body.model,
      }),
    }),
  cancelRun: (id: string) =>
    req<ApiRun>(`/v1/runs/${id}/cancel`, { method: 'POST' }),
  verifyRun: (id: string, body: { finding_ids?: string[] } = {}) =>
    req<ApiRun>(`/v1/runs/${id}/verify`, { method: 'POST', body: JSON.stringify(body) }),

  // Findings
  findings: async (runId: string): Promise<ApiFinding[]> => {
    try { return await req<ApiFinding[]>(`/v1/runs/${runId}/findings`); }
    catch (err) { return demoOr(err, () => demoFindings.filter((f) => f.run_id === runId)); }
  },
  listFindings: async (params?: {
    severity?: string; status?: string; run_id?: string;
    limit?: number; offset?: number;
  }): Promise<ApiFinding[]> => {
    const qs = new URLSearchParams();
    if (params?.severity) qs.set('severity', params.severity);
    if (params?.status)   qs.set('status',   params.status);
    if (params?.run_id)   qs.set('run_id',   params.run_id);
    if (params?.limit)    qs.set('limit',    String(params.limit));
    if (params?.offset)   qs.set('offset',   String(params.offset));
    try { return await req<ApiFinding[]>(`/v1/findings?${qs}`); }
    catch (err) { return demoOr(err, () => demoFindings); }
  },
  patchFinding: (id: string, body: { status: string }) =>
    req<ApiFinding>(`/v1/findings/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    }),

  // Targets
  listTargets: async (): Promise<ApiTarget[]> => {
    try { return await req<ApiTarget[]>('/v1/targets'); }
    catch (err) { return demoOr(err, () => demoTargets); }
  },
  createTarget: (body: { value: string; kind?: string; asset_type?: string }) =>
    req<ApiTarget>('/v1/targets', { method: 'POST', body: JSON.stringify(body) }),
  verifyTarget: (id: string) =>
    req<ApiTarget>(`/v1/targets/${id}/verify`, { method: 'POST' }),
  deleteTarget: (id: string) =>
    req<void>(`/v1/targets/${id}`, { method: 'DELETE' }),

  // LLM config
  llmModels: async (): Promise<LlmModel[]> => {
    try { return await req<LlmModel[]>('/v1/llm/models'); }
    catch { return []; }
  },
  llmConfig: async (): Promise<LlmConfig | null> => {
    try { return await req<LlmConfig>('/v1/llm/config'); }
    catch { return null; }
  },
  updateLlmConfig: (provider: string, modelId: string) =>
    req<LlmConfig>('/v1/llm/config', {
      method: 'PUT',
      body: JSON.stringify({ provider, model_id: modelId }),
    }),
  saveLlmKey: (provider: string, key: string) =>
    req<LlmConfig>('/v1/llm/key', {
      method: 'PUT',
      body: JSON.stringify({ provider, key }),
    }),
  testLlmKey: () =>
    req<LlmTestResult>('/v1/llm/config/test', { method: 'POST' }),
  removeLlmKey: (provider: string) =>
    req<LlmConfig>(`/v1/llm/config/key?provider=${encodeURIComponent(provider)}`, { method: 'DELETE' }),
  llmBalance: (provider: string) =>
    req<LlmBalance>(`/v1/llm/balance?provider=${encodeURIComponent(provider)}`),

  // Platform API keys (CI/CD access to the control plane)
  listApiKeys: () => req<PlatformApiKey[]>('/v1/api-keys'),
  createApiKey: (name: string, role: string) =>
    req<PlatformApiKey & { key: string }>('/v1/api-keys', {
      method: 'POST',
      body: JSON.stringify({ name, role }),
    }),
  revokeApiKey: (id: string) =>
    req<void>(`/v1/api-keys/${encodeURIComponent(id)}`, { method: 'DELETE' }),
};
