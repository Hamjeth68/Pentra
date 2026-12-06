import { runs as mockRuns, findings as mockFindings } from './data';

// Demo data is shown ONLY when NEXT_PUBLIC_PENTRA_DEMO=1. Otherwise API errors
// surface as errors, so a failed call is never presented as a real result.
const DEMO_MODE = process.env.NEXT_PUBLIC_PENTRA_DEMO === '1';
function demoOr<T>(err: unknown, fallback: () => T): T {
  if (!DEMO_MODE) throw err instanceof Error ? err : new Error(String(err));
  return fallback();
}

export type RunStatus =
  | 'queued'
  | 'provisioning'
  | 'running'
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
  instruction: string;
  params: {
    targets?: string[];
    model?: string | null;
    max_budget_usd?: number | null;
    max_turns?: number | null;
  };
  tokens_in: number;
  tokens_out: number;
  cost_cents: number;
  created_at: string;
  started_at: string | null;
  ended_at: string | null;
  error: string | null;
}

export interface ApiFinding {
  id: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  cwe: string | null;
  owasp: string | null;
  title: string;
  status: string;
}

export interface CreateRunInput {
  target: string;
  scanMode: 'quick' | 'standard' | 'deep';
  maxBudgetUsd: number;
  maxTurns?: number;
  instruction?: string;
}

export interface LlmConfig { provider: string; model_id: string; has_key: boolean; key_preview: string | null; saved_key_providers: string[] }
export interface LlmTestResult { ok: boolean; provider: string; model_id: string; response_ms: number }
export interface LlmBalance { provider: string; supported: boolean; total_credits_usd: number | null; total_usage_usd: number | null; remaining_usd: number | null; is_free_tier: boolean | null; note: string | null }
export interface PlatformApiKey { id: string; name: string; role: string; prefix: string; created_at: string | null; last_used_at: string | null }
export interface LlmModel { model_id: string; display_name: string; provider: string; tier: string; context_k: number; cost_per_1m_input: number; cost_per_1m_output: number; description: string; requires_key: boolean }

// ── Demo Fallbacks ──
const DEMO_MODELS: LlmModel[] = [
  { model_id: 'openrouter/anthropic/claude-3-haiku', display_name: 'Claude 3 Haiku', provider: 'anthropic', tier: 'free', context_k: 200, cost_per_1m_input: 0.25, cost_per_1m_output: 1.25, description: 'Fast, cost-efficient security analysis', requires_key: false },
  { model_id: 'openrouter/anthropic/claude-3.5-sonnet', display_name: 'Claude 3.5 Sonnet', provider: 'anthropic', tier: 'pro', context_k: 200, cost_per_1m_input: 3.0, cost_per_1m_output: 15.0, description: 'Deep reasoning and complex exploit chaining', requires_key: false },
  { model_id: 'openrouter/openai/gpt-4o', display_name: 'GPT-4o', provider: 'openai', tier: 'pro', context_k: 128, cost_per_1m_input: 2.5, cost_per_1m_output: 10.0, description: 'Multimodal analysis and web application testing', requires_key: false },
];

function getInitialDemoRuns(): ApiRun[] {
  return mockRuns.map((r, idx) => ({
    id: r.id,
    org_id: 'org_demo',
    status: (r.status === 'done' ? 'completed' : r.status) as RunStatus,
    scan_mode: r.mode,
    instruction: 'Automated penetration test for OWASP Top 10 vulnerabilities',
    params: {
      targets: [r.targetName],
      max_budget_usd: r.budget.max,
      max_turns: 20,
    },
    tokens_in: 45000 + idx * 12000,
    tokens_out: 12000 + idx * 3000,
    cost_cents: Math.round(r.budget.spent * 100),
    created_at: new Date(Date.now() - (idx * 24 + 2) * 3600 * 1000).toISOString(),
    started_at: new Date(Date.now() - (idx * 24 + 2) * 3600 * 1000 + 10000).toISOString(),
    ended_at: r.status === 'done' ? new Date(Date.now() - (idx * 24 + 1) * 3600 * 1000).toISOString() : null,
    error: r.status === 'failed' ? 'Target responded with 504 Gateway Timeout during exploit payload verification.' : null,
  }));
}

let inMemoryRuns: ApiRun[] | null = null;
function getDemoRuns(): ApiRun[] {
  if (!inMemoryRuns) {
    inMemoryRuns = getInitialDemoRuns();
  }
  return inMemoryRuns;
}

function getDemoFindings(runId?: string): ApiFinding[] {
  const source = runId ? mockFindings.filter((f) => f.runId === runId) : mockFindings;
  return source.map((f) => ({
    id: f.id,
    severity: f.severity,
    cwe: f.cwe,
    owasp: f.cwe.includes('89') ? 'A03:2021-Injection' : f.cwe.includes('79') ? 'A03:2021-Injection' : 'A01:2021-Broken Access Control',
    title: f.title,
    status: 'confirmed',
  }));
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`/api/backend${path}`, {
    ...init,
    headers: { 'content-type': 'application/json', ...init?.headers },
    cache: 'no-store',
  });
  if (!response.ok) {
    let detail = `${response.status} ${response.statusText}`;
    try {
      const body = await response.json();
      detail = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail ?? body);
    } catch {}
    throw new Error(detail);
  }
  return response.json() as Promise<T>;
}

export const api = {
  health: async (): Promise<{ status: string; product: string }> => {
    try {
      const res = await request<{ status: string; product: string }>('/healthz');
      if (res && res.status === 'ok') return res;
    } catch {}
    return { status: DEMO_MODE ? 'demo' : 'offline', product: 'Pentra' };
  },

  listRuns: async (): Promise<ApiRun[]> => {
    try {
      const live = await request<ApiRun[]>('/v1/runs');
      if (Array.isArray(live)) return live;
      throw new Error('Unexpected response from /v1/runs');
    } catch (err) {
      return demoOr(err, getDemoRuns);
    }
  },

  getRun: async (id: string): Promise<ApiRun> => {
    try {
      return await request<ApiRun>(`/v1/runs/${id}`);
    } catch (err) {
      if (!DEMO_MODE) throw err;
      const found = getDemoRuns().find((r) => r.id === id);
      if (found) return found;
      throw new Error(`Run ${id} not found`);
    }
  },

  findings: async (id: string): Promise<ApiFinding[]> => {
    try {
      const live = await request<ApiFinding[]>(`/v1/runs/${id}/findings`);
      if (Array.isArray(live)) return live;
      throw new Error('Unexpected response from findings endpoint');
    } catch (err) {
      return demoOr(err, () => getDemoFindings(id));
    }
  },

  cancelRun: async (id: string): Promise<ApiRun> => {
    try {
      return await request<ApiRun>(`/v1/runs/${id}/cancel`, { method: 'POST' });
    } catch (err) {
      if (!DEMO_MODE) throw err;
      const runs = getDemoRuns();
      const run = runs.find((r) => r.id === id);
      if (run) {
        run.status = 'cancelled';
        return run;
      }
      throw new Error(`Run ${id} not found`);
    }
  },

  createRun: async (input: CreateRunInput): Promise<ApiRun> => {
    try {
      return await request<ApiRun>('/v1/runs', {
        method: 'POST',
        body: JSON.stringify({
          targets: [input.target],
          scan_mode: input.scanMode,
          max_budget_usd: input.maxBudgetUsd,
          max_turns: input.maxTurns,
          instruction: input.instruction ?? '',
        }),
      });
    } catch (err) {
      if (!DEMO_MODE) throw err;
      // In demo mode, simulate an enqueued run
      const newRun: ApiRun = {
        id: `R-${Math.floor(1000 + Math.random() * 9000)}`,
        org_id: 'org_demo',
        status: 'running',
        scan_mode: input.scanMode,
        instruction: input.instruction ?? 'Automated penetration test',
        params: {
          targets: [input.target],
          max_budget_usd: input.maxBudgetUsd,
          max_turns: input.maxTurns ?? 20,
        },
        tokens_in: 1200,
        tokens_out: 450,
        cost_cents: 12,
        created_at: new Date().toISOString(),
        started_at: new Date().toISOString(),
        ended_at: null,
        error: null,
      };
      const runs = getDemoRuns();
      runs.unshift(newRun);
      return newRun;
    }
  },

  llmConfig: async (): Promise<LlmConfig> => {
    try {
      return await request<LlmConfig>('/v1/llm/config');
    } catch (err) {
      if (!DEMO_MODE) throw err;
      return {
        provider: 'platform',
        model_id: 'openrouter/anthropic/claude-3-haiku',
        has_key: false,
        key_preview: null,
        saved_key_providers: [],
      };
    }
  },

  llmModels: async (): Promise<LlmModel[]> => {
    try {
      const live = await request<LlmModel[]>('/v1/llm/models');
      if (Array.isArray(live) && (live.length > 0 || !DEMO_MODE)) return live;
    } catch (err) {
      if (!DEMO_MODE) throw err;
    }
    return DEMO_MODELS;
  },

  // Saves must surface failures — no demo fallback here.
  updateLlmConfig: (provider: string, modelId: string): Promise<LlmConfig> =>
    request<LlmConfig>('/v1/llm/config', {
      method: 'PUT',
      body: JSON.stringify({ provider, model_id: modelId }),
    }),

  saveLlmKey: (provider: string, key: string): Promise<LlmConfig> =>
    request<LlmConfig>('/v1/llm/key', {
      method: 'PUT',
      body: JSON.stringify({ provider, key }),
    }),

  testLlmKey: (): Promise<LlmTestResult> =>
    request<LlmTestResult>('/v1/llm/config/test', { method: 'POST' }),

  removeLlmKey: (provider: string): Promise<LlmConfig> =>
    request<LlmConfig>(`/v1/llm/config/key?provider=${encodeURIComponent(provider)}`, { method: 'DELETE' }),

  llmBalance: (provider: string): Promise<LlmBalance> =>
    request<LlmBalance>(`/v1/llm/balance?provider=${encodeURIComponent(provider)}`),

  listApiKeys: (): Promise<PlatformApiKey[]> => request<PlatformApiKey[]>('/v1/api-keys'),

  createApiKey: (name: string, role: string): Promise<PlatformApiKey & { key: string }> =>
    request<PlatformApiKey & { key: string }>('/v1/api-keys', { method: 'POST', body: JSON.stringify({ name, role }) }),

  revokeApiKey: async (id: string): Promise<void> => {
    const response = await fetch(`/api/backend/v1/api-keys/${encodeURIComponent(id)}`, { method: 'DELETE', cache: 'no-store' });
    if (!response.ok) {
      let detail = `${response.status} ${response.statusText}`;
      try { const body = await response.json(); if (typeof body.detail === 'string') detail = body.detail; } catch {}
      throw new Error(detail);
    }
  },
};

export function runTarget(run: ApiRun): string {
  return run.params.targets?.[0] ?? 'Unknown target';
}

export function statusBadge(status: RunStatus): string {
  if (status === 'completed') return 'done';
  if (['queued', 'provisioning', 'running', 'finalizing'].includes(status)) return 'running';
  return 'fail';
}

export function relativeTime(value: string | null): string {
  if (!value) return 'not started';
  const seconds = Math.max(0, Math.floor((Date.now() - new Date(value).getTime()) / 1000));
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}
