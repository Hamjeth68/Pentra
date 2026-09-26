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

export interface LlmConfig { provider: string; model_id: string; has_key: boolean; key_preview: string | null }
export interface LlmModel { model_id: string; display_name: string; provider: string; tier: string; context_k: number; cost_per_1m_input: number; cost_per_1m_output: number; description: string; requires_key: boolean }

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
  health: () => request<{ status: string; product: string }>('/healthz'),
  listRuns: () => request<ApiRun[]>('/v1/runs'),
  getRun: (id: string) => request<ApiRun>(`/v1/runs/${id}`),
  findings: (id: string) => request<ApiFinding[]>(`/v1/runs/${id}/findings`),
  cancelRun: (id: string) => request<ApiRun>(`/v1/runs/${id}/cancel`, { method: 'POST' }),
  createRun: (input: CreateRunInput) => request<ApiRun>('/v1/runs', {
    method: 'POST',
    body: JSON.stringify({
      targets: [input.target],
      scan_mode: input.scanMode,
      max_budget_usd: input.maxBudgetUsd,
      max_turns: input.maxTurns,
      instruction: input.instruction ?? '',
    }),
  }),
  llmConfig: () => request<LlmConfig>('/v1/llm/config'),
  llmModels: () => request<LlmModel[]>('/v1/llm/models'),
  updateLlmConfig: (provider: string, modelId: string) => request<LlmConfig>('/v1/llm/config', {
    method: 'PUT', body: JSON.stringify({ provider, model_id: modelId }),
  }),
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
