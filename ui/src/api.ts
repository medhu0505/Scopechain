import type {
  ApprovalsResponse,
  LedgerCheckpoint,
  LedgerListResponse,
  LedgerVerificationResult,
  OverviewResponse,
  PolicyDryRunResponse,
  PolicyResponse,
  SimulationResponse,
} from './types';

export class ApiError extends Error {
  public readonly status: number;
  public readonly issues?: Array<{ path: string; message: string }>;

  constructor(
    message: string,
    status: number,
    issues?: Array<{ path: string; message: string }>,
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.issues = issues;
  }
}

async function requestJson<T>(
  url: string,
  options?: {
    method?: 'GET' | 'POST' | 'PUT';
    body?: Record<string, unknown>;
  },
): Promise<T> {
  const method = options?.method ?? 'GET';
  const headers: Record<string, string> = {
    accept: 'application/json',
  };

  let bodyStr: string | undefined;
  if (method !== 'GET') {
    headers['content-type'] = 'application/json';
    bodyStr = JSON.stringify(options?.body ?? {});
  }

  const resp = await fetch(url, {
    method,
    headers,
    ...(bodyStr !== undefined ? { body: bodyStr } : {}),
  });

  const text = await resp.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { error: text };
    }
  }

  if (!resp.ok) {
    const errObj = (parsed ?? {}) as {
      error?: string;
      message?: string;
      issues?: Array<{ path: string; message: string }>;
    };
    throw new ApiError(
      errObj.error || errObj.message || `Request failed (${resp.status})`,
      resp.status,
      errObj.issues,
    );
  }

  return parsed as T;
}

export function fetchOverview(): Promise<OverviewResponse> {
  return requestJson<OverviewResponse>('/api/overview');
}

export function fetchApprovals(): Promise<ApprovalsResponse> {
  return requestJson<ApprovalsResponse>('/api/approvals');
}

export function decideApproval(
  approvalId: string,
  decision: 'APPROVED' | 'DENIED',
): Promise<{ status?: string; approval?: unknown }> {
  return requestJson(`/api/approvals/${encodeURIComponent(approvalId)}/decision`, {
    method: 'POST',
    body: {
      decision,
      decided_by: 'console-operator',
    },
  });
}

export function fetchPolicy(): Promise<PolicyResponse> {
  return requestJson<PolicyResponse>('/api/policy');
}

export function updatePolicy(yaml: string): Promise<PolicyResponse & { ok: boolean }> {
  return requestJson('/api/policy', {
    method: 'PUT',
    body: { yaml },
  });
}

export function dryRunPolicy(
  toolName: string,
  args: Record<string, unknown>,
): Promise<PolicyDryRunResponse> {
  return requestJson<PolicyDryRunResponse>('/api/policy/dry-run', {
    method: 'POST',
    body: {
      toolName,
      arguments: args,
    },
  });
}

export function fetchLedger(params?: {
  decision?: string;
  tool?: string;
  q?: string;
  limit?: number;
}): Promise<LedgerListResponse> {
  const qs = new URLSearchParams();
  if (params?.decision && params.decision !== 'ALL') {
    qs.set('decision', params.decision);
  }
  if (params?.tool && params.tool !== 'ALL') {
    qs.set('tool', params.tool);
  }
  if (params?.q?.trim()) {
    qs.set('q', params.q.trim());
  }
  if (params?.limit) {
    qs.set('limit', String(params.limit));
  }
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  return requestJson<LedgerListResponse>(`/api/ledger${suffix}`);
}

export function createLedgerCheckpoint(): Promise<{ checkpoint: LedgerCheckpoint }> {
  return requestJson('/api/ledger/checkpoint', {
    method: 'POST',
    body: {},
  });
}

export function verifyLedger(
  checkpoint?: LedgerCheckpoint,
): Promise<LedgerVerificationResult> {
  return requestJson<LedgerVerificationResult>('/api/ledger/verify', {
    method: 'POST',
    body: checkpoint ? { checkpoint } : {},
  });
}

export function runSimulation(
  scenario:
    | 'sql_injection'
    | 'webhook_exfil'
    | 'hitl_refund'
    | 'mutation_and_replay'
    | 'tamper_tail'
    | 'reset-demo',
  body?: Record<string, unknown>,
): Promise<SimulationResponse> {
  return requestJson<SimulationResponse>(
    `/api/simulate/${encodeURIComponent(scenario)}`,
    {
      method: 'POST',
      body: body ?? {},
    },
  );
}
