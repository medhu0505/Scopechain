export interface SessionResponse {
  authenticated: boolean
  demoMode: boolean
  demoPasswordActive: boolean
}

export interface Overview {
  totalReceipts: number
  blockedAttacks: number
  pendingApprovals: number
  ledgerValid: boolean
  ledgerVerification: { totalReceipts: number; lastSeq: number | null }
  publicKeyFingerprint: string
  proxyUrl: string
  protocolVersion: string
  demoMode: boolean
  demoPasswordActive: boolean
}

export interface Receipt {
  seq: number
  timestamp_utc: string
  traceparent: string
  tool_name: string
  payload_hash: string
  decision: string
  matched_rule: string
  approval_id: string | null
  prev_hash: string
  curr_hash: string
  signature: string
}

export interface Approval {
  approval_id: string
  payload_hash: string
  tool_name: string
  canonical_payload: string
  traceparent: string
  matched_rule: string
  reason: string
  status: 'PENDING' | 'APPROVED' | 'DENIED' | 'EXPIRED'
  consumed: 0 | 1
  created_at: number
  expires_at: number
  decided_at: number | null
  decided_by: string | null
}

export interface SimulatorResult {
  scenario: string
  calls: Array<{
    toolName: string
    arguments: Record<string, unknown>
    status: number
    headers: Record<string, string>
    response: unknown
  }>
}

export class ApiError extends Error {
  constructor(message: string, readonly status: number) {
    super(message)
    this.name = 'ApiError'
  }
}

export async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
  const hasBody = options.body !== undefined
  const response = await fetch(path, {
    ...options,
    credentials: 'same-origin',
    cache: 'no-store',
    headers: {
      accept: 'application/json',
      ...(hasBody ? { 'content-type': 'application/json' } : {}),
      ...options.headers,
    },
  })
  const payload = await response.json().catch(() => ({})) as Record<string, unknown>
  if (!response.ok) {
    const message = typeof payload.error === 'string' ? payload.error : `Request failed (${response.status})`
    throw new ApiError(message, response.status)
  }
  return payload as T
}

export const fetcher = <T>(path: string): Promise<T> => api<T>(path)

