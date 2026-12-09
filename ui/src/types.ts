export type ConsoleTab = 'traffic' | 'approvals' | 'policy' | 'ledger';

export interface LedgerVerificationError {
  seq: number;
  code:
    | 'SEQ_GAP'
    | 'PREV_HASH_MISMATCH'
    | 'CURR_HASH_MISMATCH'
    | 'INVALID_SIGNATURE'
    | 'TRUNCATION_DETECTED'
    | 'CHECKPOINT_MISMATCH';
  message: string;
}

export interface LedgerVerificationResult {
  valid: boolean;
  totalReceipts: number;
  firstSeq: number | null;
  lastSeq: number | null;
  publicKeyFingerprint: string;
  checkpointVerified?: boolean;
  errors: LedgerVerificationError[];
}

export interface LedgerCheckpoint {
  last_seq: number;
  last_hash: string;
  timestamp_utc: string;
  public_key_fingerprint: string;
  signature: string;
}

export interface OverviewResponse {
  totalReceipts: number;
  blockedCount: number;
  pendingApprovalsCount: number;
  ledgerValid: boolean;
  ledgerErrors: LedgerVerificationError[];
  lastSeq: number | null;
  publicKeyFingerprint: string;
  mcpProtocolVersion: string;
  activeProxyUrl: string;
  upstreamUrl: string;
  defaultAction: string;
  ruleCount: number;
}

export interface LedgerReceipt {
  seq: number;
  timestamp_utc: string;
  traceparent: string;
  tool_name: string;
  payload_hash: string;
  decision: string;
  matched_rule: string;
  approval_id: string | null;
  prev_hash: string;
  curr_hash: string;
  signature: string;
}

export interface LedgerListResponse {
  receipts: LedgerReceipt[];
  total: number;
  filteredCount: number;
  tools: string[];
  decisions: string[];
}

export interface ApprovalRecord {
  approval_id: string;
  payload_hash: string;
  tool_name: string;
  canonical_payload: string;
  traceparent: string;
  matched_rule: string;
  reason: string;
  status: 'PENDING' | 'APPROVED' | 'DENIED' | 'EXPIRED';
  consumed: number;
  created_at: number;
  expires_at: number;
  decided_at: number | null;
  decided_by: string | null;
}

export interface ApprovalsResponse {
  approvals: ApprovalRecord[];
  nowMs: number;
}

export interface PolicyRuleView {
  id: string;
  description?: string;
  tools: string[];
  evaluator: 'sql_readonly' | 'numeric_cap' | 'path_and_egress_guard';
  on_violation: 'ALLOW' | 'DENY' | 'REQUIRE_APPROVAL';
  on_pass: 'ALLOW' | 'DENY' | 'REQUIRE_APPROVAL';
  config: Record<string, unknown>;
}

export interface PolicyConfigView {
  version: string;
  default_action: 'ALLOW' | 'DENY' | 'REQUIRE_APPROVAL';
  storage: { sqlite_path: string };
  hitl: {
    approval_ttl_seconds: number;
    http_wait_timeout_ms: number;
    poll_interval_ms: number;
    broker_host: string;
    broker_port: number;
  };
  ledger: { keys_dir: string };
  rules: PolicyRuleView[];
}

export interface PolicyResponse {
  yaml: string;
  policy: PolicyConfigView;
  path: string;
}

export interface PolicyDryRunResponse {
  verdict: 'ALLOW' | 'DENY' | 'REQUIRE_APPROVAL';
  matchedRule: string;
  reason: string;
  evaluator: string | null;
  payloadHash: string;
  canonicalPayload: string;
}

export interface SimulationStepResult {
  label: string;
  toolName: string;
  arguments: Record<string, unknown>;
  approvalId?: string;
  httpStatus: number;
  decisionHeader: string | null;
  receiptSeqHeader: string | null;
  response: unknown;
}

export interface SimulationResponse {
  scenario: string;
  approvalId?: string | null;
  steps?: SimulationStepResult[];
  deletedReceipt?: {
    seq: number;
    tool_name: string;
    decision: string;
    curr_hash: string;
  };
  remainingCount?: number;
}
