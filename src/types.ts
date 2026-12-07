/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Supported MCP specification version enforced by scopechain v0.1.0.
 */
export const MCP_PROTOCOL_VERSION = '2026-07-28' as const;

/**
 * W3C traceparent metadata key carried in JSON-RPC `params._meta`.
 */
export const TRACEPARENT_META_KEY = 'traceparent' as const;

/**
 * Deterministic policy verdicts returned by the policy engine.
 */
export type PolicyVerdict = 'ALLOW' | 'DENY' | 'REQUIRE_APPROVAL';

/**
 * Supported SQL dialects for AST-based `sql_readonly` evaluation (`node-sql-parser`).
 */
export type SqlDialect =
  | 'postgresql'
  | 'mysql'
  | 'mariadb'
  | 'sqlite'
  | 'transactsql'
  | 'bigquery'
  | 'snowflake'
  | 'redshift';

/**
 * Built-in deterministic evaluator identifiers.
 */
export type EvaluatorKind =
  | 'sql_readonly'
  | 'numeric_cap'
  | 'path_and_egress_guard';

/**
 * Configuration for the AST-based read-only SQL evaluator.
 */
export interface SqlReadonlyConfig {
  /** Name of the tool argument containing the SQL string. */
  argument: string;
  /** SQL dialect passed to `node-sql-parser`. */
  dialect: SqlDialect;
  /** Must remain false to block stacked queries such as `SELECT 1; DROP TABLE users`. */
  allow_multi_statement: boolean;
  /** Explicit allowlist of AST root statement types (defaults to `['select']`). */
  allowed_statements: string[];
  /** Lowercased function names (schema-stripped) explicitly denied across the entire AST. */
  denied_functions: string[];
  /** Lowercased relation/table/view names (schema-stripped) explicitly denied across the AST. */
  denied_relations: string[];
}

/**
 * Configuration for the numeric threshold evaluator.
 */
export interface NumericCapConfig {
  /** Dot-path or top-level argument name holding the numeric value (e.g. `amount`). */
  argument: string;
  /** Inclusive upper bound automatically permitted (`value <= max_allow`). */
  max_allow: number;
  /** Optional inclusive hard ceiling above which the call is immediately `DENY`ed. */
  hard_deny_above?: number;
  /** Reject negative numbers, NaN, Infinity, or non-numeric types (default: true). */
  reject_negative_or_nan: boolean;
}

/**
 * Configuration for the filesystem path & outbound URL egress evaluator.
 */
export interface PathAndEgressGuardConfig {
  /** Tool argument names treated as filesystem paths. */
  path_arguments: string[];
  /** Sensitive path substrings / prefixes to block (e.g. `~/.ssh`, `.env`, `/etc/passwd`). */
  blocked_path_patterns: string[];
  /** Block `..` path traversal segments and null bytes (default: true). */
  block_traversal: boolean;
  /** Tool argument names treated as outbound URLs. */
  url_arguments: string[];
  /** Explicit hostname allowlist for outbound URLs (empty means block all URLs if url_arguments set). */
  allowed_domains: string[];
  /** Whether subdomains of `allowed_domains` are permitted (default: false). */
  allow_subdomains: boolean;
  /** Allowed URL schemes without trailing colon (defaults to `['https']`). */
  allowed_schemes: string[];
  /** Block loopback, RFC1918 private, IPv6 unique-local, and cloud metadata IPs (default: true). */
  block_private_ips: boolean;
}

/**
 * Base metadata shared by every policy rule.
 */
export interface PolicyRuleBase {
  id: string;
  description?: string;
  /** Tool names this rule applies to (exact match or `*` wildcard). */
  tools: string[];
  /** Verdict emitted when the evaluator detects a violation (or exceeds threshold). */
  on_violation: Exclude<PolicyVerdict, 'ALLOW'>;
  /** Verdict emitted when the evaluator passes cleanly. */
  on_pass: PolicyVerdict;
}

export interface SqlReadonlyRule extends PolicyRuleBase {
  evaluator: 'sql_readonly';
  config: SqlReadonlyConfig;
}

export interface NumericCapRule extends PolicyRuleBase {
  evaluator: 'numeric_cap';
  config: NumericCapConfig;
}

export interface PathAndEgressGuardRule extends PolicyRuleBase {
  evaluator: 'path_and_egress_guard';
  config: PathAndEgressGuardConfig;
}

export type PolicyRule =
  | SqlReadonlyRule
  | NumericCapRule
  | PathAndEgressGuardRule;

/**
 * Terminal notifier configuration for HITL prompts.
 */
export interface TerminalNotifierConfig {
  enabled: boolean;
}

/**
 * Optional Slack Incoming Webhook notifier configuration.
 */
export interface SlackNotifierConfig {
  enabled: boolean;
  /** Environment variable name containing the Slack Incoming Webhook URL. */
  webhook_url_env: string;
  /** Optional explicit HTTPS Slack webhook URL (prefer `webhook_url_env` in production). */
  webhook_url?: string;
}

/**
 * HITL approval broker runtime settings.
 */
export interface HitlConfig {
  approval_ttl_seconds: number;
  /** Max milliseconds Streamable HTTP proxy waits inline before returning APPROVAL_PENDING. */
  http_wait_timeout_ms: number;
  poll_interval_ms: number;
  broker_host: string;
  broker_port: number;
  notifiers: {
    terminal: TerminalNotifierConfig;
    slack: SlackNotifierConfig;
  };
}

/**
 * Local SQLite storage settings.
 */
export interface StorageConfig {
  sqlite_path: string;
}

/**
 * Tamper-evident Ed25519 receipt ledger settings.
 */
export interface LedgerConfig {
  keys_dir: string;
}

/**
 * Root validated `policy.yaml` configuration structure.
 */
export interface PolicyConfig {
  version: '1';
  default_action: PolicyVerdict;
  storage: StorageConfig;
  hitl: HitlConfig;
  ledger: LedgerConfig;
  rules: PolicyRule[];
}

/**
 * Normalized MCP `tools/call` invocation context passed into the policy engine.
 * Note: untrusted MCP tool annotations (e.g. `readOnlyHint`) are intentionally excluded.
 */
export interface ToolCallContext {
  toolName: string;
  arguments: Record<string, unknown>;
  traceparent: string;
  transport: 'stdio' | 'streamable-http';
  /** Optional pre-supplied approval ID (e.g. from `_meta.scopechain_approval_id` or header). */
  approvalId?: string;
}

/**
 * Result of running a single deterministic evaluator against a tool call.
 */
export interface EvaluatorResult {
  passed: boolean;
  verdictOverride?: PolicyVerdict;
  reason: string;
  details?: Record<string, unknown>;
}

/**
 * Aggregate deterministic evaluation verdict produced by the policy engine.
 */
export interface PolicyDecision {
  verdict: PolicyVerdict;
  matchedRule: string;
  reason: string;
  evaluator?: EvaluatorKind;
  details?: Record<string, unknown>;
}

/**
 * Canonical payload object serialized with RFC 8785 JCS and hashed with SHA-256
 * to cryptographically bind HITL approvals and receipts to exact tool arguments.
 */
export interface CanonicalToolPayload {
  toolName: string;
  arguments: Record<string, unknown>;
}

/**
 * Lifecycle status of a payload-bound HITL approval record in SQLite.
 */
export type ApprovalStatus = 'PENDING' | 'APPROVED' | 'DENIED' | 'EXPIRED';

/**
 * Persisted HITL approval row in SQLite.
 */
export interface ApprovalRecord {
  approval_id: string;
  payload_hash: string;
  tool_name: string;
  canonical_payload: string;
  traceparent: string;
  matched_rule: string;
  reason: string;
  status: ApprovalStatus;
  consumed: 0 | 1;
  created_at: number;
  expires_at: number;
  decided_at: number | null;
  decided_by: string | null;
}

/**
 * Human decision submitted to the localhost HITL approval endpoint or CLI.
 */
export interface ApprovalDecisionInput {
  decision: 'APPROVED' | 'DENIED';
  decided_by?: string;
}

/**
 * Outcome of an atomic single-use (`max_calls=1`) payload-bound approval consumption check.
 */
export type ApprovalConsumeResult =
  | {
      ok: true;
      record: ApprovalRecord;
    }
  | {
      ok: false;
      code:
        | 'NOT_FOUND'
        | 'NOT_APPROVED'
        | 'EXPIRED'
        | 'PAYLOAD_MISMATCH'
        | 'ALREADY_CONSUMED';
      reason: string;
      record?: ApprovalRecord;
    };

/**
 * Pluggable HITL notification adapter interface (terminal prompt, Slack webhook, etc.).
 */
export interface HitlNotifier {
  readonly name: string;
  notify(record: ApprovalRecord, brokerBaseUrl: string): Promise<void>;
}

/**
 * Final decision category stored in the tamper-evident receipt ledger.
 */
export type LedgerDecision =
  | 'ALLOW'
  | 'DENY'
  | 'HITL_PENDING'
  | 'HITL_APPROVED'
  | 'HITL_DENIED'
  | 'HITL_EXPIRED'
  | 'HITL_PAYLOAD_MISMATCH'
  | 'HITL_REPLAY_BLOCKED'
  | 'HEADER_MISMATCH_DENY';

/**
 * Unsigned receipt body hashed to compute `curr_hash` and signed with Ed25519.
 */
export interface ReceiptBody {
  seq: number;
  timestamp_utc: string;
  traceparent: string;
  tool_name: string;
  payload_hash: string;
  decision: LedgerDecision;
  matched_rule: string;
  approval_id: string | null;
  prev_hash: string;
}

/**
 * Complete signed receipt persisted in SQLite.
 */
export interface LedgerReceipt extends ReceiptBody {
  /** SHA-256 hex digest of RFC 8785 JCS canonicalized `ReceiptBody`. */
  curr_hash: string;
  /** Base64-encoded Ed25519 detached signature over `curr_hash` UTF-8 bytes. */
  signature: string;
}

/**
 * Input fields provided when appending a new receipt to the ledger.
 */
export interface AppendReceiptInput {
  traceparent: string;
  tool_name: string;
  payload_hash: string;
  decision: LedgerDecision;
  matched_rule: string;
  approval_id?: string | null;
  timestamp_utc?: string;
}

/**
 * Unsigned detached checkpoint body canonicalized with RFC 8785 JCS and signed with Ed25519.
 */
export interface LedgerCheckpointBody {
  last_seq: number;
  last_hash: string;
  timestamp_utc: string;
  public_key_fingerprint: string;
}

/**
 * Signed detached ledger checkpoint stored externally to detect local SQLite tail truncation.
 */
export interface LedgerCheckpoint extends LedgerCheckpointBody {
  /** Base64-encoded Ed25519 signature over RFC 8785 JCS canonicalized `LedgerCheckpointBody`. */
  signature: string;
}

/**
 * Optional parameters passed to `verifyLedger()`.
 */
export interface VerifyLedgerOptions {
  checkpoint?: LedgerCheckpoint;
}

/**
 * Single integrity failure detected by `scopechain verify-ledger`.
 */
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

/**
 * Full cryptographic verification report returned by `verifyLedger()`.
 */
export interface LedgerVerificationResult {
  valid: boolean;
  totalReceipts: number;
  firstSeq: number | null;
  lastSeq: number | null;
  publicKeyFingerprint: string;
  checkpointVerified?: boolean;
  errors: LedgerVerificationError[];
}

/**
 * MCP Streamable HTTP (`2026-07-28`) header validation input and result.
 */
export interface StreamableHttpHeaderValidationResult {
  valid: boolean;
  reason?: string;
  headerMethod?: string;
  bodyMethod?: string;
  headerName?: string;
  bodyName?: string;
}

/**
 * Configuration options for `scopechain wrap` (stdio proxy mode).
 */
export interface StdioWrapOptions {
  policyPath: string;
  command: string;
  args: string[];
  dbPath?: string;
  keysDir?: string;
  brokerPort?: number;
  brokerHost?: string;
}

/**
 * Configuration options for `scopechain serve` (Streamable HTTP reverse proxy mode).
 */
export interface HttpServeOptions {
  policyPath: string;
  targetUrl: string;
  port: number;
  host?: string;
  dbPath?: string;
  keysDir?: string;
  brokerPort?: number;
  brokerHost?: string;
}
