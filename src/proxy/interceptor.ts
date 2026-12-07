/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import {
  canonicalizeToolPayload,
  extractOrGenerateTraceparent,
} from '../crypto/jcs.js';
import type { HitlBroker } from '../hitl/broker.js';
import type { ReceiptLedger } from '../ledger/ledger.js';
import type { PolicyEngine } from '../policy/engine.js';
import type { LedgerDecision, LedgerReceipt } from '../types.js';

export const SCOPECHAIN_POLICY_DENIED_CODE = -32003 as const;
export const SCOPECHAIN_APPROVAL_PENDING_CODE = -32004 as const;
export const SCOPECHAIN_APPROVAL_META_KEY = 'scopechain_approval_id' as const;
export const SCOPECHAIN_APPROVAL_HEADER = 'x-scopechain-approval-id' as const;

export interface InterceptToolCallInput {
  toolName: string;
  arguments: Record<string, unknown>;
  meta?: Record<string, unknown>;
  transport: 'stdio' | 'streamable-http';
  /** Optional approval ID supplied via HTTP header or `params._meta.scopechain_approval_id`. */
  approvalId?: string;
  /** Optional bounded wait timeout in milliseconds before returning APPROVAL_PENDING. */
  waitTimeoutMs?: number;
  signal?: AbortSignal;
}

export type InterceptToolCallResult =
  | {
      allowed: true;
      decision: 'ALLOW' | 'HITL_APPROVED';
      matchedRule: string;
      reason: string;
      traceparent: string;
      payloadHash: string;
      approvalId: string | null;
      receipt: LedgerReceipt;
    }
  | {
      allowed: false;
      pending: true;
      aborted?: false;
      decision: 'HITL_PENDING';
      code: typeof SCOPECHAIN_APPROVAL_PENDING_CODE;
      matchedRule: string;
      reason: string;
      traceparent: string;
      payloadHash: string;
      approvalId: string;
      expiresAt: number;
      retryHeader: typeof SCOPECHAIN_APPROVAL_HEADER;
      receipt: LedgerReceipt;
    }
  | {
      allowed: false;
      pending?: false;
      aborted: true;
      decision: 'HITL_PENDING';
      code: typeof SCOPECHAIN_POLICY_DENIED_CODE;
      matchedRule: string;
      reason: string;
      traceparent: string;
      payloadHash: string;
      approvalId: string;
      receipt: LedgerReceipt;
    }
  | {
      allowed: false;
      pending?: false;
      aborted?: false;
      decision: Exclude<LedgerDecision, 'ALLOW' | 'HITL_APPROVED' | 'HITL_PENDING'>;
      code: number;
      matchedRule: string;
      reason: string;
      traceparent: string;
      payloadHash: string;
      approvalId: string | null;
      receipt: LedgerReceipt;
    };

export interface PolicyInterceptorDeps {
  policyEngine: PolicyEngine;
  hitlBroker: HitlBroker;
  ledger: ReceiptLedger;
}

/**
 * Shared runtime enforcement core invoked by both `stdio` and Streamable HTTP proxies.
 *
 * Security invariants:
 * - Untrusted tool annotations (e.g. `readOnlyHint`) are ignored completely.
 * - Every `ALLOW`, `DENY`, and `HITL` outcome is appended to the Ed25519 receipt ledger.
 * - Payload-bound HITL verifies exact RFC 8785 JCS SHA-256 `payload_hash` and
 *   atomically enforces `max_calls=1` replay protection before forwarding upstream.
 */
export class PolicyInterceptor {
  private readonly policyEngine: PolicyEngine;
  private readonly hitlBroker: HitlBroker;
  private readonly ledger: ReceiptLedger;

  constructor(deps: PolicyInterceptorDeps) {
    this.policyEngine = deps.policyEngine;
    this.hitlBroker = deps.hitlBroker;
    this.ledger = deps.ledger;
  }

  /**
   * Records a `HEADER_MISMATCH_DENY` receipt when Streamable HTTP headers disagree
   * with the JSON-RPC body.
   */
  public recordHeaderMismatch(params: {
    toolName: string;
    payloadHash: string;
    traceparent: string;
    reason: string;
  }): LedgerReceipt {
    return this.ledger.append({
      traceparent: params.traceparent,
      tool_name: params.toolName,
      payload_hash: params.payloadHash,
      decision: 'HEADER_MISMATCH_DENY',
      matched_rule: 'mcp-http-header-validation',
      approval_id: null,
    });
  }

  /**
   * Evaluates a `tools/call` invocation, executes HITL approval flow if required,
   * and writes cryptographically signed receipt(s) to SQLite.
   */
  public async interceptToolCall(
    input: InterceptToolCallInput,
  ): Promise<InterceptToolCallResult> {
    const traceparent = extractOrGenerateTraceparent(input.meta);
    const { payloadHash } = canonicalizeToolPayload(
      input.toolName,
      input.arguments,
    );

    const metaApprovalId =
      typeof input.meta?.[SCOPECHAIN_APPROVAL_META_KEY] === 'string'
        ? input.meta[SCOPECHAIN_APPROVAL_META_KEY].trim()
        : undefined;
    const suppliedApprovalId = input.approvalId?.trim() || metaApprovalId;

    const decision = this.policyEngine.evaluate({
      toolName: input.toolName,
      arguments: input.arguments,
      traceparent,
      transport: input.transport,
      ...(suppliedApprovalId ? { approvalId: suppliedApprovalId } : {}),
    });

    if (decision.verdict === 'ALLOW') {
      const receipt = this.ledger.append({
        traceparent,
        tool_name: input.toolName,
        payload_hash: payloadHash,
        decision: 'ALLOW',
        matched_rule: decision.matchedRule,
        approval_id: null,
      });

      return {
        allowed: true,
        decision: 'ALLOW',
        matchedRule: decision.matchedRule,
        reason: decision.reason,
        traceparent,
        payloadHash,
        approvalId: null,
        receipt,
      };
    }

    if (decision.verdict === 'DENY') {
      const receipt = this.ledger.append({
        traceparent,
        tool_name: input.toolName,
        payload_hash: payloadHash,
        decision: 'DENY',
        matched_rule: decision.matchedRule,
        approval_id: null,
      });

      return {
        allowed: false,
        decision: 'DENY',
        code: SCOPECHAIN_POLICY_DENIED_CODE,
        matchedRule: decision.matchedRule,
        reason: decision.reason,
        traceparent,
        payloadHash,
        approvalId: null,
        receipt,
      };
    }

    // Verdict is REQUIRE_APPROVAL
    if (suppliedApprovalId) {
      const { result } = this.hitlBroker.consumePreApproved(
        suppliedApprovalId,
        input.toolName,
        input.arguments,
      );

      if (result.ok) {
        const receipt = this.ledger.append({
          traceparent,
          tool_name: input.toolName,
          payload_hash: payloadHash,
          decision: 'HITL_APPROVED',
          matched_rule: decision.matchedRule,
          approval_id: suppliedApprovalId,
        });

        return {
          allowed: true,
          decision: 'HITL_APPROVED',
          matchedRule: decision.matchedRule,
          reason: `Approved via payload-bound HITL approval ${suppliedApprovalId}`,
          traceparent,
          payloadHash,
          approvalId: suppliedApprovalId,
          receipt,
        };
      }

      const mappedDecision: Exclude<
        LedgerDecision,
        'ALLOW' | 'HITL_APPROVED' | 'HITL_PENDING'
      > =
        result.code === 'PAYLOAD_MISMATCH'
          ? 'HITL_PAYLOAD_MISMATCH'
          : result.code === 'ALREADY_CONSUMED'
            ? 'HITL_REPLAY_BLOCKED'
            : result.code === 'EXPIRED'
              ? 'HITL_EXPIRED'
              : 'HITL_DENIED';

      const receipt = this.ledger.append({
        traceparent,
        tool_name: input.toolName,
        payload_hash: payloadHash,
        decision: mappedDecision,
        matched_rule: decision.matchedRule,
        approval_id: suppliedApprovalId,
      });

      return {
        allowed: false,
        decision: mappedDecision,
        code: SCOPECHAIN_POLICY_DENIED_CODE,
        matchedRule: decision.matchedRule,
        reason: result.reason,
        traceparent,
        payloadHash,
        approvalId: suppliedApprovalId,
        receipt,
      };
    }

    // Interactive blocking HITL flow: create pending approval, notify, await decision, consume atomically
    let pendingReceipt: LedgerReceipt | null = null;
    const outcome = await this.hitlBroker.requestAndAwaitApproval(
      {
        toolName: input.toolName,
        arguments: input.arguments,
        traceparent,
        matchedRule: decision.matchedRule,
        reason: decision.reason,
      },
      {
        ...(input.signal ? { signal: input.signal } : {}),
        ...(input.waitTimeoutMs !== undefined
          ? { waitTimeoutMs: input.waitTimeoutMs }
          : {}),
        onCreated: (record) => {
          pendingReceipt = this.ledger.append({
            traceparent,
            tool_name: input.toolName,
            payload_hash: record.payload_hash,
            decision: 'HITL_PENDING',
            matched_rule: decision.matchedRule,
            approval_id: record.approval_id,
          });
        },
      },
    );

    if (outcome.approved) {
      const receipt = this.ledger.append({
        traceparent,
        tool_name: input.toolName,
        payload_hash: outcome.payloadHash,
        decision: 'HITL_APPROVED',
        matched_rule: decision.matchedRule,
        approval_id: outcome.approvalId,
      });

      return {
        allowed: true,
        decision: 'HITL_APPROVED',
        matchedRule: decision.matchedRule,
        reason: outcome.reason,
        traceparent,
        payloadHash: outcome.payloadHash,
        approvalId: outcome.approvalId,
        receipt,
      };
    }

    if (outcome.status === 'PENDING_TIMEOUT') {
      const receipt =
        pendingReceipt ??
        this.ledger.append({
          traceparent,
          tool_name: input.toolName,
          payload_hash: outcome.payloadHash,
          decision: 'HITL_PENDING',
          matched_rule: decision.matchedRule,
          approval_id: outcome.approvalId,
        });

      return {
        allowed: false,
        pending: true,
        decision: 'HITL_PENDING',
        code: SCOPECHAIN_APPROVAL_PENDING_CODE,
        matchedRule: decision.matchedRule,
        reason: outcome.reason,
        traceparent,
        payloadHash: outcome.payloadHash,
        approvalId: outcome.approvalId,
        expiresAt: outcome.expiresAt,
        retryHeader: SCOPECHAIN_APPROVAL_HEADER,
        receipt,
      };
    }

    if (outcome.status === 'ABORTED') {
      const receipt =
        pendingReceipt ??
        this.ledger.append({
          traceparent,
          tool_name: input.toolName,
          payload_hash: outcome.payloadHash,
          decision: 'HITL_PENDING',
          matched_rule: decision.matchedRule,
          approval_id: outcome.approvalId,
        });

      return {
        allowed: false,
        aborted: true,
        decision: 'HITL_PENDING',
        code: SCOPECHAIN_POLICY_DENIED_CODE,
        matchedRule: decision.matchedRule,
        reason: outcome.reason,
        traceparent,
        payloadHash: outcome.payloadHash,
        approvalId: outcome.approvalId,
        receipt,
      };
    }

    let finalDecision: Exclude<
      LedgerDecision,
      'ALLOW' | 'HITL_APPROVED' | 'HITL_PENDING'
    > = 'HITL_DENIED';

    if (outcome.status === 'EXPIRED') {
      finalDecision = 'HITL_EXPIRED';
    } else if (
      outcome.status === 'CONSUME_FAILED' &&
      outcome.consumeResult &&
      !outcome.consumeResult.ok
    ) {
      if (outcome.consumeResult.code === 'PAYLOAD_MISMATCH') {
        finalDecision = 'HITL_PAYLOAD_MISMATCH';
      } else if (outcome.consumeResult.code === 'ALREADY_CONSUMED') {
        finalDecision = 'HITL_REPLAY_BLOCKED';
      } else if (outcome.consumeResult.code === 'EXPIRED') {
        finalDecision = 'HITL_EXPIRED';
      }
    }

    const receipt = this.ledger.append({
      traceparent,
      tool_name: input.toolName,
      payload_hash: outcome.payloadHash,
      decision: finalDecision,
      matched_rule: decision.matchedRule,
      approval_id: outcome.approvalId,
    });

    return {
      allowed: false,
      decision: finalDecision,
      code: SCOPECHAIN_POLICY_DENIED_CODE,
      matchedRule: decision.matchedRule,
      reason: outcome.reason,
      traceparent,
      payloadHash: outcome.payloadHash,
      approvalId: outcome.approvalId,
      receipt,
    };
  }
}
