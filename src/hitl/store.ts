/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import crypto from 'node:crypto';
import type { ScopechainDatabase } from '../storage/sqlite.js';
import type {
  ApprovalConsumeResult,
  ApprovalDecisionInput,
  ApprovalRecord,
} from '../types.js';

export interface CreateApprovalParams {
  toolName: string;
  payloadHash: string;
  canonicalPayload: string;
  traceparent: string;
  matchedRule: string;
  reason: string;
  ttlSeconds: number;
  nowMs?: number;
}

export type DecideApprovalResult =
  | { ok: true; record: ApprovalRecord }
  | {
      ok: false;
      code: 'NOT_FOUND' | 'ALREADY_DECIDED' | 'EXPIRED';
      reason: string;
      record?: ApprovalRecord;
    };

/**
 * Constant-time equality comparison for two hexadecimal SHA-256 digests.
 */
function timingSafeHashEqual(expectedHex: string, actualHex: string): boolean {
  const a = Buffer.from(expectedHex, 'utf8');
  const b = Buffer.from(actualHex, 'utf8');
  if (a.length !== b.length) {
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}

/**
 * SQLite-backed store for payload-bound, single-use (`max_calls=1`) HITL approvals.
 */
export class HitlStore {
  private readonly db: ScopechainDatabase;

  constructor(db: ScopechainDatabase) {
    this.db = db;
  }

  /**
   * Inserts a new `PENDING` approval record bound to `payload_hash`.
   */
  public createPendingApproval(params: CreateApprovalParams): ApprovalRecord {
    const nowMs = params.nowMs ?? Date.now();
    const expiresAt = nowMs + params.ttlSeconds * 1000;
    const approvalId = `apr_${crypto.randomBytes(12).toString('hex')}`;

    const stmt = this.db.prepare(`
      INSERT INTO hitl_approvals (
        approval_id,
        payload_hash,
        tool_name,
        canonical_payload,
        traceparent,
        matched_rule,
        reason,
        status,
        consumed,
        created_at,
        expires_at,
        decided_at,
        decided_by
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING', 0, ?, ?, NULL, NULL)
    `);

    stmt.run(
      approvalId,
      params.payloadHash,
      params.toolName,
      params.canonicalPayload,
      params.traceparent,
      params.matchedRule,
      params.reason,
      nowMs,
      expiresAt,
    );

    const inserted = this.getApproval(approvalId);
    if (!inserted) {
      throw new Error(`Failed to reload inserted approval ${approvalId}`);
    }
    return inserted;
  }

  /**
   * Fetches an approval record by ID.
   */
  public getApproval(approvalId: string): ApprovalRecord | undefined {
    const row = this.db
      .prepare('SELECT * FROM hitl_approvals WHERE approval_id = ?')
      .get(approvalId) as ApprovalRecord | undefined;
    return row;
  }

  /**
   * Lists non-expired pending approvals ordered newest first.
   */
  public listPendingApprovals(nowMs = Date.now()): ApprovalRecord[] {
    return this.db
      .prepare(
        `SELECT * FROM hitl_approvals
         WHERE status = 'PENDING' AND consumed = 0 AND expires_at > ?
         ORDER BY created_at DESC`,
      )
      .all(nowMs) as ApprovalRecord[];
  }

  /**
   * Lists recent approval history ordered newest first.
   */
  public listRecentApprovals(limit = 100): ApprovalRecord[] {
    const safeLimit = Number.isInteger(limit) ? Math.min(500, Math.max(1, limit)) : 100;
    return this.db
      .prepare('SELECT * FROM hitl_approvals ORDER BY created_at DESC LIMIT ?')
      .all(safeLimit) as ApprovalRecord[];
  }

  /**
   * Atomically transitions a `PENDING` approval to `APPROVED` or `DENIED`.
   */
  public decideApproval(
    approvalId: string,
    input: ApprovalDecisionInput,
    nowMs = Date.now(),
  ): DecideApprovalResult {
    const tx = this.db.transaction((): DecideApprovalResult => {
      const existing = this.getApproval(approvalId);
      if (!existing) {
        return {
          ok: false,
          code: 'NOT_FOUND',
          reason: `Approval "${approvalId}" was not found`,
        };
      }

      if (existing.status !== 'PENDING') {
        return {
          ok: false,
          code: 'ALREADY_DECIDED',
          reason: `Approval "${approvalId}" is already ${existing.status}`,
          record: existing,
        };
      }

      if (existing.expires_at <= nowMs) {
        this.db
          .prepare(
            `UPDATE hitl_approvals
             SET status = 'EXPIRED', decided_at = ?
             WHERE approval_id = ? AND status = 'PENDING'`,
          )
          .run(nowMs, approvalId);

        const expired = this.getApproval(approvalId);
        return {
          ok: false,
          code: 'EXPIRED',
          reason: `Approval "${approvalId}" expired before a decision was recorded`,
          ...(expired ? { record: expired } : {}),
        };
      }

      const decidedBy = input.decided_by?.trim() || 'operator';
      this.db
        .prepare(
          `UPDATE hitl_approvals
           SET status = ?, decided_at = ?, decided_by = ?
           WHERE approval_id = ? AND status = 'PENDING'`,
        )
        .run(input.decision, nowMs, decidedBy, approvalId);

      const updated = this.getApproval(approvalId);
      if (!updated) {
        throw new Error(`Approval "${approvalId}" disappeared during update`);
      }

      return { ok: true, record: updated };
    });

    return tx.immediate();
  }

  /**
   * Atomically verifies and consumes a payload-bound approval (`max_calls=1`).
   * Executes inside a SQLite `BEGIN IMMEDIATE` transaction checking:
   * 1) record exists
   * 2) `consumed === 0`
   * 3) `status === 'APPROVED'`
   * 4) `expires_at > now`
   * 5) `payload_hash` matches the exact incoming canonicalized arguments byte-for-byte
   * 6) flips `consumed = 1` atomically so replay attempts fail 100% of the time.
   */
  public consumeApprovalAtomically(
    approvalId: string,
    incomingPayloadHash: string,
    nowMs = Date.now(),
  ): ApprovalConsumeResult {
    const tx = this.db.transaction((): ApprovalConsumeResult => {
      const record = this.getApproval(approvalId);
      if (!record) {
        return {
          ok: false,
          code: 'NOT_FOUND',
          reason: `Approval "${approvalId}" does not exist`,
        };
      }

      if (record.consumed !== 0) {
        return {
          ok: false,
          code: 'ALREADY_CONSUMED',
          reason: `Approval "${approvalId}" has already been consumed (max_calls=1 replay blocked)`,
          record,
        };
      }

      if (record.status === 'EXPIRED' || record.expires_at <= nowMs) {
        if (record.status !== 'EXPIRED') {
          this.db
            .prepare(
              `UPDATE hitl_approvals
               SET status = 'EXPIRED'
               WHERE approval_id = ? AND consumed = 0`,
            )
            .run(approvalId);
        }
        const expired = this.getApproval(approvalId) ?? record;
        return {
          ok: false,
          code: 'EXPIRED',
          reason: `Approval "${approvalId}" has expired`,
          record: expired,
        };
      }

      if (record.status !== 'APPROVED') {
        return {
          ok: false,
          code: 'NOT_APPROVED',
          reason: `Approval "${approvalId}" is ${record.status}, not APPROVED`,
          record,
        };
      }

      if (!timingSafeHashEqual(record.payload_hash, incomingPayloadHash)) {
        return {
          ok: false,
          code: 'PAYLOAD_MISMATCH',
          reason: `Approval "${approvalId}" payload_hash mismatch (expected ${record.payload_hash}, got ${incomingPayloadHash})`,
          record,
        };
      }

      const updateResult = this.db
        .prepare(
          `UPDATE hitl_approvals
           SET consumed = 1
           WHERE approval_id = ?
             AND consumed = 0
             AND status = 'APPROVED'
             AND payload_hash = ?
             AND expires_at > ?`,
        )
        .run(approvalId, incomingPayloadHash, nowMs);

      if (updateResult.changes !== 1) {
        return {
          ok: false,
          code: 'ALREADY_CONSUMED',
          reason: `Approval "${approvalId}" could not be atomically consumed (concurrent replay blocked)`,
          record,
        };
      }

      const consumedRecord = this.getApproval(approvalId);
      if (!consumedRecord) {
        throw new Error(`Approval "${approvalId}" missing after atomic consumption`);
      }

      return { ok: true, record: consumedRecord };
    });

    return tx.immediate();
  }
}
