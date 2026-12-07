/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { EventEmitter } from 'node:events';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { z } from 'zod';
import { canonicalizeToolPayload } from '../crypto/jcs.js';
import type {
  ApprovalConsumeResult,
  ApprovalDecisionInput,
  ApprovalRecord,
  HitlConfig,
  HitlNotifier,
} from '../types.js';
import { createHitlNotifiers } from './notifiers.js';
import type { DecideApprovalResult, HitlStore } from './store.js';

const MAX_REQUEST_BODY_BYTES = 16 * 1024;
const APPROVAL_ID_REGEX = /^apr_[0-9a-f]{24}$/;

const DecisionPayloadSchema = z
  .object({
    decision: z.enum(['APPROVED', 'DENIED']),
    decided_by: z.string().min(1).max(128).optional(),
  })
  .strict();

export interface RequestApprovalInput {
  toolName: string;
  arguments: Record<string, unknown>;
  traceparent: string;
  matchedRule: string;
  reason: string;
}

export interface AwaitApprovalOutcome {
  approved: boolean;
  approvalId: string;
  payloadHash: string;
  consumeResult?: ApprovalConsumeResult;
  status: 'APPROVED_AND_CONSUMED' | 'DENIED' | 'EXPIRED' | 'CONSUME_FAILED';
  reason: string;
}

export interface HitlBrokerOptions {
  store: HitlStore;
  config: HitlConfig;
  notifiers?: HitlNotifier[];
}

function sendJson(
  res: http.ServerResponse,
  statusCode: number,
  body: Record<string, unknown>,
): void {
  const serialized = JSON.stringify(body);
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(serialized),
    'cache-control': 'no-store',
  });
  res.end(serialized);
}

async function readJsonBody(req: http.IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;

    req.on('data', (chunk: Buffer) => {
      totalBytes += chunk.length;
      if (totalBytes > MAX_REQUEST_BODY_BYTES) {
        req.destroy();
        reject(new Error('PAYLOAD_TOO_LARGE'));
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw.trim()) {
        reject(new Error('EMPTY_BODY'));
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('INVALID_JSON'));
      }
    });

    req.on('error', (err) => reject(err));
  });
}

/**
 * Payload-bound Human-in-the-Loop (HITL) approval broker.
 * - Canonicalizes `{ toolName, arguments }` with RFC 8785 JCS + SHA-256.
 * - Exposes a tiny localhost approval endpoint (`POST /approvals/:id/decision`).
 * - Dispatches configured notifiers (terminal stderr / Slack webhook).
 * - Waits for human decision (via HTTP endpoint OR direct SQLite CLI update)
 *   and performs atomic single-use (`max_calls=1`) payload-bound consumption.
 */
export class HitlBroker {
  private readonly store: HitlStore;
  private readonly config: HitlConfig;
  private readonly notifiers: HitlNotifier[];
  private readonly events = new EventEmitter();
  private server: http.Server | null = null;
  private boundPort: number | null = null;

  constructor(options: HitlBrokerOptions) {
    this.store = options.store;
    this.config = options.config;
    this.notifiers = options.notifiers ?? createHitlNotifiers(options.config);
  }

  public getBaseUrl(): string {
    const port = this.boundPort ?? this.config.broker_port;
    return `http://${this.config.broker_host}:${port}`;
  }

  public getStore(): HitlStore {
    return this.store;
  }

  /**
   * Starts the localhost HTTP approval endpoint (`POST /approvals/:id/decision`).
   */
  public async start(): Promise<string> {
    if (this.server) {
      return this.getBaseUrl();
    }

    const server = http.createServer((req, res) => {
      void this.handleHttpRequest(req, res);
    });

    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(this.config.broker_port, this.config.broker_host, () => {
        server.off('error', reject);
        resolve();
      });
    });

    const address = server.address() as AddressInfo | null;
    this.server = server;
    this.boundPort = address?.port ?? this.config.broker_port;
    return this.getBaseUrl();
  }

  /**
   * Stops the localhost HTTP approval endpoint cleanly.
   */
  public async stop(): Promise<void> {
    const srv = this.server;
    if (!srv) return;
    this.server = null;
    this.boundPort = null;

    await new Promise<void>((resolve, reject) => {
      srv.close((err) => {
        if (err) reject(err);
        else resolve();
      });
    });
  }

  /**
   * Creates a payload-bound pending approval in SQLite and dispatches notifiers.
   */
  public async createApprovalRequest(
    input: RequestApprovalInput,
  ): Promise<ApprovalRecord> {
    const { canonical, payloadHash } = canonicalizeToolPayload(
      input.toolName,
      input.arguments,
    );

    const record = this.store.createPendingApproval({
      toolName: input.toolName,
      payloadHash,
      canonicalPayload: canonical,
      traceparent: input.traceparent,
      matchedRule: input.matchedRule,
      reason: input.reason,
      ttlSeconds: this.config.approval_ttl_seconds,
    });

    const baseUrl = this.getBaseUrl();
    await Promise.allSettled(
      this.notifiers.map((notifier) => notifier.notify(record, baseUrl)),
    );

    return record;
  }

  /**
   * Records a human decision (`APPROVED` or `DENIED`) and wakes any waiting caller.
   */
  public submitDecision(
    approvalId: string,
    input: ApprovalDecisionInput,
  ): DecideApprovalResult {
    const result = this.store.decideApproval(approvalId, input);
    if (result.ok) {
      this.events.emit(`decision:${approvalId}`, result.record);
    }
    return result;
  }

  /**
   * Verifies and atomically consumes a pre-approved approval ID against incoming
   * tool arguments (recomputing RFC 8785 JCS SHA-256 `payload_hash`).
   */
  public consumePreApproved(
    approvalId: string,
    toolName: string,
    args: Record<string, unknown>,
  ): { payloadHash: string; result: ApprovalConsumeResult } {
    const { payloadHash } = canonicalizeToolPayload(toolName, args);
    const result = this.store.consumeApprovalAtomically(approvalId, payloadHash);
    return { payloadHash, result };
  }

  /**
   * Creates a pending approval, notifies humans, waits until approved/denied/expired,
   * and atomically consumes the approval (`max_calls=1`) before returning.
   */
  public async requestAndAwaitApproval(
    input: RequestApprovalInput,
    options?: {
      signal?: AbortSignal;
      onCreated?: (record: ApprovalRecord) => void;
    },
  ): Promise<AwaitApprovalOutcome> {
    const record = await this.createApprovalRequest(input);
    options?.onCreated?.(record);

    const decided = await this.waitForDecision(
      record.approval_id,
      record.expires_at,
      options?.signal,
    );

    if (!decided || decided.status === 'EXPIRED') {
      return {
        approved: false,
        approvalId: record.approval_id,
        payloadHash: record.payload_hash,
        status: 'EXPIRED',
        reason: `Approval "${record.approval_id}" expired without human approval`,
      };
    }

    if (decided.status === 'DENIED') {
      return {
        approved: false,
        approvalId: record.approval_id,
        payloadHash: record.payload_hash,
        status: 'DENIED',
        reason: `Approval "${record.approval_id}" was denied by ${decided.decided_by ?? 'operator'}`,
      };
    }

    // Recompute payload hash from exact incoming arguments and consume atomically
    const { payloadHash } = canonicalizeToolPayload(
      input.toolName,
      input.arguments,
    );
    const consumeResult = this.store.consumeApprovalAtomically(
      record.approval_id,
      payloadHash,
    );

    if (!consumeResult.ok) {
      return {
        approved: false,
        approvalId: record.approval_id,
        payloadHash,
        consumeResult,
        status: 'CONSUME_FAILED',
        reason: consumeResult.reason,
      };
    }

    return {
      approved: true,
      approvalId: record.approval_id,
      payloadHash,
      consumeResult,
      status: 'APPROVED_AND_CONSUMED',
      reason: `Approval "${record.approval_id}" approved and atomically consumed`,
    };
  }

  private async waitForDecision(
    approvalId: string,
    expiresAt: number,
    signal?: AbortSignal,
  ): Promise<ApprovalRecord | null> {
    return new Promise((resolve) => {
      let settled = false;

      const finish = (rec: ApprovalRecord | null): void => {
        if (settled) return;
        settled = true;
        clearInterval(pollTimer);
        clearTimeout(expiryTimer);
        this.events.off(`decision:${approvalId}`, onEvent);
        signal?.removeEventListener('abort', onAbort);
        resolve(rec);
      };

      const checkDb = (): void => {
        const current = this.store.getApproval(approvalId);
        if (!current) {
          finish(null);
          return;
        }
        if (current.status !== 'PENDING') {
          finish(current);
          return;
        }
        if (Date.now() >= expiresAt) {
          finish({ ...current, status: 'EXPIRED' });
        }
      };

      const onEvent = (rec: ApprovalRecord): void => {
        finish(rec);
      };

      const onAbort = (): void => {
        finish(null);
      };

      this.events.on(`decision:${approvalId}`, onEvent);
      signal?.addEventListener('abort', onAbort, { once: true });

      const pollTimer = setInterval(checkDb, this.config.poll_interval_ms);
      pollTimer.unref?.();

      const remainingMs = Math.max(0, expiresAt - Date.now()) + 25;
      const expiryTimer = setTimeout(checkDb, remainingMs);
      expiryTimer.unref?.();

      // Immediate check in case approval was decided synchronously
      checkDb();
    });
  }

  private async handleHttpRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse,
  ): Promise<void> {
    const method = req.method ?? 'GET';
    const rawUrl = req.url ?? '/';
    const url = new URL(rawUrl, this.getBaseUrl());
    const pathname = url.pathname;

    if (method === 'GET' && pathname === '/health') {
      sendJson(res, 200, { status: 'ok', service: 'scopechain-hitl-broker' });
      return;
    }

    const decisionMatch = /^\/approvals\/([^/]+)\/decision$/.exec(pathname);
    if (method === 'POST' && decisionMatch) {
      const approvalId = decisionMatch[1] ?? '';
      if (!APPROVAL_ID_REGEX.test(approvalId)) {
        sendJson(res, 400, { error: 'Invalid approval_id format' });
        return;
      }

      let rawBody: unknown;
      try {
        rawBody = await readJsonBody(req);
      } catch (err) {
        const code = err instanceof Error ? err.message : 'INVALID_BODY';
        if (code === 'PAYLOAD_TOO_LARGE') {
          sendJson(res, 413, { error: 'Request body exceeds 16KB limit' });
          return;
        }
        sendJson(res, 400, { error: 'Request body must be valid JSON' });
        return;
      }

      const parsed = DecisionPayloadSchema.safeParse(rawBody);
      if (!parsed.success) {
        sendJson(res, 400, {
          error: 'Invalid decision payload',
          details: parsed.error.issues,
        });
        return;
      }

      const result = this.submitDecision(approvalId, parsed.data);
      if (!result.ok) {
        const statusCode = result.code === 'NOT_FOUND' ? 404 : 409;
        sendJson(res, statusCode, {
          error: result.reason,
          code: result.code,
        });
        return;
      }

      sendJson(res, 200, {
        ok: true,
        approval_id: result.record.approval_id,
        status: result.record.status,
        payload_hash: result.record.payload_hash,
        decided_by: result.record.decided_by,
        decided_at: result.record.decided_at,
      });
      return;
    }

    const getMatch = /^\/approvals\/([^/]+)$/.exec(pathname);
    if (method === 'GET' && getMatch) {
      const approvalId = getMatch[1] ?? '';
      if (!APPROVAL_ID_REGEX.test(approvalId)) {
        sendJson(res, 400, { error: 'Invalid approval_id format' });
        return;
      }

      const record = this.store.getApproval(approvalId);
      if (!record) {
        sendJson(res, 404, { error: 'Approval not found' });
        return;
      }

      sendJson(res, 200, {
        approval_id: record.approval_id,
        tool_name: record.tool_name,
        payload_hash: record.payload_hash,
        status: record.status,
        consumed: record.consumed,
        expires_at: record.expires_at,
        decided_at: record.decided_at,
        decided_by: record.decided_by,
      });
      return;
    }

    sendJson(res, 404, { error: 'Not found' });
  }
}
