/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import type { Readable, Writable } from 'node:stream';
import {
  isJSONRPCRequest,
  type JSONRPCErrorResponse,
  type JSONRPCMessage,
  type JSONRPCRequest,
  type Transport,
} from '@modelcontextprotocol/server';
import { StdioServerTransport } from '@modelcontextprotocol/server/stdio';
import {
  StdioClientTransport,
  type StdioServerParameters,
} from '@modelcontextprotocol/client/stdio';
import type { HitlBroker } from '../hitl/broker.js';
import { TRACEPARENT_META_KEY } from '../types.js';
import type { PolicyInterceptor } from './interceptor.js';

export interface StdioMcpProxyOptions {
  interceptor: PolicyInterceptor;
  hitlBroker: HitlBroker;
  /** Upstream MCP command to spawn via `StdioClientTransport` (ignored if `upstreamTransport` is provided). */
  upstream?: StdioServerParameters;
  /** Optional pre-constructed downstream transport (defaults to `StdioServerTransport` on process stdio). */
  downstreamTransport?: Transport;
  /** Optional pre-constructed upstream transport (for testing or custom transports). */
  upstreamTransport?: Transport;
  /** Optional custom stdin/stdout streams when using default `StdioServerTransport`. */
  stdin?: Readable;
  stdout?: Writable;
  /** Whether this proxy owns starting/stopping the `hitlBroker` (default: true). */
  manageBrokerLifecycle?: boolean;
  /** Optional error logger (defaults to writing to stderr so stdout stays pure JSON-RPC). */
  onError?: (err: Error) => void;
  /** Optional cleanup callback invoked once transports and broker have closed. */
  onClose?: () => void | Promise<void>;
}

function normalizeObject(value: unknown): Record<string, unknown> {
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return {};
}

/**
 * Drop-in MCP `stdio` interception proxy (`scopechain wrap`).
 *
 * Bridges an MCP client (`StdioServerTransport`) to an upstream MCP server
 * (`StdioClientTransport`). All non-`tools/call` traffic passes through intact.
 * Every `tools/call` JSON-RPC request is deterministically evaluated against the
 * local policy file (ignoring untrusted annotations such as `readOnlyHint`),
 * enforced through payload-bound HITL if required, and signed into the Ed25519
 * receipt ledger before anything reaches the upstream server.
 */
export class StdioMcpProxy {
  private readonly interceptor: PolicyInterceptor;
  private readonly hitlBroker: HitlBroker;
  private readonly downstream: Transport;
  private readonly upstream: Transport;
  private readonly manageBrokerLifecycle: boolean;
  private readonly onError: (err: Error) => void;
  private readonly onClose?: () => void | Promise<void>;
  private readonly abortController = new AbortController();
  private started = false;
  private closed = false;

  constructor(options: StdioMcpProxyOptions) {
    this.interceptor = options.interceptor;
    this.hitlBroker = options.hitlBroker;
    this.manageBrokerLifecycle = options.manageBrokerLifecycle ?? true;
    this.onError =
      options.onError ??
      ((err) => {
        process.stderr.write(`[scopechain stdio] ${err.message}\n`);
      });
    if (options.onClose) {
      this.onClose = options.onClose;
    }

    this.downstream =
      options.downstreamTransport ??
      new StdioServerTransport(options.stdin, options.stdout);

    if (options.upstreamTransport) {
      this.upstream = options.upstreamTransport;
    } else if (options.upstream) {
      this.upstream = new StdioClientTransport(options.upstream);
    } else {
      throw new Error(
        'StdioMcpProxy requires either upstream StdioServerParameters or upstreamTransport',
      );
    }
  }

  public async start(): Promise<void> {
    if (this.started) return;
    this.started = true;

    if (this.manageBrokerLifecycle) {
      await this.hitlBroker.start();
    }

    this.upstream.onmessage = (message: JSONRPCMessage) => {
      void this.downstream.send(message).catch((err: unknown) => {
        this.onError(err instanceof Error ? err : new Error(String(err)));
      });
    };

    this.upstream.onerror = (err: Error) => {
      this.onError(err);
    };

    this.upstream.onclose = () => {
      void this.close();
    };

    this.downstream.onmessage = (message: JSONRPCMessage) => {
      void this.handleDownstreamMessage(message).catch((err: unknown) => {
        this.onError(err instanceof Error ? err : new Error(String(err)));
      });
    };

    this.downstream.onerror = (err: Error) => {
      this.onError(err);
    };

    this.downstream.onclose = () => {
      void this.close();
    };

    await this.upstream.start();
    await this.downstream.start();
  }

  public async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.abortController.abort();

    await Promise.allSettled([
      this.downstream.close(),
      this.upstream.close(),
      this.manageBrokerLifecycle ? this.hitlBroker.stop() : Promise.resolve(),
    ]);

    if (this.onClose) {
      await Promise.resolve(this.onClose()).catch(() => {});
    }
  }

  private async handleDownstreamMessage(message: JSONRPCMessage): Promise<void> {
    if (isJSONRPCRequest(message) && message.method === 'tools/call') {
      await this.handleToolsCallRequest(message);
      return;
    }

    await this.upstream.send(message);
  }

  private async handleToolsCallRequest(request: JSONRPCRequest): Promise<void> {
    const params = normalizeObject(request.params);
    const toolName = typeof params['name'] === 'string' ? params['name'] : '';
    const args = normalizeObject(params['arguments']);
    const meta = normalizeObject(params['_meta']);

    if (!toolName) {
      const invalidResp: JSONRPCErrorResponse = {
        jsonrpc: '2.0',
        id: request.id,
        error: {
          code: -32602,
          message: '[scopechain] Invalid tools/call request: missing params.name',
        },
      };
      await this.downstream.send(invalidResp);
      return;
    }

    const result = await this.interceptor.interceptToolCall({
      toolName,
      arguments: args,
      meta,
      transport: 'stdio',
      signal: this.abortController.signal,
    });

    if (!result.allowed) {
      const deniedResp: JSONRPCErrorResponse = {
        jsonrpc: '2.0',
        id: request.id,
        error: {
          code: result.code,
          message: `[scopechain ${result.decision}] ${result.reason}`,
          data: {
            decision: result.decision,
            matched_rule: result.matchedRule,
            payload_hash: result.payloadHash,
            traceparent: result.traceparent,
            approval_id: result.approvalId,
            receipt_seq: result.receipt.seq,
            receipt_hash: result.receipt.curr_hash,
          },
        },
      };
      await this.downstream.send(deniedResp);
      return;
    }

    // Propagate correlated W3C traceparent to upstream MCP server
    const forwardedRequest: JSONRPCRequest = {
      ...request,
      params: {
        ...params,
        _meta: {
          ...meta,
          [TRACEPARENT_META_KEY]: result.traceparent,
        },
      },
    };

    await this.upstream.send(forwardedRequest);
  }
}
