/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { Readable } from 'node:stream';
import type { ReadableStream as WebReadableStream } from 'node:stream/web';
import {
  canonicalizeToolPayload,
  extractOrGenerateTraceparent,
  sha256Hex,
} from '../crypto/jcs.js';
import type { HitlBroker } from '../hitl/broker.js';
import { TRACEPARENT_META_KEY } from '../types.js';
import { validateStreamableHttpHeaders } from './headers.js';
import {
  SCOPECHAIN_APPROVAL_HEADER,
  type PolicyInterceptor,
} from './interceptor.js';

const MAX_MCP_HTTP_BODY_BYTES = 10 * 1024 * 1024; // 10 MiB

const HOP_BY_HOP_HEADERS = new Set<string>([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'host',
  'content-length',
]);

export interface StreamableHttpMcpProxyOptions {
  targetUrl: string;
  port: number;
  host?: string;
  interceptor: PolicyInterceptor;
  hitlBroker: HitlBroker;
  manageBrokerLifecycle?: boolean;
  fetchImpl?: typeof fetch;
}

interface JsonRpcRequestObject {
  jsonrpc?: unknown;
  id?: string | number | null;
  method?: unknown;
  params?: unknown;
}

function validateTargetUrl(rawUrl: string): URL {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(
      `Upstream MCP target URL must use http:// or https:// (got ${parsed.protocol})`,
    );
  }
  return parsed;
}

function normalizeObject(value: unknown): Record<string, unknown> {
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return {};
}

function isToolCallMessage(msg: unknown): msg is JsonRpcRequestObject {
  return (
    !!msg &&
    typeof msg === 'object' &&
    !Array.isArray(msg) &&
    (msg as JsonRpcRequestObject).method === 'tools/call'
  );
}

function sendJsonResponse(
  res: http.ServerResponse,
  statusCode: number,
  body: unknown,
  extraHeaders?: Record<string, string>,
): void {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(payload),
    'cache-control': 'no-store',
    ...extraHeaders,
  });
  res.end(payload);
}

async function readRequestBody(req: http.IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;

    req.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > MAX_MCP_HTTP_BODY_BYTES) {
        req.destroy();
        reject(new Error('PAYLOAD_TOO_LARGE'));
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', (err) => reject(err));
  });
}

/**
 * Copies standard MCP & OAuth 2.1 headers intact (including `Authorization`,
 * `Mcp-Session-Id`, `Mcp-Protocol-Version`, `Mcp-Method`, `Mcp-Name`,
 * `Last-Event-ID`, `Accept`, `Content-Type`) while stripping hop-by-hop headers.
 */
function buildForwardHeaders(
  incoming: http.IncomingHttpHeaders,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(incoming)) {
    if (value === undefined) continue;
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lower)) continue;
    if (lower === SCOPECHAIN_APPROVAL_HEADER) continue;
    out[lower] = Array.isArray(value) ? value.join(', ') : value;
  }
  return out;
}

/**
 * Streamable HTTP (`2026-07-28`) MCP reverse proxy (`scopechain serve`).
 *
 * - Passes standard OAuth 2.1 / MCP auth headers (`Authorization`, `Mcp-Session-Id`)
 *   intact without minting custom capability tokens.
 * - Enforces `Mcp-Method` and `Mcp-Name` header agreement with the JSON-RPC body.
 * - Intercepts every `tools/call` (single or batch) through `PolicyInterceptor`,
 *   enforcing deterministic rules, payload-bound HITL approvals, and Ed25519 receipts.
 * - Streams both JSON and Server-Sent Event (`text/event-stream`) upstream responses.
 */
export class StreamableHttpMcpProxy {
  private readonly targetUrl: URL;
  private readonly host: string;
  private readonly port: number;
  private readonly interceptor: PolicyInterceptor;
  private readonly hitlBroker: HitlBroker;
  private readonly manageBrokerLifecycle: boolean;
  private readonly fetchImpl: typeof fetch;
  private server: http.Server | null = null;
  private boundPort: number | null = null;

  constructor(options: StreamableHttpMcpProxyOptions) {
    this.targetUrl = validateTargetUrl(options.targetUrl);
    this.host = options.host ?? '127.0.0.1';
    this.port = options.port;
    this.interceptor = options.interceptor;
    this.hitlBroker = options.hitlBroker;
    this.manageBrokerLifecycle = options.manageBrokerLifecycle ?? true;
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  public getProxyUrl(): string {
    const port = this.boundPort ?? this.port;
    return `http://${this.host}:${port}${this.targetUrl.pathname}`;
  }

  public getBaseUrl(): string {
    const port = this.boundPort ?? this.port;
    return `http://${this.host}:${port}`;
  }

  public async start(): Promise<string> {
    if (this.server) {
      return this.getProxyUrl();
    }

    if (this.manageBrokerLifecycle) {
      await this.hitlBroker.start();
    }

    const server = http.createServer((req, res) => {
      void this.handleRequest(req, res).catch((err: unknown) => {
        if (res.writableEnded || res.destroyed) {
          return;
        }
        if (err instanceof Error && err.name === 'AbortError') {
          return;
        }
        if (!res.headersSent) {
          sendJsonResponse(res, 502, {
            jsonrpc: '2.0',
            id: null,
            error: {
              code: -32603,
              message: `[scopechain] Upstream proxy error: ${err instanceof Error ? err.message : String(err)}`,
            },
          });
        } else {
          res.end();
        }
      });
    });

    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(this.port, this.host, () => {
        server.off('error', reject);
        resolve();
      });
    });

    const addr = server.address() as AddressInfo | null;
    this.server = server;
    this.boundPort = addr?.port ?? this.port;
    return this.getProxyUrl();
  }

  public async stop(): Promise<void> {
    const srv = this.server;
    this.server = null;
    this.boundPort = null;

    await Promise.allSettled([
      srv
        ? new Promise<void>((resolve, reject) => {
            srv.close((err) => (err ? reject(err) : resolve()));
          })
        : Promise.resolve(),
      this.manageBrokerLifecycle ? this.hitlBroker.stop() : Promise.resolve(),
    ]);
  }

  private async handleRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse,
  ): Promise<void> {
    const method = (req.method ?? 'GET').toUpperCase();

    const reqPathname = new URL(req.url ?? '/', this.getBaseUrl()).pathname;

    if (method === 'GET' && reqPathname === '/health') {
      sendJsonResponse(res, 200, {
        status: 'ok',
        service: 'scopechain-mcp-http-proxy',
        target: this.targetUrl.toString(),
      });
      return;
    }

    const acceptHeader = String(req.headers['accept'] ?? '').toLowerCase();
    if (
      method === 'GET' &&
      reqPathname === '/' &&
      this.targetUrl.pathname !== '/' &&
      !acceptHeader.includes('text/event-stream')
    ) {
      sendJsonResponse(res, 200, {
        status: 'ok',
        service: 'scopechain-mcp-http-proxy',
        version: '0.1.0',
        protocol: '2026-07-28',
        endpoints: {
          mcp: this.targetUrl.pathname,
          health: '/health',
        },
      });
      return;
    }

    if (method === 'POST') {
      await this.handlePost(req, res);
      return;
    }

    if (method === 'GET' || method === 'DELETE') {
      const reqAbort = new AbortController();
      const onDisconnect = (): void => {
        if (!res.writableEnded) {
          reqAbort.abort();
        }
      };
      req.once('aborted', onDisconnect);
      res.once('close', onDisconnect);
      try {
        await this.forwardRawRequest(
          req,
          res,
          method,
          undefined,
          undefined,
          undefined,
          reqAbort.signal,
        );
      } finally {
        req.off('aborted', onDisconnect);
        res.off('close', onDisconnect);
      }
      return;
    }

    sendJsonResponse(res, 405, {
      jsonrpc: '2.0',
      id: null,
      error: {
        code: -32600,
        message: `HTTP method ${method} is not supported on MCP Streamable HTTP endpoint`,
      },
    });
  }

  private async handlePost(
    req: http.IncomingMessage,
    res: http.ServerResponse,
  ): Promise<void> {
    let rawBody: Buffer;
    try {
      rawBody = await readRequestBody(req);
    } catch (err) {
      const code = err instanceof Error ? err.message : 'READ_ERROR';
      if (code === 'PAYLOAD_TOO_LARGE') {
        sendJsonResponse(res, 413, {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32600, message: 'Request payload exceeds 10 MiB limit' },
        });
        return;
      }
      throw err;
    }

    const rawText = rawBody.toString('utf8');
    let parsedBody: unknown;
    try {
      parsedBody = JSON.parse(rawText);
    } catch {
      sendJsonResponse(res, 400, {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error: invalid JSON-RPC payload' },
      });
      return;
    }

    if (
      parsedBody === null ||
      typeof parsedBody !== 'object' ||
      Array.isArray(parsedBody)
    ) {
      sendJsonResponse(res, 400, {
        jsonrpc: '2.0',
        id: null,
        error: {
          code: -32600,
          message:
            '[scopechain] Invalid Request: single JSON-RPC object required (JSON-RPC batch arrays are not supported)',
        },
      });
      return;
    }

    const message = parsedBody as JsonRpcRequestObject;

    // Step 1: Enforce Streamable HTTP (2026-07-28) Mcp-Method & Mcp-Name header validation
    const headerValidation = validateStreamableHttpHeaders(
      req.headers,
      message,
    );

    if (!headerValidation.valid) {
      const firstObj = normalizeObject(message);
      const firstParams = normalizeObject(firstObj['params']);
      const firstMeta = normalizeObject(firstParams['_meta']);
      const traceparent = extractOrGenerateTraceparent(firstMeta);
      const toolName =
        headerValidation.bodyName ??
        headerValidation.headerName ??
        headerValidation.bodyMethod ??
        'unknown';
      const payloadHash = sha256Hex(rawText);

      const receipt = this.interceptor.recordHeaderMismatch({
        toolName,
        payloadHash,
        traceparent,
        reason: headerValidation.reason ?? 'Mcp-Method / Mcp-Name header mismatch',
      });

      const reqId =
        typeof firstObj['id'] === 'string' || typeof firstObj['id'] === 'number'
          ? firstObj['id']
          : null;

      sendJsonResponse(
        res,
        400,
        {
          jsonrpc: '2.0',
          id: reqId,
          error: {
            code: -32600,
            message: `[scopechain HEADER_MISMATCH_DENY] ${headerValidation.reason}`,
            data: {
              decision: 'HEADER_MISMATCH_DENY',
              header_method: headerValidation.headerMethod ?? null,
              body_method: headerValidation.bodyMethod ?? null,
              header_name: headerValidation.headerName ?? null,
              body_name: headerValidation.bodyName ?? null,
              traceparent,
              receipt_seq: receipt.seq,
              receipt_hash: receipt.curr_hash,
            },
          },
        },
        {
          'x-scopechain-decision': 'HEADER_MISMATCH_DENY',
          'x-scopechain-receipt-seq': String(receipt.seq),
        },
      );
      return;
    }

    const headerApprovalRaw = req.headers[SCOPECHAIN_APPROVAL_HEADER];
    const headerApprovalId =
      typeof headerApprovalRaw === 'string' ? headerApprovalRaw.trim() : undefined;

    const reqAbort = new AbortController();
    const onDisconnect = (): void => {
      if (!res.writableEnded) {
        reqAbort.abort();
      }
    };
    req.once('aborted', onDisconnect);
    res.once('close', onDisconnect);

    try {
      // Step 2: Intercept single tools/call request
      let forwardMessage: unknown = message;
      const lastDecisionHeaders: Record<string, string> = {};
      const httpWaitTimeoutMs = this.hitlBroker.getConfig().http_wait_timeout_ms;

      if (isToolCallMessage(message)) {
        const params = normalizeObject(message.params);
        const toolName = typeof params['name'] === 'string' ? params['name'] : '';
        const args = normalizeObject(params['arguments']);
        const meta = normalizeObject(params['_meta']);

        if (!toolName) {
          sendJsonResponse(res, 400, {
            jsonrpc: '2.0',
            id: message.id ?? null,
            error: {
              code: -32602,
              message: '[scopechain] Invalid tools/call request: missing params.name',
            },
          });
          return;
        }

        const result = await this.interceptor.interceptToolCall({
          toolName,
          arguments: args,
          meta,
          transport: 'streamable-http',
          ...(headerApprovalId ? { approvalId: headerApprovalId } : {}),
          waitTimeoutMs: httpWaitTimeoutMs,
          signal: reqAbort.signal,
        });

        if (!result.allowed) {
          if (result.aborted || res.writableEnded || res.destroyed) {
            return;
          }

          if (result.pending) {
            sendJsonResponse(
              res,
              200,
              {
                jsonrpc: '2.0',
                id: message.id ?? null,
                error: {
                  code: result.code,
                  message: `[scopechain APPROVAL_PENDING] ${result.reason}`,
                  data: {
                    status: 'APPROVAL_PENDING',
                    approval_id: result.approvalId,
                    payload_hash: result.payloadHash,
                    expires_at: new Date(result.expiresAt).toISOString(),
                    retry_header: result.retryHeader,
                    matched_rule: result.matchedRule,
                    traceparent: result.traceparent,
                    receipt_seq: result.receipt.seq,
                    receipt_hash: result.receipt.curr_hash,
                  },
                },
              },
              {
                'x-scopechain-decision': 'APPROVAL_PENDING',
                'x-scopechain-receipt-seq': String(result.receipt.seq),
              },
            );
            return;
          }

          sendJsonResponse(
            res,
            200,
            {
              jsonrpc: '2.0',
              id: message.id ?? null,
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
            },
            {
              'x-scopechain-decision': result.decision,
              'x-scopechain-receipt-seq': String(result.receipt.seq),
            },
          );
          return;
        }

        lastDecisionHeaders['x-scopechain-decision'] = result.decision;
        lastDecisionHeaders['x-scopechain-receipt-seq'] = String(result.receipt.seq);

        forwardMessage = {
          ...message,
          params: {
            ...params,
            _meta: {
              ...meta,
              [TRACEPARENT_META_KEY]: result.traceparent,
            },
          },
        };
      }

      if (res.writableEnded || res.destroyed || reqAbort.signal.aborted) {
        return;
      }

      const forwardBody = JSON.stringify(forwardMessage);
      const forwardHeaders = buildForwardHeaders(req.headers);
      forwardHeaders['content-type'] = 'application/json';

      await this.forwardRawRequest(
        req,
        res,
        'POST',
        forwardBody,
        forwardHeaders,
        lastDecisionHeaders,
        reqAbort.signal,
      );
    } finally {
      req.off('aborted', onDisconnect);
      res.off('close', onDisconnect);
    }
  }

  private async forwardRawRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    method: string,
    body?: string,
    customHeaders?: Record<string, string>,
    extraResponseHeaders?: Record<string, string>,
    signal?: AbortSignal,
  ): Promise<void> {
    const incomingUrl = new URL(req.url ?? '/', this.getBaseUrl());
    const upstreamUrl = new URL(this.targetUrl.toString());
    if (incomingUrl.search) {
      upstreamUrl.search = incomingUrl.search;
    }

    const headers = customHeaders ?? buildForwardHeaders(req.headers);
    const upstreamResp = await this.fetchImpl(upstreamUrl.toString(), {
      method,
      headers,
      ...(signal ? { signal } : {}),
      ...(body !== undefined ? { body } : {}),
    });

    const responseHeaders: Record<string, string> = {};
    upstreamResp.headers.forEach((value, key) => {
      if (HOP_BY_HOP_HEADERS.has(key.toLowerCase())) return;
      responseHeaders[key] = value;
    });
    if (extraResponseHeaders) {
      Object.assign(responseHeaders, extraResponseHeaders);
    }

    res.writeHead(upstreamResp.status, responseHeaders);

    if (!upstreamResp.body) {
      res.end();
      return;
    }

    const nodeStream = Readable.fromWeb(
      upstreamResp.body as unknown as WebReadableStream,
    );
    await new Promise<void>((resolve, reject) => {
      nodeStream.on('error', reject);
      res.on('error', reject);
      res.on('finish', resolve);
      nodeStream.pipe(res);
    });
  }
}

export { canonicalizeToolPayload };
