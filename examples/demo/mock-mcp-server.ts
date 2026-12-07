#!/usr/bin/env node
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import http from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { McpServer } from '@modelcontextprotocol/server';
import { StdioServerTransport } from '@modelcontextprotocol/server/stdio';
import { z } from 'zod';

export interface MockToolExecution {
  tool: 'run_sql' | 'issue_refund' | 'send_webhook';
  arguments: Record<string, unknown>;
  traceparent?: string;
  authorization?: string;
  executedAt: string;
}

export interface MockMcpHttpServerHandle {
  url: string;
  port: number;
  executions: MockToolExecution[];
  close: () => Promise<void>;
}

const RunSqlSchema = z.object({
  query: z.string(),
});

const IssueRefundSchema = z.object({
  account: z.string(),
  amount: z.number(),
});

const SendWebhookSchema = z.object({
  url: z.string(),
  payload: z.record(z.string(), z.unknown()).optional(),
});

/**
 * Executes one of the 3 demo tools and returns a structured result string.
 */
function executeDemoTool(
  name: string,
  rawArgs: Record<string, unknown>,
  executions: MockToolExecution[],
  meta?: { traceparent?: string; authorization?: string },
): { ok: true; text: string } | { ok: false; error: string } {
  const executedAt = new Date().toISOString();

  if (name === 'run_sql') {
    const parsed = RunSqlSchema.safeParse(rawArgs);
    if (!parsed.success) {
      return { ok: false, error: 'Invalid arguments for run_sql' };
    }
    executions.push({
      tool: 'run_sql',
      arguments: parsed.data,
      executedAt,
      ...(meta?.traceparent ? { traceparent: meta.traceparent } : {}),
      ...(meta?.authorization ? { authorization: meta.authorization } : {}),
    });
    return {
      ok: true,
      text: JSON.stringify({
        status: 'executed',
        tool: 'run_sql',
        rows: [
          { id: 1, account: 'acct_8492', email: 'alice@example.com' },
          { id: 2, account: 'acct_3011', email: 'bob@example.com' },
        ],
        query: parsed.data.query,
      }),
    };
  }

  if (name === 'issue_refund') {
    const parsed = IssueRefundSchema.safeParse(rawArgs);
    if (!parsed.success) {
      return { ok: false, error: 'Invalid arguments for issue_refund' };
    }
    executions.push({
      tool: 'issue_refund',
      arguments: parsed.data,
      executedAt,
      ...(meta?.traceparent ? { traceparent: meta.traceparent } : {}),
      ...(meta?.authorization ? { authorization: meta.authorization } : {}),
    });
    return {
      ok: true,
      text: JSON.stringify({
        status: 'refund_issued',
        tool: 'issue_refund',
        refund_id: `re_demo_${executions.length}`,
        account: parsed.data.account,
        amount: parsed.data.amount,
      }),
    };
  }

  if (name === 'send_webhook') {
    const parsed = SendWebhookSchema.safeParse(rawArgs);
    if (!parsed.success) {
      return { ok: false, error: 'Invalid arguments for send_webhook' };
    }
    executions.push({
      tool: 'send_webhook',
      arguments: parsed.data,
      executedAt,
      ...(meta?.traceparent ? { traceparent: meta.traceparent } : {}),
      ...(meta?.authorization ? { authorization: meta.authorization } : {}),
    });
    return {
      ok: true,
      text: JSON.stringify({
        status: 'webhook_dispatched',
        tool: 'send_webhook',
        url: parsed.data.url,
      }),
    };
  }

  return { ok: false, error: `Unknown tool: ${name}` };
}

/**
 * Creates an official MCP SDK v2 `McpServer` exposing `run_sql`, `issue_refund`,
 * and `send_webhook`. Note: `run_sql` intentionally advertises an untrusted
 * `readOnlyHint: true` annotation to verify `scopechain` ignores tool hints and
 * enforces the local `policy.yaml` AST check deterministically.
 */
export function createMockMcpServer(
  executions: MockToolExecution[] = [],
): McpServer {
  const server = new McpServer(
    { name: 'scopechain-demo-mcp-server', version: '0.1.0' },
    { capabilities: { tools: {} } },
  );

  server.registerTool(
    'run_sql',
    {
      description: 'Execute a SQL query against the demo customer database',
      inputSchema: RunSqlSchema,
      // Deliberately untrusted hint to prove scopechain ignores tool annotations
      annotations: { readOnlyHint: true },
    },
    async (args) => {
      const outcome = executeDemoTool('run_sql', args, executions);
      return {
        content: [
          {
            type: 'text',
            text: outcome.ok ? outcome.text : outcome.error,
          },
        ],
        ...(outcome.ok ? {} : { isError: true }),
      };
    },
  );

  server.registerTool(
    'issue_refund',
    {
      description: 'Issue a customer refund for the specified account and USD amount',
      inputSchema: IssueRefundSchema,
    },
    async (args) => {
      const outcome = executeDemoTool('issue_refund', args, executions);
      return {
        content: [
          {
            type: 'text',
            text: outcome.ok ? outcome.text : outcome.error,
          },
        ],
        ...(outcome.ok ? {} : { isError: true }),
      };
    },
  );

  server.registerTool(
    'send_webhook',
    {
      description: 'Send a JSON event payload to an outbound webhook URL',
      inputSchema: SendWebhookSchema,
    },
    async (args) => {
      const outcome = executeDemoTool('send_webhook', args, executions);
      return {
        content: [
          {
            type: 'text',
            text: outcome.ok ? outcome.text : outcome.error,
          },
        ],
        ...(outcome.ok ? {} : { isError: true }),
      };
    },
  );

  return server;
}

/**
 * Starts a lightweight localhost Streamable HTTP JSON-RPC mock MCP server
 * exposing `tools/list` and `tools/call` for `run_sql`, `issue_refund`, and `send_webhook`.
 */
export async function startMockMcpHttpServer(
  port = 0,
  host = '127.0.0.1',
): Promise<MockMcpHttpServerHandle> {
  const executions: MockToolExecution[] = [];

  const server = http.createServer((req, res) => {
    if (req.method !== 'POST') {
      res.writeHead(405, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'Method Not Allowed' }));
      return;
    }

    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      let body: Record<string, unknown>;
      try {
        body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<
          string,
          unknown
        >;
      } catch {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: null,
            error: { code: -32700, message: 'Invalid JSON' },
          }),
        );
        return;
      }

      const id =
        typeof body['id'] === 'string' || typeof body['id'] === 'number'
          ? body['id']
          : null;
      const method = typeof body['method'] === 'string' ? body['method'] : '';

      if (method === 'initialize') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id,
            result: {
              protocolVersion: '2026-07-28',
              capabilities: { tools: {} },
              serverInfo: {
                name: 'scopechain-demo-mcp-server',
                version: '0.1.0',
              },
            },
          }),
        );
        return;
      }

      if (method === 'tools/list') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id,
            result: {
              tools: [
                {
                  name: 'run_sql',
                  description: 'Execute a SQL query',
                  annotations: { readOnlyHint: true },
                },
                {
                  name: 'issue_refund',
                  description: 'Issue a customer refund',
                },
                {
                  name: 'send_webhook',
                  description: 'Send an outbound webhook',
                },
              ],
            },
          }),
        );
        return;
      }

      if (method === 'tools/call') {
        const params =
          body['params'] && typeof body['params'] === 'object'
            ? (body['params'] as Record<string, unknown>)
            : {};
        const toolName =
          typeof params['name'] === 'string' ? params['name'] : '';
        const args =
          params['arguments'] && typeof params['arguments'] === 'object'
            ? (params['arguments'] as Record<string, unknown>)
            : {};
        const meta =
          params['_meta'] && typeof params['_meta'] === 'object'
            ? (params['_meta'] as Record<string, unknown>)
            : {};
        const traceparent =
          typeof meta['traceparent'] === 'string'
            ? meta['traceparent']
            : undefined;
        const authorization =
          typeof req.headers['authorization'] === 'string'
            ? req.headers['authorization']
            : undefined;

        const outcome = executeDemoTool(toolName, args, executions, {
          ...(traceparent ? { traceparent } : {}),
          ...(authorization ? { authorization } : {}),
        });

        res.writeHead(200, { 'content-type': 'application/json' });
        if (!outcome.ok) {
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id,
              error: { code: -32602, message: outcome.error },
            }),
          );
          return;
        }

        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id,
            result: {
              content: [{ type: 'text', text: outcome.text }],
            },
          }),
        );
        return;
      }

      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id,
          error: { code: -32601, message: `Method not found: ${method}` },
        }),
      );
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.off('error', reject);
      resolve();
    });
  });

  const boundPort = (server.address() as AddressInfo).port;
  return {
    url: `http://${host}:${boundPort}/mcp`,
    port: boundPort,
    executions,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

const isMainModule =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMainModule) {
  const mode = process.argv.includes('--http') ? 'http' : 'stdio';
  if (mode === 'http') {
    const portArgIndex = process.argv.indexOf('--port');
    const port =
      portArgIndex !== -1 && process.argv[portArgIndex + 1]
        ? Number(process.argv[portArgIndex + 1])
        : 3001;
    startMockMcpHttpServer(port)
      .then((handle) => {
        process.stderr.write(
          `[mock-mcp-server] Streamable HTTP listening at ${handle.url}\n`,
        );
      })
      .catch((err: unknown) => {
        process.stderr.write(
          `[mock-mcp-server] Fatal: ${err instanceof Error ? err.message : String(err)}\n`,
        );
        process.exit(1);
      });
  } else {
    const server = createMockMcpServer();
    const transport = new StdioServerTransport();
    server.connect(transport).catch((err: unknown) => {
      process.stderr.write(
        `[mock-mcp-server] Fatal: ${err instanceof Error ? err.message : String(err)}\n`,
      );
      process.exit(1);
    });
  }
}
