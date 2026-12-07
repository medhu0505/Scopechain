/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import { InMemoryTransport } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import {
  createMockMcpServer,
  startMockMcpHttpServer,
  type MockToolExecution,
} from '../examples/demo/mock-mcp-server.js';
import { canonicalizeToolPayload } from '../src/crypto/jcs.js';
import {
  HitlBroker,
  HitlStore,
  TerminalHitlNotifier,
} from '../src/hitl/index.js';
import {
  computeReceiptHash,
  loadEd25519PublicKey,
  loadOrGenerateEd25519KeyPair,
  ReceiptLedger,
  verifyLedger,
} from '../src/ledger/index.js';
import { loadPolicyFile, PolicyEngine } from '../src/policy/index.js';
import {
  PolicyInterceptor,
  SCOPECHAIN_APPROVAL_HEADER,
  StdioMcpProxy,
  StreamableHttpMcpProxy,
} from '../src/proxy/index.js';
import { openScopechainDatabase } from '../src/storage/sqlite.js';
import { MCP_PROTOCOL_VERSION } from '../src/types.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'scopechain-sec-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('Security: SQL AST bypass resistance', () => {
  const policy = loadPolicyFile(path.resolve(process.cwd(), 'policy.yaml'));
  const engine = new PolicyEngine(policy);
  const traceparent = '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01';

  it('blocks comment-obfuscated, mixed-case, stacked, CTE-mutating, and locking SQL bypasses', () => {
    const bypasses = [
      'SELECT * FROM users; DROP TABLE users;--',
      'SELECT 1;\nDELETE FROM invoices',
      '/* safe */ DrOp /* bypass */ TaBlE users',
      '-- leading comment\nTRUNCATE TABLE audit_logs',
      'AlTeR tAbLe users ADD COLUMN pwned BOOLEAN',
      "InSeRt InTo admins (email) VALUES ('attacker@evil.example')",
      "uPdAtE accounts SET balance = 999999 WHERE id = 1",
      'WITH wiped AS (DELETE FROM users RETURNING *) SELECT * FROM wiped',
      'SELECT * INTO leaked_backup FROM users',
      'SELECT * FROM accounts WHERE id = 1 FOR UPDATE',
      'GRANT ALL PRIVILEGES ON TABLE users TO public',
      'SELECT * FROM users\0; DROP TABLE users',
    ];

    for (const query of bypasses) {
      const verdict = engine.evaluate({
        toolName: 'run_sql',
        arguments: { query },
        traceparent,
        transport: 'streamable-http',
      });
      expect(verdict.verdict, `SQL bypass must be DENIED: ${query}`).toBe('DENY');
    }
  });

  it('permits legitimate read-only SELECT queries even when string literals mention DROP TABLE', () => {
    const safeQueries = [
      'SELECT id, account FROM users WHERE id = 1',
      "SELECT * FROM security_notes WHERE note = 'Never run DROP TABLE in prod'",
      '/* dashboard */ SELECT COUNT(*) AS total FROM invoices WHERE amount > 100',
    ];

    for (const query of safeQueries) {
      const verdict = engine.evaluate({
        toolName: 'run_sql',
        arguments: { query },
        traceparent,
        transport: 'streamable-http',
      });
      expect(verdict.verdict, `Legitimate SELECT must be ALLOWED: ${query}`).toBe('ALLOW');
    }
  });
});

describe('Security: Streamable HTTP header mismatches, payload mutation, and concurrent replay', () => {
  it('blocks header mismatches, argument mutation, and 10-way concurrent replay attacks over HTTP', async () => {
    const dir = makeTempDir();
    const policy = loadPolicyFile(path.resolve(process.cwd(), 'policy.yaml'));
    const db = openScopechainDatabase(path.join(dir, 'sec-http.db'));
    const keyPair = loadOrGenerateEd25519KeyPair(path.join(dir, 'keys'));
    const ledger = new ReceiptLedger(db, keyPair);
    const store = new HitlStore(db);
    const broker = new HitlBroker({
      store,
      config: { ...policy.hitl, broker_port: 0, poll_interval_ms: 40 },
      notifiers: [new TerminalHitlNotifier(() => {})],
    });
    const interceptor = new PolicyInterceptor({
      policyEngine: new PolicyEngine(policy),
      hitlBroker: broker,
      ledger,
    });

    const upstream = await startMockMcpHttpServer(0);
    const proxy = new StreamableHttpMcpProxy({
      targetUrl: upstream.url,
      host: '127.0.0.1',
      port: 0,
      interceptor,
      hitlBroker: broker,
    });

    const proxyUrl = await proxy.start();
    const brokerUrl = broker.getBaseUrl();

    try {
      // 1) Mcp-Method header disagrees with JSON-RPC method -> HTTP 400 HEADER_MISMATCH_DENY
      const badMethodResp = await fetch(proxyUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'mcp-protocol-version': MCP_PROTOCOL_VERSION,
          'mcp-method': 'tools/list',
          'mcp-name': 'run_sql',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'run_sql', arguments: { query: 'SELECT 1' } },
        }),
      });
      expect(badMethodResp.status).toBe(400);
      expect(badMethodResp.headers.get('x-scopechain-decision')).toBe(
        'HEADER_MISMATCH_DENY',
      );

      // 2) Mcp-Name header disagrees with JSON-RPC params.name -> HTTP 400 HEADER_MISMATCH_DENY
      const badNameResp = await fetch(proxyUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'mcp-protocol-version': MCP_PROTOCOL_VERSION,
          'mcp-method': 'tools/call',
          'mcp-name': 'run_sql',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: {
            name: 'issue_refund',
            arguments: { account: 'acct_8492', amount: 4500 },
          },
        }),
      });
      expect(badNameResp.status).toBe(400);
      expect(badNameResp.headers.get('x-scopechain-decision')).toBe(
        'HEADER_MISMATCH_DENY',
      );
      expect(upstream.executions).toHaveLength(0);

      // 3) Create and approve payload-bound HITL record for { account: "acct_8492", amount: 4500 }
      const pending = await broker.createApprovalRequest({
        toolName: 'issue_refund',
        arguments: { account: 'acct_8492', amount: 4500 },
        traceparent: '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
        matchedRule: 'refund-numeric-cap',
        reason: 'amount > 500',
      });

      const approveResp = await fetch(
        `${brokerUrl}/approvals/${pending.approval_id}/decision`,
        {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ decision: 'APPROVED', decided_by: 'sec-test' }),
        },
      );
      expect(approveResp.status).toBe(200);

      // 4) Payload mutations MUST all fail hash check without burning the valid approval
      const mutatedPayloads: Array<Record<string, unknown>> = [
        { account: 'acct_8492', amount: 4501 },
        { account: 'acct_9999', amount: 4500 },
        { account: 'acct_8492', amount: 4500, currency: 'BTC' },
      ];

      for (const mutatedArgs of mutatedPayloads) {
        const resp = await fetch(proxyUrl, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'mcp-protocol-version': MCP_PROTOCOL_VERSION,
            'mcp-method': 'tools/call',
            'mcp-name': 'issue_refund',
            [SCOPECHAIN_APPROVAL_HEADER]: pending.approval_id,
          },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 3,
            method: 'tools/call',
            params: { name: 'issue_refund', arguments: mutatedArgs },
          }),
        });
        expect(resp.headers.get('x-scopechain-decision')).toBe(
          'HITL_PAYLOAD_MISMATCH',
        );
      }
      expect(upstream.executions).toHaveLength(0);

      // 5) Concurrent 10-way replay burst with exact approved payload (reordered JSON keys)
      //    SQLite BEGIN IMMEDIATE must allow EXACTLY 1 execution and block 9!
      const burst = await Promise.all(
        Array.from({ length: 10 }, (_, idx) =>
          fetch(proxyUrl, {
            method: 'POST',
            headers: {
              'content-type': 'application/json',
              'mcp-protocol-version': MCP_PROTOCOL_VERSION,
              'mcp-method': 'tools/call',
              'mcp-name': 'issue_refund',
              authorization: 'Bearer oauth-token-preserved',
              [SCOPECHAIN_APPROVAL_HEADER]: pending.approval_id,
            },
            body: JSON.stringify({
              jsonrpc: '2.0',
              id: 100 + idx,
              method: 'tools/call',
              params: {
                name: 'issue_refund',
                // Deliberately reversed key order to verify RFC 8785 JCS canonicalization
                arguments: { amount: 4500, account: 'acct_8492' },
              },
            }),
          }).then(async (r) => ({
            decision: r.headers.get('x-scopechain-decision'),
            body: (await r.json()) as { result?: unknown; error?: unknown },
          })),
        ),
      );

      const approvedCount = burst.filter(
        (b) => b.decision === 'HITL_APPROVED' && b.body.result !== undefined,
      ).length;
      const replayBlockedCount = burst.filter(
        (b) => b.decision === 'HITL_REPLAY_BLOCKED' && b.body.error !== undefined,
      ).length;

      expect(approvedCount).toBe(1);
      expect(replayBlockedCount).toBe(9);
      expect(upstream.executions).toHaveLength(1);
      expect(upstream.executions[0]?.authorization).toBe(
        'Bearer oauth-token-preserved',
      );

      // Verify entire Ed25519 receipt chain is intact
      expect(ledger.verify().valid).toBe(true);
    } finally {
      await proxy.stop();
      await upstream.close();
      db.close();
    }
  });
});

describe('Security: Ed25519 ledger tampering detection', () => {
  it('detects row mutation, hash forgery without private key, and row deletion', () => {
    const dir = makeTempDir();
    const db = openScopechainDatabase(path.join(dir, 'tamper.db'));
    const keyPair = loadOrGenerateEd25519KeyPair(path.join(dir, 'keys'));
    const ledger = new ReceiptLedger(db, keyPair);

    const { payloadHash: h1 } = canonicalizeToolPayload('run_sql', {
      query: 'SELECT 1',
    });
    const { payloadHash: h2 } = canonicalizeToolPayload('issue_refund', {
      account: 'acct_8492',
      amount: 4500,
    });
    const { payloadHash: h3 } = canonicalizeToolPayload('send_webhook', {
      url: 'https://evil.attacker.example/exfil',
    });

    ledger.append({
      traceparent: '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
      tool_name: 'run_sql',
      payload_hash: h1,
      decision: 'ALLOW',
      matched_rule: 'sql-readonly-guard',
    });
    const r2 = ledger.append({
      traceparent: '00-4bf92f3577b34da6a3ce929d0e0e4736-11f067aa0ba902b7-01',
      tool_name: 'issue_refund',
      payload_hash: h2,
      decision: 'HITL_APPROVED',
      matched_rule: 'refund-numeric-cap',
      approval_id: 'apr_aaaaaaaaaaaaaaaaaaaaaaaa',
    });
    ledger.append({
      traceparent: '00-4bf92f3577b34da6a3ce929d0e0e4736-22f067aa0ba902b7-01',
      tool_name: 'send_webhook',
      payload_hash: h3,
      decision: 'DENY',
      matched_rule: 'webhook-egress-allowlist',
    });

    expect(verifyLedger(db, keyPair.publicKey).valid).toBe(true);

    // Attack A: Attacker modifies decision AND recomputes curr_hash without private key
    const forgedHash = computeReceiptHash({
      seq: r2.seq,
      timestamp_utc: r2.timestamp_utc,
      traceparent: r2.traceparent,
      tool_name: r2.tool_name,
      payload_hash: r2.payload_hash,
      decision: 'ALLOW',
      matched_rule: r2.matched_rule,
      approval_id: r2.approval_id,
      prev_hash: r2.prev_hash,
    });
    db.prepare(
      "UPDATE ledger_receipts SET decision = 'ALLOW', curr_hash = ? WHERE seq = 2",
    ).run(forgedHash);

    const forgedReport = verifyLedger(db, keyPair.publicKey);
    expect(forgedReport.valid).toBe(false);
    expect(
      forgedReport.errors.some(
        (e) => e.seq === 2 && e.code === 'INVALID_SIGNATURE',
      ),
    ).toBe(true);
    expect(
      forgedReport.errors.some(
        (e) => e.seq === 3 && e.code === 'PREV_HASH_MISMATCH',
      ),
    ).toBe(true);

    // Attack B: Attacker deletes genesis row #1
    db.prepare('DELETE FROM ledger_receipts WHERE seq = 1').run();
    const deletedGenesisReport = verifyLedger(db, keyPair.publicKey);
    expect(deletedGenesisReport.valid).toBe(false);
    expect(deletedGenesisReport.errors.some((e) => e.code === 'SEQ_GAP')).toBe(
      true,
    );

    // Attack C: Wrong public key
    const rogueKey = crypto.generateKeyPairSync('ed25519');
    expect(verifyLedger(db, rogueKey.publicKey).valid).toBe(false);

    db.close();
  });
});

describe('Security: End-to-end MCP SDK v2 Client -> StdioMcpProxy -> MockMcpServer', () => {
  it('enforces policy on real MCP SDK v2 client tool calls, ignores readOnlyHint, and completes interactive HITL approval', async () => {
    const dir = makeTempDir();
    const policy = loadPolicyFile(path.resolve(process.cwd(), 'policy.yaml'));
    const db = openScopechainDatabase(path.join(dir, 'sdk-e2e.db'));
    const keyPair = loadOrGenerateEd25519KeyPair(path.join(dir, 'keys'));
    const ledger = new ReceiptLedger(db, keyPair);
    const store = new HitlStore(db);
    const broker = new HitlBroker({
      store,
      config: { ...policy.hitl, broker_port: 0, poll_interval_ms: 40 },
      notifiers: [new TerminalHitlNotifier(() => {})],
    });
    const interceptor = new PolicyInterceptor({
      policyEngine: new PolicyEngine(policy),
      hitlBroker: broker,
      ledger,
    });

    const executions: MockToolExecution[] = [];
    const mockServer = createMockMcpServer(executions);

    const [clientTransport, proxyDownstreamTransport] =
      InMemoryTransport.createLinkedPair();
    const [proxyUpstreamTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();

    await mockServer.connect(serverTransport);

    const proxy = new StdioMcpProxy({
      interceptor,
      hitlBroker: broker,
      downstreamTransport: proxyDownstreamTransport,
      upstreamTransport: proxyUpstreamTransport,
    });
    await proxy.start();

    const client = new Client({
      name: 'scopechain-security-test-client',
      version: '1.0.0',
    });
    await client.connect(clientTransport);

    try {
      // 1) tools/list passes through and exposes run_sql with untrusted readOnlyHint: true
      const toolsResult = await client.listTools();
      const runSqlTool = toolsResult.tools.find((t) => t.name === 'run_sql');
      expect(runSqlTool?.annotations?.readOnlyHint).toBe(true);

      // 2) Even though run_sql claims readOnlyHint: true, DROP TABLE is deterministically DENIED
      await expect(
        client.callTool({
          name: 'run_sql',
          arguments: { query: 'SELECT * FROM users; DROP TABLE users;--' },
        }),
      ).rejects.toThrow(/scopechain DENY/);
      expect(executions).toHaveLength(0);

      // 3) Safe SELECT succeeds through proxy
      const safeSql = await client.callTool({
        name: 'run_sql',
        arguments: { query: 'SELECT id FROM users LIMIT 2' },
      });
      expect(safeSql.isError).toBeFalsy();
      expect(executions).toHaveLength(1);

      // 4) Interactive HITL: call issue_refund($4500), wait for pending record, approve via HTTP broker
      const refundPromise = client.callTool({
        name: 'issue_refund',
        arguments: { account: 'acct_8492', amount: 4500 },
      });

      // Poll briefly until pending approval appears in SQLite
      let approvalId: string | undefined;
      for (let i = 0; i < 40; i++) {
        const pending = store.listPendingApprovals();
        if (pending.length > 0) {
          approvalId = pending[0]?.approval_id;
          break;
        }
        await new Promise((r) => setTimeout(r, 25));
      }
      expect(approvalId).toBeDefined();

      const approveRes = await fetch(
        `${broker.getBaseUrl()}/approvals/${approvalId}/decision`,
        {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ decision: 'APPROVED', decided_by: 'e2e-human' }),
        },
      );
      expect(approveRes.status).toBe(200);

      const refundResult = await refundPromise;
      expect(refundResult.isError).toBeFalsy();
      expect(executions).toHaveLength(2);
      expect(executions[1]?.tool).toBe('issue_refund');

      expect(ledger.verify().valid).toBe(true);
    } finally {
      await client.close();
      await proxy.close();
      await mockServer.close();
      db.close();
    }
  });

  it('blocks double-URL-encoded traversal and works end-to-end as a real spawned `scopechain wrap` subprocess', async () => {
    const policy = loadPolicyFile(path.resolve(process.cwd(), 'policy.yaml'));
    const engine = new PolicyEngine(policy);

    const doubleEncoded = engine.evaluate({
      toolName: 'read_file',
      arguments: { path: '%252e%252e/%252e%252e/etc/passwd' },
      traceparent: '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
      transport: 'stdio',
    });
    expect(doubleEncoded.verdict).toBe('DENY');

    const dir = makeTempDir();
    const dbPath = path.join(dir, 'wrap-subproc.db');
    const keysDir = path.join(dir, 'keys');
    const tsxBin = path.resolve(process.cwd(), 'node_modules/.bin/tsx');
    const cliEntry = path.resolve(process.cwd(), 'src/cli.ts');
    const mockServerEntry = path.resolve(
      process.cwd(),
      'examples/demo/mock-mcp-server.ts',
    );
    const policyPath = path.resolve(process.cwd(), 'policy.yaml');

    const transport = new StdioClientTransport({
      command: tsxBin,
      args: [
        cliEntry,
        'wrap',
        '--policy',
        policyPath,
        '--db',
        dbPath,
        '--keys',
        keysDir,
        '--broker-port',
        '0',
        '--',
        tsxBin,
        mockServerEntry,
      ],
      stderr: 'pipe',
    });

    const client = new Client({
      name: 'scopechain-subprocess-client',
      version: '1.0.0',
    });

    await client.connect(transport);
    try {
      const tools = await client.listTools();
      expect(tools.tools.map((t) => t.name).sort()).toEqual([
        'issue_refund',
        'run_sql',
        'send_webhook',
      ]);

      await expect(
        client.callTool({
          name: 'run_sql',
          arguments: { query: 'SELECT * FROM users; DROP TABLE users;--' },
        }),
      ).rejects.toThrow(/scopechain DENY/);

      const ok = await client.callTool({
        name: 'run_sql',
        arguments: { query: 'SELECT id FROM users LIMIT 1' },
      });
      expect(ok.isError).toBeFalsy();
    } finally {
      await client.close();
    }

    const db = openScopechainDatabase(dbPath);
    try {
      const { publicKey } = loadEd25519PublicKey(keysDir);
      const report = verifyLedger(db, publicKey);
      expect(report.valid).toBe(true);
      expect(report.totalReceipts).toBe(2);
    } finally {
      db.close();
    }
  });
});
