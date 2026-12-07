#!/usr/bin/env node
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  HitlBroker,
  HitlStore,
  TerminalHitlNotifier,
} from '../../src/hitl/index.js';
import {
  loadOrGenerateBrokerToken,
  loadOrGenerateEd25519KeyPair,
  ReceiptLedger,
} from '../../src/ledger/index.js';
import { loadPolicyFile, PolicyEngine } from '../../src/policy/index.js';
import {
  PolicyInterceptor,
  StreamableHttpMcpProxy,
} from '../../src/proxy/index.js';
import { openScopechainDatabase } from '../../src/storage/sqlite.js';
import { startMockMcpHttpServer } from './mock-mcp-server.js';

function parseDevPort(): number {
  const raw = process.env['PORT']?.trim();
  if (!raw) return 3000;
  const parsed = Number(raw);
  if (!Number.isInteger(parsed) || parsed <= 0 || parsed > 65535) {
    return 3000;
  }
  return parsed;
}

async function startDevServer(): Promise<void> {
  const port = parseDevPort();
  const host = process.env['HOST']?.trim() || '0.0.0.0';
  const policyPath = path.resolve(process.cwd(), 'policy.yaml');
  const dataDir = path.join(os.tmpdir(), 'scopechain-dev');
  fs.mkdirSync(dataDir, { recursive: true });

  const dbPath =
    process.env['SCOPECHAIN_DB_PATH']?.trim() ||
    path.join(dataDir, 'scopechain-dev.db');
  const keysDir =
    process.env['SCOPECHAIN_KEYS_DIR']?.trim() || path.join(dataDir, 'keys');

  const policy = loadPolicyFile(policyPath);
  const db = openScopechainDatabase(dbPath);
  const keyPair = loadOrGenerateEd25519KeyPair(keysDir);
  const brokerToken = loadOrGenerateBrokerToken(keysDir);
  const ledger = new ReceiptLedger(db, keyPair);
  const hitlStore = new HitlStore(db);
  const hitlBroker = new HitlBroker({
    store: hitlStore,
    config: {
      ...policy.hitl,
      broker_host: '127.0.0.1',
      broker_port: 0,
    },
    notifiers: [new TerminalHitlNotifier()],
    authToken: brokerToken.token,
  });
  const interceptor = new PolicyInterceptor({
    policyEngine: new PolicyEngine(policy),
    hitlBroker,
    ledger,
  });

  const mockUpstream = await startMockMcpHttpServer(0, '127.0.0.1');
  const proxy = new StreamableHttpMcpProxy({
    targetUrl: mockUpstream.url,
    host,
    port,
    interceptor,
    hitlBroker,
  });

  const shutdown = async (): Promise<void> => {
    await proxy.stop();
    await mockUpstream.close();
    db.close();
  };

  process.once('SIGINT', () => {
    void shutdown().finally(() => process.exit(0));
  });
  process.once('SIGTERM', () => {
    void shutdown().finally(() => process.exit(0));
  });

  await proxy.start();
  process.stdout.write(
    `[scopechain dev] Streamable HTTP MCP proxy listening on http://${host}:${port}/mcp -> ${mockUpstream.url}\n`,
  );
  process.stdout.write(
    `[scopechain dev] Health endpoint: http://127.0.0.1:${port}/health\n`,
  );
  process.stdout.write(
    `[scopechain dev] HITL broker: ${hitlBroker.getBaseUrl()}/approvals/:id/decision\n`,
  );
}

startDevServer().catch((err: unknown) => {
  process.stderr.write(
    `[scopechain dev] Failed to start: ${err instanceof Error ? err.message : String(err)}\n`,
  );
  process.exit(1);
});
