#!/usr/bin/env node
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Command } from 'commander';
import { HitlBroker, HitlStore } from './hitl/index.js';
import {
  loadEd25519PublicKey,
  loadOrGenerateEd25519KeyPair,
  ReceiptLedger,
  verifyLedger,
} from './ledger/index.js';
import {
  expandHomePath,
  loadPolicyFile,
  PolicyEngine,
} from './policy/index.js';
import {
  PolicyInterceptor,
  StdioMcpProxy,
  StreamableHttpMcpProxy,
} from './proxy/index.js';
import { openScopechainDatabase } from './storage/sqlite.js';
import type { HitlConfig, PolicyConfig } from './types.js';

const DEFAULT_DB_PATH = '~/.scopechain/scopechain.db';
const DEFAULT_KEYS_DIR = '~/.scopechain/keys';

interface RuntimeOverrides {
  db?: string;
  keys?: string;
  brokerHost?: string;
  brokerPort?: string;
}

function parsePort(raw: string, label: string): number {
  const port = Number(raw);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`Invalid ${label}: "${raw}" (must be an integer 0-65535)`);
  }
  return port;
}

function resolveDbPath(policy?: PolicyConfig, explicit?: string): string {
  return (
    explicit?.trim() ||
    process.env['SCOPECHAIN_DB_PATH']?.trim() ||
    policy?.storage.sqlite_path ||
    DEFAULT_DB_PATH
  );
}

function resolveKeysDir(policy?: PolicyConfig, explicit?: string): string {
  return (
    explicit?.trim() ||
    process.env['SCOPECHAIN_KEYS_DIR']?.trim() ||
    policy?.ledger.keys_dir ||
    DEFAULT_KEYS_DIR
  );
}

function resolveHitlConfig(
  policy: PolicyConfig,
  overrides: RuntimeOverrides,
): HitlConfig {
  return {
    ...policy.hitl,
    broker_host: overrides.brokerHost?.trim() || policy.hitl.broker_host,
    broker_port:
      overrides.brokerPort !== undefined
        ? parsePort(overrides.brokerPort, '--broker-port')
        : policy.hitl.broker_port,
  };
}

function buildRuntime(policyPath: string, overrides: RuntimeOverrides) {
  const policy = loadPolicyFile(policyPath);
  const dbPath = resolveDbPath(policy, overrides.db);
  const keysDir = resolveKeysDir(policy, overrides.keys);
  const hitlConfig = resolveHitlConfig(policy, overrides);

  const db = openScopechainDatabase(dbPath);
  const keyPair = loadOrGenerateEd25519KeyPair(keysDir);
  const ledger = new ReceiptLedger(db, keyPair);
  const hitlStore = new HitlStore(db);
  const hitlBroker = new HitlBroker({ store: hitlStore, config: hitlConfig });
  const policyEngine = new PolicyEngine(policy);
  const interceptor = new PolicyInterceptor({
    policyEngine,
    hitlBroker,
    ledger,
  });

  return {
    policy,
    db,
    dbPath,
    keysDir,
    keyPair,
    ledger,
    hitlStore,
    hitlBroker,
    policyEngine,
    interceptor,
  };
}

async function submitApprovalDecision(
  approvalId: string,
  decision: 'APPROVED' | 'DENIED',
  options: {
    policy?: string;
    db?: string;
    brokerUrl?: string;
    by?: string;
  },
): Promise<boolean> {
  let loadedPolicy: PolicyConfig | undefined;
  if (options.policy) {
    loadedPolicy = loadPolicyFile(options.policy);
  }

  const decidedBy = options.by?.trim() || os.userInfo().username || 'operator';
  const brokerUrl =
    options.brokerUrl?.trim() ||
    (loadedPolicy
      ? `http://${loadedPolicy.hitl.broker_host}:${loadedPolicy.hitl.broker_port}`
      : 'http://127.0.0.1:4141');

  // Prefer live localhost broker endpoint when reachable so waiting calls wake immediately
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1500);
    const resp = await fetch(
      `${brokerUrl.replace(/\/$/, '')}/approvals/${encodeURIComponent(approvalId)}/decision`,
      {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ decision, decided_by: decidedBy }),
        signal: controller.signal,
      },
    );
    clearTimeout(timer);

    const payload = (await resp.json().catch(() => ({}))) as Record<
      string,
      unknown
    >;
    if (resp.ok) {
      process.stdout.write(
        `[scopechain] ${decision} approval ${approvalId} (payload_hash=${String(payload['payload_hash'] ?? '')}, via ${brokerUrl})\n`,
      );
      return true;
    }

    // If the broker explicitly rejected (400/404/409), report and do not silently ignore
    process.stderr.write(
      `[scopechain] Failed to ${decision.toLowerCase()} ${approvalId}: ${String(payload['error'] ?? `HTTP ${resp.status}`)}\n`,
    );
    return false;
  } catch {
    // Broker HTTP endpoint unreachable; fall back to direct SQLite update
  }

  const dbPath = resolveDbPath(loadedPolicy, options.db);
  const db = openScopechainDatabase(dbPath);
  try {
    const store = new HitlStore(db);
    const result = store.decideApproval(approvalId, {
      decision,
      decided_by: decidedBy,
    });
    if (!result.ok) {
      process.stderr.write(
        `[scopechain] Failed to ${decision.toLowerCase()} ${approvalId}: ${result.reason}\n`,
      );
      return false;
    }

    process.stdout.write(
      `[scopechain] ${decision} approval ${approvalId} (payload_hash=${result.record.payload_hash}, via SQLite)\n`,
    );
    return true;
  } finally {
    db.close();
  }
}

export function createCliProgram(): Command {
  const program = new Command();

  program
    .name('scopechain')
    .description(
      'Drop-in MCP runtime policy and payload-bound HITL enforcement proxy with tamper-evident Ed25519 receipts.',
    )
    .version('1.0.0')
    .enablePositionalOptions();

  program
    .command('wrap')
    .description('Wrap an upstream stdio MCP server with deterministic runtime enforcement')
    .requiredOption('-p, --policy <path>', 'Path to policy.yaml')
    .option('--db <path>', 'Override SQLite database path')
    .option('--keys <dir>', 'Override Ed25519 keys directory')
    .option('--broker-host <host>', 'Override localhost HITL broker host')
    .option('--broker-port <port>', 'Override localhost HITL broker port')
    .argument('<command>', 'Upstream MCP server executable')
    .argument('[args...]', 'Arguments passed to the upstream MCP server')
    .passThroughOptions()
    .action(
      async (
        command: string,
        args: string[],
        options: {
          policy: string;
          db?: string;
          keys?: string;
          brokerHost?: string;
          brokerPort?: string;
        },
      ) => {
        const runtime = buildRuntime(options.policy, options);
        let dbClosed = false;
        const closeDbOnce = (): void => {
          if (dbClosed) return;
          dbClosed = true;
          runtime.db.close();
        };

        const proxy = new StdioMcpProxy({
          interceptor: runtime.interceptor,
          hitlBroker: runtime.hitlBroker,
          upstream: {
            command,
            args,
            stderr: 'inherit',
          },
          onClose: closeDbOnce,
        });

        const shutdown = async (): Promise<void> => {
          await proxy.close();
          closeDbOnce();
        };

        process.once('SIGINT', () => {
          void shutdown().finally(() => process.exit(0));
        });
        process.once('SIGTERM', () => {
          void shutdown().finally(() => process.exit(0));
        });

        await proxy.start();
        process.stderr.write(
          `[scopechain] stdio proxy active (policy=${path.resolve(expandHomePath(options.policy))}, broker=${runtime.hitlBroker.getBaseUrl()})\n`,
        );
      },
    );

  program
    .command('serve')
    .description(
      'Run Streamable HTTP (2026-07-28) MCP reverse proxy with Mcp-Method/Mcp-Name header validation',
    )
    .requiredOption('-p, --policy <path>', 'Path to policy.yaml')
    .requiredOption('-t, --target <url>', 'Upstream Streamable HTTP MCP URL')
    .option('--port <port>', 'Proxy listening port', '4000')
    .option('--host <host>', 'Proxy listening host', '127.0.0.1')
    .option('--db <path>', 'Override SQLite database path')
    .option('--keys <dir>', 'Override Ed25519 keys directory')
    .option('--broker-host <host>', 'Override localhost HITL broker host')
    .option('--broker-port <port>', 'Override localhost HITL broker port')
    .action(
      async (options: {
        policy: string;
        target: string;
        port: string;
        host: string;
        db?: string;
        keys?: string;
        brokerHost?: string;
        brokerPort?: string;
      }) => {
        const runtime = buildRuntime(options.policy, options);
        const port = parsePort(options.port, '--port');

        const proxy = new StreamableHttpMcpProxy({
          targetUrl: options.target,
          host: options.host,
          port,
          interceptor: runtime.interceptor,
          hitlBroker: runtime.hitlBroker,
        });

        const shutdown = async (): Promise<void> => {
          await proxy.stop();
          runtime.db.close();
        };

        process.once('SIGINT', () => {
          void shutdown().finally(() => process.exit(0));
        });
        process.once('SIGTERM', () => {
          void shutdown().finally(() => process.exit(0));
        });

        const proxyUrl = await proxy.start();
        process.stdout.write(
          `[scopechain] Streamable HTTP proxy listening at ${proxyUrl} -> ${options.target}\n`,
        );
        process.stdout.write(
          `[scopechain] HITL approval endpoint: ${runtime.hitlBroker.getBaseUrl()}/approvals/:id/decision\n`,
        );
        process.stdout.write(
          `[scopechain] Ed25519 public key fingerprint: ${runtime.keyPair.publicKeyFingerprint}\n`,
        );
      },
    );

  program
    .command('approve')
    .description('Approve a pending payload-bound HITL request by approval_id')
    .argument('<approval_id>', 'Pending approval ID (e.g. apr_...)')
    .option('-p, --policy <path>', 'Optional policy.yaml path to resolve DB/broker defaults')
    .option('--db <path>', 'Override SQLite database path')
    .option('--broker-url <url>', 'Override HITL broker base URL')
    .option('--by <operator>', 'Operator identifier recorded on the decision')
    .action(
      async (
        approvalId: string,
        options: {
          policy?: string;
          db?: string;
          brokerUrl?: string;
          by?: string;
        },
      ) => {
        const ok = await submitApprovalDecision(approvalId, 'APPROVED', options);
        if (!ok) {
          process.exitCode = 1;
        }
      },
    );

  program
    .command('deny')
    .description('Deny a pending payload-bound HITL request by approval_id')
    .argument('<approval_id>', 'Pending approval ID (e.g. apr_...)')
    .option('-p, --policy <path>', 'Optional policy.yaml path to resolve DB/broker defaults')
    .option('--db <path>', 'Override SQLite database path')
    .option('--broker-url <url>', 'Override HITL broker base URL')
    .option('--by <operator>', 'Operator identifier recorded on the decision')
    .action(
      async (
        approvalId: string,
        options: {
          policy?: string;
          db?: string;
          brokerUrl?: string;
          by?: string;
        },
      ) => {
        const ok = await submitApprovalDecision(approvalId, 'DENIED', options);
        if (!ok) {
          process.exitCode = 1;
        }
      },
    );

  program
    .command('verify-ledger')
    .description(
      'Walk the SQLite receipt chain and verify every SHA-256 link and Ed25519 signature',
    )
    .option('-p, --policy <path>', 'Optional policy.yaml path to resolve DB and keys dir')
    .option('--db <path>', 'Override SQLite database path')
    .option('--keys <dir>', 'Override Ed25519 keys directory')
    .option('--json', 'Emit verification report as JSON')
    .action(
      (options: {
        policy?: string;
        db?: string;
        keys?: string;
        json?: boolean;
      }) => {
        let loadedPolicy: PolicyConfig | undefined;
        if (options.policy) {
          loadedPolicy = loadPolicyFile(options.policy);
        }

        const dbPath = resolveDbPath(loadedPolicy, options.db);
        const resolvedDb = path.resolve(expandHomePath(dbPath));
        if (!fs.existsSync(resolvedDb)) {
          const msg = `SQLite ledger database not found at ${resolvedDb}`;
          if (options.json) {
            process.stdout.write(JSON.stringify({ valid: false, error: msg }) + '\n');
          } else {
            process.stderr.write(`[scopechain verify-ledger] ERROR: ${msg}\n`);
          }
          process.exitCode = 1;
          return;
        }

        const keysDir = resolveKeysDir(loadedPolicy, options.keys);
        const { publicKey } = loadEd25519PublicKey(keysDir);

        const db = openScopechainDatabase(resolvedDb);
        try {
          const report = verifyLedger(db, publicKey);

          if (options.json) {
            process.stdout.write(JSON.stringify(report, null, 2) + '\n');
          } else if (report.valid) {
            process.stdout.write(
              `[scopechain verify-ledger] OK: verified ${report.totalReceipts} receipt(s) (seq ${report.firstSeq ?? 0}..${report.lastSeq ?? 0}, key=${report.publicKeyFingerprint.slice(0, 16)}...)\n`,
            );
          } else {
            process.stderr.write(
              `[scopechain verify-ledger] FAILED: ${report.errors.length} integrity error(s) across ${report.totalReceipts} receipt(s):\n`,
            );
            for (const err of report.errors) {
              process.stderr.write(
                `  - seq #${err.seq} [${err.code}]: ${err.message}\n`,
              );
            }
          }

          if (!report.valid) {
            process.exitCode = 1;
          }
        } finally {
          db.close();
        }
      },
    );

  return program;
}

const isMainModule =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMainModule) {
  const program = createCliProgram();
  program.parseAsync(process.argv).catch((err: unknown) => {
    process.stderr.write(
      `[scopechain] Fatal error: ${err instanceof Error ? err.message : String(err)}\n`,
    );
    process.exit(1);
  });
}
