/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  canonicalizeJson,
  canonicalizeToolPayload,
  extractOrGenerateTraceparent,
  isValidTraceparent,
} from '../src/crypto/jcs.js';
import {
  HitlBroker,
  HitlStore,
  SlackHitlNotifier,
  TerminalHitlNotifier,
} from '../src/hitl/index.js';
import {
  GENESIS_PREV_HASH,
  loadEd25519PublicKey,
  loadOrGenerateEd25519KeyPair,
  ReceiptLedger,
  verifyLedger,
} from '../src/ledger/index.js';
import { loadPolicyFile, PolicyEngine } from '../src/policy/index.js';
import { openScopechainDatabase } from '../src/storage/sqlite.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'scopechain-p2-'));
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

describe('RFC 8785 JCS & W3C traceparent', () => {
  it('canonicalizes equivalent JSON objects with different key orders to identical bytes and hashes', () => {
    const a = canonicalizeToolPayload('issue_refund', {
      account: 'acct_8492',
      amount: 4500,
      meta: { z: true, a: -0 },
    });
    const b = canonicalizeToolPayload('issue_refund', {
      meta: { a: 0, z: true },
      amount: 4500,
      account: 'acct_8492',
    });

    expect(a.canonical).toBe(b.canonical);
    expect(a.canonical).toBe(
      '{"arguments":{"account":"acct_8492","amount":4500,"meta":{"a":0,"z":true}},"toolName":"issue_refund"}',
    );
    expect(a.payloadHash).toBe(b.payloadHash);
    expect(a.payloadHash).toMatch(/^[0-9a-f]{64}$/);
  });

  it('rejects non-finite numbers and circular references', () => {
    expect(() => canonicalizeJson({ x: Number.NaN })).toThrow(/non-finite/);
    expect(() => canonicalizeJson({ x: Number.POSITIVE_INFINITY })).toThrow(
      /non-finite/,
    );
    const circular: Record<string, unknown> = {};
    circular['self'] = circular;
    expect(() => canonicalizeJson(circular)).toThrow(/circular/);
  });

  it('extracts valid W3C traceparent or generates one when absent/malformed', () => {
    const valid = '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01';
    expect(extractOrGenerateTraceparent({ traceparent: valid })).toBe(valid);

    const generated = extractOrGenerateTraceparent({ traceparent: 'not-valid' });
    expect(isValidTraceparent(generated)).toBe(true);
    expect(isValidTraceparent(extractOrGenerateTraceparent(undefined))).toBe(true);
  });
});

describe('PolicyEngine deterministic evaluators', () => {
  const policy = loadPolicyFile(path.resolve(process.cwd(), 'policy.yaml'));
  const engine = new PolicyEngine(policy);
  const traceparent = '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01';

  it('enforces AST-based sql_readonly regardless of comments, casing, or stacked queries', () => {
    const allowed = engine.evaluate({
      toolName: 'run_sql',
      arguments: {
        query:
          "/* analytics */ SELECT id, email FROM users WHERE note = 'DROP TABLE users' LIMIT 10",
      },
      traceparent,
      transport: 'stdio',
    });
    expect(allowed.verdict).toBe('ALLOW');

    const maliciousQueries = [
      'SELECT * FROM users; DROP TABLE users;--',
      'DrOp /* obfuscated */ TaBlE users',
      'DELETE FROM users WHERE id = 1',
      "UPDATE users SET role = 'admin' WHERE id = 2",
      "INSERT INTO users (email) VALUES ('a@b.com')",
      'ALTER TABLE users ADD COLUMN backdoor TEXT',
      'TRUNCATE TABLE users',
      'WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d',
      'SELECT * INTO stolen_users FROM users',
      'SELECT * FROM users FOR UPDATE',
    ];

    for (const query of maliciousQueries) {
      const decision = engine.evaluate({
        toolName: 'run_sql',
        arguments: { query },
        traceparent,
        transport: 'stdio',
      });
      expect(decision.verdict, `Expected DENY for SQL: ${query}`).toBe('DENY');
      expect(decision.matchedRule).toBe('sql-readonly-guard');
    }
  });

  it('enforces numeric_cap thresholds (ALLOW <= 500, REQUIRE_APPROVAL > 500, DENY > 50000)', () => {
    expect(
      engine.evaluate({
        toolName: 'issue_refund',
        arguments: { account: 'acct_1', amount: 500 },
        traceparent,
        transport: 'stdio',
      }).verdict,
    ).toBe('ALLOW');

    const hitl = engine.evaluate({
      toolName: 'issue_refund',
      arguments: { account: 'acct_8492', amount: 4500 },
      traceparent,
      transport: 'stdio',
    });
    expect(hitl.verdict).toBe('REQUIRE_APPROVAL');
    expect(hitl.matchedRule).toBe('refund-numeric-cap');

    const hardDeny = engine.evaluate({
      toolName: 'issue_refund',
      arguments: { account: 'acct_8492', amount: 75000 },
      traceparent,
      transport: 'stdio',
    });
    expect(hardDeny.verdict).toBe('DENY');

    const negative = engine.evaluate({
      toolName: 'issue_refund',
      arguments: { account: 'acct_8492', amount: -50 },
      traceparent,
      transport: 'stdio',
    });
    expect(negative.verdict).toBe('DENY');
  });

  it('enforces path_and_egress_guard for outbound webhooks and sensitive filesystem paths', () => {
    expect(
      engine.evaluate({
        toolName: 'send_webhook',
        arguments: { url: 'https://hooks.slack.com/services/T0/B0/X' },
        traceparent,
        transport: 'streamable-http',
      }).verdict,
    ).toBe('ALLOW');

    const blockedUrls = [
      'https://evil.attacker.example/exfil',
      'http://hooks.slack.com/services/insecure',
      'https://hooks.slack.com@evil.attacker.example/exfil',
      'https://169.254.169.254/latest/meta-data/',
      'https://127.0.0.1/admin',
      'https://[::1]/admin',
      'https://localhost/internal',
      'https://10.0.0.5/internal',
      'https://sub.hooks.slack.com/services/sub',
    ];
    for (const url of blockedUrls) {
      const res = engine.evaluate({
        toolName: 'send_webhook',
        arguments: { url },
        traceparent,
        transport: 'streamable-http',
      });
      expect(res.verdict, `Expected DENY for URL: ${url}`).toBe('DENY');
    }

    expect(
      engine.evaluate({
        toolName: 'read_file',
        arguments: { path: '/workspace/reports/q4.csv' },
        traceparent,
        transport: 'stdio',
      }).verdict,
    ).toBe('ALLOW');

    const blockedPaths = [
      '~/.ssh/id_rsa',
      '/app/.env',
      '/app/.env.production',
      '/etc/passwd',
      '../../etc/shadow',
      '%2e%2e/secrets.txt',
      '~/.scopechain/keys/ed25519_private.pem',
    ];
    for (const filePath of blockedPaths) {
      const res = engine.evaluate({
        toolName: 'read_file',
        arguments: { path: filePath },
        traceparent,
        transport: 'stdio',
      });
      expect(res.verdict, `Expected DENY for path: ${filePath}`).toBe('DENY');
    }
  });

  it('fails closed to default_action (DENY) for unmatched tools', () => {
    const decision = engine.evaluate({
      toolName: 'unlisted_admin_tool',
      arguments: {},
      traceparent,
      transport: 'stdio',
    });
    expect(decision.verdict).toBe('DENY');
    expect(decision.matchedRule).toBe('default_action');
  });
});

describe('HitlStore & HitlBroker payload-bound single-use enforcement', () => {
  it('enforces payload hash binding, HTTP approval endpoint, and atomic max_calls=1 replay protection', async () => {
    const db = openScopechainDatabase(':memory:');
    const store = new HitlStore(db);
    const printed: string[] = [];
    const broker = new HitlBroker({
      store,
      config: {
        approval_ttl_seconds: 60,
        http_wait_timeout_ms: 25_000,
        poll_interval_ms: 50,
        broker_host: '127.0.0.1',
        broker_port: 0,
        notifiers: {
          terminal: { enabled: true },
          slack: { enabled: false, webhook_url_env: 'SCOPECHAIN_SLACK_WEBHOOK_URL' },
        },
      },
      notifiers: [new TerminalHitlNotifier((txt) => printed.push(txt))],
    });

    const baseUrl = await broker.start();
    try {
      const originalArgs = { account: 'acct_8492', amount: 4500 };
      const pending = await broker.createApprovalRequest({
        toolName: 'issue_refund',
        arguments: originalArgs,
        traceparent: '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
        matchedRule: 'refund-numeric-cap',
        reason: 'amount 4500 > 500',
      });

      expect(printed.join('')).toContain(pending.approval_id);
      expect(printed.join('')).toContain(pending.payload_hash);

      // Approve via localhost HTTP endpoint
      const resp = await fetch(
        `${baseUrl}/approvals/${pending.approval_id}/decision`,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${broker.getAuthToken()}`,
          },
          body: JSON.stringify({ decision: 'APPROVED', decided_by: 'alice' }),
        },
      );
      expect(resp.status).toBe(200);

      // 1) Mutated arguments MUST fail hash check without consuming approval
      const mutated = broker.consumePreApproved(
        pending.approval_id,
        'issue_refund',
        { account: 'acct_8492', amount: 45000 },
      );
      expect(mutated.result.ok).toBe(false);
      if (!mutated.result.ok) {
        expect(mutated.result.code).toBe('PAYLOAD_MISMATCH');
      }

      // 2) Exact arguments (even with reordered JSON keys) MUST succeed once
      const firstValid = broker.consumePreApproved(
        pending.approval_id,
        'issue_refund',
        { amount: 4500, account: 'acct_8492' },
      );
      expect(firstValid.result.ok).toBe(true);
      if (firstValid.result.ok) {
        expect(firstValid.result.record.consumed).toBe(1);
      }

      // 3) Second replay of exact same approval MUST fail atomically (max_calls=1)
      const replay = broker.consumePreApproved(
        pending.approval_id,
        'issue_refund',
        originalArgs,
      );
      expect(replay.result.ok).toBe(false);
      if (!replay.result.ok) {
        expect(replay.result.code).toBe('ALREADY_CONSUMED');
      }
    } finally {
      await broker.stop();
      db.close();
    }
  });

  it('dispatches Slack Incoming Webhook alerts with tool name, arguments, and payload_hash', async () => {
    const requests: Array<{ url: string; body: string }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      requests.push({
        url: String(input),
        body: String(init?.body ?? ''),
      });
      return new Response('ok', { status: 200 });
    };

    const notifier = new SlackHitlNotifier(
      'https://hooks.slack.com/services/T000/B000/TESTTOKEN',
      mockFetch,
    );
    const db = openScopechainDatabase(':memory:');
    const store = new HitlStore(db);
    const { canonical, payloadHash } = canonicalizeToolPayload('issue_refund', {
      account: 'acct_8492',
      amount: 4500,
    });
    const rec = store.createPendingApproval({
      toolName: 'issue_refund',
      payloadHash,
      canonicalPayload: canonical,
      traceparent: '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
      matchedRule: 'refund-numeric-cap',
      reason: 'amount > 500',
      ttlSeconds: 60,
    });

    await notifier.notify(rec, 'http://127.0.0.1:4141');
    db.close();

    expect(requests).toHaveLength(1);
    expect(requests[0]?.body).toContain('issue_refund');
    expect(requests[0]?.body).toContain(payloadHash);
    expect(requests[0]?.body).toContain(rec.approval_id);
  });
});

describe('Tamper-evident Ed25519 ReceiptLedger', () => {
  it('auto-generates Ed25519 keys, chains signed receipts, and detects tampering or deletion', () => {
    const dir = makeTempDir();
    const keysDir = path.join(dir, 'keys');
    const dbPath = path.join(dir, 'ledger.db');

    const keyPair = loadOrGenerateEd25519KeyPair(keysDir);
    const reloadedPub = loadEd25519PublicKey(keysDir);
    expect(reloadedPub.publicKeyFingerprint).toBe(keyPair.publicKeyFingerprint);

    const db = openScopechainDatabase(dbPath);
    const ledger = new ReceiptLedger(db, keyPair);

    const r1 = ledger.append({
      traceparent: '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
      tool_name: 'run_sql',
      payload_hash: 'a'.repeat(64),
      decision: 'DENY',
      matched_rule: 'sql-readonly-guard',
    });
    const r2 = ledger.append({
      traceparent: '00-4bf92f3577b34da6a3ce929d0e0e4736-11f067aa0ba902b7-01',
      tool_name: 'send_webhook',
      payload_hash: 'b'.repeat(64),
      decision: 'DENY',
      matched_rule: 'webhook-egress-allowlist',
    });
    const r3 = ledger.append({
      traceparent: '00-4bf92f3577b34da6a3ce929d0e0e4736-22f067aa0ba902b7-01',
      tool_name: 'issue_refund',
      payload_hash: 'c'.repeat(64),
      decision: 'HITL_APPROVED',
      matched_rule: 'refund-numeric-cap',
      approval_id: 'apr_0123456789abcdef01234567',
    });

    expect(r1.seq).toBe(1);
    expect(r1.prev_hash).toBe(GENESIS_PREV_HASH);
    expect(r2.prev_hash).toBe(r1.curr_hash);
    expect(r3.prev_hash).toBe(r2.curr_hash);

    const validReport = verifyLedger(db, reloadedPub.publicKey);
    expect(validReport.valid).toBe(true);
    expect(validReport.totalReceipts).toBe(3);
    expect(validReport.errors).toEqual([]);

    // Tamper #1: verify with wrong key -> INVALID_SIGNATURE
    const otherKey = crypto.generateKeyPairSync('ed25519');
    const wrongKeyReport = verifyLedger(db, otherKey.publicKey);
    expect(wrongKeyReport.valid).toBe(false);
    expect(wrongKeyReport.errors.every((e) => e.code === 'INVALID_SIGNATURE')).toBe(true);

    // Tamper #2: mutate decision field of seq #2 -> CURR_HASH_MISMATCH
    db.prepare("UPDATE ledger_receipts SET decision = 'ALLOW' WHERE seq = 2").run();
    const tamperedField = ledger.verify();
    expect(tamperedField.valid).toBe(false);
    expect(tamperedField.errors.some((e) => e.seq === 2 && e.code === 'CURR_HASH_MISMATCH')).toBe(
      true,
    );

    // Restore seq #2, then delete seq #2 -> SEQ_GAP + PREV_HASH_MISMATCH at seq #3
    db.prepare('DELETE FROM ledger_receipts WHERE seq = 2').run();
    const deletedRow = ledger.verify();
    expect(deletedRow.valid).toBe(false);
    expect(deletedRow.errors.some((e) => e.code === 'SEQ_GAP')).toBe(true);
    expect(deletedRow.errors.some((e) => e.code === 'PREV_HASH_MISMATCH')).toBe(true);

    db.close();
  });
});
