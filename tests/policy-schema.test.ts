/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  expandHomePath,
  loadPolicyFile,
  parsePolicyYaml,
} from '../src/policy/schema.js';

describe('policy.yaml Zod v4 schema', () => {
  it('loads and validates the repository reference policy.yaml cleanly', () => {
    const policy = loadPolicyFile(path.resolve(process.cwd(), 'policy.yaml'));

    expect(policy.version).toBe('1');
    expect(policy.default_action).toBe('DENY');
    expect(policy.rules).toHaveLength(4);
    expect(policy.rules.map((r) => r.id)).toEqual([
      'sql-readonly-guard',
      'refund-numeric-cap',
      'webhook-egress-allowlist',
      'filesystem-sensitive-path-guard',
    ]);
    expect(policy.hitl.broker_host).toBe('127.0.0.1');
    expect(policy.hitl.approval_ttl_seconds).toBe(300);
  });

  it('applies fail-closed defaults for minimal policy documents', () => {
    const policy = parsePolicyYaml(`
version: "1"
rules: []
`);
    expect(policy.default_action).toBe('DENY');
    expect(policy.storage.sqlite_path).toBe('~/.scopechain/scopechain.db');
    expect(policy.ledger.keys_dir).toBe('~/.scopechain/keys');
    expect(policy.hitl.notifiers.terminal.enabled).toBe(true);
    expect(policy.hitl.notifiers.slack.enabled).toBe(false);
  });

  it('rejects duplicate rule IDs', () => {
    expect(() =>
      parsePolicyYaml(`
version: "1"
rules:
  - id: "dup-rule"
    tools: ["run_sql"]
    evaluator: "sql_readonly"
    config:
      argument: "query"
  - id: "dup-rule"
    tools: ["issue_refund"]
    evaluator: "numeric_cap"
    config:
      argument: "amount"
      max_allow: 100
`),
    ).toThrow(/Duplicate policy rule id/);
  });

  it('rejects hard_deny_above lower than max_allow in numeric_cap', () => {
    expect(() =>
      parsePolicyYaml(`
version: "1"
rules:
  - id: "bad-cap"
    tools: ["issue_refund"]
    evaluator: "numeric_cap"
    config:
      argument: "amount"
      max_allow: 500
      hard_deny_above: 100
`),
    ).toThrow(/hard_deny_above must be greater than or equal to max_allow/);
  });

  it('rejects path_and_egress_guard rules without any path or url arguments', () => {
    expect(() =>
      parsePolicyYaml(`
version: "1"
rules:
  - id: "empty-guard"
    tools: ["send_webhook"]
    evaluator: "path_and_egress_guard"
    config:
      allowed_domains: ["api.stripe.com"]
`),
    ).toThrow(/requires at least one entry in path_arguments or url_arguments/);
  });

  it('rejects non-HTTPS Slack webhook URLs and unknown top-level keys', () => {
    expect(() =>
      parsePolicyYaml(`
version: "1"
hitl:
  notifiers:
    terminal:
      enabled: true
    slack:
      enabled: true
      webhook_url: "http://hooks.slack.com/services/insecure"
rules: []
`),
    ).toThrow(/https:\/\//);

    expect(() =>
      parsePolicyYaml(`
version: "1"
unknown_field: true
rules: []
`),
    ).toThrow();
  });

  it('expands leading tilde paths safely', () => {
    const expanded = expandHomePath('~/.scopechain/scopechain.db');
    expect(expanded.startsWith('~')).toBe(false);
    expect(expanded.endsWith(path.join('.scopechain', 'scopechain.db'))).toBe(true);
  });
});
