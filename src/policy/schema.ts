/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { JSON_SCHEMA, load as loadYaml } from 'js-yaml';
import { z } from 'zod';
import type { PolicyConfig } from '../types.js';

export const PolicyVerdictSchema = z.enum([
  'ALLOW',
  'DENY',
  'REQUIRE_APPROVAL',
]);

export const ViolationVerdictSchema = z.enum(['DENY', 'REQUIRE_APPROVAL']);

export const SqlDialectSchema = z.enum([
  'postgresql',
  'mysql',
  'mariadb',
  'sqlite',
  'transactsql',
  'bigquery',
  'snowflake',
  'redshift',
]);

export const DEFAULT_DENIED_SQL_FUNCTIONS: readonly string[] = [
  'pg_read_file',
  'pg_read_binary_file',
  'pg_ls_dir',
  'pg_stat_file',
  'pg_terminate_backend',
  'pg_cancel_backend',
  'pg_reload_conf',
  'pg_sleep',
  'pg_start_backup',
  'pg_stop_backup',
  'lo_import',
  'lo_export',
  'lo_unlink',
  'dblink',
  'dblink_exec',
  'set_config',
  'pg_advisory_lock',
];

export const DEFAULT_DENIED_SQL_RELATIONS: readonly string[] = [
  'pg_stat_activity',
  'pg_settings',
];

export const SqlReadonlyConfigSchema = z
  .object({
    argument: z.string().min(1, 'SQL argument name must not be empty').default('query'),
    dialect: SqlDialectSchema.default('postgresql'),
    allow_multi_statement: z.boolean().default(false),
    allowed_statements: z
      .array(z.string().min(1).transform((s) => s.toLowerCase()))
      .min(1)
      .default(['select']),
    denied_functions: z
      .array(z.string().min(1).transform((s) => s.trim().toLowerCase()))
      .default([...DEFAULT_DENIED_SQL_FUNCTIONS]),
    denied_relations: z
      .array(z.string().min(1).transform((s) => s.trim().toLowerCase()))
      .default([...DEFAULT_DENIED_SQL_RELATIONS]),
  })
  .strict();

export const NumericCapConfigSchema = z
  .object({
    argument: z.string().min(1, 'Numeric argument name must not be empty'),
    max_allow: z.number().finite(),
    hard_deny_above: z.number().finite().optional(),
    reject_negative_or_nan: z.boolean().default(true),
  })
  .strict()
  .superRefine((cfg, ctx) => {
    if (
      cfg.hard_deny_above !== undefined &&
      cfg.hard_deny_above < cfg.max_allow
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['hard_deny_above'],
        message: 'hard_deny_above must be greater than or equal to max_allow',
      });
    }
  });

export const PathAndEgressGuardConfigSchema = z
  .object({
    path_arguments: z.array(z.string().min(1)).default([]),
    blocked_path_patterns: z
      .array(z.string().min(1))
      .default(['~/.ssh', '.ssh/', '.env', '/etc/passwd', '/etc/shadow']),
    block_traversal: z.boolean().default(true),
    url_arguments: z.array(z.string().min(1)).default([]),
    allowed_domains: z
      .array(z.string().min(1).transform((d) => d.trim().toLowerCase()))
      .default([]),
    allow_subdomains: z.boolean().default(false),
    allowed_schemes: z
      .array(z.string().min(1).transform((s) => s.trim().toLowerCase()))
      .min(1)
      .default(['https']),
    block_private_ips: z.boolean().default(true),
  })
  .strict()
  .superRefine((cfg, ctx) => {
    if (cfg.path_arguments.length === 0 && cfg.url_arguments.length === 0) {
      ctx.addIssue({
        code: 'custom',
        path: ['path_arguments'],
        message:
          'path_and_egress_guard requires at least one entry in path_arguments or url_arguments',
      });
    }
  });

const RuleBaseShape = {
  id: z
    .string()
    .min(1, 'Rule id must not be empty')
    .regex(
      /^[a-zA-Z0-9._-]+$/,
      'Rule id may only contain alphanumeric characters, dots, underscores, and hyphens',
    ),
  description: z.string().optional(),
  tools: z.array(z.string().min(1)).min(1, 'Rule must match at least one tool name'),
  on_violation: ViolationVerdictSchema.default('DENY'),
  on_pass: PolicyVerdictSchema.default('ALLOW'),
};

export const SqlReadonlyRuleSchema = z
  .object({
    ...RuleBaseShape,
    evaluator: z.literal('sql_readonly'),
    config: SqlReadonlyConfigSchema,
  })
  .strict();

export const NumericCapRuleSchema = z
  .object({
    ...RuleBaseShape,
    evaluator: z.literal('numeric_cap'),
    config: NumericCapConfigSchema,
  })
  .strict();

export const PathAndEgressGuardRuleSchema = z
  .object({
    ...RuleBaseShape,
    evaluator: z.literal('path_and_egress_guard'),
    config: PathAndEgressGuardConfigSchema,
  })
  .strict();

export const PolicyRuleSchema = z.discriminatedUnion('evaluator', [
  SqlReadonlyRuleSchema,
  NumericCapRuleSchema,
  PathAndEgressGuardRuleSchema,
]);

export const StorageConfigSchema = z
  .object({
    sqlite_path: z.string().min(1).default('~/.scopechain/scopechain.db'),
  })
  .strict();

export const TerminalNotifierConfigSchema = z
  .object({
    enabled: z.boolean().default(true),
  })
  .strict();

export const SlackNotifierConfigSchema = z
  .object({
    enabled: z.boolean().default(false),
    webhook_url_env: z.string().min(1).default('SCOPECHAIN_SLACK_WEBHOOK_URL'),
    webhook_url: z
      .string()
      .url()
      .refine((u) => u.startsWith('https://'), {
        message: 'Slack webhook_url must use https://',
      })
      .optional(),
  })
  .strict();

export const HitlConfigSchema = z
  .object({
    approval_ttl_seconds: z.number().int().min(5).max(86_400).default(300),
    http_wait_timeout_ms: z.number().int().min(100).max(300_000).default(25_000),
    poll_interval_ms: z.number().int().min(50).max(10_000).default(250),
    broker_host: z.string().min(1).default('127.0.0.1'),
    broker_port: z.number().int().min(0).max(65_535).default(4141),
    notifiers: z
      .object({
        terminal: TerminalNotifierConfigSchema.default({ enabled: true }),
        slack: SlackNotifierConfigSchema.default({
          enabled: false,
          webhook_url_env: 'SCOPECHAIN_SLACK_WEBHOOK_URL',
        }),
      })
      .strict()
      .default({
        terminal: { enabled: true },
        slack: {
          enabled: false,
          webhook_url_env: 'SCOPECHAIN_SLACK_WEBHOOK_URL',
        },
      }),
  })
  .strict();

export const LedgerConfigSchema = z
  .object({
    keys_dir: z.string().min(1).default('~/.scopechain/keys'),
  })
  .strict();

export const PolicyConfigSchema = z
  .object({
    version: z.literal('1').default('1'),
    default_action: PolicyVerdictSchema.default('DENY'),
    storage: StorageConfigSchema.default({
      sqlite_path: '~/.scopechain/scopechain.db',
    }),
    hitl: HitlConfigSchema.default({
      approval_ttl_seconds: 300,
      http_wait_timeout_ms: 25_000,
      poll_interval_ms: 250,
      broker_host: '127.0.0.1',
      broker_port: 4141,
      notifiers: {
        terminal: { enabled: true },
        slack: {
          enabled: false,
          webhook_url_env: 'SCOPECHAIN_SLACK_WEBHOOK_URL',
        },
      },
    }),
    ledger: LedgerConfigSchema.default({
      keys_dir: '~/.scopechain/keys',
    }),
    rules: z.array(PolicyRuleSchema).default([]),
  })
  .strict()
  .superRefine((policy, ctx) => {
    const seenIds = new Set<string>();
    for (let i = 0; i < policy.rules.length; i++) {
      const rule = policy.rules[i];
      if (!rule) continue;
      if (seenIds.has(rule.id)) {
        ctx.addIssue({
          code: 'custom',
          path: ['rules', i, 'id'],
          message: `Duplicate policy rule id: "${rule.id}"`,
        });
      }
      seenIds.add(rule.id);
    }
  });

/**
 * Expands a leading `~` or `~/` path segment to the current user's home directory.
 */
export function expandHomePath(filePath: string): string {
  if (filePath === '~') {
    return os.homedir();
  }
  if (filePath.startsWith('~/') || filePath.startsWith('~\\')) {
    return path.join(os.homedir(), filePath.slice(2));
  }
  return filePath;
}

/**
 * Validates an arbitrary parsed YAML/JSON object against `PolicyConfigSchema`.
 */
export function parsePolicyObject(raw: unknown): PolicyConfig {
  return PolicyConfigSchema.parse(raw);
}

/**
 * Parses and validates a YAML policy string using `js-yaml` safe loading + Zod v4.
 */
export function parsePolicyYaml(yamlText: string): PolicyConfig {
  const parsed = loadYaml(yamlText, { schema: JSON_SCHEMA });
  if (parsed === null || parsed === undefined || typeof parsed !== 'object') {
    throw new Error('Policy YAML must deserialize to a mapping object');
  }
  return parsePolicyObject(parsed);
}

/**
 * Reads, parses, and validates a `policy.yaml` file from disk.
 */
export function loadPolicyFile(policyPath: string): PolicyConfig {
  const resolved = path.resolve(expandHomePath(policyPath));
  const rawYaml = fs.readFileSync(resolved, 'utf8');
  return parsePolicyYaml(rawYaml);
}
