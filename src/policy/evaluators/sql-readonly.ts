/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import nodeSqlParser from 'node-sql-parser';
import type { EvaluatorResult, SqlReadonlyConfig } from '../../types.js';

const { Parser } = nodeSqlParser;

/**
 * Statement types that mutate schema, data, privileges, or session state and
 * must never appear anywhere in a read-only SQL AST (including CTEs or subqueries).
 */
const FORBIDDEN_AST_TYPES = new Set<string>([
  'drop',
  'delete',
  'update',
  'insert',
  'alter',
  'truncate',
  'create',
  'replace',
  'merge',
  'grant',
  'revoke',
  'call',
  'exec',
  'execute',
  'copy',
  'load',
  'set',
  'use',
  'lock',
  'unlock',
  'rename',
  'attach',
  'detach',
  'pragma',
  'vacuum',
  'analyze',
  'reindex',
  'commit',
  'rollback',
  'begin',
  'savepoint',
  'prepare',
  'deallocate',
]);

/**
 * Resolves a top-level or dot-delimited argument key safely without traversing
 * prototype properties.
 */
function lookupArgument(
  args: Record<string, unknown>,
  argPath: string,
): unknown {
  const parts = argPath.split('.');
  let current: unknown = args;
  for (const part of parts) {
    if (
      part === '__proto__' ||
      part === 'constructor' ||
      part === 'prototype'
    ) {
      return undefined;
    }
    if (
      current === null ||
      typeof current !== 'object' ||
      !Object.prototype.hasOwnProperty.call(current, part)
    ) {
      return undefined;
    }
    current = (current as Record<string, unknown>)[part];
  }
  return current;
}

/**
 * Recursively inspects an AST node for forbidden mutating statements,
 * `SELECT ... INTO` table creation, or locking clauses (`FOR UPDATE`).
 */
function findNestedMutation(node: unknown, visited = new WeakSet<object>()): string | null {
  if (node === null || node === undefined || typeof node !== 'object') {
    return null;
  }
  if (visited.has(node)) {
    return null;
  }
  visited.add(node);

  if (Array.isArray(node)) {
    for (const child of node) {
      const hit = findNestedMutation(child, visited);
      if (hit) return hit;
    }
    return null;
  }

  const record = node as Record<string, unknown>;

  if (typeof record['type'] === 'string') {
    const normalizedType = record['type'].toLowerCase();
    if (FORBIDDEN_AST_TYPES.has(normalizedType)) {
      return `Forbidden SQL AST operation detected: ${normalizedType.toUpperCase()}`;
    }
  }

  // Block `SELECT ... INTO new_table` / `SELECT ... INTO OUTFILE`
  if (record['into'] && typeof record['into'] === 'object') {
    const intoObj = record['into'] as Record<string, unknown>;
    if (intoObj['position'] != null || intoObj['expr'] != null || intoObj['table'] != null) {
      return 'Forbidden SQL SELECT ... INTO clause detected';
    }
  }

  // Block row-locking SELECT FOR UPDATE / FOR NO KEY UPDATE
  if (record['for_update'] != null && record['for_update'] !== false) {
    return 'Forbidden SQL FOR UPDATE locking clause detected';
  }

  for (const [key, value] of Object.entries(record)) {
    if (key === 'loc') continue;
    const hit = findNestedMutation(value, visited);
    if (hit) return hit;
  }

  return null;
}

/**
 * Deterministic AST-based read-only SQL evaluator.
 * Fails closed on parse errors, multi-statement queries, non-SELECT statements,
 * or nested mutating CTEs/clauses regardless of comments or casing.
 */
export function evaluateSqlReadonly(
  args: Record<string, unknown>,
  config: SqlReadonlyConfig,
): EvaluatorResult {
  const rawSql = lookupArgument(args, config.argument);
  if (typeof rawSql !== 'string') {
    return {
      passed: false,
      reason: `SQL argument "${config.argument}" is missing or not a string`,
    };
  }

  const trimmed = rawSql.trim();
  if (trimmed.length === 0) {
    return {
      passed: false,
      reason: `SQL argument "${config.argument}" is empty`,
    };
  }

  if (trimmed.includes('\0')) {
    return {
      passed: false,
      reason: `SQL argument "${config.argument}" contains a null byte`,
    };
  }

  const parser = new Parser();
  let ast: unknown;
  try {
    ast = parser.astify(trimmed, { database: config.dialect });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      passed: false,
      reason: `SQL AST parse failed (fail-closed): ${message}`,
      details: { dialect: config.dialect },
    };
  }

  const statements = Array.isArray(ast) ? ast.filter((s) => s !== null && s !== undefined) : [ast];

  if (statements.length === 0) {
    return {
      passed: false,
      reason: 'SQL parser produced no executable statements (fail-closed)',
    };
  }

  if (!config.allow_multi_statement && statements.length > 1) {
    const types = statements.map((s) =>
      s && typeof s === 'object' && typeof (s as Record<string, unknown>)['type'] === 'string'
        ? String((s as Record<string, unknown>)['type']).toUpperCase()
        : 'UNKNOWN',
    );
    return {
      passed: false,
      reason: `Multi-statement SQL query blocked (${statements.length} statements: ${types.join(', ')})`,
      details: { statementCount: statements.length, statementTypes: types },
    };
  }

  const allowedTypes = new Set(config.allowed_statements.map((s) => s.toLowerCase()));

  for (let i = 0; i < statements.length; i++) {
    const stmt = statements[i];
    if (!stmt || typeof stmt !== 'object') {
      return {
        passed: false,
        reason: `Statement #${i + 1} has an invalid AST node`,
      };
    }

    const stmtType = (stmt as Record<string, unknown>)['type'];
    if (typeof stmtType !== 'string' || !allowedTypes.has(stmtType.toLowerCase())) {
      const displayType = typeof stmtType === 'string' ? stmtType.toUpperCase() : 'UNKNOWN';
      return {
        passed: false,
        reason: `Disallowed SQL statement type "${displayType}" (allowed: ${Array.from(allowedTypes).map((t) => t.toUpperCase()).join(', ')})`,
        details: { statementType: displayType },
      };
    }

    const nestedMutation = findNestedMutation(stmt);
    if (nestedMutation) {
      return {
        passed: false,
        reason: nestedMutation,
      };
    }
  }

  return {
    passed: true,
    reason: `SQL AST verified read-only (${statements.length} ${config.dialect} SELECT statement)`,
    details: { dialect: config.dialect, statementCount: statements.length },
  };
}
