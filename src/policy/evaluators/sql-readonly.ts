/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import nodeSqlParser from 'node-sql-parser';
import type { EvaluatorResult, SqlReadonlyConfig } from '../../types.js';
import {
  DEFAULT_DENIED_SQL_FUNCTIONS,
  DEFAULT_DENIED_SQL_RELATIONS,
} from '../schema.js';

const { Parser } = nodeSqlParser;

/**
 * Statement types that mutate schema, data, privileges, session state, or can
 * trigger side effects (`EXPLAIN`, `COPY`) and must never appear anywhere in a
 * read-only SQL AST.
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
  'explain',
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
 * Strips leading SQL whitespace, line comments (`-- ...`), and block comments
 * (`/* ... *\/`) to inspect leading statement keywords accurately.
 */
function stripLeadingSqlComments(sql: string): string {
  let pos = 0;
  const len = sql.length;

  while (pos < len) {
    while (pos < len && /\s/.test(sql[pos] ?? '')) {
      pos++;
    }
    if (sql.startsWith('--', pos)) {
      const nl = sql.indexOf('\n', pos + 2);
      if (nl === -1) return '';
      pos = nl + 1;
      continue;
    }
    if (sql.startsWith('/*', pos)) {
      const end = sql.indexOf('*/', pos + 2);
      if (end === -1) return '';
      pos = end + 2;
      continue;
    }
    break;
  }

  return sql.slice(pos);
}

/**
 * Normalizes a SQL identifier (function name or relation name) by stripping
 * surrounding quotes (`"`, `` ` ``, `[...]`), stripping any leading schema
 * prefix (`pg_catalog.pg_read_file` -> `pg_read_file`), and lowercasing.
 */
function normalizeSqlIdentifier(raw: string): string {
  const cleaned = raw.trim();
  const segments = cleaned
    .split('.')
    .map((seg) => seg.trim().replace(/^["`[]+|["`\]]+$/g, ''))
    .filter(Boolean);
  const last = segments[segments.length - 1] ?? cleaned;
  return last.toLowerCase();
}

/**
 * Extracts a normalized function name from a `node-sql-parser` function or
 * aggregate function AST node (handling both `{ name: [{ value }] }` and plain strings).
 */
function extractFunctionName(node: Record<string, unknown>): string | null {
  const nameField = node['name'];
  if (typeof nameField === 'string') {
    return normalizeSqlIdentifier(nameField);
  }
  if (nameField && typeof nameField === 'object') {
    const nameObj = nameField as Record<string, unknown>;
    if (Array.isArray(nameObj['name']) && nameObj['name'].length > 0) {
      const lastPart = nameObj['name'][nameObj['name'].length - 1];
      if (typeof lastPart === 'string') {
        return normalizeSqlIdentifier(lastPart);
      }
      if (
        lastPart &&
        typeof lastPart === 'object' &&
        typeof (lastPart as Record<string, unknown>)['value'] === 'string'
      ) {
        return normalizeSqlIdentifier(
          String((lastPart as Record<string, unknown>)['value']),
        );
      }
    }
    if (typeof nameObj['value'] === 'string') {
      return normalizeSqlIdentifier(nameObj['value']);
    }
  }
  return null;
}

interface AstInspectionViolation {
  reason: string;
  details?: Record<string, unknown>;
}

/**
 * Recursively inspects every node across the entire SQL AST (including CTEs,
 * subqueries, `WHERE`, `HAVING`, `ORDER BY`, `SELECT` projections, and `FROM`
 * clauses) for:
 * - forbidden mutating/side-effect AST statement types (`DROP`, `DELETE`, `EXPLAIN`, `COPY`, etc.)
 * - `SELECT ... INTO` clauses and `FOR UPDATE` row locks
 * - denied function calls (with schema prefixes stripped and lowercased)
 * - denied system/disclosure relations (e.g., `pg_stat_activity`, `pg_settings`)
 */
function inspectAstDeep(
  node: unknown,
  deniedFunctions: Set<string>,
  deniedRelations: Set<string>,
  visited = new WeakSet<object>(),
): AstInspectionViolation | null {
  if (node === null || node === undefined || typeof node !== 'object') {
    return null;
  }
  if (visited.has(node)) {
    return null;
  }
  visited.add(node);

  if (Array.isArray(node)) {
    for (const child of node) {
      const hit = inspectAstDeep(child, deniedFunctions, deniedRelations, visited);
      if (hit) return hit;
    }
    return null;
  }

  const record = node as Record<string, unknown>;
  const nodeType =
    typeof record['type'] === 'string' ? record['type'].toLowerCase() : null;

  if (nodeType && FORBIDDEN_AST_TYPES.has(nodeType)) {
    return {
      reason: `Forbidden SQL AST operation detected: ${nodeType.toUpperCase()}`,
      details: { operation: nodeType.toUpperCase() },
    };
  }

  // Check function calls anywhere in the AST (SELECT, WHERE, HAVING, ORDER BY, CTEs, subqueries)
  if (nodeType === 'function' || nodeType === 'aggr_func') {
    const fnName = extractFunctionName(record);
    if (fnName && deniedFunctions.has(fnName)) {
      return {
        reason: `Forbidden SQL function call detected: "${fnName}"`,
        details: { deniedFunction: fnName },
      };
    }
  }

  // Block `SELECT ... INTO new_table` / `SELECT ... INTO OUTFILE`
  if (record['into'] && typeof record['into'] === 'object') {
    const intoObj = record['into'] as Record<string, unknown>;
    if (
      intoObj['position'] != null ||
      intoObj['expr'] != null ||
      intoObj['table'] != null
    ) {
      return { reason: 'Forbidden SQL SELECT ... INTO clause detected' };
    }
  }

  // Block row-locking SELECT FOR UPDATE / FOR NO KEY UPDATE
  if (record['for_update'] != null && record['for_update'] !== false) {
    return { reason: 'Forbidden SQL FOR UPDATE locking clause detected' };
  }

  // Inspect FROM / JOIN relation entries (including CTEs and nested subqueries)
  if (Array.isArray(record['from'])) {
    for (const fromItem of record['from']) {
      if (fromItem && typeof fromItem === 'object') {
        const tableField = (fromItem as Record<string, unknown>)['table'];
        if (typeof tableField === 'string' && tableField.trim().length > 0) {
          const normalizedRel = normalizeSqlIdentifier(tableField);
          if (deniedRelations.has(normalizedRel)) {
            return {
              reason: `Forbidden SQL relation access detected: "${normalizedRel}"`,
              details: { deniedRelation: normalizedRel },
            };
          }
        }
      }
    }
  }

  for (const [key, value] of Object.entries(record)) {
    if (key === 'loc') continue;
    const hit = inspectAstDeep(value, deniedFunctions, deniedRelations, visited);
    if (hit) return hit;
  }

  return null;
}

/**
 * Deterministic AST-based read-only SQL evaluator.
 * Fails closed on parse errors, `EXPLAIN` / `EXPLAIN ANALYZE`, `COPY`,
 * multi-statement queries, non-SELECT statements, nested mutating CTEs/clauses,
 * dangerous side-effect/disclosure functions, and sensitive system relations.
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

  // Explicit pre-parse guard for EXPLAIN / EXPLAIN ANALYZE and COPY across all dialects
  const strippedLead = stripLeadingSqlComments(trimmed);
  if (/^explain\b/i.test(strippedLead)) {
    return {
      passed: false,
      reason: 'Forbidden SQL statement: EXPLAIN / EXPLAIN ANALYZE is not allowed',
      details: { statementType: 'EXPLAIN' },
    };
  }
  if (/^copy\b/i.test(strippedLead)) {
    return {
      passed: false,
      reason: 'Forbidden SQL statement: COPY is not allowed',
      details: { statementType: 'COPY' },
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

  const statements = Array.isArray(ast)
    ? ast.filter((s) => s !== null && s !== undefined)
    : [ast];

  if (statements.length === 0) {
    return {
      passed: false,
      reason: 'SQL parser produced no executable statements (fail-closed)',
    };
  }

  if (!config.allow_multi_statement && statements.length > 1) {
    const types = statements.map((s) =>
      s &&
      typeof s === 'object' &&
      typeof (s as Record<string, unknown>)['type'] === 'string'
        ? String((s as Record<string, unknown>)['type']).toUpperCase()
        : 'UNKNOWN',
    );
    return {
      passed: false,
      reason: `Multi-statement SQL query blocked (${statements.length} statements: ${types.join(', ')})`,
      details: { statementCount: statements.length, statementTypes: types },
    };
  }

  const allowedTypes = new Set(
    config.allowed_statements.map((s) => s.toLowerCase()),
  );
  const deniedFunctions = new Set(
    (config.denied_functions ?? [...DEFAULT_DENIED_SQL_FUNCTIONS]).map((fn) =>
      normalizeSqlIdentifier(fn),
    ),
  );
  const deniedRelations = new Set(
    (config.denied_relations ?? [...DEFAULT_DENIED_SQL_RELATIONS]).map((rel) =>
      normalizeSqlIdentifier(rel),
    ),
  );

  for (let i = 0; i < statements.length; i++) {
    const stmt = statements[i];
    if (!stmt || typeof stmt !== 'object') {
      return {
        passed: false,
        reason: `Statement #${i + 1} has an invalid AST node`,
      };
    }

    const stmtType = (stmt as Record<string, unknown>)['type'];
    if (
      typeof stmtType !== 'string' ||
      !allowedTypes.has(stmtType.toLowerCase())
    ) {
      const displayType =
        typeof stmtType === 'string' ? stmtType.toUpperCase() : 'UNKNOWN';
      return {
        passed: false,
        reason: `Disallowed SQL statement type "${displayType}" (allowed: ${Array.from(allowedTypes).map((t) => t.toUpperCase()).join(', ')})`,
        details: { statementType: displayType },
      };
    }

    const violation = inspectAstDeep(stmt, deniedFunctions, deniedRelations);
    if (violation) {
      return {
        passed: false,
        reason: violation.reason,
        ...(violation.details ? { details: violation.details } : {}),
      };
    }
  }

  return {
    passed: true,
    reason: `SQL AST verified read-only (${statements.length} ${config.dialect} SELECT statement)`,
    details: { dialect: config.dialect, statementCount: statements.length },
  };
}
