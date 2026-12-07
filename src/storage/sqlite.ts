/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import fs from 'node:fs';
import path from 'node:path';
import Database from 'better-sqlite3';
import { expandHomePath } from '../policy/schema.js';

export type ScopechainDatabase = Database.Database;

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS hitl_approvals (
  approval_id       TEXT PRIMARY KEY,
  payload_hash      TEXT NOT NULL,
  tool_name         TEXT NOT NULL,
  canonical_payload TEXT NOT NULL,
  traceparent       TEXT NOT NULL,
  matched_rule      TEXT NOT NULL,
  reason            TEXT NOT NULL,
  status            TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'DENIED', 'EXPIRED')),
  consumed          INTEGER NOT NULL DEFAULT 0 CHECK (consumed IN (0, 1)),
  created_at        INTEGER NOT NULL,
  expires_at        INTEGER NOT NULL,
  decided_at        INTEGER,
  decided_by        TEXT
);

CREATE INDEX IF NOT EXISTS idx_hitl_approvals_status_expires
  ON hitl_approvals (status, expires_at);

CREATE TABLE IF NOT EXISTS ledger_receipts (
  seq           INTEGER PRIMARY KEY,
  timestamp_utc TEXT NOT NULL,
  traceparent   TEXT NOT NULL,
  tool_name     TEXT NOT NULL,
  payload_hash  TEXT NOT NULL,
  decision      TEXT NOT NULL,
  matched_rule  TEXT NOT NULL,
  approval_id   TEXT,
  prev_hash     TEXT NOT NULL,
  curr_hash     TEXT NOT NULL UNIQUE,
  signature     TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ledger_receipts_traceparent
  ON ledger_receipts (traceparent);
`;

/**
 * Opens (and initializes if needed) the local SQLite database used for atomic
 * HITL replay protection (`max_calls=1`) and serialized Ed25519 receipt chaining.
 */
export function openScopechainDatabase(sqlitePath: string): ScopechainDatabase {
  const isMemory = sqlitePath === ':memory:';
  const resolvedPath = isMemory ? ':memory:' : path.resolve(expandHomePath(sqlitePath));

  if (!isMemory) {
    const parentDir = path.dirname(resolvedPath);
    fs.mkdirSync(parentDir, { recursive: true, mode: 0o700 });
  }

  const db = new Database(resolvedPath);
  if (!isMemory) {
    try {
      fs.chmodSync(resolvedPath, 0o600);
    } catch {
      // Ignore chmod failures on non-POSIX filesystems
    }
  }

  db.pragma('journal_mode = WAL');
  db.pragma('synchronous = FULL');
  db.pragma('foreign_keys = ON');
  db.pragma('busy_timeout = 5000');

  db.exec(SCHEMA_SQL);
  return db;
}
