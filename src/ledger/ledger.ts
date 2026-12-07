/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import crypto from 'node:crypto';
import { z } from 'zod';
import { canonicalizeJson, sha256Hex } from '../crypto/jcs.js';
import type { ScopechainDatabase } from '../storage/sqlite.js';
import type {
  AppendReceiptInput,
  LedgerCheckpoint,
  LedgerCheckpointBody,
  LedgerReceipt,
  LedgerVerificationError,
  LedgerVerificationResult,
  ReceiptBody,
  VerifyLedgerOptions,
} from '../types.js';
import { getPublicKeyFingerprint, type Ed25519KeyPair } from './keys.js';

/**
 * 64-character zero hash used as `prev_hash` for receipt sequence #1.
 */
export const GENESIS_PREV_HASH = '0'.repeat(64);

/**
 * Strict Zod schema validating external detached checkpoint JSON files.
 */
export const LedgerCheckpointSchema = z
  .object({
    last_seq: z.number().int().min(0),
    last_hash: z.string().regex(/^[0-9a-f]{64}$/, 'last_hash must be a 64-char hex SHA-256 digest'),
    timestamp_utc: z.string().min(1),
    public_key_fingerprint: z
      .string()
      .regex(/^[0-9a-f]{64}$/, 'public_key_fingerprint must be a 64-char hex SHA-256 digest'),
    signature: z.string().min(1),
  })
  .strict();

/**
 * Parses and validates a JSON string representing a detached signed checkpoint.
 */
export function parseCheckpointJson(jsonText: string): LedgerCheckpoint {
  const raw: unknown = JSON.parse(jsonText);
  return LedgerCheckpointSchema.parse(raw);
}

/**
 * Computes the deterministic SHA-256 `curr_hash` over an RFC 8785 JCS
 * canonicalized `ReceiptBody`.
 */
export function computeReceiptHash(body: ReceiptBody): string {
  const canonical = canonicalizeJson(body);
  return sha256Hex(canonical);
}

/**
 * Extracts the unsigned `ReceiptBody` from a persisted `LedgerReceipt`.
 */
function toReceiptBody(row: LedgerReceipt): ReceiptBody {
  return {
    seq: row.seq,
    timestamp_utc: row.timestamp_utc,
    traceparent: row.traceparent,
    tool_name: row.tool_name,
    payload_hash: row.payload_hash,
    decision: row.decision,
    matched_rule: row.matched_rule,
    approval_id: row.approval_id,
    prev_hash: row.prev_hash,
  };
}

/**
 * Extracts the unsigned `LedgerCheckpointBody` canonicalized for Ed25519 signing/verification.
 */
function toCheckpointBody(checkpoint: LedgerCheckpoint): LedgerCheckpointBody {
  return {
    last_seq: checkpoint.last_seq,
    last_hash: checkpoint.last_hash,
    timestamp_utc: checkpoint.timestamp_utc,
    public_key_fingerprint: checkpoint.public_key_fingerprint,
  };
}

/**
 * Verifies a detached Ed25519-signed checkpoint against the local SQLite ledger
 * to detect tail truncation or receipt replacement at the checkpoint boundary.
 */
export function verifyCheckpoint(
  db: ScopechainDatabase,
  publicKey: crypto.KeyObject,
  checkpoint: LedgerCheckpoint,
): LedgerVerificationError[] {
  const errors: LedgerVerificationError[] = [];
  const expectedFingerprint = getPublicKeyFingerprint(publicKey);

  const schemaCheck = LedgerCheckpointSchema.safeParse(checkpoint);
  if (!schemaCheck.success) {
    errors.push({
      seq: typeof checkpoint?.last_seq === 'number' ? checkpoint.last_seq : 0,
      code: 'CHECKPOINT_MISMATCH',
      message: `Malformed detached checkpoint: ${schemaCheck.error.issues.map((i) => i.message).join('; ')}`,
    });
    return errors;
  }

  if (checkpoint.public_key_fingerprint !== expectedFingerprint) {
    errors.push({
      seq: checkpoint.last_seq,
      code: 'CHECKPOINT_MISMATCH',
      message: `Checkpoint public_key_fingerprint (${checkpoint.public_key_fingerprint}) does not match local Ed25519 key (${expectedFingerprint})`,
    });
  }

  let sigValid = false;
  try {
    const canonicalBody = canonicalizeJson(toCheckpointBody(checkpoint));
    const sigBytes = Buffer.from(checkpoint.signature, 'base64');
    sigValid = crypto.verify(
      null,
      Buffer.from(canonicalBody, 'utf8'),
      publicKey,
      sigBytes,
    );
  } catch {
    sigValid = false;
  }

  if (!sigValid) {
    errors.push({
      seq: checkpoint.last_seq,
      code: 'CHECKPOINT_MISMATCH',
      message: `Detached checkpoint Ed25519 signature verification failed for seq #${checkpoint.last_seq}`,
    });
  }

  const latestRow = db
    .prepare('SELECT seq, curr_hash FROM ledger_receipts ORDER BY seq DESC LIMIT 1')
    .get() as { seq: number; curr_hash: string } | undefined;

  const latestSeq = latestRow?.seq ?? 0;

  if (latestSeq < checkpoint.last_seq) {
    errors.push({
      seq: checkpoint.last_seq,
      code: 'TRUNCATION_DETECTED',
      message: `Ledger tail truncation detected: database latest seq #${latestSeq} is behind checkpoint last_seq #${checkpoint.last_seq}`,
    });
    return errors;
  }

  if (checkpoint.last_seq === 0) {
    if (checkpoint.last_hash !== GENESIS_PREV_HASH) {
      errors.push({
        seq: 0,
        code: 'CHECKPOINT_MISMATCH',
        message: `Checkpoint at seq #0 must reference genesis hash ${GENESIS_PREV_HASH}`,
      });
    }
    return errors;
  }

  const rowAtCheckpoint = db
    .prepare('SELECT seq, curr_hash FROM ledger_receipts WHERE seq = ?')
    .get(checkpoint.last_seq) as { seq: number; curr_hash: string } | undefined;

  if (!rowAtCheckpoint) {
    errors.push({
      seq: checkpoint.last_seq,
      code: 'TRUNCATION_DETECTED',
      message: `Receipt at checkpoint seq #${checkpoint.last_seq} is missing from SQLite ledger`,
    });
    return errors;
  }

  if (rowAtCheckpoint.curr_hash !== checkpoint.last_hash) {
    errors.push({
      seq: checkpoint.last_seq,
      code: 'CHECKPOINT_MISMATCH',
      message: `Checkpoint hash mismatch at seq #${checkpoint.last_seq}: checkpoint expected ${checkpoint.last_hash}, database has ${rowAtCheckpoint.curr_hash}`,
    });
  }

  return errors;
}

/**
 * Tamper-evident SQLite receipt ledger with serialized `prev_hash -> curr_hash`
 * hash chaining, Ed25519 detached signatures, and signed checkpoints.
 */
export class ReceiptLedger {
  private readonly db: ScopechainDatabase;
  private readonly keyPair: Ed25519KeyPair;

  constructor(db: ScopechainDatabase, keyPair: Ed25519KeyPair) {
    this.db = db;
    this.keyPair = keyPair;
  }

  public getPublicKey(): crypto.KeyObject {
    return this.keyPair.publicKey;
  }

  public getPublicKeyFingerprint(): string {
    return this.keyPair.publicKeyFingerprint;
  }

  /**
   * Serializes an append inside a SQLite `BEGIN IMMEDIATE` write transaction,
   * linking `prev_hash -> curr_hash` and signing `curr_hash` with Ed25519.
   */
  public append(input: AppendReceiptInput): LedgerReceipt {
    const tx = this.db.transaction((): LedgerReceipt => {
      const last = this.db
        .prepare(
          'SELECT seq, curr_hash FROM ledger_receipts ORDER BY seq DESC LIMIT 1',
        )
        .get() as { seq: number; curr_hash: string } | undefined;

      const seq = last ? last.seq + 1 : 1;
      const prevHash = last ? last.curr_hash : GENESIS_PREV_HASH;
      const timestampUtc = input.timestamp_utc ?? new Date().toISOString();

      const body: ReceiptBody = {
        seq,
        timestamp_utc: timestampUtc,
        traceparent: input.traceparent,
        tool_name: input.tool_name,
        payload_hash: input.payload_hash,
        decision: input.decision,
        matched_rule: input.matched_rule,
        approval_id: input.approval_id ?? null,
        prev_hash: prevHash,
      };

      const currHash = computeReceiptHash(body);
      const signature = crypto
        .sign(null, Buffer.from(currHash, 'utf8'), this.keyPair.privateKey)
        .toString('base64');

      this.db
        .prepare(
          `INSERT INTO ledger_receipts (
            seq,
            timestamp_utc,
            traceparent,
            tool_name,
            payload_hash,
            decision,
            matched_rule,
            approval_id,
            prev_hash,
            curr_hash,
            signature
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          body.seq,
          body.timestamp_utc,
          body.traceparent,
          body.tool_name,
          body.payload_hash,
          body.decision,
          body.matched_rule,
          body.approval_id,
          body.prev_hash,
          currHash,
          signature,
        );

      return {
        ...body,
        curr_hash: currHash,
        signature,
      };
    });

    return tx.immediate();
  }

  /**
   * Reads the latest receipt (`seq`, `curr_hash`), builds a canonicalized
   * `{ last_seq, last_hash, timestamp_utc, public_key_fingerprint }` payload,
   * signs it with the local Ed25519 private key, and returns the signed checkpoint.
   */
  public createCheckpoint(timestampUtc?: string): LedgerCheckpoint {
    const last = this.db
      .prepare('SELECT seq, curr_hash FROM ledger_receipts ORDER BY seq DESC LIMIT 1')
      .get() as { seq: number; curr_hash: string } | undefined;

    const body: LedgerCheckpointBody = {
      last_seq: last ? last.seq : 0,
      last_hash: last ? last.curr_hash : GENESIS_PREV_HASH,
      timestamp_utc: timestampUtc ?? new Date().toISOString(),
      public_key_fingerprint: this.keyPair.publicKeyFingerprint,
    };

    const canonicalBody = canonicalizeJson(body);
    const signature = crypto
      .sign(null, Buffer.from(canonicalBody, 'utf8'), this.keyPair.privateKey)
      .toString('base64');

    return {
      ...body,
      signature,
    };
  }

  /**
   * Verifies a detached checkpoint against this ledger instance.
   */
  public verifyCheckpoint(checkpoint: LedgerCheckpoint): LedgerVerificationError[] {
    return verifyCheckpoint(this.db, this.keyPair.publicKey, checkpoint);
  }

  /**
   * Lists all receipts in chain order (`seq ASC`).
   */
  public listReceipts(): LedgerReceipt[] {
    return this.db
      .prepare('SELECT * FROM ledger_receipts ORDER BY seq ASC')
      .all() as LedgerReceipt[];
  }

  /**
   * Verifies every hash link, Ed25519 signature, and optional detached checkpoint.
   */
  public verify(options?: VerifyLedgerOptions): LedgerVerificationResult {
    return verifyLedger(this.db, this.keyPair.publicKey, options);
  }
}

/**
 * Walks the entire SQLite `ledger_receipts` chain in `seq ASC` order and verifies:
 * 1) Strict contiguous sequence numbers starting at `1` (detects deletions/gaps).
 * 2) Exact `prev_hash -> curr_hash` linkage from `GENESIS_PREV_HASH` onward.
 * 3) Recomputed RFC 8785 JCS SHA-256 `curr_hash` matches stored `curr_hash`.
 * 4) Detached Ed25519 signature verifies over `curr_hash` with `publicKey`.
 * 5) If `options.checkpoint` is supplied, validates its signature, key fingerprint,
 *    tail-truncation bound (`latestSeq >= checkpoint.last_seq`), and exact hash at `last_seq`.
 */
export function verifyLedger(
  db: ScopechainDatabase,
  publicKey: crypto.KeyObject,
  options?: VerifyLedgerOptions,
): LedgerVerificationResult {
  const rows = db
    .prepare('SELECT * FROM ledger_receipts ORDER BY seq ASC')
    .all() as LedgerReceipt[];

  const errors: LedgerVerificationError[] = [];
  let expectedSeq = 1;
  let expectedPrevHash = GENESIS_PREV_HASH;

  for (const row of rows) {
    if (row.seq !== expectedSeq) {
      errors.push({
        seq: row.seq,
        code: 'SEQ_GAP',
        message: `Expected sequence #${expectedSeq}, found #${row.seq} (possible row deletion or insertion)`,
      });
    }

    if (row.prev_hash !== expectedPrevHash) {
      errors.push({
        seq: row.seq,
        code: 'PREV_HASH_MISMATCH',
        message: `Chain link broken at seq #${row.seq}: expected prev_hash ${expectedPrevHash}, found ${row.prev_hash}`,
      });
    }

    const recomputedHash = computeReceiptHash(toReceiptBody(row));
    if (recomputedHash !== row.curr_hash) {
      errors.push({
        seq: row.seq,
        code: 'CURR_HASH_MISMATCH',
        message: `Content hash mismatch at seq #${row.seq}: expected ${recomputedHash}, stored ${row.curr_hash}`,
      });
    }

    let sigValid = false;
    try {
      const sigBytes = Buffer.from(row.signature, 'base64');
      sigValid = crypto.verify(
        null,
        Buffer.from(row.curr_hash, 'utf8'),
        publicKey,
        sigBytes,
      );
    } catch {
      sigValid = false;
    }

    if (!sigValid) {
      errors.push({
        seq: row.seq,
        code: 'INVALID_SIGNATURE',
        message: `Ed25519 signature verification failed at seq #${row.seq}`,
      });
    }

    expectedSeq = row.seq + 1;
    expectedPrevHash = row.curr_hash;
  }

  let checkpointVerified: boolean | undefined;
  if (options?.checkpoint !== undefined) {
    const checkpointErrors = verifyCheckpoint(db, publicKey, options.checkpoint);
    errors.push(...checkpointErrors);
    checkpointVerified = checkpointErrors.length === 0;
  }

  return {
    valid: errors.length === 0,
    totalReceipts: rows.length,
    firstSeq: rows.length > 0 ? (rows[0]?.seq ?? null) : null,
    lastSeq: rows.length > 0 ? (rows[rows.length - 1]?.seq ?? null) : null,
    publicKeyFingerprint: getPublicKeyFingerprint(publicKey),
    ...(checkpointVerified !== undefined ? { checkpointVerified } : {}),
    errors,
  };
}
