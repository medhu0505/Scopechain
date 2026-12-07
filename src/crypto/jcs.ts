/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import crypto from 'node:crypto';
import type { CanonicalToolPayload } from '../types.js';
import { TRACEPARENT_META_KEY } from '../types.js';

/**
 * W3C Trace Context `traceparent` format:
 * `00-<32 lowercase hex trace-id>-<16 lowercase hex parent-id>-<2 lowercase hex flags>`
 */
const W3C_TRACEPARENT_REGEX =
  /^[0-9a-f]{2}-(?![0]{32})[0-9a-f]{32}-(?![0]{16})[0-9a-f]{16}-[0-9a-f]{2}$/;

/**
 * Compares two strings lexicographically by UTF-16 code units as mandated by
 * RFC 8785 Section 3.2.3 (Sorting of Object Properties).
 */
function compareUtf16CodeUnits(a: string, b: string): number {
  const minLen = Math.min(a.length, b.length);
  for (let i = 0; i < minLen; i++) {
    const diff = a.charCodeAt(i) - b.charCodeAt(i);
    if (diff !== 0) {
      return diff;
    }
  }
  return a.length - b.length;
}

/**
 * Serializes a JavaScript value into RFC 8785 JSON Canonicalization Scheme (JCS)
 * representation. Rejects non-finite numbers (`NaN`, `Infinity`, `-Infinity`)
 * and circular object graphs deterministically.
 */
export function canonicalizeJson(value: unknown, seen = new WeakSet<object>()): string {
  if (value === null) {
    return 'null';
  }

  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';

    case 'number': {
      if (!Number.isFinite(value)) {
        throw new Error(`RFC 8785 JCS cannot serialize non-finite number: ${String(value)}`);
      }
      // RFC 8785 Section 3.2.2.3: -0 serializes as "0"; ES2015 Number.toString matches I-JSON/JCS
      return Object.is(value, -0) ? '0' : JSON.stringify(value);
    }

    case 'string':
      return JSON.stringify(value);

    case 'bigint':
      throw new Error('RFC 8785 JCS cannot serialize BigInt values');

    case 'undefined':
    case 'function':
    case 'symbol':
      throw new Error(`RFC 8785 JCS cannot serialize root value of type ${typeof value}`);

    case 'object': {
      // Honor standard JSON `toJSON()` if present (e.g. Date)
      if (
        'toJSON' in value &&
        typeof (value as { toJSON?: unknown }).toJSON === 'function'
      ) {
        return canonicalizeJson((value as { toJSON(): unknown }).toJSON(), seen);
      }

      if (seen.has(value)) {
        throw new Error('RFC 8785 JCS cannot serialize circular object reference');
      }
      seen.add(value);

      try {
        if (Array.isArray(value)) {
          const elements: string[] = [];
          for (let i = 0; i < value.length; i++) {
            const item = value[i];
            if (
              item === undefined ||
              typeof item === 'function' ||
              typeof item === 'symbol'
            ) {
              elements.push('null');
            } else {
              elements.push(canonicalizeJson(item, seen));
            }
          }
          return `[${elements.join(',')}]`;
        }

        const record = value as Record<string, unknown>;
        const keys = Object.keys(record).sort(compareUtf16CodeUnits);
        const entries: string[] = [];

        for (const key of keys) {
          const propVal = record[key];
          if (
            propVal === undefined ||
            typeof propVal === 'function' ||
            typeof propVal === 'symbol'
          ) {
            continue;
          }
          entries.push(`${JSON.stringify(key)}:${canonicalizeJson(propVal, seen)}`);
        }

        return `{${entries.join(',')}}`;
      } finally {
        seen.delete(value);
      }
    }

    default:
      throw new Error(`RFC 8785 JCS unsupported value type: ${typeof value}`);
  }
}

/**
 * Computes lowercase hexadecimal SHA-256 digest of a UTF-8 string or byte array.
 */
export function sha256Hex(input: string | Uint8Array): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

/**
 * Canonicalizes `{ toolName, arguments }` with RFC 8785 JCS and computes its
 * exact SHA-256 `payload_hash` for payload-bound HITL approvals and receipts.
 */
export function canonicalizeToolPayload(
  toolName: string,
  args: Record<string, unknown>,
): { canonical: string; payloadHash: string } {
  const payload: CanonicalToolPayload = {
    toolName,
    arguments: args,
  };
  const canonical = canonicalizeJson(payload);
  const payloadHash = sha256Hex(canonical);
  return { canonical, payloadHash };
}

/**
 * Generates a fresh W3C Trace Context `traceparent` header value (version 00, sampled).
 */
export function generateTraceparent(): string {
  let traceId = crypto.randomBytes(16).toString('hex');
  while (traceId === '00000000000000000000000000000000') {
    traceId = crypto.randomBytes(16).toString('hex');
  }

  let parentId = crypto.randomBytes(8).toString('hex');
  while (parentId === '0000000000000000') {
    parentId = crypto.randomBytes(8).toString('hex');
  }

  return `00-${traceId}-${parentId}-01`;
}

/**
 * Validates whether a string is a conformant W3C `traceparent` value.
 */
export function isValidTraceparent(value: unknown): value is string {
  return typeof value === 'string' && W3C_TRACEPARENT_REGEX.test(value.trim());
}

/**
 * Extracts a valid W3C `traceparent` from MCP `params._meta`, or generates a new one
 * if absent or malformed.
 */
export function extractOrGenerateTraceparent(
  meta?: Record<string, unknown> | null,
): string {
  if (meta && typeof meta === 'object') {
    const candidate = meta[TRACEPARENT_META_KEY];
    if (isValidTraceparent(candidate)) {
      return candidate.trim();
    }
  }
  return generateTraceparent();
}
