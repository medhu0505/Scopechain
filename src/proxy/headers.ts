/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import type { IncomingHttpHeaders } from 'node:http';
import {
  MCP_PROTOCOL_VERSION,
  type StreamableHttpHeaderValidationResult,
} from '../types.js';

interface JsonRpcLikeMessage {
  jsonrpc?: unknown;
  method?: unknown;
  params?: unknown;
}

function readSingleHeader(
  headers: IncomingHttpHeaders,
  name: string,
): { present: boolean; value?: string; duplicate: boolean } {
  const raw = headers[name.toLowerCase()];
  if (raw === undefined) {
    return { present: false, duplicate: false };
  }
  if (Array.isArray(raw)) {
    const trimmed = raw.map((v) => v.trim()).filter(Boolean);
    if (trimmed.length === 0) {
      return { present: false, duplicate: false };
    }
    if (trimmed.length > 1) {
      return { present: true, duplicate: true };
    }
    return { present: true, value: trimmed[0], duplicate: false };
  }
  const value = raw.trim();
  if (value.length === 0) {
    return { present: false, duplicate: false };
  }
  return { present: true, value, duplicate: false };
}

function extractBodyMethodAndName(msg: unknown): {
  method?: string;
  name?: string;
} {
  if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
    return {};
  }
  const obj = msg as JsonRpcLikeMessage;
  const method = typeof obj.method === 'string' ? obj.method : undefined;
  let name: string | undefined;
  if (obj.params && typeof obj.params === 'object' && !Array.isArray(obj.params)) {
    const paramsObj = obj.params as Record<string, unknown>;
    if (typeof paramsObj['name'] === 'string') {
      name = paramsObj['name'];
    }
  }
  return {
    ...(method !== undefined ? { method } : {}),
    ...(name !== undefined ? { name } : {}),
  };
}

/**
 * Validates MCP Streamable HTTP (`2026-07-28`) `Mcp-Method` and `Mcp-Name` headers
 * against the JSON-RPC request body (`method` and `params.name`).
 *
 * Rules:
 * 1. Duplicate/ambiguous `Mcp-Method` or `Mcp-Name` headers are rejected.
 * 2. If `Mcp-Method` is present, it must match every JSON-RPC message's `method`
 *    in the body (preventing header/body smuggling and batch smuggling).
 * 3. If `Mcp-Name` is present, it must match every JSON-RPC message's `params.name`
 *    (and is rejected if `params.name` is missing).
 * 4. When `Mcp-Protocol-Version: 2026-07-28` is advertised on a `tools/call`
 *    request, both `Mcp-Method` and `Mcp-Name` headers are strictly required.
 */
export function validateStreamableHttpHeaders(
  headers: IncomingHttpHeaders,
  parsedBody: unknown,
): StreamableHttpHeaderValidationResult {
  const methodHeader = readSingleHeader(headers, 'mcp-method');
  if (methodHeader.duplicate) {
    return {
      valid: false,
      reason: 'Duplicate Mcp-Method headers are not permitted',
    };
  }

  const nameHeader = readSingleHeader(headers, 'mcp-name');
  if (nameHeader.duplicate) {
    return {
      valid: false,
      reason: 'Duplicate Mcp-Name headers are not permitted',
    };
  }

  const versionHeader = readSingleHeader(headers, 'mcp-protocol-version');
  const isStrict2026 = versionHeader.value === MCP_PROTOCOL_VERSION;

  const messages: unknown[] = Array.isArray(parsedBody)
    ? parsedBody
    : [parsedBody];

  if (messages.length === 0) {
    if (methodHeader.present || nameHeader.present) {
      return {
        valid: false,
        reason: 'Mcp-Method/Mcp-Name header provided for empty JSON-RPC batch',
      };
    }
    return { valid: true };
  }

  for (const msg of messages) {
    const { method: bodyMethod, name: bodyName } = extractBodyMethodAndName(msg);

    // Reject header smuggling if Mcp-Method is present on a non-method payload or mismatches
    if (methodHeader.present) {
      if (bodyMethod === undefined) {
        return {
          valid: false,
          reason: `Mcp-Method header "${methodHeader.value}" does not match JSON-RPC body without a method`,
          ...(methodHeader.value !== undefined ? { headerMethod: methodHeader.value } : {}),
        };
      }
      if (methodHeader.value !== bodyMethod) {
        return {
          valid: false,
          reason: `Mcp-Method header "${methodHeader.value}" disagrees with JSON-RPC method "${bodyMethod}"`,
          ...(methodHeader.value !== undefined ? { headerMethod: methodHeader.value } : {}),
          bodyMethod,
        };
      }
    }

    // Reject header smuggling if Mcp-Name is present and disagrees with params.name
    if (nameHeader.present) {
      if (bodyName === undefined) {
        return {
          valid: false,
          reason: `Mcp-Name header "${nameHeader.value}" provided for JSON-RPC method "${bodyMethod ?? 'unknown'}" without params.name`,
          ...(nameHeader.value !== undefined ? { headerName: nameHeader.value } : {}),
          ...(bodyMethod !== undefined ? { bodyMethod } : {}),
        };
      }
      if (nameHeader.value !== bodyName) {
        return {
          valid: false,
          reason: `Mcp-Name header "${nameHeader.value}" disagrees with JSON-RPC params.name "${bodyName}"`,
          ...(nameHeader.value !== undefined ? { headerName: nameHeader.value } : {}),
          bodyName,
          ...(bodyMethod !== undefined ? { bodyMethod } : {}),
        };
      }
    }

    // Strict 2026-07-28 requirement: tools/call must include matching Mcp-Method and Mcp-Name headers
    if (isStrict2026 && bodyMethod === 'tools/call') {
      if (!methodHeader.present) {
        return {
          valid: false,
          reason: `Missing required Mcp-Method header for MCP ${MCP_PROTOCOL_VERSION} tools/call request`,
          bodyMethod,
          ...(bodyName !== undefined ? { bodyName } : {}),
        };
      }
      if (!nameHeader.present) {
        return {
          valid: false,
          reason: `Missing required Mcp-Name header for MCP ${MCP_PROTOCOL_VERSION} tools/call request`,
          ...(methodHeader.value !== undefined ? { headerMethod: methodHeader.value } : {}),
          bodyMethod,
          ...(bodyName !== undefined ? { bodyName } : {}),
        };
      }
    }
  }

  const first = extractBodyMethodAndName(messages[0]);
  return {
    valid: true,
    ...(methodHeader.value !== undefined ? { headerMethod: methodHeader.value } : {}),
    ...(first.method !== undefined ? { bodyMethod: first.method } : {}),
    ...(nameHeader.value !== undefined ? { headerName: nameHeader.value } : {}),
    ...(first.name !== undefined ? { bodyName: first.name } : {}),
  };
}
