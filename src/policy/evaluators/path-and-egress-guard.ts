/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import type { EvaluatorResult, PathAndEgressGuardConfig } from '../../types.js';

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

function normalizePathSlashes(input: string): string {
  return input.replace(/\\/g, '/').replace(/\/+/g, '/');
}

function expandTildeForCheck(normalizedSlashPath: string): string {
  const home = normalizePathSlashes(os.homedir()).replace(/\/$/, '');
  if (normalizedSlashPath === '~') {
    return home;
  }
  if (normalizedSlashPath.startsWith('~/')) {
    return `${home}/${normalizedSlashPath.slice(2)}`;
  }
  return normalizedSlashPath;
}

/**
 * Checks whether a filesystem path violates traversal rules or blocked sensitive patterns.
 */
function checkFilesystemPath(
  argName: string,
  rawPath: string,
  config: PathAndEgressGuardConfig,
): EvaluatorResult | null {
  if (rawPath.trim().length === 0) {
    return {
      passed: false,
      reason: `Path argument "${argName}" is empty`,
    };
  }

  if (rawPath.includes('\0')) {
    return {
      passed: false,
      reason: `Path argument "${argName}" contains a null byte`,
    };
  }

  const decodedVariants: string[] = [rawPath];
  let current = rawPath;
  for (let pass = 0; pass < 3; pass++) {
    try {
      const next = decodeURIComponent(current);
      if (next === current) break;
      decodedVariants.push(next);
      current = next;
    } catch {
      break;
    }
  }

  const candidates = Array.from(
    new Set(decodedVariants.map((variant) => normalizePathSlashes(variant))),
  );

  if (config.block_traversal) {
    for (const candidate of candidates) {
      if (/(^|\/)\.\.(\/|$)/.test(candidate)) {
        return {
          passed: false,
          reason: `Path traversal segment ("..") blocked in argument "${argName}"`,
          details: { argument: argName, path: rawPath },
        };
      }
    }
  }

  const expandedCandidates = candidates.flatMap((c) => {
    const expanded = expandTildeForCheck(c);
    const resolved = normalizePathSlashes(path.resolve(expanded));
    return [c, expanded, resolved];
  });

  for (const rawPattern of config.blocked_path_patterns) {
    const normalizedPattern = normalizePathSlashes(rawPattern);
    const expandedPattern = expandTildeForCheck(normalizedPattern);
    const patternVariants = Array.from(
      new Set([normalizedPattern, expandedPattern]),
    );

    for (const candidate of expandedCandidates) {
      const candidateLower = candidate.toLowerCase();
      for (const pattern of patternVariants) {
        const patternLower = pattern.toLowerCase();

        // Exact path or prefix match for absolute/tilde patterns (e.g. /etc/passwd, ~/.ssh)
        if (patternLower.startsWith('/') || patternLower.startsWith('~')) {
          if (
            candidateLower === patternLower ||
            candidateLower.startsWith(
              patternLower.endsWith('/') ? patternLower : `${patternLower}/`,
            )
          ) {
            return {
              passed: false,
              reason: `Sensitive path "${rawPattern}" blocked in argument "${argName}"`,
              details: { argument: argName, matchedPattern: rawPattern },
            };
          }
          continue;
        }

        // Segment or basename match for relative sensitive patterns (e.g. ".env", ".ssh/", ".aws/credentials")
        const cleanPattern = patternLower.replace(/\/$/, '');
        if (patternLower.endsWith('/')) {
          if (
            candidateLower === cleanPattern ||
            candidateLower.startsWith(`${cleanPattern}/`) ||
            candidateLower.includes(`/${cleanPattern}/`) ||
            candidateLower.endsWith(`/${cleanPattern}`)
          ) {
            return {
              passed: false,
              reason: `Sensitive path pattern "${rawPattern}" blocked in argument "${argName}"`,
              details: { argument: argName, matchedPattern: rawPattern },
            };
          }
        } else {
          // Match exact segment or `.env.*` variant for dotfile secrets like `.env`
          const segments = candidateLower.split('/').filter(Boolean);
          const joined = candidateLower;
          const matchesSegment = segments.some(
            (seg) =>
              seg === cleanPattern ||
              (cleanPattern === '.env' && seg.startsWith('.env.')),
          );
          const matchesRelativeSubpath =
            cleanPattern.includes('/') &&
            (joined === cleanPattern ||
              joined.endsWith(`/${cleanPattern}`) ||
              joined.includes(`/${cleanPattern}/`));

          if (matchesSegment || matchesRelativeSubpath) {
            return {
              passed: false,
              reason: `Sensitive path pattern "${rawPattern}" blocked in argument "${argName}"`,
              details: { argument: argName, matchedPattern: rawPattern },
            };
          }
        }
      }
    }
  }

  return null;
}

/**
 * Checks whether an IPv4 address belongs to loopback, private, link-local/metadata,
 * CGNAT, or reserved ranges.
 */
function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split('.').map((octet) => Number(octet));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true; // fail closed on malformed IPv4
  }
  const [a, b] = parts as [number, number, number, number];
  if (a === 0) return true; // 0.0.0.0/8 unspecified
  if (a === 10) return true; // 10.0.0.0/8 RFC1918
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a >= 224) return true; // multicast / reserved
  return false;
}

/**
 * Checks whether an IPv6 address (without brackets) is loopback, unspecified,
 * link-local, unique-local, or IPv4-mapped private/loopback.
 */
function isPrivateOrReservedIpv6(ip: string): boolean {
  const lower = ip.toLowerCase();
  if (lower === '::' || lower === '::1') return true;
  if (lower.startsWith('fe80:') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb')) {
    return true; // fe80::/10 link-local
  }
  if (lower.startsWith('fc') || lower.startsWith('fd')) {
    return true; // fc00::/7 unique local
  }
  if (lower.startsWith('::ffff:')) {
    const mapped = lower.slice('::ffff:'.length);
    if (net.isIPv4(mapped)) {
      return isPrivateOrReservedIpv4(mapped);
    }
    // Hex-encoded IPv4-mapped form e.g. ::ffff:7f00:1 -> treat conservatively as private
    const hexGroups = mapped.split(':');
    if (hexGroups.length === 2) {
      const hi = parseInt(hexGroups[0] ?? '', 16);
      const lo = parseInt(hexGroups[1] ?? '', 16);
      if (Number.isFinite(hi) && Number.isFinite(lo)) {
        const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        return isPrivateOrReservedIpv4(ipv4);
      }
    }
    return true;
  }
  return false;
}

function isDomainAllowed(
  hostname: string,
  allowedDomains: string[],
  allowSubdomains: boolean,
): boolean {
  for (const rawAllowed of allowedDomains) {
    const allowed = rawAllowed.trim().toLowerCase().replace(/\.$/, '');
    if (!allowed) continue;
    if (hostname === allowed) {
      return true;
    }
    if (allowSubdomains && hostname.endsWith(`.${allowed}`)) {
      return true;
    }
  }
  return false;
}

/**
 * Validates an outbound URL argument against allowed schemes, private/metadata IP
 * blocking, and explicit domain allowlist.
 */
function checkEgressUrl(
  argName: string,
  rawUrl: string,
  config: PathAndEgressGuardConfig,
): EvaluatorResult | null {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return {
      passed: false,
      reason: `URL argument "${argName}" is malformed`,
      details: { argument: argName },
    };
  }

  // Reject embedded credentials (userinfo smuggling like https://allowed.com@evil.com)
  if (parsed.username !== '' || parsed.password !== '') {
    return {
      passed: false,
      reason: `URL argument "${argName}" must not contain embedded userinfo credentials`,
      details: { argument: argName },
    };
  }

  const scheme = parsed.protocol.replace(/:$/, '').toLowerCase();
  const allowedSchemes = new Set(config.allowed_schemes.map((s) => s.toLowerCase()));
  if (!allowedSchemes.has(scheme)) {
    return {
      passed: false,
      reason: `URL scheme "${scheme}" is not allowed in argument "${argName}" (allowed: ${Array.from(allowedSchemes).join(', ')})`,
      details: { argument: argName, scheme },
    };
  }

  const hostname = parsed.hostname
    .toLowerCase()
    .replace(/^\[/, '')
    .replace(/\]$/, '')
    .replace(/\.$/, '');

  if (!hostname) {
    return {
      passed: false,
      reason: `URL argument "${argName}" has an empty hostname`,
    };
  }

  if (config.block_private_ips) {
    if (
      hostname === 'localhost' ||
      hostname.endsWith('.localhost') ||
      hostname.endsWith('.local') ||
      hostname === 'metadata.google.internal'
    ) {
      return {
        passed: false,
        reason: `Loopback or local metadata hostname "${hostname}" is blocked in argument "${argName}"`,
        details: { argument: argName, hostname },
      };
    }

    const ipVersion = net.isIP(hostname);
    if (ipVersion === 4 && isPrivateOrReservedIpv4(hostname)) {
      return {
        passed: false,
        reason: `Private/reserved IPv4 address "${hostname}" is blocked in argument "${argName}"`,
        details: { argument: argName, hostname },
      };
    }
    if (ipVersion === 6 && isPrivateOrReservedIpv6(hostname)) {
      return {
        passed: false,
        reason: `Private/reserved IPv6 address "${hostname}" is blocked in argument "${argName}"`,
        details: { argument: argName, hostname },
      };
    }
  }

  if (!isDomainAllowed(hostname, config.allowed_domains, config.allow_subdomains)) {
    return {
      passed: false,
      reason: `Egress hostname "${hostname}" is not on the allowed_domains allowlist`,
      details: {
        argument: argName,
        hostname,
        allowedDomains: config.allowed_domains,
      },
    };
  }

  return null;
}

/**
 * Deterministic filesystem path & outbound URL egress evaluator.
 */
export function evaluatePathAndEgressGuard(
  args: Record<string, unknown>,
  config: PathAndEgressGuardConfig,
): EvaluatorResult {
  let inspectedCount = 0;

  for (const pathArg of config.path_arguments) {
    const val = lookupArgument(args, pathArg);
    if (val === undefined) continue;
    inspectedCount++;

    if (typeof val !== 'string') {
      return {
        passed: false,
        reason: `Path argument "${pathArg}" must be a string`,
        details: { argument: pathArg, receivedType: typeof val },
      };
    }

    const violation = checkFilesystemPath(pathArg, val, config);
    if (violation) return violation;
  }

  for (const urlArg of config.url_arguments) {
    const val = lookupArgument(args, urlArg);
    if (val === undefined) continue;
    inspectedCount++;

    if (typeof val !== 'string') {
      return {
        passed: false,
        reason: `URL argument "${urlArg}" must be a string`,
        details: { argument: urlArg, receivedType: typeof val },
      };
    }

    const violation = checkEgressUrl(urlArg, val, config);
    if (violation) return violation;
  }

  if (inspectedCount === 0) {
    return {
      passed: false,
      reason: `None of the guarded arguments (${[...config.path_arguments, ...config.url_arguments].join(', ')}) were present (fail-closed)`,
    };
  }

  return {
    passed: true,
    reason: `Path and egress guard verified ${inspectedCount} argument(s)`,
    details: { inspectedCount },
  };
}
