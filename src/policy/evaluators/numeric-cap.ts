/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import type { EvaluatorResult, NumericCapConfig } from '../../types.js';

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
 * Deterministic numeric threshold evaluator (e.g. `amount > 500` -> `REQUIRE_APPROVAL`,
 * `amount > hard_deny_above` -> `DENY`).
 */
export function evaluateNumericCap(
  args: Record<string, unknown>,
  config: NumericCapConfig,
): EvaluatorResult {
  const rawValue = lookupArgument(args, config.argument);

  if (typeof rawValue !== 'number' || !Number.isFinite(rawValue)) {
    return {
      passed: false,
      verdictOverride: 'DENY',
      reason: `Numeric argument "${config.argument}" must be a finite number`,
      details: { argument: config.argument, receivedType: typeof rawValue },
    };
  }

  if (config.reject_negative_or_nan && rawValue < 0) {
    return {
      passed: false,
      verdictOverride: 'DENY',
      reason: `Numeric argument "${config.argument}" (${rawValue}) must not be negative`,
      details: { argument: config.argument, value: rawValue },
    };
  }

  if (
    config.hard_deny_above !== undefined &&
    rawValue > config.hard_deny_above
  ) {
    return {
      passed: false,
      verdictOverride: 'DENY',
      reason: `Numeric argument "${config.argument}" (${rawValue}) exceeds hard ceiling (${config.hard_deny_above})`,
      details: {
        argument: config.argument,
        value: rawValue,
        hardDenyAbove: config.hard_deny_above,
      },
    };
  }

  if (rawValue > config.max_allow) {
    return {
      passed: false,
      reason: `Numeric argument "${config.argument}" (${rawValue}) exceeds max_allow threshold (${config.max_allow})`,
      details: {
        argument: config.argument,
        value: rawValue,
        maxAllow: config.max_allow,
      },
    };
  }

  return {
    passed: true,
    reason: `Numeric argument "${config.argument}" (${rawValue}) is within max_allow (${config.max_allow})`,
    details: {
      argument: config.argument,
      value: rawValue,
      maxAllow: config.max_allow,
    },
  };
}
