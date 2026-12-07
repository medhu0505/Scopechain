/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import type {
  EvaluatorResult,
  PolicyConfig,
  PolicyDecision,
  PolicyRule,
  PolicyVerdict,
  ToolCallContext,
} from '../types.js';
import { evaluateNumericCap } from './evaluators/numeric-cap.js';
import { evaluatePathAndEgressGuard } from './evaluators/path-and-egress-guard.js';
import { evaluateSqlReadonly } from './evaluators/sql-readonly.js';

const VERDICT_SEVERITY: Record<PolicyVerdict, number> = {
  ALLOW: 1,
  REQUIRE_APPROVAL: 2,
  DENY: 3,
};

function ruleMatchesTool(rule: PolicyRule, toolName: string): boolean {
  return rule.tools.some((pattern) => pattern === '*' || pattern === toolName);
}

function runEvaluator(
  rule: PolicyRule,
  args: Record<string, unknown>,
): EvaluatorResult {
  switch (rule.evaluator) {
    case 'sql_readonly':
      return evaluateSqlReadonly(args, rule.config);
    case 'numeric_cap':
      return evaluateNumericCap(args, rule.config);
    case 'path_and_egress_guard':
      return evaluatePathAndEgressGuard(args, rule.config);
  }
}

/**
 * Deterministic runtime policy engine.
 * Evaluates MCP tool invocations strictly against local `policy.yaml` rules and
 * ignores untrusted tool annotations (such as `readOnlyHint`).
 */
export class PolicyEngine {
  private readonly policy: PolicyConfig;

  constructor(policy: PolicyConfig) {
    this.policy = policy;
  }

  public getPolicy(): PolicyConfig {
    return this.policy;
  }

  public replacePolicy(policy: PolicyConfig): void {
    Object.assign(this.policy, policy);
  }

  /**
   * Evaluates all rules matching `ctx.toolName`.
   * Precedence across multiple matching rules is fail-closed:
   * `DENY` > `REQUIRE_APPROVAL` > `ALLOW`.
   */
  public evaluate(ctx: ToolCallContext): PolicyDecision {
    const matchingRules = this.policy.rules.filter((rule) =>
      ruleMatchesTool(rule, ctx.toolName),
    );

    if (matchingRules.length === 0) {
      return {
        verdict: this.policy.default_action,
        matchedRule: 'default_action',
        reason: `No policy rule matched tool "${ctx.toolName}"; applying default_action (${this.policy.default_action})`,
      };
    }

    let winningDecision: PolicyDecision | null = null;

    for (const rule of matchingRules) {
      const result = runEvaluator(rule, ctx.arguments);
      const verdict: PolicyVerdict = result.verdictOverride
        ? result.verdictOverride
        : result.passed
          ? rule.on_pass
          : rule.on_violation;

      const candidate: PolicyDecision = {
        verdict,
        matchedRule: rule.id,
        reason: result.reason,
        evaluator: rule.evaluator,
        ...(result.details ? { details: result.details } : {}),
      };

      if (
        winningDecision === null ||
        VERDICT_SEVERITY[candidate.verdict] >
          VERDICT_SEVERITY[winningDecision.verdict]
      ) {
        winningDecision = candidate;
      }

      // Short-circuit immediately on DENY (highest severity)
      if (winningDecision.verdict === 'DENY') {
        return winningDecision;
      }
    }

    return (
      winningDecision ?? {
        verdict: this.policy.default_action,
        matchedRule: 'default_action',
        reason: `Fallback to default_action (${this.policy.default_action})`,
      }
    );
  }
}
