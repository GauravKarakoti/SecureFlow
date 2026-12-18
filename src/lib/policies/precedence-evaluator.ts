/**
 * Deterministic policy conflict-resolution & rule-precedence evaluator (#2761).
 */

export type PolicyScopeLevel = "org" | "repo" | "branch" | "path";
export type PrecedenceAction = "block" | "warn" | "allow";

export interface ScopedPolicyRule {
  id: string;
  scope: PolicyScopeLevel;
  action: PrecedenceAction;
  reason?: string;
}

export interface PolicyPrecedenceDecision {
  winningRule: ScopedPolicyRule;
  overriddenRules: ScopedPolicyRule[];
  effectiveAction: PrecedenceAction;
  resolutionTier: "scope_specificity" | "fail_closed_action" | "lexical_id";
}

const SCOPE_RANK: Record<PolicyScopeLevel, number> = {
  path: 4,
  branch: 3,
  repo: 2,
  org: 1,
};

// Fail-closed precedence when scope specificity is equal: block > warn > allow
const ACTION_RANK: Record<PrecedenceAction, number> = {
  block: 3,
  warn: 2,
  allow: 1,
};

export function compareScopedPolicyRules(
  a: ScopedPolicyRule,
  b: ScopedPolicyRule,
): number {
  const scopeDiff = SCOPE_RANK[b.scope] - SCOPE_RANK[a.scope];
  if (scopeDiff !== 0) return scopeDiff;

  const actionDiff = ACTION_RANK[b.action] - ACTION_RANK[a.action];
  if (actionDiff !== 0) return actionDiff;

  return a.id.localeCompare(b.id);
}

export function evaluatePolicyPrecedence(
  rules: readonly ScopedPolicyRule[],
): PolicyPrecedenceDecision | null {
  if (rules.length === 0) return null;

  const sorted = [...rules].sort(compareScopedPolicyRules);
  const winningRule = sorted[0];
  const overriddenRules = sorted.slice(1);

  let resolutionTier: PolicyPrecedenceDecision["resolutionTier"] = "lexical_id";
  if (overriddenRules.length > 0) {
    const runnerUp = overriddenRules[0];
    if (SCOPE_RANK[winningRule.scope] !== SCOPE_RANK[runnerUp.scope]) {
      resolutionTier = "scope_specificity";
    } else if (ACTION_RANK[winningRule.action] !== ACTION_RANK[runnerUp.action]) {
      resolutionTier = "fail_closed_action";
    }
  }

  return {
    winningRule,
    overriddenRules,
    effectiveAction: winningRule.action,
    resolutionTier,
  };
}
