export interface RegexComplexityResult {
  safe: boolean;
  riskScore: number;
  reason?: string;
}

export interface RuleDisableDirective {
  ruleId: string;
  reason?: string;
  expiresAtMs?: number | null;
}

export interface RuleDisableAuditReport {
  allowedDirectives: RuleDisableDirective[];
  blockedDirectives: Array<{ directive: RuleDisableDirective; code: string }>;
}

const NESTED_QUANTIFIER_REGEX = /\([^)]*[+*][^)]*\)[+*?]/;
const OVERLAPPING_ALT_QUANTIFIER_REGEX = /\([^)|]+\|[^)]+\)[+*]/;

export function analyzeRegexComplexity(pattern: string): RegexComplexityResult {
  if (!pattern || pattern.length > 1000) {
    return {
      safe: false,
      riskScore: 100,
      reason: !pattern ? "EMPTY_PATTERN" : "PATTERN_EXCEEDS_MAX_LENGTH",
    };
  }

  let riskScore = 0;
  if (NESTED_QUANTIFIER_REGEX.test(pattern)) {
    riskScore += 80;
    return {
      safe: false,
      riskScore,
      reason: "NESTED_QUANTIFIER_REDOS_RISK",
    };
  }
  if (OVERLAPPING_ALT_QUANTIFIER_REGEX.test(pattern)) {
    riskScore += 60;
    return {
      safe: false,
      riskScore,
      reason: "REPEATED_ALTERNATION_REDOS_RISK",
    };
  }

  const quantifierCount = (pattern.match(/[+*]{1,2}|\{\d+,\d*\}/g) ?? []).length;
  riskScore += Math.min(40, quantifierCount * 5);

  return {
    safe: riskScore < 50,
    riskScore,
  };
}

export function auditRuleDisableDirectives(
  directives: readonly RuleDisableDirective[],
  criticalRuleIds: ReadonlySet<string> | readonly string[],
  options: { requireReason?: boolean; nowMs?: number } = {},
): RuleDisableAuditReport {
  const criticalSet =
    criticalRuleIds instanceof Set ? criticalRuleIds : new Set(criticalRuleIds);
  const requireReason = options.requireReason ?? true;
  const nowMs = options.nowMs ?? Date.now();

  const allowedDirectives: RuleDisableDirective[] = [];
  const blockedDirectives: Array<{ directive: RuleDisableDirective; code: string }> = [];

  for (const dir of directives) {
    const id = dir.ruleId.trim();
    if (id === "*" || id.endsWith(":*")) {
      blockedDirectives.push({ directive: dir, code: "WILDCARD_DISABLE_BLOCKED" });
      continue;
    }
    if (criticalSet.has(id)) {
      if (requireReason && (!dir.reason || dir.reason.trim().length < 8)) {
        blockedDirectives.push({ directive: dir, code: "CRITICAL_DISABLE_MISSING_REASON" });
        continue;
      }
      if (typeof dir.expiresAtMs === "number" && dir.expiresAtMs <= nowMs) {
        blockedDirectives.push({ directive: dir, code: "DISABLE_EXPIRED" });
        continue;
      }
    }
    allowedDirectives.push(dir);
  }

  return { allowedDirectives, blockedDirectives };
}
