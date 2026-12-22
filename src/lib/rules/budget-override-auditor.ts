export interface SlowRuleReport {
  ruleName: string;
  elapsedMs: number;
  budgetMs: number;
}

export interface RuleExecutionBudgetReport {
  totalDurationMs: number;
  cumulativeBudgetMs: number;
  cumulativeBudgetBreached: boolean;
  slowRules: SlowRuleReport[];
  hardBreachRules: SlowRuleReport[];
}

export type OverrideConflictCode = "CONTRADICTORY_OVERRIDE" | "UNKNOWN_RULE_ID";

export interface RuleOverrideConflict {
  code: OverrideConflictCode;
  ruleId: string;
  message: string;
}

export interface RuleOverrideAuditResult {
  clean: boolean;
  conflicts: RuleOverrideConflict[];
  contradictoryIds: string[];
  unknownIds: string[];
}

/**
 * Evaluates per-rule and cumulative execution timings against soft/hard
 * millisecond budgets to surface performance regressions.
 */
export function evaluateRuleExecutionBudget(
  timings: Record<string, number>,
  options: {
    softRuleMs?: number;
    hardRuleMs?: number;
    cumulativeBudgetMs?: number;
  } = {},
): RuleExecutionBudgetReport {
  const softRuleMs = Math.max(1, options.softRuleMs ?? 250);
  const hardRuleMs = Math.max(softRuleMs, options.hardRuleMs ?? 1500);
  const cumulativeBudgetMs = Math.max(1, options.cumulativeBudgetMs ?? 5000);

  let totalDurationMs = 0;
  const slowRules: SlowRuleReport[] = [];
  const hardBreachRules: SlowRuleReport[] = [];

  for (const [ruleName, rawElapsed] of Object.entries(timings)) {
    const elapsedMs = Number.isFinite(rawElapsed) && rawElapsed >= 0 ? rawElapsed : 0;
    totalDurationMs += elapsedMs;

    if (elapsedMs > hardRuleMs) {
      hardBreachRules.push({ ruleName, elapsedMs, budgetMs: hardRuleMs });
    } else if (elapsedMs > softRuleMs) {
      slowRules.push({ ruleName, elapsedMs, budgetMs: softRuleMs });
    }
  }

  slowRules.sort((a, b) => b.elapsedMs - a.elapsedMs || a.ruleName.localeCompare(b.ruleName));
  hardBreachRules.sort(
    (a, b) => b.elapsedMs - a.elapsedMs || a.ruleName.localeCompare(b.ruleName),
  );

  return {
    totalDurationMs: Number(totalDurationMs.toFixed(2)),
    cumulativeBudgetMs,
    cumulativeBudgetBreached: totalDurationMs > cumulativeBudgetMs,
    slowRules,
    hardBreachRules,
  };
}

/**
 * Audits configured enabled/disabled rule overrides for contradictory entries
 * and unknown rule IDs against the registered rule catalog.
 */
export function auditRuleDisableConflicts(input: {
  enabledRuleIds?: readonly string[];
  disabledRuleIds?: readonly string[];
  knownRuleIds?: ReadonlySet<string> | readonly string[];
}): RuleOverrideAuditResult {
  const enabled = new Set(
    (input.enabledRuleIds ?? []).map((id) => id.trim().toUpperCase()).filter(Boolean),
  );
  const disabled = new Set(
    (input.disabledRuleIds ?? []).map((id) => id.trim().toUpperCase()).filter(Boolean),
  );
  const known = input.knownRuleIds
    ? input.knownRuleIds instanceof Set
      ? new Set(Array.from(input.knownRuleIds).map((id) => id.trim().toUpperCase()))
      : new Set(input.knownRuleIds.map((id) => id.trim().toUpperCase()))
    : null;

  const conflicts: RuleOverrideConflict[] = [];
  const contradictoryIds: string[] = [];
  const unknownIds: string[] = [];

  for (const id of enabled) {
    if (disabled.has(id)) {
      contradictoryIds.push(id);
      conflicts.push({
        code: "CONTRADICTORY_OVERRIDE",
        ruleId: id,
        message: `Rule '${id}' is listed in both enabled and disabled overrides`,
      });
    }
  }

  if (known) {
    const allConfigured = new Set([...enabled, ...disabled]);
    for (const id of allConfigured) {
      if (!known.has(id)) {
        unknownIds.push(id);
        conflicts.push({
          code: "UNKNOWN_RULE_ID",
          ruleId: id,
          message: `Configured rule ID '${id}' does not match any known rule`,
        });
      }
    }
  }

  contradictoryIds.sort();
  unknownIds.sort();

  return {
    clean: conflicts.length === 0,
    conflicts,
    contradictoryIds,
    unknownIds,
  };
}
