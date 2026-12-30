import { severityRank } from "@/lib/severity";
import {
  compareScopedPolicyRules,
  evaluatePolicyPrecedence,
  type PolicyPrecedenceDecision,
  type PolicyScopeLevel,
  type PrecedenceAction,
  type ScopedPolicyRule,
} from "./precedence-evaluator";
import {
  resolveEffectivePolicyAction,
  type EffectiveOverrideResolution,
  type PolicyOverrideEntry,
} from "./cycle-precedence-guard";

export { compareScopedPolicyRules, evaluatePolicyPrecedence };
export type {
  PolicyPrecedenceDecision,
  PolicyScopeLevel,
  PrecedenceAction,
  ScopedPolicyRule,
};

export type PolicyAction = "BLOCK" | "REVIEW" | "WARN" | "IGNORE";

export interface PolicyRuleDescriptor {
  id: string;
  name: string;
  action: PolicyAction | string;
  severity: string;
  cwe?: string | null;
  category?: string | null;
  pathGlob?: string | null;
  priority?: number;
  enabled?: boolean;
}

export interface PolicyConflictDiagnostic {
  ruleAId: string;
  ruleBId: string;
  reason: string;
  winningRuleId: string;
  losingRuleId: string;
  resolutionRule:
    | "SPECIFICITY"
    | "EXPLICIT_PRIORITY"
    | "SEVERITY"
    | "ACTION_STRICTNESS"
    | "LEXICAL_ID";
}

export type PolicyResolutionResult = PolicyConflictResolutionReport;

export interface PolicyConflictResolutionReport {
  conflicts: PolicyConflictDiagnostic[];
  resolvedOrder: PolicyRuleDescriptor[];
  hasConflicts: boolean;
  precedenceSummary?: PolicyPrecedenceDecision | null;
}

const ACTION_STRICTNESS: Record<string, number> = {
  BLOCK: 4,
  REVIEW: 3,
  WARN: 2,
  IGNORE: 1,
};

export function pathSpecificityScore(pathGlob: string | null | undefined): number {
  if (
    !pathGlob ||
    pathGlob.trim() === "" ||
    pathGlob.trim() === "*" ||
    pathGlob.trim() === "**/*"
  ) {
    return 0;
  }
  const normalized = pathGlob.trim();
  const hasWildcard = /[*?[\]{}]/.test(normalized);
  if (!hasWildcard) return 3;
  const literalSegments = normalized.split("/").filter((s) => s && !/[*?[\]{}]/.test(s)).length;
  return literalSegments >= 2 ? 2 : 1;
}

function globsOverlap(a: string | null | undefined, b: string | null | undefined): boolean {
  const normA = (a ?? "**/*").trim();
  const normB = (b ?? "**/*").trim();
  if (normA === "**/*" || normA === "*" || normB === "**/*" || normB === "*") return true;
  if (normA === normB) return true;
  const prefixA = normA.replace(/\*.*$/, "");
  const prefixB = normB.replace(/\*.*$/, "");
  return prefixA.startsWith(prefixB) || prefixB.startsWith(prefixA);
}

function selectorsOverlap(a: PolicyRuleDescriptor, b: PolicyRuleDescriptor): boolean {
  if (!globsOverlap(a.pathGlob, b.pathGlob)) return false;

  const cweA = (a.cwe ?? "").trim().toUpperCase();
  const cweB = (b.cwe ?? "").trim().toUpperCase();
  if (cweA && cweB && cweA !== cweB) return false;

  const catA = (a.category ?? "").trim().toLowerCase();
  const catB = (b.category ?? "").trim().toLowerCase();
  if (catA && catB && catA !== catB) return false;

  return true;
}

function compareRulePrecedence(
  a: PolicyRuleDescriptor,
  b: PolicyRuleDescriptor,
): {
  winner: PolicyRuleDescriptor;
  loser: PolicyRuleDescriptor;
  rule: PolicyConflictDiagnostic["resolutionRule"];
} {
  const specA = pathSpecificityScore(a.pathGlob);
  const specB = pathSpecificityScore(b.pathGlob);
  if (specA !== specB) {
    return specA > specB
      ? { winner: a, loser: b, rule: "SPECIFICITY" }
      : { winner: b, loser: a, rule: "SPECIFICITY" };
  }

  const prioA = typeof a.priority === "number" ? a.priority : 0;
  const prioB = typeof b.priority === "number" ? b.priority : 0;
  if (prioA !== prioB) {
    return prioA > prioB
      ? { winner: a, loser: b, rule: "EXPLICIT_PRIORITY" }
      : { winner: b, loser: a, rule: "EXPLICIT_PRIORITY" };
  }

  const sevA = severityRank(a.severity);
  const sevB = severityRank(b.severity);
  if (sevA !== sevB) {
    return sevA < sevB
      ? { winner: a, loser: b, rule: "SEVERITY" }
      : { winner: b, loser: a, rule: "SEVERITY" };
  }

  const actA = ACTION_STRICTNESS[String(a.action).toUpperCase()] ?? 0;
  const actB = ACTION_STRICTNESS[String(b.action).toUpperCase()] ?? 0;
  if (actA !== actB) {
    return actA > actB
      ? { winner: a, loser: b, rule: "ACTION_STRICTNESS" }
      : { winner: b, loser: a, rule: "ACTION_STRICTNESS" };
  }

  return a.id.localeCompare(b.id) <= 0
    ? { winner: a, loser: b, rule: "LEXICAL_ID" }
    : { winner: b, loser: a, rule: "LEXICAL_ID" };
}

export function detectAndResolvePolicyConflicts(
  rules: readonly PolicyRuleDescriptor[],
): PolicyConflictResolutionReport {
  const activeRules = rules.filter((r) => r.enabled !== false);
  const conflicts: PolicyConflictDiagnostic[] = [];

  for (let i = 0; i < activeRules.length; i++) {
    for (let j = i + 1; j < activeRules.length; j++) {
      const a = activeRules[i]!;
      const b = activeRules[j]!;
      const actA = String(a.action).toUpperCase();
      const actB = String(b.action).toUpperCase();
      const sevA = String(a.severity).toUpperCase();
      const sevB = String(b.severity).toUpperCase();

      if (actA === actB && sevA === sevB) continue;
      if (!selectorsOverlap(a, b)) continue;

      const { winner, loser, rule } = compareRulePrecedence(a, b);
      const reason =
        actA !== actB
          ? `Contradictory actions (${actA} vs ${actB}) on overlapping selector`
          : `Conflicting severity thresholds (${sevA} vs ${sevB}) on overlapping selector`;

      conflicts.push({
        ruleAId: a.id,
        ruleBId: b.id,
        reason,
        winningRuleId: winner.id,
        losingRuleId: loser.id,
        resolutionRule: rule,
      });
    }
  }

  const resolvedOrder = [...activeRules].sort((a, b) => {
    const res = compareRulePrecedence(a, b);
    return res.winner.id === a.id ? -1 : 1;
  });

  const scopedRules: ScopedPolicyRule[] = activeRules.map((r) => ({
    id: r.id,
    scope: r.pathGlob ? "path" : "repo",
    action:
      String(r.action).toUpperCase() === "BLOCK"
        ? "block"
        : String(r.action).toUpperCase() === "IGNORE"
          ? "allow"
          : "warn",
  }));

  return {
    conflicts,
    resolvedOrder,
    hasConflicts: conflicts.length > 0,
    precedenceSummary: evaluatePolicyPrecedence(scopedRules),
  };
}

export const resolvePolicyConflicts = detectAndResolvePolicyConflicts;

export function resolveScopedOverridePrecedence(
  overrides: readonly PolicyOverrideEntry[],
  options: { allowRepoRelaxation?: boolean } = {},
): EffectiveOverrideResolution | null {
  return resolveEffectivePolicyAction(overrides, options);
}
