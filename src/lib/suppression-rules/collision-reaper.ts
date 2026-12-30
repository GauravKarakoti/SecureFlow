import type { SuppressionRuleLike } from "./matcher";
import {
  reapExpiredInlinePragmas,
  type InlinePragmaEntry,
  type PragmaReapResult,
} from "./expiry-blast-guard";

export interface SuppressionRuleAuditCandidate extends SuppressionRuleLike {
  createdAt?: Date | string | null;
  lastMatchedAt?: Date | string | null;
  hitCount?: number | null;
}

export type SuppressionCollisionType = "SHADOWED_BY_BROADER_GLOB" | "OVERLY_PERMISSIVE_WILDCARD";

export interface SuppressionCollision {
  type: SuppressionCollisionType;
  ruleId: string;
  shadowedByRuleId?: string;
  pathGlob: string;
  message: string;
}

export type StaleSuppressionReason = "EXPIRED" | "ZERO_HIT_STALE";

export interface ReapableSuppressionRule {
  ruleId: string;
  name: string;
  reason: StaleSuppressionReason;
  detail: string;
}

export interface SuppressionReapReport {
  activeRuleIds: string[];
  expiredRuleIds: string[];
  staleRuleIds: string[];
  reapable: ReapableSuppressionRule[];
  collisions: SuppressionCollision[];
}

const CATCH_ALL_GLOBS = new Set(["", "*", "**", "**/*", "./**/*"]);

function normalizeGlob(glob: string | null | undefined): string {
  return (glob ?? "").trim().replace(/^\.\//, "").replace(/\\/g, "/");
}

function isWildcardCatchAll(glob: string): boolean {
  return CATCH_ALL_GLOBS.has(glob);
}

function globPrefix(glob: string): string {
  const starIdx = glob.search(/[*?[{]/);
  return starIdx === -1 ? glob : glob.slice(0, starIdx);
}

function doesGlobShadow(broaderRaw: string, narrowerRaw: string): boolean {
  const broader = normalizeGlob(broaderRaw);
  const narrower = normalizeGlob(narrowerRaw);
  if (isWildcardCatchAll(broader) && !isWildcardCatchAll(narrower)) {
    return true;
  }
  if (broader === narrower) return false;
  if (broader.endsWith("/**") || broader.endsWith("/*") || broader.endsWith("*")) {
    const prefix = globPrefix(broader);
    return prefix.length > 0 && narrower.startsWith(prefix);
  }
  return false;
}

function samePolicyAndCategory(
  a: SuppressionRuleAuditCandidate,
  b: SuppressionRuleAuditCandidate,
): boolean {
  const polA = (a.matchPolicy ?? "*").trim().toLowerCase();
  const polB = (b.matchPolicy ?? "*").trim().toLowerCase();
  const catA = (a.matchCategory ?? "*").trim().toLowerCase();
  const catB = (b.matchCategory ?? "*").trim().toLowerCase();

  const policyOverlap = polA === "*" || polB === "*" || polA === polB;
  const catOverlap = catA === "*" || catB === "*" || catA === catB;
  return policyOverlap && catOverlap;
}

/**
 * Detects overly permissive catch-all wildcards and glob shadowing collisions
 * where a broader suppression rule eclipses a narrower one.
 */
export function detectSuppressionRuleCollisions(
  rules: readonly SuppressionRuleAuditCandidate[],
): SuppressionCollision[] {
  const collisions: SuppressionCollision[] = [];

  for (let i = 0; i < rules.length; i++) {
    const rule = rules[i]!;
    const normGlob = normalizeGlob(rule.pathGlob);
    const hasNarrowTarget = Boolean(rule.matchPolicy?.trim() || rule.matchCategory?.trim());

    if (isWildcardCatchAll(normGlob) && !hasNarrowTarget) {
      collisions.push({
        type: "OVERLY_PERMISSIVE_WILDCARD",
        ruleId: rule.id,
        pathGlob: normGlob || "*",
        message: `Rule '${rule.name}' uses catch-all glob '${normGlob || "*"}' without policy or category narrowing`,
      });
    }

    for (let j = 0; j < rules.length; j++) {
      if (i === j) continue;
      const other = rules[j]!;
      if (!samePolicyAndCategory(rule, other)) continue;

      const scopeCoversOther =
        rule.scope === "ALL" ||
        (other.scope === "SELECTED" &&
          other.repositoryIds.every((id) => rule.repositoryIds.includes(id)));

      if (scopeCoversOther && doesGlobShadow(rule.pathGlob ?? "", other.pathGlob ?? "")) {
        collisions.push({
          type: "SHADOWED_BY_BROADER_GLOB",
          ruleId: other.id,
          shadowedByRuleId: rule.id,
          pathGlob: normalizeGlob(other.pathGlob) || "*",
          message: `Rule '${other.name}' (${normalizeGlob(other.pathGlob)}) is shadowed by broader rule '${rule.name}' (${normGlob || "*"})`,
        });
      }
    }
  }

  return collisions;
}

/**
 * Identifies expired and stale zero-hit suppression rules alongside glob
 * collisions for automated hygiene reaping.
 */
export function reapStaleSuppressions(
  rules: readonly SuppressionRuleAuditCandidate[],
  options: { now?: Date; staleZeroHitDays?: number } = {},
): SuppressionReapReport {
  const now = options.now ?? new Date();
  const staleDays = Math.max(1, options.staleZeroHitDays ?? 30);
  const staleCutoffMs = now.getTime() - staleDays * 24 * 60 * 60 * 1000;

  const activeRuleIds: string[] = [];
  const expiredRuleIds: string[] = [];
  const staleRuleIds: string[] = [];
  const reapable: ReapableSuppressionRule[] = [];

  for (const rule of rules) {
    if (rule.expiresAt) {
      const exp = new Date(rule.expiresAt);
      if (!Number.isNaN(exp.getTime()) && exp.getTime() <= now.getTime()) {
        expiredRuleIds.push(rule.id);
        reapable.push({
          ruleId: rule.id,
          name: rule.name,
          reason: "EXPIRED",
          detail: `Expired at ${exp.toISOString()}`,
        });
        continue;
      }
    }

    const hitCount = rule.hitCount ?? null;
    const referenceDate = rule.lastMatchedAt ?? rule.createdAt;
    if (hitCount === 0 && referenceDate) {
      const refTime = new Date(referenceDate).getTime();
      if (!Number.isNaN(refTime) && refTime <= staleCutoffMs) {
        staleRuleIds.push(rule.id);
        reapable.push({
          ruleId: rule.id,
          name: rule.name,
          reason: "ZERO_HIT_STALE",
          detail: `Zero hits for >= ${staleDays} days`,
        });
        continue;
      }
    }

    activeRuleIds.push(rule.id);
  }

  return {
    activeRuleIds,
    expiredRuleIds,
    staleRuleIds,
    reapable,
    collisions: detectSuppressionRuleCollisions(rules),
  };
}

export function reapExpiredInlinePragmasAndRules(
  rules: readonly SuppressionRuleAuditCandidate[],
  pragmas: readonly InlinePragmaEntry[],
  options: { now?: Date; staleZeroHitDays?: number; requirePragmaExpiry?: boolean } = {},
): {
  rulesReport: SuppressionReapReport;
  pragmas: PragmaReapResult;
} {
  const now = options.now ?? new Date();
  return {
    rulesReport: reapStaleSuppressions(rules, {
      now,
      staleZeroHitDays: options.staleZeroHitDays,
    }),
    pragmas: reapExpiredInlinePragmas(pragmas, {
      nowMs: now.getTime(),
      requireExpiry: options.requirePragmaExpiry,
    }),
  };
}
