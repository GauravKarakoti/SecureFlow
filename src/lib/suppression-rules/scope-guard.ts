import {
  validateSuppressionRule,
  type SuppressionRejectionCode,
  type SuppressionValidationInput,
  type SuppressionValidationResult,
} from "./suppression-validator";
import {
  reapStaleSuppressions,
  type SuppressionReapReport,
  type SuppressionRuleAuditCandidate,
} from "./collision-reaper";
import {
  evaluateSuppressionBlastCap,
  type BlastCapResult,
} from "./expiry-blast-guard";

export { validateSuppressionRule };
export type {
  SuppressionRejectionCode,
  SuppressionValidationInput,
  SuppressionValidationResult,
};

export type BlastRadiusLevel = "LOW" | "MEDIUM" | "HIGH" | "BLOCKED";

export interface SuppressionRuleScopeInput {
  fileGlob?: string | null;
  cwe?: string | null;
  ruleId?: string | null;
  severity?: string | null;
  reason?: string | null;
  expiresAt?: Date | string | null;
  now?: Date;
}

export interface SuppressionScopeEvaluation {
  allowed: boolean;
  blastRadius: BlastRadiusLevel;
  violations: string[];
  warnings: string[];
  maxTtlDays: number | null;
  validationReasons?: SuppressionRejectionCode[];
}

const MAX_TTL_DAYS_BY_SEVERITY: Record<string, number> = {
  CRITICAL: 30,
  HIGH: 90,
  MEDIUM: 180,
  LOW: 365,
};

function isCatchAllGlob(glob: string | null | undefined): boolean {
  if (!glob) return true;
  const trimmed = glob.trim();
  return trimmed === "" || trimmed === "*" || trimmed === "**" || trimmed === "**/*";
}

export function evaluateSuppressionScope(
  input: SuppressionRuleScopeInput,
): SuppressionScopeEvaluation {
  const violations: string[] = [];
  const warnings: string[] = [];
  const now = input.now ?? new Date();
  const severity = String(input.severity ?? "MEDIUM").toUpperCase();
  const maxTtlDays = MAX_TTL_DAYS_BY_SEVERITY[severity] ?? 180;

  const hasFileScope = !isCatchAllGlob(input.fileGlob);
  const hasCwe = Boolean(input.cwe && input.cwe.trim());
  const hasRuleId = Boolean(input.ruleId && input.ruleId.trim());

  if (!hasFileScope && !hasCwe && !hasRuleId) {
    violations.push(
      "Catch-all suppression rule requires at least one explicit fileGlob, cwe, or ruleId selector",
    );
  }

  if (!input.reason || input.reason.trim().length < 8) {
    violations.push("Suppression requires an audit justification reason of at least 8 characters");
  }

  let parsedExpiry: Date | null = null;
  if (input.expiresAt) {
    parsedExpiry = input.expiresAt instanceof Date ? input.expiresAt : new Date(input.expiresAt);
    if (Number.isNaN(parsedExpiry.getTime())) {
      violations.push("Invalid expiresAt timestamp");
      parsedExpiry = null;
    } else if (parsedExpiry.getTime() <= now.getTime()) {
      violations.push("Suppression expiresAt must be in the future");
    } else {
      const ttlDays = (parsedExpiry.getTime() - now.getTime()) / (1000 * 60 * 60 * 24);
      if (ttlDays > maxTtlDays) {
        violations.push(
          `${severity} suppression TTL (${Math.ceil(ttlDays)}d) exceeds maximum allowed ${maxTtlDays}d`,
        );
      }
    }
  } else if (severity === "CRITICAL" || severity === "HIGH") {
    violations.push(`${severity} suppressions must specify a bounded expiresAt TTL`);
  } else {
    warnings.push("Permanent suppression has no expiresAt; periodic review recommended");
  }

  const validation = validateSuppressionRule({
    filePattern: input.fileGlob,
    ruleId: input.ruleId ?? input.cwe,
    severity,
    reason: input.reason,
    expiresAt: input.expiresAt,
    nowMs: now.getTime(),
  });

  if (violations.length > 0) {
    return {
      allowed: false,
      blastRadius: "BLOCKED",
      violations,
      warnings,
      maxTtlDays,
      validationReasons: validation.reasons,
    };
  }

  let blastRadius: BlastRadiusLevel = "LOW";
  if (!hasFileScope && (severity === "CRITICAL" || severity === "HIGH")) {
    blastRadius = "HIGH";
    warnings.push("Repo-wide suppression on HIGH/CRITICAL severity");
  } else if (!hasFileScope || (!hasCwe && !hasRuleId)) {
    blastRadius = "MEDIUM";
  }

  return {
    allowed: true,
    blastRadius,
    violations,
    warnings,
    maxTtlDays,
    validationReasons: validation.reasons,
  };
}

export function evaluateBulkDismissalBlastRadius(args: {
  itemCount: number;
  status: string;
  reason?: string | null;
  expiresAt?: Date | string | null;
}): {
  allowed: boolean;
  blastRadius: BlastRadiusLevel;
  violations: string[];
} {
  const violations: string[] = [];
  const isDismissing =
    args.status === "DISMISSED" || args.status === "FALSE_POSITIVE" || args.status === "IGNORED";

  if (isDismissing && args.itemCount > 25 && (!args.reason || !args.reason.trim())) {
    violations.push("Bulk dismissal of >25 findings requires a dismissal reason");
  }

  if (args.expiresAt) {
    const dt = args.expiresAt instanceof Date ? args.expiresAt : new Date(args.expiresAt);
    if (Number.isNaN(dt.getTime())) {
      violations.push("Invalid expiresAt timestamp");
    }
  }

  if (violations.length > 0) {
    return { allowed: false, blastRadius: "BLOCKED", violations };
  }

  const blastRadius: BlastRadiusLevel =
    args.itemCount > 50 ? "HIGH" : args.itemCount > 10 ? "MEDIUM" : "LOW";
  return { allowed: true, blastRadius, violations };
}

/**
 * Audits a full suppression rule set for wildcard collisions, shadowed rules,
 * expired TTLs, and stale zero-hit rules.
 */
export function auditSuppressionRuleSet(
  rules: readonly SuppressionRuleAuditCandidate[],
  options?: { now?: Date; staleZeroHitDays?: number },
): SuppressionReapReport {
  return reapStaleSuppressions(rules, options);
}

export function evaluateSuppressionFileBlastCap(
  rulePattern: string,
  matchedFileCount: number,
  totalRepoFiles: number,
  maxRatio = 0.25,
): BlastCapResult {
  return evaluateSuppressionBlastCap(rulePattern, matchedFileCount, totalRepoFiles, maxRatio);
}
