export type PathGlobViolationCode =
  | "EMPTY_GLOB"
  | "TRAVERSAL_DISALLOWED"
  | "CONTROL_CHARACTERS"
  | "GLOB_TOO_LONG"
  | "GLOBSTAR_DEPTH_EXCEEDED"
  | "WILDCARD_LIMIT_EXCEEDED"
  | "BRACE_EXPLOSION"
  | "UNBALANCED_BRACES";

export interface PathGlobValidationLimits {
  maxLength?: number;
  maxGlobstars?: number;
  maxWildcards?: number;
  maxBraceAlternations?: number;
}

export interface PathGlobValidationResult {
  valid: boolean;
  normalizedGlob: string;
  codes: PathGlobViolationCode[];
  reasons: string[];
  metrics: {
    length: number;
    globstarCount: number;
    wildcardCount: number;
    braceExpansionProduct: number;
  };
}

export interface SuppressionRuleAuditTarget {
  id: string;
  name?: string;
  scope: string;
  repositoryIds?: readonly string[];
  matchPolicy?: string | null;
  matchCategory?: string | null;
  pathGlob?: string | null;
  expiresAt?: Date | string | number | null;
}

export interface ShadowedSuppressionPair {
  shadowingRuleId: string;
  shadowedRuleId: string;
  reason: string;
}

export interface ExpiredOverlapAdvisory {
  expiredRuleId: string;
  activeRuleId: string;
  reason: string;
}

export interface SuppressionShadowAuditResult {
  activeRuleIds: string[];
  expiredRuleIds: string[];
  shadowedPairs: ShadowedSuppressionPair[];
  expiredOverlaps: ExpiredOverlapAdvisory[];
  broadWildcardRuleIds: string[];
}

const DEFAULT_GLOB_LIMITS: Required<PathGlobValidationLimits> = {
  maxLength: 240,
  maxGlobstars: 3,
  maxWildcards: 12,
  maxBraceAlternations: 32,
};

function computeBraceExpansionMetrics(glob: string): {
  unbalanced: boolean;
  nested: boolean;
  product: number;
} {
  let depth = 0;
  let maxDepth = 0;
  let product = 1;
  let currentChoices = 1;
  let inGroup = false;

  for (let i = 0; i < glob.length; i += 1) {
    const ch = glob[i]!;
    if (ch === "\\") {
      i += 1;
      continue;
    }
    if (ch === "{") {
      depth += 1;
      maxDepth = Math.max(maxDepth, depth);
      if (depth > 1) {
        return { unbalanced: false, nested: true, product: Number.MAX_SAFE_INTEGER };
      }
      inGroup = true;
      currentChoices = 1;
    } else if (ch === "," && inGroup) {
      currentChoices += 1;
    } else if (ch === "}") {
      depth -= 1;
      if (depth < 0) {
        return { unbalanced: true, nested: false, product: 1 };
      }
      inGroup = false;
      product = Math.min(100_000, product * Math.max(1, currentChoices));
      currentChoices = 1;
    }
  }

  return {
    unbalanced: depth !== 0,
    nested: maxDepth > 1,
    product,
  };
}

/**
 * Validates suppression `pathGlob` complexity and safety in O(n) bounded time
 * to block ReDoS catastrophic backtracking, brace expansion bombs, and `../`
 * path traversal before persisting or compiling rules.
 */
export function validateSafePathGlob(
  rawGlob: string,
  limits: PathGlobValidationLimits = {},
): PathGlobValidationResult {
  const cfg = { ...DEFAULT_GLOB_LIMITS, ...limits };
  const codes: PathGlobViolationCode[] = [];
  const reasons: string[] = [];

  const str = String(rawGlob ?? "");
  if (/[\x00-\x1f\x7f]/.test(str)) {
    codes.push("CONTROL_CHARACTERS");
    reasons.push("Path glob contains illegal ASCII control or NUL characters.");
  }

  const slashNormalized = str.replace(/\\/g, "/").trim();
  if (!slashNormalized) {
    codes.push("EMPTY_GLOB");
    reasons.push("Path glob cannot be empty.");
    return {
      valid: false,
      normalizedGlob: "",
      codes,
      reasons,
      metrics: { length: 0, globstarCount: 0, wildcardCount: 0, braceExpansionProduct: 1 },
    };
  }

  if (slashNormalized.length > cfg.maxLength) {
    codes.push("GLOB_TOO_LONG");
    reasons.push(
      `Path glob exceeds maximum length (${slashNormalized.length} > ${cfg.maxLength}).`,
    );
  }

  const rawSegments = slashNormalized.split("/").filter((s) => s.length > 0);
  if (rawSegments.some((seg) => seg === "..")) {
    codes.push("TRAVERSAL_DISALLOWED");
    reasons.push("Path glob must not contain parent-directory '..' traversal segments.");
  }

  const globstarCount = rawSegments.filter((seg) => seg === "**").length;
  if (globstarCount > cfg.maxGlobstars) {
    codes.push("GLOBSTAR_DEPTH_EXCEEDED");
    reasons.push(
      `Path glob contains ${globstarCount} '**' globstar segments (max ${cfg.maxGlobstars}).`,
    );
  }

  const wildcardCount = (slashNormalized.match(/[*?]/g) ?? []).length;
  if (wildcardCount > cfg.maxWildcards) {
    codes.push("WILDCARD_LIMIT_EXCEEDED");
    reasons.push(`Path glob contains ${wildcardCount} wildcard tokens (max ${cfg.maxWildcards}).`);
  }

  const braceInfo = computeBraceExpansionMetrics(slashNormalized);
  if (braceInfo.unbalanced) {
    codes.push("UNBALANCED_BRACES");
    reasons.push("Path glob has unbalanced '{' / '}' brace groups.");
  } else if (braceInfo.nested || braceInfo.product > cfg.maxBraceAlternations) {
    codes.push("BRACE_EXPLOSION");
    reasons.push(
      `Brace alternation complexity (${braceInfo.nested ? "nested" : braceInfo.product}) exceeds limit (${cfg.maxBraceAlternations}).`,
    );
  }

  // Collapse consecutive redundant `**/**` segments cleanly into normalized form
  const collapsedSegments: string[] = [];
  for (const seg of rawSegments) {
    if (seg === "**" && collapsedSegments[collapsedSegments.length - 1] === "**") {
      continue;
    }
    collapsedSegments.push(seg);
  }
  const normalizedGlob = collapsedSegments.join("/");

  return {
    valid: codes.length === 0,
    normalizedGlob,
    codes,
    reasons,
    metrics: {
      length: slashNormalized.length,
      globstarCount,
      wildcardCount,
      braceExpansionProduct: braceInfo.product,
    },
  };
}

function isRuleExpired(rule: SuppressionRuleAuditTarget, nowMs: number): boolean {
  if (rule.expiresAt === undefined || rule.expiresAt === null || rule.expiresAt === "") {
    return false;
  }
  const ms =
    typeof rule.expiresAt === "number" ? rule.expiresAt : new Date(rule.expiresAt).getTime();
  return Number.isFinite(ms) && ms <= nowMs;
}

function normalizeGlobForComparison(glob?: string | null): string {
  if (!glob || !glob.trim()) return "**";
  const validated = validateSafePathGlob(glob);
  return (validated.normalizedGlob || glob.replace(/\\/g, "/").trim()).toLowerCase();
}

function doesGlobSubsume(broadRaw: string, narrowRaw: string): boolean {
  if (broadRaw === "**" || broadRaw === "**/*" || broadRaw === "*") {
    return true;
  }
  if (broadRaw === narrowRaw) {
    return true;
  }
  if (broadRaw.endsWith("/**")) {
    const prefix = broadRaw.slice(0, -3);
    return narrowRaw === prefix || narrowRaw.startsWith(`${prefix}/`);
  }
  return false;
}

function doesRuleSubsume(
  broad: SuppressionRuleAuditTarget,
  narrow: SuppressionRuleAuditTarget,
): { subsumes: boolean; reason?: string } {
  const broadScope = broad.scope.trim().toUpperCase();
  const narrowScope = narrow.scope.trim().toUpperCase();

  if (broadScope !== "ALL") {
    if (narrowScope === "ALL") return { subsumes: false };
    const broadRepos = new Set(broad.repositoryIds ?? []);
    const narrowRepos = narrow.repositoryIds ?? [];
    if (broadRepos.size === 0 || narrowRepos.length === 0) {
      return { subsumes: false };
    }
    if (!narrowRepos.every((id) => broadRepos.has(id))) {
      return { subsumes: false };
    }
  }

  const broadPolicy = broad.matchPolicy?.trim().toLowerCase() ?? "";
  const narrowPolicy = narrow.matchPolicy?.trim().toLowerCase() ?? "";
  if (broadPolicy && broadPolicy !== narrowPolicy) {
    return { subsumes: false };
  }

  const broadCategory = broad.matchCategory?.trim().toLowerCase() ?? "";
  const narrowCategory = narrow.matchCategory?.trim().toLowerCase() ?? "";
  if (broadCategory && broadCategory !== narrowCategory) {
    return { subsumes: false };
  }

  const broadGlob = normalizeGlobForComparison(broad.pathGlob);
  const narrowGlob = normalizeGlobForComparison(narrow.pathGlob);
  if (!doesGlobSubsume(broadGlob, narrowGlob)) {
    return { subsumes: false };
  }

  return {
    subsumes: true,
    reason: `Rule '${broad.id}' (scope=${broadScope}, glob='${broadGlob}') strictly covers '${narrow.id}' (scope=${narrowScope}, glob='${narrowGlob}').`,
  };
}

/**
 * Analyzes suppression rules for active cross-rule shadowing while ensuring
 * expired broad rules never count as actively shadowing narrower rules.
 */
export function detectSuppressionRuleShadowing(
  rules: readonly SuppressionRuleAuditTarget[],
  nowMs = Date.now(),
): SuppressionShadowAuditResult {
  const active: SuppressionRuleAuditTarget[] = [];
  const expired: SuppressionRuleAuditTarget[] = [];

  for (const rule of rules) {
    if (isRuleExpired(rule, nowMs)) {
      expired.push(rule);
    } else {
      active.push(rule);
    }
  }

  const shadowedPairs: ShadowedSuppressionPair[] = [];
  for (let i = 0; i < active.length; i += 1) {
    for (let j = 0; j < active.length; j += 1) {
      if (i === j) continue;
      const a = active[i]!;
      const b = active[j]!;
      const check = doesRuleSubsume(a, b);
      if (check.subsumes && check.reason) {
        shadowedPairs.push({
          shadowingRuleId: a.id,
          shadowedRuleId: b.id,
          reason: check.reason,
        });
      }
    }
  }

  const expiredOverlaps: ExpiredOverlapAdvisory[] = [];
  for (const expRule of expired) {
    for (const actRule of active) {
      const check = doesRuleSubsume(expRule, actRule);
      if (check.subsumes) {
        expiredOverlaps.push({
          expiredRuleId: expRule.id,
          activeRuleId: actRule.id,
          reason: `Expired rule '${expRule.id}' previously overlapped active rule '${actRule.id}'.`,
        });
      }
    }
  }

  const broadWildcardRuleIds = active
    .filter((r) => {
      const glob = normalizeGlobForComparison(r.pathGlob);
      return glob === "**" || glob === "**/*" || glob === "*";
    })
    .map((r) => r.id);

  return {
    activeRuleIds: active.map((r) => r.id),
    expiredRuleIds: expired.map((r) => r.id),
    shadowedPairs,
    expiredOverlaps,
    broadWildcardRuleIds,
  };
}
