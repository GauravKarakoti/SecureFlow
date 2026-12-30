/**
 * Repeated Dismissal Pattern Suggestions (#3264)
 *
 * Groups individual dismissed findings by a stable similarity signature derived
 * from `(ruleKey, normalizedCodeShape, pathPattern)`. When a configurable
 * threshold of similar dismissals is reached, suggests a rule-scoped
 * suppression or severity downgrade — never auto-applied until a maintainer
 * confirms, and permanently silenced for a signature when rejected.
 */

import { createHash } from "node:crypto";
import { normalizeFindingTypeEnum } from "@/lib/finding-taxonomy";
import {
  evaluateSuppressionScope,
  type SuppressionScopeEvaluation,
} from "@/lib/suppression-rules/scope-guard";
import { normalizeGatePath } from "@/lib/armor/iq";
import {
  parseStoredSeverity,
  storedSeverityRank,
  toStoredSeverity,
  type StoredSeverity,
} from "@/lib/severity";

export const DEFAULT_PATTERN_SUGGESTION_THRESHOLD = 3;
export const DEFAULT_SUGGESTION_TTL_DAYS = 90;

export const PATTERN_SUGGESTION_REJECT_ACTION = "DISMISSAL_PATTERN_SUGGESTION_REJECT" as const;
export const PATTERN_SUGGESTION_APPROVE_ACTION = "DISMISSAL_PATTERN_SUGGESTION_APPROVE" as const;
export const PATTERN_SIGNATURE_TAG_PREFIX = "pattern-sig:" as const;
export const DOWNGRADE_SEVERITY_TAG_PREFIX = "downgrade:" as const;

const DISMISSED_STATUSES = new Set(["DISMISSED", "FALSE_POSITIVE", "IGNORED"]);

const MAX_TTL_DAYS_BY_SEVERITY: Readonly<Record<StoredSeverity, number>> = {
  CRITICAL: 30,
  HIGH: 90,
  MEDIUM: 180,
  LOW: 365,
  INFO: 365,
};

export type PatternSuggestionActionMode = "SUPPRESS" | "DOWNGRADE";

export interface DismissedFindingSample {
  repositoryId: string;
  repositoryFullName?: string;
  fingerprint: string;
  status: string;
  dismissalReason?: string | null;
  dismissedAt?: Date | string | null;
  dismissedById?: string | null;
  type: string;
  severity?: string | null;
  fileLocation: string;
  codeSnippet?: string | null;
  explanation?: string | null;
  cwe?: string | null;
  ruleId?: string | null;
  policyName?: string | null;
  matchedSignatures?: readonly string[] | null;
  complianceTags?: readonly string[] | null;
}

export interface DismissalSimilaritySignature {
  /** Stable deterministic ID: `dpsig_<16hex>` */
  signature: string;
  ruleKey: string;
  codeShape: string;
  codeShapeHash: string;
  pathPattern: string;
}

export interface DismissalPatternSuggestion {
  signature: string;
  ruleKey: string;
  codeShape: string;
  codeShapeHash: string;
  pathPattern: string;
  matchCategory: string;
  matchPolicy: string;
  highestSeverity: StoredSeverity;
  dismissalCount: number;
  repositoryIds: string[];
  recommendedMode: PatternSuggestionActionMode;
  suggestedTargetSeverity: StoredSeverity | null;
  suggestedScope: "SELECTED" | "ALL";
  suggestedExpiresAt: string;
  suggestedTtlDays: number;
  sampleFiles: string[];
  dismissalReasons: string[];
  fingerprints: string[];
  lastDismissedAt: string | null;
}

export interface ExistingRuleSummary {
  id: string;
  name?: string;
  scope?: string;
  repositoryIds?: readonly string[];
  matchPolicy?: string | null;
  matchCategory?: string | null;
  pathGlob?: string | null;
  description?: string | null;
  reason?: string | null;
  expiresAt?: Date | string | null;
}

export interface SuggestPatternsOptions {
  dismissals: readonly DismissedFindingSample[];
  threshold?: number;
  rejectedSignatures?: ReadonlySet<string>;
  existingRules?: readonly ExistingRuleSummary[];
  now?: Date;
}

export interface ConfirmSuggestionInput {
  signature: string;
  ruleKey: string;
  matchCategory: string;
  matchPolicy?: string | null;
  pathGlob: string;
  mode: PatternSuggestionActionMode;
  targetSeverity?: StoredSeverity | null;
  scope: "SELECTED" | "ALL";
  repositoryIds: readonly string[];
  highestSeverity?: string | null;
  reason: string;
  expiresAt?: Date | string | null;
  ttlDays?: number;
  now?: Date;
}

export interface ConfirmedRulePlan {
  ok: boolean;
  error?: string;
  scopeEvaluation?: SuppressionScopeEvaluation;
  ruleData?: {
    name: string;
    description: string;
    scope: "SELECTED" | "ALL";
    repositoryIds: string[];
    matchCategory: string;
    matchPolicy: string;
    pathGlob: string;
    reason: string;
    expiresAt: Date;
    mode: PatternSuggestionActionMode;
    targetSeverity: StoredSeverity | null;
  };
}

/**
 * Resolves the configured dismissal count threshold (default 3, minimum 2 unless
 * explicitly overridden with a positive integer >= 2; clamps invalid input to 3).
 */
export function resolvePatternSuggestionThreshold(raw?: unknown): number {
  const envRaw = process.env.SECUREFLOW_DISMISSAL_SUGGESTION_THRESHOLD;
  const candidate = raw !== undefined && raw !== null ? raw : envRaw;
  if (typeof candidate === "number" && Number.isFinite(candidate)) {
    const rounded = Math.floor(candidate);
    if (rounded >= 2 && rounded <= 100) return rounded;
  }
  if (typeof candidate === "string" && candidate.trim()) {
    const parsed = Number(candidate.trim());
    if (Number.isFinite(parsed)) {
      const rounded = Math.floor(parsed);
      if (rounded >= 2 && rounded <= 100) return rounded;
    }
  }
  return DEFAULT_PATTERN_SUGGESTION_THRESHOLD;
}

/**
 * Extracts a stable, uppercase rule identifier from explicit rule IDs,
 * compliance RULE tags, policy names, CWE, or normalized category/type.
 */
export function extractCanonicalRuleKey(sample: {
  ruleId?: string | null;
  matchedSignatures?: readonly string[] | null;
  complianceTags?: readonly string[] | null;
  policyName?: string | null;
  cwe?: string | null;
  type: string;
}): string {
  if (typeof sample.ruleId === "string" && sample.ruleId.trim()) {
    return sample.ruleId
      .trim()
      .toUpperCase()
      .replace(/[^A-Z0-9._-]+/g, "_");
  }
  if (Array.isArray(sample.matchedSignatures)) {
    const first = sample.matchedSignatures.find(
      (s) => typeof s === "string" && s.trim().length > 0,
    );
    if (first) {
      return first
        .trim()
        .toUpperCase()
        .replace(/[^A-Z0-9._-]+/g, "_");
    }
  }
  if (Array.isArray(sample.complianceTags)) {
    const ruleTag = sample.complianceTags.find(
      (t) => typeof t === "string" && t.toUpperCase().startsWith("RULE:"),
    );
    if (ruleTag) {
      return ruleTag
        .slice(5)
        .trim()
        .toUpperCase()
        .replace(/[^A-Z0-9._-]+/g, "_");
    }
  }
  if (typeof sample.policyName === "string" && sample.policyName.trim()) {
    return sample.policyName
      .trim()
      .toUpperCase()
      .replace(/[^A-Z0-9._-]+/g, "_");
  }
  if (typeof sample.cwe === "string" && sample.cwe.trim()) {
    return sample.cwe.trim().toUpperCase();
  }
  return sample.type
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9._-]+/g, "_");
}

/**
 * Canonicalizes a code snippet into an abstract shape so semantically identical
 * patterns with renamed local variables or different literal values hash identically.
 */
export function normalizeCodeShape(rawSnippet?: string | null): string {
  if (!rawSnippet || typeof rawSnippet !== "string") {
    return "EMPTY";
  }

  const shape = rawSnippet
    .replace(/\r\n?/g, "\n")
    // Strip block and line comments
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/(^|\s)(?:\/\/|#).*$/gm, " ")
    // Replace template interpolations before string collapse
    .replace(/\$\{[^}]*\}/g, "${EXPR}")
    // Replace quoted string literals
    .replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`/g, "<STR>")
    // Replace hex and numeric literals
    .replace(/\b0x[0-9a-f]+\b/gi, "<NUM>")
    .replace(/\b\d+(?:\.\d+)?\b/g, "<NUM>")
    // Normalize JS/TS declaration identifiers on LHS of assignment
    .replace(/\b(const|let|var)\s+[A-Za-z_$][\w$]*(\s*[:=])/g, "$1 <VAR>$2")
    // Normalize simple property assignment keys ending in token/key/secret/password shapes? Keep structural calls intact, collapse whitespace
    .replace(/\s+/g, " ")
    .replace(/[;,\s]+$/, "")
    .trim();

  if (!shape) return "EMPTY";
  // Bound shape length for determinism and storage safety
  return shape.slice(0, 240);
}

/**
 * Derives a bounded, non-wildcard path pattern from a file path so similar
 * test/fixture/feature directories group together without ever creating broad
 * catch-all globs (`*`, `**`, `*.ts`) blocked by `scope-guard`.
 */
export function derivePathPattern(fileLocation: string): string {
  const normalized = normalizeGatePath(fileLocation || "");
  if (!normalized) return "unknown";

  const segments = normalized.split("/").filter(Boolean);
  if (segments.length === 0) return "unknown";

  const filename = segments[segments.length - 1]!;
  // Root-level file: never widen to `*.ext` (wildcard abuse); keep exact basename
  if (segments.length === 1) {
    return filename;
  }

  // Classify filename role suffix (e.g. `.test.ts`, `.spec.py`, `_test.go`, or `.ext`)
  const roleSuffixMatch = filename.match(
    /(\.(?:test|spec|stories|fixture|mock|example|sample)\.[a-z0-9]+|_test\.[a-z0-9]+|\.[a-z0-9]+)$/i,
  );
  const extPattern = roleSuffixMatch ? `*${roleSuffixMatch[1]!.toLowerCase()}` : "*";

  const testRootIndex = segments.findIndex((seg) =>
    /^(?:__tests__|tests?|spec|specs|__fixtures__|fixtures?|__mocks__|mocks?|examples?|samples?|e2e)$/i.test(
      seg,
    ),
  );

  if (testRootIndex >= 0) {
    const prefix = segments.slice(0, testRootIndex + 1).join("/");
    return `${prefix}/**/${extPattern}`;
  }

  // General source directory: anchor by top-level directory (plus second segment when deeply nested under src/)
  if (segments.length >= 3 && /^(?:src|app|packages|services|lib)$/i.test(segments[0]!)) {
    return `${segments[0]}/${segments[1]}/**/${extPattern}`;
  }

  return `${segments[0]}/**/${extPattern}`;
}

/**
 * Computes the deterministic `(ruleKey, codeShape, pathPattern)` similarity
 * signature for a dismissed finding.
 */
export function computeDismissalSimilaritySignature(
  sample: Pick<
    DismissedFindingSample,
    | "type"
    | "fileLocation"
    | "codeSnippet"
    | "cwe"
    | "ruleId"
    | "policyName"
    | "matchedSignatures"
    | "complianceTags"
  >,
): DismissalSimilaritySignature {
  const ruleKey = extractCanonicalRuleKey(sample);
  const codeShape = normalizeCodeShape(sample.codeSnippet);
  const codeShapeHash = createHash("sha256").update(codeShape).digest("hex").slice(0, 12);
  const pathPattern = derivePathPattern(sample.fileLocation);

  const canonicalPayload = JSON.stringify({
    ruleKey,
    codeShapeHash,
    pathPattern,
  });
  const sigHex = createHash("sha256").update(canonicalPayload).digest("hex").slice(0, 16);

  return {
    signature: `dpsig_${sigHex}`,
    ruleKey,
    codeShape,
    codeShapeHash,
    pathPattern,
  };
}

export function formatPatternSignatureTag(signature: string): string {
  return `[${PATTERN_SIGNATURE_TAG_PREFIX}${signature}]`;
}

export function formatDowngradeSeverityTag(severity: StoredSeverity): string {
  return `[${DOWNGRADE_SEVERITY_TAG_PREFIX}${severity}]`;
}

export function extractPatternSignatureFromRule(
  rule: Pick<ExistingRuleSummary, "description" | "reason">,
): string | null {
  const combined = `${rule.description ?? ""} ${rule.reason ?? ""}`;
  const match = combined.match(/\[pattern-sig:(dpsig_[a-f0-9]+)\]/i);
  return match?.[1] ?? null;
}

export function extractDowngradeSeverityFromRule(
  rule: Pick<ExistingRuleSummary, "description" | "reason">,
): StoredSeverity | null {
  const combined = `${rule.description ?? ""} ${rule.reason ?? ""}`;
  const match = combined.match(/\[downgrade:(CRITICAL|HIGH|MEDIUM|LOW|INFO)\]/i);
  if (!match?.[1]) return null;
  return parseStoredSeverity(match[1]);
}

function isRuleStillActive(rule: ExistingRuleSummary, now: Date): boolean {
  if (!rule.expiresAt) return true;
  const exp = new Date(rule.expiresAt);
  if (Number.isNaN(exp.getTime())) return true;
  return exp.getTime() > now.getTime();
}

function isSignatureAlreadyCovered(
  sig: DismissalSimilaritySignature,
  repositoryIds: readonly string[],
  existingRules: readonly ExistingRuleSummary[],
  now: Date,
): boolean {
  for (const rule of existingRules) {
    if (!isRuleStillActive(rule, now)) continue;
    const ruleSig = extractPatternSignatureFromRule(rule);
    if (ruleSig === sig.signature) {
      return true;
    }

    const samePolicy =
      typeof rule.matchPolicy === "string" &&
      rule.matchPolicy.trim().toUpperCase() === sig.ruleKey.toUpperCase();
    const sameGlob = typeof rule.pathGlob === "string" && rule.pathGlob.trim() === sig.pathPattern;
    if (samePolicy && sameGlob) {
      if (rule.scope === "ALL") return true;
      const ruleRepos = new Set(rule.repositoryIds ?? []);
      if (repositoryIds.every((id) => ruleRepos.has(id))) {
        return true;
      }
    }
  }
  return false;
}

function computeBoundedTtlDays(highestSeverity: StoredSeverity): number {
  const maxAllowed = MAX_TTL_DAYS_BY_SEVERITY[highestSeverity] ?? 90;
  return Math.min(DEFAULT_SUGGESTION_TTL_DAYS, maxAllowed);
}

/**
 * Aggregates dismissed findings by similarity signature and surfaces suggestions
 * when counts reach `threshold`, excluding rejected signatures and signatures
 * already covered by active suppression/downgrade rules.
 */
export function suggestDismissalPatternRules(
  options: SuggestPatternsOptions,
): DismissalPatternSuggestion[] {
  const now = options.now ?? new Date();
  const threshold = resolvePatternSuggestionThreshold(options.threshold);
  const rejected = options.rejectedSignatures ?? new Set<string>();
  const existingRules = options.existingRules ?? [];

  type Cluster = {
    sig: DismissalSimilaritySignature;
    samples: DismissedFindingSample[];
  };

  const clusters = new Map<string, Cluster>();

  for (const item of options.dismissals) {
    if (!DISMISSED_STATUSES.has(String(item.status || "").toUpperCase())) {
      continue;
    }
    const sig = computeDismissalSimilaritySignature(item);
    const existing = clusters.get(sig.signature);
    if (existing) {
      existing.samples.push(item);
    } else {
      clusters.set(sig.signature, { sig, samples: [item] });
    }
  }

  const suggestions: DismissalPatternSuggestion[] = [];

  for (const { sig, samples } of clusters.values()) {
    if (samples.length < threshold) continue;
    if (rejected.has(sig.signature)) continue;

    const repoIds = Array.from(
      new Set(
        samples.map((s) => s.repositoryId).filter((id) => typeof id === "string" && id.length > 0),
      ),
    ).sort();

    if (isSignatureAlreadyCovered(sig, repoIds, existingRules, now)) {
      continue;
    }

    let highestSeverity: StoredSeverity = "LOW";
    let bestRank = storedSeverityRank("LOW");
    for (const sample of samples) {
      const sev = toStoredSeverity(sample.severity, "MEDIUM");
      const rank = storedSeverityRank(sev);
      if (rank < bestRank) {
        bestRank = rank;
        highestSeverity = sev;
      }
    }

    const categories = samples.map((s) => normalizeFindingTypeEnum(s.type));
    const matchCategory = categories[0] ?? "VULNERABILITY";

    const reasons = Array.from(
      new Set(samples.map((s) => s.dismissalReason?.trim()).filter((r): r is string => Boolean(r))),
    ).sort();

    const isCriticalOrHigh = highestSeverity === "CRITICAL" || highestSeverity === "HIGH";
    const allFalsePositive =
      samples.length > 0 &&
      samples.every((s) => {
        const r = (s.dismissalReason ?? "").toUpperCase();
        return r === "FALSE_POSITIVE" || r === "WONT_FIX" || r === "";
      });

    const recommendedMode: PatternSuggestionActionMode =
      isCriticalOrHigh && !allFalsePositive ? "DOWNGRADE" : "SUPPRESS";
    const suggestedTargetSeverity: StoredSeverity | null =
      recommendedMode === "DOWNGRADE" ? (highestSeverity === "CRITICAL" ? "MEDIUM" : "LOW") : null;

    const ttlDays = computeBoundedTtlDays(highestSeverity);
    const expiresAt = new Date(now.getTime() + ttlDays * 24 * 60 * 60 * 1000);

    let lastMs = 0;
    for (const s of samples) {
      if (s.dismissedAt) {
        const t = new Date(s.dismissedAt).getTime();
        if (Number.isFinite(t) && t > lastMs) lastMs = t;
      }
    }

    suggestions.push({
      signature: sig.signature,
      ruleKey: sig.ruleKey,
      codeShape: sig.codeShape,
      codeShapeHash: sig.codeShapeHash,
      pathPattern: sig.pathPattern,
      matchCategory,
      matchPolicy: sig.ruleKey,
      highestSeverity,
      dismissalCount: samples.length,
      repositoryIds: repoIds,
      recommendedMode,
      suggestedTargetSeverity,
      suggestedScope: "SELECTED",
      suggestedExpiresAt: expiresAt.toISOString(),
      suggestedTtlDays: ttlDays,
      sampleFiles: Array.from(new Set(samples.map((s) => normalizeGatePath(s.fileLocation)))).slice(
        0,
        5,
      ),
      dismissalReasons: reasons,
      fingerprints: Array.from(new Set(samples.map((s) => s.fingerprint))).slice(0, 20),
      lastDismissedAt: lastMs > 0 ? new Date(lastMs).toISOString() : null,
    });
  }

  return suggestions.sort(
    (a, b) => b.dismissalCount - a.dismissalCount || a.signature.localeCompare(b.signature),
  );
}

/**
 * Validates and constructs a bounded, auditable SuppressionRule creation plan
 * for a maintainer-confirmed suggestion. Enforces `evaluateSuppressionScope` so
 * catch-all globs, unbounded CRITICAL/HIGH rules, and empty scopes fail closed.
 */
export function buildConfirmedRulePlan(input: ConfirmSuggestionInput): ConfirmedRulePlan {
  const now = input.now ?? new Date();
  const severity = toStoredSeverity(input.highestSeverity, "MEDIUM");

  if (input.scope === "SELECTED" && input.repositoryIds.length === 0) {
    return {
      ok: false,
      error: "Selected-scope suppression requires at least one repository ID.",
    };
  }

  let expiresAt: Date | null = null;
  if (input.expiresAt) {
    const parsed = input.expiresAt instanceof Date ? input.expiresAt : new Date(input.expiresAt);
    if (Number.isNaN(parsed.getTime())) {
      return { ok: false, error: "Invalid expiresAt timestamp." };
    }
    expiresAt = parsed;
  } else {
    const requestedDays =
      typeof input.ttlDays === "number" && Number.isFinite(input.ttlDays) && input.ttlDays > 0
        ? Math.floor(input.ttlDays)
        : computeBoundedTtlDays(severity);
    expiresAt = new Date(now.getTime() + requestedDays * 24 * 60 * 60 * 1000);
  }

  const trimmedReason = input.reason.trim();
  const scopeEval = evaluateSuppressionScope({
    fileGlob: input.pathGlob,
    ruleId: input.matchPolicy || input.ruleKey,
    severity,
    reason: trimmedReason,
    expiresAt,
    now,
  });

  if (!scopeEval.allowed || scopeEval.validationReasons?.includes("WILDCARD_ABUSE")) {
    return {
      ok: false,
      error:
        scopeEval.violations[0] ?? "Suppression pathGlob cannot use broad catch-all wildcards.",
      scopeEvaluation: scopeEval,
    };
  }

  const targetSeverity =
    input.mode === "DOWNGRADE"
      ? toStoredSeverity(input.targetSeverity, severity === "CRITICAL" ? "MEDIUM" : "LOW")
      : null;

  const sigTag = formatPatternSignatureTag(input.signature);
  const modeTag =
    input.mode === "DOWNGRADE" && targetSeverity
      ? ` ${formatDowngradeSeverityTag(targetSeverity)}`
      : "";

  const name =
    input.mode === "DOWNGRADE"
      ? `Downgrade ${input.ruleKey} -> ${targetSeverity} (${input.pathGlob})`
      : `Suppress ${input.ruleKey} (${input.pathGlob})`;

  const description = `Maintainer-confirmed rule from repeated dismissal pattern ${sigTag}${modeTag}`;
  const fullReason = `${trimmedReason} ${sigTag}${modeTag}`;

  return {
    ok: true,
    scopeEvaluation: scopeEval,
    ruleData: {
      name: name.slice(0, 120),
      description,
      scope: input.scope,
      repositoryIds: input.scope === "SELECTED" ? Array.from(new Set(input.repositoryIds)) : [],
      matchCategory: normalizeFindingTypeEnum(input.matchCategory),
      matchPolicy: (input.matchPolicy || input.ruleKey).trim(),
      pathGlob: input.pathGlob.trim(),
      reason: fullReason,
      expiresAt,
      mode: input.mode,
      targetSeverity,
    },
  };
}
