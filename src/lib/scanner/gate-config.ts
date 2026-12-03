/**
 * Configuration for the server-side PR policy gate.
 *
 * Maintainers can configure the gate with `.secureflow.json` at the repository root,
 * read from the PR's base branch (never from the head branch).
 *
 * Implements Issue #1491 & #1470.
 */

import { parseSeverity } from "@/lib/severity";
import { stripJsonComments } from "secureflow-cli/contracts";
import type { IgnoreConfigClient } from "./ignore-config";
import { resolveBaseRef } from "./ignore-config";
import { parsePolicyScopes, type PolicyScopeRule } from "./policy-scopes";
import {
  type ConfidenceLevel,
  parseConfidence,
  DEFAULT_MIN_COMMENT_CONFIDENCE,
} from "@/lib/confidence";
import type { IacExceptionConfig } from "@/lib/rules/iac-rules";
import { DEFAULT_JWT_MAX_EXPIRY_SECONDS, parseJwtDurationSeconds } from "@/lib/rules/jwt-rules";
import { normalizePresetIds } from "@/lib/policies/presets";

export { type PolicyScopeRule, type IacExceptionConfig };

export const SECUREFLOW_CONFIG_FILE = ".secureflow.json";

/** Default PR label that skips SecureFlow scanning when present (#2369). */
export const DEFAULT_SKIP_LABEL = "skip-secureflow";

/** Default scan timeout budget in seconds (#1981). */
export const DEFAULT_SCAN_TIMEOUT_BUDGET_SECONDS = 120;

/** Default scan request timeout in seconds (#1981). */
export const DEFAULT_SCAN_REQUEST_TIMEOUT_SECONDS = 60;

/** Default maximum number of verification calls per scan (#2007). */
export const DEFAULT_MAX_VERIFICATION_CALLS = 5;

/** Hard upper limit on verification calls per scan (#2007). */
export const MAX_VERIFICATION_CALLS_LIMIT = 20;

/** Resolves whether critical finding verification is enabled (#2007). */
export function resolveVerifyCritical(configured?: unknown): boolean {
  if (configured && typeof configured === "object") {
    const obj = configured as Record<string, unknown>;
    const val =
      obj.verifyCritical ??
      obj.verifyCriticalFindings ??
      (obj.gate as Record<string, unknown> | undefined)?.verifyCritical ??
      (obj.gate as Record<string, unknown> | undefined)?.verifyCriticalFindings ??
      (obj.scanner as Record<string, unknown> | undefined)?.verifyCritical ??
      (obj.scanner as Record<string, unknown> | undefined)?.verifyCriticalFindings;
    if (typeof val === "boolean") return val;
  }
  return process.env.VERIFY_CRITICAL_FINDINGS === "true";
}

/** Resolves maximum verification calls allowed per scan (#2007). */
export function resolveMaxVerificationCalls(configured?: unknown): number {
  let raw: unknown = configured;
  if (configured && typeof configured === "object") {
    const obj = configured as Record<string, unknown>;
    raw =
      obj.maxVerificationCalls ??
      (obj.gate as Record<string, unknown> | undefined)?.maxVerificationCalls ??
      (obj.scanner as Record<string, unknown> | undefined)?.maxVerificationCalls;
  }
  const val = raw ?? process.env.MAX_VERIFICATION_CALLS;
  if (val === undefined || val === null || val === "") {
    return DEFAULT_MAX_VERIFICATION_CALLS;
  }
  const n = typeof val === "number" ? val : Number(val);
  if (!Number.isFinite(n) || !Number.isInteger(n) || n <= 0) {
    console.warn(
      `[GateConfig] Invalid maxVerificationCalls value '${String(val)}'; using default ${DEFAULT_MAX_VERIFICATION_CALLS}.`,
    );
    return DEFAULT_MAX_VERIFICATION_CALLS;
  }
  return Math.min(n, MAX_VERIFICATION_CALLS_LIMIT);
}

/** Default number of surrounding context lines around diff hunks (#2006). */
export const DEFAULT_CONTEXT_LINES = 5;

/** Maximum number of surrounding context lines allowed (#2006). */
export const MAX_CONTEXT_LINES = 20;

/** Minimum number of surrounding context lines (#2006). */
export const MIN_CONTEXT_LINES = 0;

/**
 * Resolves the number of context lines from configuration or environment (#2006).
 * Validated and capped between 0 and 20 (defaults to 5).
 */
export function resolveContextLines(
  configured?:
    | number
    | string
    | {
        contextLines?: number;
        scanner?: { contextLines?: number };
        gate?: { contextLines?: number };
      }
    | null,
): number {
  let raw: unknown = configured;
  if (configured && typeof configured === "object") {
    raw =
      configured.contextLines ?? configured.scanner?.contextLines ?? configured.gate?.contextLines;
  }
  const val =
    typeof raw === "number"
      ? raw
      : (raw ?? process.env.SCANNER_CONTEXT_LINES ?? process.env.CONTEXT_LINES)?.toString().trim();
  if (val === undefined || val === null || val === "") {
    return DEFAULT_CONTEXT_LINES;
  }
  const n = typeof val === "number" ? val : Number(val);
  if (!Number.isFinite(n) || !Number.isInteger(n)) {
    console.warn(
      `[GateConfig] Invalid contextLines value '${String(val)}' (expected integer between ${MIN_CONTEXT_LINES} and ${MAX_CONTEXT_LINES}); using default ${DEFAULT_CONTEXT_LINES}.`,
    );
    return DEFAULT_CONTEXT_LINES;
  }
  if (n < MIN_CONTEXT_LINES) {
    console.warn(
      `[GateConfig] contextLines value ${n} is below minimum ${MIN_CONTEXT_LINES}; clamping to ${MIN_CONTEXT_LINES}.`,
    );
    return MIN_CONTEXT_LINES;
  }
  if (n > MAX_CONTEXT_LINES) {
    console.warn(
      `[GateConfig] contextLines value ${n} exceeds maximum ${MAX_CONTEXT_LINES}; capping at ${MAX_CONTEXT_LINES}.`,
    );
    return MAX_CONTEXT_LINES;
  }
  return n;
}

/**
 * Resolves the total scan timeout budget in milliseconds from configuration or environment (#1981).
 * Default is 120 seconds (120,000 ms).
 */
export function resolveScanTimeoutBudgetMs(
  configured?:
    | number
    | string
    | {
        timeoutBudget?: number;
        timeoutBudgetSeconds?: number;
        scanner?: { timeoutBudget?: number; timeoutBudgetSeconds?: number };
      }
    | null,
): number {
  let raw: unknown = configured;
  if (configured && typeof configured === "object") {
    raw =
      configured.timeoutBudget ??
      configured.timeoutBudgetSeconds ??
      configured.scanner?.timeoutBudget ??
      configured.scanner?.timeoutBudgetSeconds;
  }
  const val =
    typeof raw === "number"
      ? raw
      : (raw ?? process.env.SCAN_TIMEOUT_BUDGET_SECONDS)?.toString().trim();
  const n = val ? Number(val) : NaN;
  return Number.isInteger(n) && n > 0 ? n * 1000 : DEFAULT_SCAN_TIMEOUT_BUDGET_SECONDS * 1000;
}

/**
 * Resolves the per-request LLM timeout in milliseconds from configuration or environment (#1981).
 * Default is 60 seconds (60,000 ms).
 */
export function resolveScanRequestTimeoutMs(
  configured?:
    | number
    | string
    | {
        requestTimeout?: number;
        requestTimeoutSeconds?: number;
        scanner?: { requestTimeout?: number; requestTimeoutSeconds?: number };
      }
    | null,
): number {
  let raw: unknown = configured;
  if (configured && typeof configured === "object") {
    raw =
      configured.requestTimeout ??
      configured.requestTimeoutSeconds ??
      configured.scanner?.requestTimeout ??
      configured.scanner?.requestTimeoutSeconds;
  }
  const val =
    typeof raw === "number"
      ? raw
      : (raw ?? process.env.SCAN_REQUEST_TIMEOUT_SECONDS)?.toString().trim();
  const n = val ? Number(val) : NaN;
  return Number.isInteger(n) && n > 0 ? n * 1000 : DEFAULT_SCAN_REQUEST_TIMEOUT_SECONDS * 1000;
}

/** Gate threshold level including NONE (which turns that gate level off). */
export type GateLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "NONE";

/** Type-specific override configuration. */
export interface GateOverride {
  type: string;
  blockOn?: GateLevel;
  reviewOn?: GateLevel;
}

/** Path-scoped gate rule (#1557). The first matching rule in file order wins per key. */
export interface GatePathRule {
  glob: string;
  blockOn?: GateLevel;
  reviewOn?: GateLevel;
}

export interface ConfidenceConfig {
  minCommentConfidence?: ConfidenceLevel;
  minConfidence?: ConfidenceLevel;
  filterBlocking?: boolean;
}

export interface LicenseComplianceConfig {
  enabled?: boolean;
  allow?: string[];
  allowList?: string[];
  deny?: string[];
  denyList?: string[];
  reportUnknown?: boolean;
  packageOverrides?: Record<string, string>;
}

export interface BreakglassOverrideConfig {
  enabled?: boolean;
  label?: string;
  labels?: string[];
  allowedRoles?: string[];
  allowedUsers?: string[];
  expiresInMinutes?: number;
  revokeOnNewCommits?: boolean;
  requireReason?: boolean;
}

export interface GateConfig {
  blockOn: GateLevel;
  reviewOn: GateLevel;
  overrides?: GateOverride[];
  paths?: GatePathRule[];
  policyScopes?: PolicyScopeRule[];
  minCommentConfidence?: ConfidenceLevel;
  minBlockingConfidence?: ConfidenceLevel;
  filterBlocking?: boolean;
  includeDefaults?: boolean;
  forceInclude?: string[];
  timeoutBudget?: number;
  timeoutBudgetSeconds?: number;
  requestTimeout?: number;
  requestTimeoutSeconds?: number;
  verifyCritical?: boolean;
  verifyCriticalFindings?: boolean;
  maxVerificationCalls?: number;
  contextLines?: number;
  suggestions?:
    | boolean
    | {
        enabled?: boolean;
        maxSuggestions?: number;
        limit?: number;
        maxInlineComments?: number;
        maxComments?: number;
      };
  suggestedChanges?:
    | boolean
    | {
        enabled?: boolean;
        maxSuggestions?: number;
        limit?: number;
        maxInlineComments?: number;
        maxComments?: number;
      };
  inlineComments?:
    | boolean
    | {
        enabled?: boolean;
        maxComments?: number;
        limit?: number;
        maxInlineComments?: number;
      };
  maxInlineComments?: number;
  skipDrafts?: boolean;
  skipAuthors?: string[];
  skipLabelEnabled?: boolean;
  skipLabels?: string[];
  disabledRules?: string[];
  iacRulesEnabled?: boolean;
  patternRulesEnabled?: boolean;
  unicodeRulesEnabled?: boolean;
  unicodeAllowPatterns?: string[];
  ssrfRulesEnabled?: boolean;
  openRedirectRulesEnabled?: boolean;
  corsCookieRulesEnabled?: boolean;
  defaultCredentialRulesEnabled?: boolean;
  errorStackDebugRulesEnabled?: boolean;
  weakCryptoRulesEnabled?: boolean;
  redosRulesEnabled?: boolean;
  pathTraversalRulesEnabled?: boolean;
  jwtRulesEnabled?: boolean;
  jwtMaxExpirySeconds?: number;
  licenses?: LicenseComplianceConfig;
  iacExceptions?: IacExceptionConfig[];
  breakglass?: BreakglassOverrideConfig;
  override?: BreakglassOverrideConfig;
  postMergeScan?: boolean;
  postMerge?: boolean | { enabled?: boolean };
  pullRequestReview?: {
    enabled?: boolean;
    blockedEvent?: "REQUEST_CHANGES" | "COMMENT";
    dismissOnPass?: boolean;
    blockedMessage?: string;
    passedMessage?: string;
  };
  presets?: string[] | Record<string, boolean>;
}

export interface RulesConfig {
  disabled?: string[];
  disabledRules?: string[];
  iac?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
        exceptions?: IacExceptionConfig[];
      };
  patterns?: boolean | { enabled?: boolean; disabled?: string[]; disabledRules?: string[] };
  unicode?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
        allowPatterns?: string[];
      };
  ssrf?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  openRedirect?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  corsCookie?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  defaultCredentials?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  errorStackDebug?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  weakCrypto?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  redos?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  pathTraversal?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  jwt?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
        maxExpirySeconds?: number;
        maxExpiry?: string | number;
      };
  [ruleName: string]: unknown;
}

export interface SuggestionsConfig {
  enabled: boolean;
  maxSuggestions: number;
  maxInlineComments?: number;
}

export const DEFAULT_MAX_SUGGESTIONS = 5;
export const DEFAULT_MAX_INLINE_COMMENTS = 5;

export interface SecureFlowConfig {
  gate: GateConfig;
  rules?: RulesConfig;
  disabledRules?: string[];
  iac?: boolean | { enabled?: boolean; disabled?: string[]; disabledRules?: string[] };
  patterns?: boolean | { enabled?: boolean; disabled?: string[]; disabledRules?: string[] };
  unicode?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
        allowPatterns?: string[];
      };
  ssrf?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  openRedirect?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  corsCookie?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  defaultCredentials?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  errorStackDebug?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  licenses?: LicenseComplianceConfig;
  breakglass?: BreakglassOverrideConfig;
  override?: BreakglassOverrideConfig;
  policyScopes?: PolicyScopeRule[];
  confidence?: ConfidenceConfig;
  minCommentConfidence?: ConfidenceLevel;
  filterBlocking?: boolean;
  includeDefaults?: boolean;
  forceInclude?: string[];
  timeoutBudget?: number;
  timeoutBudgetSeconds?: number;
  requestTimeout?: number;
  requestTimeoutSeconds?: number;
  skipDrafts?: boolean;
  skipAuthors?: string[];
  skipLabelEnabled?: boolean;
  skipLabels?: string[];
  contextLines?: number;
  scanner?: {
    timeoutBudget?: number;
    timeoutBudgetSeconds?: number;
    requestTimeout?: number;
    requestTimeoutSeconds?: number;
    verifyCritical?: boolean;
    verifyCriticalFindings?: boolean;
    maxVerificationCalls?: number;
    contextLines?: number;
  };
  verifyCritical?: boolean;
  verifyCriticalFindings?: boolean;
  maxVerificationCalls?: number;
  suggestions?:
    | boolean
    | {
        enabled?: boolean;
        maxSuggestions?: number;
        limit?: number;
        maxInlineComments?: number;
        maxComments?: number;
      };
  suggestedChanges?:
    | boolean
    | {
        enabled?: boolean;
        maxSuggestions?: number;
        limit?: number;
        maxInlineComments?: number;
        maxComments?: number;
      };
  inlineComments?:
    | boolean
    | {
        enabled?: boolean;
        maxComments?: number;
        limit?: number;
        maxInlineComments?: number;
      };
  maxInlineComments?: number;
  ignore?: {
    includeDefaults?: boolean;
    forceInclude?: string[];
  };
}

/** Default gate thresholds when no config exists or on bad configuration. */
export const DEFAULT_GATE_CONFIG: Readonly<GateConfig> = {
  blockOn: "CRITICAL",
  reviewOn: "MEDIUM",
  overrides: [],
  minCommentConfidence: DEFAULT_MIN_COMMENT_CONFIDENCE,
  filterBlocking: false,
};

/** Helper to parse a GateLevel string case-insensitively. */
export function parseGateLevel(value: unknown): GateLevel | null {
  if (typeof value !== "string") return null;
  const upper = value.trim().toUpperCase();
  if (upper === "NONE") return "NONE";
  const parsed = parseSeverity(upper);
  if (
    parsed === "CRITICAL" ||
    parsed === "HIGH" ||
    parsed === "MEDIUM" ||
    parsed === "LOW" ||
    parsed === "NONE"
  ) {
    return parsed;
  }
  return null;
}

/**
 * Normalizes an unknown gate level to a valid GateLevel, falling back to `fallback`.
 */
export function normalizeGateLevel(value: unknown, fallback: GateLevel): GateLevel {
  return parseGateLevel(value) ?? fallback;
}

/**
 * Returns true if the given gate is identical to the default gate.
 */
export function isDefaultGate(gate?: GateConfig | null): boolean {
  if (!gate) return true;
  const sameBlock = gate.blockOn === DEFAULT_GATE_CONFIG.blockOn;
  const sameReview = gate.reviewOn === DEFAULT_GATE_CONFIG.reviewOn;
  const noOverrides = !gate.overrides || gate.overrides.length === 0;
  // #1557: a config with path rules is never the default gate.
  const noPaths = !gate.paths || gate.paths.length === 0;
  // #1868: a config with policyScopes is never the default gate.
  const noScopes = !gate.policyScopes || gate.policyScopes.length === 0;
  // #1924: confidence settings check
  const sameConfidence =
    (gate.minCommentConfidence ?? DEFAULT_GATE_CONFIG.minCommentConfidence) ===
    DEFAULT_GATE_CONFIG.minCommentConfidence;
  const sameFilterBlocking = (gate.filterBlocking ?? false) === false;
  // #1983: default ignore pattern overrides
  const sameIncludeDefaults = gate.includeDefaults === undefined || gate.includeDefaults === true;
  const noForceInclude = !gate.forceInclude || gate.forceInclude.length === 0;
  // #1981: timeout settings check
  const sameTimeoutBudget =
    (gate.timeoutBudget === undefined ||
      gate.timeoutBudget === DEFAULT_SCAN_TIMEOUT_BUDGET_SECONDS) &&
    (gate.timeoutBudgetSeconds === undefined ||
      gate.timeoutBudgetSeconds === DEFAULT_SCAN_TIMEOUT_BUDGET_SECONDS);
  const sameRequestTimeout =
    (gate.requestTimeout === undefined ||
      gate.requestTimeout === DEFAULT_SCAN_REQUEST_TIMEOUT_SECONDS) &&
    (gate.requestTimeoutSeconds === undefined ||
      gate.requestTimeoutSeconds === DEFAULT_SCAN_REQUEST_TIMEOUT_SECONDS);
  // #1982: skipDrafts and skipAuthors checks
  const sameSkipDrafts = gate.skipDrafts === undefined || gate.skipDrafts === false;
  const noSkipAuthors = !gate.skipAuthors || gate.skipAuthors.length === 0;
  // #2007: verifyCritical checks
  const sameVerifyCritical =
    (gate.verifyCritical === undefined || gate.verifyCritical === false) &&
    (gate.verifyCriticalFindings === undefined || gate.verifyCriticalFindings === false);
  const sameMaxVerificationCalls =
    gate.maxVerificationCalls === undefined ||
    gate.maxVerificationCalls === DEFAULT_MAX_VERIFICATION_CALLS;
  // #2006: contextLines check
  const sameContextLines =
    gate.contextLines === undefined || gate.contextLines === DEFAULT_CONTEXT_LINES;
  // #2005: suggestions checks (opt-in, disabled by default)
  const sameSuggestions =
    gate.suggestions === undefined ||
    (typeof gate.suggestions === "boolean" && !gate.suggestions) ||
    (typeof gate.suggestions === "object" && !gate.suggestions?.enabled);
  // #2004: IaC rules and disabledRules checks
  const sameIac = gate.iacRulesEnabled === undefined || gate.iacRulesEnabled === true;
  // #2088: pattern rules checks
  const samePatterns = gate.patternRulesEnabled === undefined || gate.patternRulesEnabled === true;
  // #2089: unicode rules checks
  const sameUnicode = gate.unicodeRulesEnabled === undefined || gate.unicodeRulesEnabled === true;
  // #2162: SSRF rules checks
  const sameSsrf = gate.ssrfRulesEnabled === undefined || gate.ssrfRulesEnabled === true;
  // #2161: open redirect rules checks
  const sameOpenRedirect =
    gate.openRedirectRulesEnabled === undefined || gate.openRedirectRulesEnabled === true;
  // #2163: CORS and cookie rules checks
  const sameCorsCookie =
    gate.corsCookieRulesEnabled === undefined || gate.corsCookieRulesEnabled === true;
  // #2165: default credential rules checks
  const sameDefaultCredentials =
    gate.defaultCredentialRulesEnabled === undefined || gate.defaultCredentialRulesEnabled === true;
  // #2164: error stack and debug rules checks
  const sameErrorStackDebug =
    gate.errorStackDebugRulesEnabled === undefined || gate.errorStackDebugRulesEnabled === true;
  // #2131: weak cryptography rules checks
  const sameWeakCrypto =
    gate.weakCryptoRulesEnabled === undefined || gate.weakCryptoRulesEnabled === true;
  // #2132: ReDoS rules checks
  const sameRedos = gate.redosRulesEnabled === undefined || gate.redosRulesEnabled === true;
  // #2133: path traversal and zip slip rules checks
  const samePathTraversal =
    gate.pathTraversalRulesEnabled === undefined || gate.pathTraversalRulesEnabled === true;
  // #2134: JWT security rules checks
  const sameJwt =
    (gate.jwtRulesEnabled === undefined || gate.jwtRulesEnabled === true) &&
    (gate.jwtMaxExpirySeconds === undefined ||
      gate.jwtMaxExpirySeconds === DEFAULT_JWT_MAX_EXPIRY_SECONDS);
  const noUnicodeAllowPatterns =
    !gate.unicodeAllowPatterns || gate.unicodeAllowPatterns.length === 0;
  const noDisabledRules = !gate.disabledRules || gate.disabledRules.length === 0;

  return (
    sameBlock &&
    sameReview &&
    noOverrides &&
    noPaths &&
    noScopes &&
    sameConfidence &&
    sameFilterBlocking &&
    sameIncludeDefaults &&
    noForceInclude &&
    sameTimeoutBudget &&
    sameRequestTimeout &&
    sameSkipDrafts &&
    noSkipAuthors &&
    sameVerifyCritical &&
    sameMaxVerificationCalls &&
    sameContextLines &&
    sameSuggestions &&
    sameIac &&
    samePatterns &&
    sameUnicode &&
    sameSsrf &&
    sameOpenRedirect &&
    sameCorsCookie &&
    sameDefaultCredentials &&
    sameErrorStackDebug &&
    sameWeakCrypto &&
    sameRedos &&
    samePathTraversal &&
    sameJwt &&
    noUnicodeAllowPatterns &&
    noDisabledRules
  );
}

/**
 * Formats a single-line summary of the gate configuration for check-run summaries.
 * e.g. "Gate: block on HIGH+, review on MEDIUM+ (from base branch)"
 */
export function formatGateSummaryLine(gate?: GateConfig | null): string | null {
  if (!gate || isDefaultGate(gate)) return null;

  const parts: string[] = [];
  if (gate.blockOn === "NONE") {
    parts.push("block off");
  } else {
    parts.push(`block on ${gate.blockOn}+`);
  }

  if (gate.reviewOn === "NONE") {
    parts.push("review off");
  } else {
    parts.push(`review on ${gate.reviewOn}+`);
  }

  // #2007: tell the reader that critical verification is on.
  if (gate.verifyCritical || gate.verifyCriticalFindings) {
    parts.push("critical verification on");
  }

  // #1557: tell the reader that path rules are active.
  const pathRuleCount = gate.paths?.length ?? 0;
  if (pathRuleCount > 0) {
    parts.push(`${pathRuleCount} path rule${pathRuleCount === 1 ? "" : "s"} active`);
  }

  // #1868: tell the reader that policy scopes are active.
  const policyScopeCount = gate.policyScopes?.length ?? 0;
  if (policyScopeCount > 0) {
    parts.push(`${policyScopeCount} policy scope${policyScopeCount === 1 ? "" : "s"} active`);
  }

  return `Gate: ${parts.join(", ")} (from base branch)`;
}

function isNotFound(error: unknown): boolean {
  return (
    typeof error === "object" && error !== null && (error as { status?: unknown }).status === 404
  );
}

function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Parses one `gate.paths` entry (#1557). A malformed rule (not an object, a missing or
 * non-string glob, or an unknown level) is skipped with a warning, never thrown.
 */
function parsePathRule(raw: unknown, label: string): GatePathRule | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    console.warn(`[GateConfig] ${label} must be an object; skipping this rule.`);
    return null;
  }

  const rule = raw as Record<string, unknown>;
  if (typeof rule.glob !== "string" || !rule.glob.trim()) {
    console.warn(`[GateConfig] ${label} needs a non-empty string 'glob'; skipping this rule.`);
    return null;
  }

  const parsedRule: GatePathRule = { glob: rule.glob.trim() };

  const rawBlock = rule.blockOn ?? rule.blockAt;
  if (rawBlock !== undefined) {
    const level = parseGateLevel(rawBlock);
    if (level === null) {
      console.warn(
        `[GateConfig] ${label} has unknown blockOn '${String(rawBlock)}'; skipping this rule.`,
      );
      return null;
    }
    parsedRule.blockOn = level;
  }

  const rawReview = rule.reviewOn ?? rule.reviewAt;
  if (rawReview !== undefined) {
    const level = parseGateLevel(rawReview);
    if (level === null) {
      console.warn(
        `[GateConfig] ${label} has unknown reviewOn '${String(rawReview)}'; skipping this rule.`,
      );
      return null;
    }
    parsedRule.reviewOn = level;
  }

  return parsedRule;
}

function parsePathRules(rawPaths: unknown): GatePathRule[] {
  if (rawPaths === undefined || rawPaths === null) return [];
  if (!Array.isArray(rawPaths)) {
    console.warn(`[GateConfig] 'gate.paths' in ${SECUREFLOW_CONFIG_FILE} must be an array.`);
    return [];
  }

  const rules: GatePathRule[] = [];
  rawPaths.forEach((raw, index) => {
    const rule = parsePathRule(raw, `gate.paths[${index}]`);
    if (rule) rules.push(rule);
  });
  return rules;
}

/**
 * Parses raw JSON string into a validated GateConfig with safe fallbacks.
 * A malformed file, invalid JSON, or wrong type logs a warning and returns DEFAULT_GATE_CONFIG.
 * An unknown value for one key uses the default for that key only and logs a warning.
 */
export function parseSecureFlowConfig(rawJson: string): GateConfig {
  let parsed: unknown;
  try {
    parsed = JSON.parse(stripJsonComments(rawJson));
  } catch (err) {
    console.warn(`[GateConfig] Invalid JSON in ${SECUREFLOW_CONFIG_FILE}: ${describeError(err)}`);
    return { ...DEFAULT_GATE_CONFIG };
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    console.warn(`[GateConfig] Top-level value in ${SECUREFLOW_CONFIG_FILE} must be an object.`);
    return { ...DEFAULT_GATE_CONFIG };
  }

  const root = parsed as Record<string, unknown>;
  const rawGate = root.gate;

  if (
    rawGate !== undefined &&
    rawGate !== null &&
    (typeof rawGate !== "object" || Array.isArray(rawGate))
  ) {
    console.warn(`[GateConfig] 'gate' in ${SECUREFLOW_CONFIG_FILE} must be an object.`);
  }

  const gateObj =
    rawGate && typeof rawGate === "object" && !Array.isArray(rawGate)
      ? (rawGate as Record<string, unknown>)
      : {};

  const rawBlock = gateObj.blockOn ?? gateObj.blockAt;
  const rawReview = gateObj.reviewOn ?? gateObj.reviewAt;

  let blockOn: GateLevel = DEFAULT_GATE_CONFIG.blockOn;
  if (rawBlock !== undefined) {
    const parsedBlock = parseGateLevel(rawBlock);
    if (parsedBlock !== null) {
      blockOn = parsedBlock;
    } else {
      console.warn(
        `[GateConfig] Unknown blockOn value '${String(rawBlock)}'; using default ${DEFAULT_GATE_CONFIG.blockOn}.`,
      );
    }
  }

  let reviewOn: GateLevel = DEFAULT_GATE_CONFIG.reviewOn;
  if (rawReview !== undefined) {
    const parsedReview = parseGateLevel(rawReview);
    if (parsedReview !== null) {
      reviewOn = parsedReview;
    } else {
      console.warn(
        `[GateConfig] Unknown reviewOn value '${String(rawReview)}'; using default ${DEFAULT_GATE_CONFIG.reviewOn}.`,
      );
    }
  }

  const overrides: GateOverride[] = [];
  if (Array.isArray(gateObj.overrides)) {
    for (const ov of gateObj.overrides) {
      if (ov && typeof ov === "object" && typeof ov.type === "string" && ov.type.trim()) {
        const rawOvBlock = ov.blockOn ?? ov.blockAt;
        const rawOvReview = ov.reviewOn ?? ov.reviewAt;
        const ovBlock = rawOvBlock !== undefined ? parseGateLevel(rawOvBlock) : undefined;
        const ovReview = rawOvReview !== undefined ? parseGateLevel(rawOvReview) : undefined;

        overrides.push({
          type: ov.type.trim(),
          ...(ovBlock !== null && ovBlock !== undefined ? { blockOn: ovBlock } : {}),
          ...(ovReview !== null && ovReview !== undefined ? { reviewOn: ovReview } : {}),
        });
      }
    }
  }

  const paths = parsePathRules(gateObj.paths);
  const rawPolicyScopes = root.policyScopes ?? gateObj.policyScopes;
  const { scopes: policyScopes } = parsePolicyScopes(rawPolicyScopes);

  const rawConfidenceObj =
    root.confidence && typeof root.confidence === "object" && !Array.isArray(root.confidence)
      ? (root.confidence as Record<string, unknown>)
      : undefined;

  const rawMinConfidence =
    rawConfidenceObj?.minCommentConfidence ??
    rawConfidenceObj?.minConfidence ??
    root.minCommentConfidence ??
    root.minConfidence ??
    gateObj.minCommentConfidence ??
    gateObj.minConfidence;

  let minCommentConfidence = DEFAULT_GATE_CONFIG.minCommentConfidence;
  if (rawMinConfidence !== undefined) {
    const parsedConf = parseConfidence(rawMinConfidence);
    if (parsedConf !== null) {
      minCommentConfidence = parsedConf;
    } else {
      console.warn(
        `[GateConfig] Unknown minCommentConfidence '${String(rawMinConfidence)}'; using default ${minCommentConfidence}.`,
      );
    }
  }

  const rawFilterBlocking =
    rawConfidenceObj?.filterBlocking ??
    rawConfidenceObj?.filterBlockingByConfidence ??
    root.filterBlocking ??
    gateObj.filterBlocking;
  const filterBlocking = typeof rawFilterBlocking === "boolean" ? rawFilterBlocking : false;

  const rawIgnoreObj =
    root.ignore && typeof root.ignore === "object" && !Array.isArray(root.ignore)
      ? (root.ignore as Record<string, unknown>)
      : undefined;

  const rawScannerObj =
    root.scanner && typeof root.scanner === "object" && !Array.isArray(root.scanner)
      ? (root.scanner as Record<string, unknown>)
      : undefined;

  const rawIncludeDefaults =
    root.includeDefaults ??
    gateObj.includeDefaults ??
    rawIgnoreObj?.includeDefaults ??
    rawScannerObj?.includeDefaults;

  const includeDefaults = typeof rawIncludeDefaults === "boolean" ? rawIncludeDefaults : undefined;

  const rawForceInclude =
    root.forceInclude ??
    gateObj.forceInclude ??
    rawIgnoreObj?.forceInclude ??
    rawScannerObj?.forceInclude;

  const forceInclude: string[] = [];
  if (Array.isArray(rawForceInclude)) {
    for (const item of rawForceInclude) {
      if (typeof item === "string" && item.trim()) {
        forceInclude.push(item.trim());
      }
    }
  }

  const rawTimeoutBudget =
    root.timeoutBudget ??
    root.timeoutBudgetSeconds ??
    rawScannerObj?.timeoutBudget ??
    rawScannerObj?.timeoutBudgetSeconds ??
    gateObj.timeoutBudget ??
    gateObj.timeoutBudgetSeconds;

  let timeoutBudget: number | undefined = undefined;
  if (rawTimeoutBudget !== undefined && rawTimeoutBudget !== null) {
    const num =
      typeof rawTimeoutBudget === "number"
        ? rawTimeoutBudget
        : Number(String(rawTimeoutBudget).trim());
    if (Number.isInteger(num) && num > 0) {
      timeoutBudget = num;
    } else {
      console.warn(
        `[GateConfig] Invalid timeoutBudget value '${String(rawTimeoutBudget)}' (expected positive integer in seconds); ignoring.`,
      );
    }
  }

  const rawRequestTimeout =
    root.requestTimeout ??
    root.requestTimeoutSeconds ??
    rawScannerObj?.requestTimeout ??
    rawScannerObj?.requestTimeoutSeconds ??
    gateObj.requestTimeout ??
    gateObj.requestTimeoutSeconds;

  let requestTimeout: number | undefined = undefined;
  if (rawRequestTimeout !== undefined && rawRequestTimeout !== null) {
    const num =
      typeof rawRequestTimeout === "number"
        ? rawRequestTimeout
        : Number(String(rawRequestTimeout).trim());
    if (Number.isInteger(num) && num > 0) {
      requestTimeout = num;
    } else {
      console.warn(
        `[GateConfig] Invalid requestTimeout value '${String(rawRequestTimeout)}' (expected positive integer in seconds); ignoring.`,
      );
    }
  }

  const rawSkipDrafts = root.skipDrafts ?? gateObj.skipDrafts;
  let skipDrafts: boolean | undefined = undefined;
  if (rawSkipDrafts !== undefined) {
    if (typeof rawSkipDrafts === "boolean") {
      skipDrafts = rawSkipDrafts;
    } else {
      console.warn(
        `[GateConfig] Unknown skipDrafts value '${String(rawSkipDrafts)}' (expected boolean); ignoring.`,
      );
    }
  }

  const rawSkipAuthors = root.skipAuthors ?? gateObj.skipAuthors;
  let skipAuthors: string[] | undefined = undefined;
  if (rawSkipAuthors !== undefined) {
    if (Array.isArray(rawSkipAuthors)) {
      const parsedAuthors: string[] = [];
      for (const item of rawSkipAuthors) {
        if (typeof item === "string" && item.trim()) {
          parsedAuthors.push(item.trim());
        } else if (item !== undefined && item !== null) {
          console.warn(
            `[GateConfig] Invalid skipAuthors entry '${String(item)}' (expected string); ignoring.`,
          );
        }
      }
      if (parsedAuthors.length > 0) {
        skipAuthors = parsedAuthors;
      }
    } else {
      console.warn(
        `[GateConfig] Invalid skipAuthors value '${String(rawSkipAuthors)}' (expected array of strings); ignoring.`,
      );
    }
  }

  const rawSkipLabelEnabled = root.skipLabelEnabled ?? gateObj.skipLabelEnabled;
  let skipLabelEnabled: boolean | undefined = undefined;
  if (rawSkipLabelEnabled !== undefined) {
    if (typeof rawSkipLabelEnabled === "boolean") {
      skipLabelEnabled = rawSkipLabelEnabled;
    } else {
      console.warn(
        `[GateConfig] Unknown skipLabelEnabled value '${String(rawSkipLabelEnabled)}' (expected boolean); ignoring.`,
      );
    }
  }

  const rawSkipLabels =
    root.skipLabels ?? gateObj.skipLabels ?? root.skipLabel ?? gateObj.skipLabel;
  let skipLabels: string[] | undefined = undefined;
  if (rawSkipLabels !== undefined) {
    if (typeof rawSkipLabels === "string" && rawSkipLabels.trim()) {
      skipLabels = [rawSkipLabels.trim()];
    } else if (Array.isArray(rawSkipLabels)) {
      const parsedLabels: string[] = [];
      for (const item of rawSkipLabels) {
        if (typeof item === "string" && item.trim()) {
          parsedLabels.push(item.trim());
        } else if (item !== undefined && item !== null) {
          console.warn(
            `[GateConfig] Invalid skipLabels entry '${String(item)}' (expected string); ignoring.`,
          );
        }
      }
      if (parsedLabels.length > 0) {
        skipLabels = parsedLabels;
      }
    } else {
      console.warn(
        `[GateConfig] Invalid skipLabels value '${String(rawSkipLabels)}' (expected string or array of strings); ignoring.`,
      );
    }
  }

  const rawVerifyCritical =
    root.verifyCritical ??
    root.verifyCriticalFindings ??
    rawScannerObj?.verifyCritical ??
    rawScannerObj?.verifyCriticalFindings ??
    gateObj.verifyCritical ??
    gateObj.verifyCriticalFindings;

  let verifyCritical: boolean | undefined = undefined;
  if (rawVerifyCritical !== undefined) {
    if (typeof rawVerifyCritical === "boolean") {
      verifyCritical = rawVerifyCritical;
    } else {
      console.warn(
        `[GateConfig] Unknown verifyCritical value '${String(rawVerifyCritical)}' (expected boolean); ignoring.`,
      );
    }
  }

  const rawMaxVerificationCalls =
    root.maxVerificationCalls ??
    rawScannerObj?.maxVerificationCalls ??
    gateObj.maxVerificationCalls;

  let maxVerificationCalls: number | undefined = undefined;
  if (rawMaxVerificationCalls !== undefined && rawMaxVerificationCalls !== null) {
    const num =
      typeof rawMaxVerificationCalls === "number"
        ? rawMaxVerificationCalls
        : Number(String(rawMaxVerificationCalls).trim());
    if (Number.isInteger(num) && num > 0) {
      maxVerificationCalls = Math.min(num, MAX_VERIFICATION_CALLS_LIMIT);
    } else {
      console.warn(
        `[GateConfig] Invalid maxVerificationCalls value '${String(rawMaxVerificationCalls)}' (expected positive integer); ignoring.`,
      );
    }
  }

  const rawContextLines = root.contextLines ?? rawScannerObj?.contextLines ?? gateObj.contextLines;
  let contextLines: number | undefined = undefined;
  if (rawContextLines !== undefined && rawContextLines !== null) {
    const num =
      typeof rawContextLines === "number"
        ? rawContextLines
        : Number(String(rawContextLines).trim());
    if (Number.isInteger(num)) {
      if (num < MIN_CONTEXT_LINES) {
        console.warn(
          `[GateConfig] contextLines value ${num} is below minimum ${MIN_CONTEXT_LINES}; clamping to ${MIN_CONTEXT_LINES}.`,
        );
        contextLines = MIN_CONTEXT_LINES;
      } else if (num > MAX_CONTEXT_LINES) {
        console.warn(
          `[GateConfig] contextLines value ${num} exceeds maximum ${MAX_CONTEXT_LINES}; capping at ${MAX_CONTEXT_LINES}.`,
        );
        contextLines = MAX_CONTEXT_LINES;
      } else {
        contextLines = num;
      }
    } else {
      console.warn(
        `[GateConfig] Invalid contextLines value '${String(rawContextLines)}' (expected integer between ${MIN_CONTEXT_LINES} and ${MAX_CONTEXT_LINES}); ignoring.`,
      );
    }
  }

  const rawSuggestions =
    root.suggestions ??
    root.suggestedChanges ??
    (root as Record<string, unknown>).inlineComments ??
    gateObj.suggestions ??
    gateObj.suggestedChanges ??
    (gateObj as Record<string, unknown>).inlineComments;

  let suggestions: GateConfig["suggestions"] = undefined;
  if (rawSuggestions !== undefined) {
    if (typeof rawSuggestions === "boolean") {
      suggestions = rawSuggestions;
    } else if (
      typeof rawSuggestions === "object" &&
      rawSuggestions !== null &&
      !Array.isArray(rawSuggestions)
    ) {
      suggestions = rawSuggestions as {
        enabled?: boolean;
        maxSuggestions?: number;
        limit?: number;
        maxInlineComments?: number;
        maxComments?: number;
      };
    }
  }

  const rawRules = root.rules ?? gateObj.rules;
  const rawRulesObj =
    rawRules && typeof rawRules === "object" && !Array.isArray(rawRules)
      ? (rawRules as Record<string, unknown>)
      : undefined;

  let iacRulesEnabled: boolean | undefined = undefined;
  const rawIac = root.iac ?? gateObj.iac ?? rawRulesObj?.iac;
  if (rawIac === false) {
    iacRulesEnabled = false;
  } else if (typeof rawIac === "object" && rawIac !== null && !Array.isArray(rawIac)) {
    if ((rawIac as Record<string, unknown>).enabled === false) {
      iacRulesEnabled = false;
    }
  }

  let patternRulesEnabled: boolean | undefined = undefined;
  const rawPatterns =
    root.patterns ??
    (root as Record<string, unknown>).patternRules ??
    gateObj.patterns ??
    (gateObj as Record<string, unknown>).patternRules ??
    rawRulesObj?.patterns ??
    (rawRulesObj as Record<string, unknown>)?.patternRules;
  if (rawPatterns === false || gateObj.patternRulesEnabled === false) {
    patternRulesEnabled = false;
  } else if (
    typeof rawPatterns === "object" &&
    rawPatterns !== null &&
    !Array.isArray(rawPatterns)
  ) {
    if ((rawPatterns as Record<string, unknown>).enabled === false) {
      patternRulesEnabled = false;
    }
  }

  let unicodeRulesEnabled: boolean | undefined = undefined;
  const rawUnicode =
    root.unicode ??
    (root as Record<string, unknown>).unicodeRules ??
    gateObj.unicode ??
    (gateObj as Record<string, unknown>).unicodeRules ??
    rawRulesObj?.unicode ??
    (rawRulesObj as Record<string, unknown>)?.unicodeRules;
  if (rawUnicode === false || gateObj.unicodeRulesEnabled === false) {
    unicodeRulesEnabled = false;
  } else if (typeof rawUnicode === "object" && rawUnicode !== null && !Array.isArray(rawUnicode)) {
    if ((rawUnicode as Record<string, unknown>).enabled === false) {
      unicodeRulesEnabled = false;
    }
  }

  let ssrfRulesEnabled: boolean | undefined = undefined;
  const rawSsrf =
    root.ssrf ??
    (root as Record<string, unknown>).ssrfRules ??
    gateObj.ssrf ??
    (gateObj as Record<string, unknown>).ssrfRules ??
    rawRulesObj?.ssrf ??
    (rawRulesObj as Record<string, unknown>)?.ssrfRules;
  if (rawSsrf === false || gateObj.ssrfRulesEnabled === false) {
    ssrfRulesEnabled = false;
  } else if (typeof rawSsrf === "object" && rawSsrf !== null && !Array.isArray(rawSsrf)) {
    if ((rawSsrf as Record<string, unknown>).enabled === false) {
      ssrfRulesEnabled = false;
    }
  }

  let openRedirectRulesEnabled: boolean | undefined = undefined;
  const rawOpenRedirect =
    root.openRedirect ??
    (root as Record<string, unknown>).openRedirectRules ??
    gateObj.openRedirect ??
    (gateObj as Record<string, unknown>).openRedirectRules ??
    rawRulesObj?.openRedirect ??
    (rawRulesObj as Record<string, unknown>)?.openRedirectRules;
  if (rawOpenRedirect === false || gateObj.openRedirectRulesEnabled === false) {
    openRedirectRulesEnabled = false;
  } else if (
    typeof rawOpenRedirect === "object" &&
    rawOpenRedirect !== null &&
    !Array.isArray(rawOpenRedirect)
  ) {
    if ((rawOpenRedirect as Record<string, unknown>).enabled === false) {
      openRedirectRulesEnabled = false;
    }
  }

  let corsCookieRulesEnabled: boolean | undefined = undefined;
  const rawCorsCookie =
    root.corsCookie ??
    (root as Record<string, unknown>).corsCookieRules ??
    (root as Record<string, unknown>).cors ??
    gateObj.corsCookie ??
    (gateObj as Record<string, unknown>).corsCookieRules ??
    (gateObj as Record<string, unknown>).cors ??
    rawRulesObj?.corsCookie ??
    (rawRulesObj as Record<string, unknown>)?.corsCookieRules ??
    (rawRulesObj as Record<string, unknown>)?.cors;
  if (rawCorsCookie === false || gateObj.corsCookieRulesEnabled === false) {
    corsCookieRulesEnabled = false;
  } else if (
    typeof rawCorsCookie === "object" &&
    rawCorsCookie !== null &&
    !Array.isArray(rawCorsCookie)
  ) {
    if ((rawCorsCookie as Record<string, unknown>).enabled === false) {
      corsCookieRulesEnabled = false;
    }
  }

  let defaultCredentialRulesEnabled: boolean | undefined = undefined;
  const rawDefaultCreds =
    (root as Record<string, unknown>).defaultCredentials ??
    (root as Record<string, unknown>).defaultCredentialRules ??
    (gateObj as Record<string, unknown>).defaultCredentials ??
    (gateObj as Record<string, unknown>).defaultCredentialRules ??
    (rawRulesObj as Record<string, unknown>)?.defaultCredentials ??
    (rawRulesObj as Record<string, unknown>)?.defaultCredentialRules;
  if (rawDefaultCreds === false || gateObj.defaultCredentialRulesEnabled === false) {
    defaultCredentialRulesEnabled = false;
  } else if (
    typeof rawDefaultCreds === "object" &&
    rawDefaultCreds !== null &&
    !Array.isArray(rawDefaultCreds)
  ) {
    if ((rawDefaultCreds as Record<string, unknown>).enabled === false) {
      defaultCredentialRulesEnabled = false;
    }
  }

  let errorStackDebugRulesEnabled: boolean | undefined = undefined;
  const rawErrorStackDebug =
    root.errorStackDebug ??
    (root as Record<string, unknown>).errorStackDebugRules ??
    (root as Record<string, unknown>).errorStack ??
    (root as Record<string, unknown>).errorExposure ??
    gateObj.errorStackDebug ??
    (gateObj as Record<string, unknown>).errorStackDebugRules ??
    (gateObj as Record<string, unknown>).errorStack ??
    (gateObj as Record<string, unknown>).errorExposure ??
    rawRulesObj?.errorStackDebug ??
    (rawRulesObj as Record<string, unknown>)?.errorStackDebugRules ??
    (rawRulesObj as Record<string, unknown>)?.errorStack ??
    (rawRulesObj as Record<string, unknown>)?.errorExposure;
  if (rawErrorStackDebug === false || gateObj.errorStackDebugRulesEnabled === false) {
    errorStackDebugRulesEnabled = false;
  } else if (
    typeof rawErrorStackDebug === "object" &&
    rawErrorStackDebug !== null &&
    !Array.isArray(rawErrorStackDebug)
  ) {
    if ((rawErrorStackDebug as Record<string, unknown>).enabled === false) {
      errorStackDebugRulesEnabled = false;
    }
  }

  let weakCryptoRulesEnabled: boolean | undefined = undefined;
  const rawWeakCrypto =
    root.weakCrypto ??
    (root as Record<string, unknown>).weakCryptoRules ??
    (root as Record<string, unknown>).crypto ??
    gateObj.weakCrypto ??
    (gateObj as Record<string, unknown>).weakCryptoRules ??
    (gateObj as Record<string, unknown>).crypto ??
    rawRulesObj?.weakCrypto ??
    (rawRulesObj as Record<string, unknown>)?.weakCryptoRules ??
    (rawRulesObj as Record<string, unknown>)?.crypto;
  if (rawWeakCrypto === false || gateObj.weakCryptoRulesEnabled === false) {
    weakCryptoRulesEnabled = false;
  } else if (
    typeof rawWeakCrypto === "object" &&
    rawWeakCrypto !== null &&
    !Array.isArray(rawWeakCrypto)
  ) {
    if ((rawWeakCrypto as Record<string, unknown>).enabled === false) {
      weakCryptoRulesEnabled = false;
    }
  }

  let redosRulesEnabled: boolean | undefined = undefined;
  const rawRedos =
    root.redos ??
    (root as Record<string, unknown>).redosRules ??
    gateObj.redos ??
    (gateObj as Record<string, unknown>).redosRules ??
    rawRulesObj?.redos ??
    (rawRulesObj as Record<string, unknown>)?.redosRules;
  if (rawRedos === false || gateObj.redosRulesEnabled === false) {
    redosRulesEnabled = false;
  } else if (typeof rawRedos === "object" && rawRedos !== null && !Array.isArray(rawRedos)) {
    if ((rawRedos as Record<string, unknown>).enabled === false) {
      redosRulesEnabled = false;
    }
  }

  let pathTraversalRulesEnabled: boolean | undefined = undefined;
  const rawPathTraversal =
    root.pathTraversal ??
    (root as Record<string, unknown>).pathTraversalRules ??
    (root as Record<string, unknown>).zipSlip ??
    gateObj.pathTraversal ??
    (gateObj as Record<string, unknown>).pathTraversalRules ??
    (gateObj as Record<string, unknown>).zipSlip ??
    rawRulesObj?.pathTraversal ??
    (rawRulesObj as Record<string, unknown>)?.pathTraversalRules ??
    (rawRulesObj as Record<string, unknown>)?.zipSlip;
  if (rawPathTraversal === false || gateObj.pathTraversalRulesEnabled === false) {
    pathTraversalRulesEnabled = false;
  } else if (
    typeof rawPathTraversal === "object" &&
    rawPathTraversal !== null &&
    !Array.isArray(rawPathTraversal)
  ) {
    if ((rawPathTraversal as Record<string, unknown>).enabled === false) {
      pathTraversalRulesEnabled = false;
    }
  }

  let jwtRulesEnabled: boolean | undefined = undefined;
  let jwtMaxExpirySeconds: number | undefined = undefined;
  const rawJwt = rawRulesObj?.jwt ?? rawRulesObj?.jwtRules;
  if (typeof rawJwt === "boolean") {
    jwtRulesEnabled = rawJwt;
  } else if (rawJwt && typeof rawJwt === "object" && !Array.isArray(rawJwt)) {
    const jwtObj = rawJwt as Record<string, unknown>;
    if (typeof jwtObj.enabled === "boolean") {
      jwtRulesEnabled = jwtObj.enabled;
    }
    const rawLimit = jwtObj.maxExpirySeconds ?? jwtObj.maxExpiry;
    if (typeof rawLimit === "number" && Number.isFinite(rawLimit) && rawLimit > 0) {
      jwtMaxExpirySeconds = Math.floor(rawLimit);
    } else if (typeof rawLimit === "string") {
      const parsedLimit = parseJwtDurationSeconds(rawLimit);
      if (parsedLimit !== null && Number.isFinite(parsedLimit) && parsedLimit > 0) {
        jwtMaxExpirySeconds = Math.floor(parsedLimit);
      }
    }
  }

  const unicodeAllowPatternsSet = new Set<string>();
  const collectAllowPatterns = (arr: unknown) => {
    if (Array.isArray(arr)) {
      for (const item of arr) {
        if (typeof item === "string" && item.trim()) {
          unicodeAllowPatternsSet.add(item.trim());
        }
      }
    }
  };
  if (typeof rawUnicode === "object" && rawUnicode !== null && !Array.isArray(rawUnicode)) {
    collectAllowPatterns((rawUnicode as Record<string, unknown>).allowPatterns);
    collectAllowPatterns((rawUnicode as Record<string, unknown>).allow);
  }
  collectAllowPatterns((root as Record<string, unknown>).unicodeAllowPatterns);
  collectAllowPatterns(gateObj.unicodeAllowPatterns);
  const unicodeAllowPatterns =
    unicodeAllowPatternsSet.size > 0 ? Array.from(unicodeAllowPatternsSet) : undefined;

  const disabledRulesSet = new Set<string>();
  const collectRules = (arr: unknown) => {
    if (Array.isArray(arr)) {
      for (const item of arr) {
        if (typeof item === "string" && item.trim()) {
          disabledRulesSet.add(item.trim());
        }
      }
    }
  };

  collectRules(root.disabledRules);
  collectRules(gateObj.disabledRules);
  collectRules(rawRulesObj?.disabled);
  collectRules(rawRulesObj?.disabledRules);

  if (typeof rawIac === "object" && rawIac !== null && !Array.isArray(rawIac)) {
    collectRules((rawIac as Record<string, unknown>).disabled);
    collectRules((rawIac as Record<string, unknown>).disabledRules);
  }

  if (typeof rawPatterns === "object" && rawPatterns !== null && !Array.isArray(rawPatterns)) {
    collectRules((rawPatterns as Record<string, unknown>).disabled);
    collectRules((rawPatterns as Record<string, unknown>).disabledRules);
  }

  if (typeof rawUnicode === "object" && rawUnicode !== null && !Array.isArray(rawUnicode)) {
    collectRules((rawUnicode as Record<string, unknown>).disabled);
    collectRules((rawUnicode as Record<string, unknown>).disabledRules);
  }

  if (typeof rawSsrf === "object" && rawSsrf !== null && !Array.isArray(rawSsrf)) {
    collectRules((rawSsrf as Record<string, unknown>).disabled);
    collectRules((rawSsrf as Record<string, unknown>).disabledRules);
  }

  if (
    typeof rawOpenRedirect === "object" &&
    rawOpenRedirect !== null &&
    !Array.isArray(rawOpenRedirect)
  ) {
    collectRules((rawOpenRedirect as Record<string, unknown>).disabled);
    collectRules((rawOpenRedirect as Record<string, unknown>).disabledRules);
  }

  if (
    typeof rawCorsCookie === "object" &&
    rawCorsCookie !== null &&
    !Array.isArray(rawCorsCookie)
  ) {
    collectRules((rawCorsCookie as Record<string, unknown>).disabled);
    collectRules((rawCorsCookie as Record<string, unknown>).disabledRules);
  }

  if (
    typeof rawDefaultCreds === "object" &&
    rawDefaultCreds !== null &&
    !Array.isArray(rawDefaultCreds)
  ) {
    collectRules((rawDefaultCreds as Record<string, unknown>).disabled);
    collectRules((rawDefaultCreds as Record<string, unknown>).disabledRules);
  }

  if (
    typeof rawErrorStackDebug === "object" &&
    rawErrorStackDebug !== null &&
    !Array.isArray(rawErrorStackDebug)
  ) {
    collectRules((rawErrorStackDebug as Record<string, unknown>).disabled);
    collectRules((rawErrorStackDebug as Record<string, unknown>).disabledRules);
  }

  if (
    typeof rawWeakCrypto === "object" &&
    rawWeakCrypto !== null &&
    !Array.isArray(rawWeakCrypto)
  ) {
    collectRules((rawWeakCrypto as Record<string, unknown>).disabled);
    collectRules((rawWeakCrypto as Record<string, unknown>).disabledRules);
  }

  if (typeof rawRedos === "object" && rawRedos !== null && !Array.isArray(rawRedos)) {
    collectRules((rawRedos as Record<string, unknown>).disabled);
    collectRules((rawRedos as Record<string, unknown>).disabledRules);
  }

  if (
    typeof rawPathTraversal === "object" &&
    rawPathTraversal !== null &&
    !Array.isArray(rawPathTraversal)
  ) {
    collectRules((rawPathTraversal as Record<string, unknown>).disabled);
    collectRules((rawPathTraversal as Record<string, unknown>).disabledRules);
  }

  if (typeof rawJwt === "object" && rawJwt !== null && !Array.isArray(rawJwt)) {
    collectRules((rawJwt as Record<string, unknown>).disabled);
    collectRules((rawJwt as Record<string, unknown>).disabledRules);
  }

  if (rawRulesObj) {
    for (const [key, val] of Object.entries(rawRulesObj)) {
      if (
        val === false &&
        key !== "iac" &&
        key !== "patterns" &&
        key !== "patternRules" &&
        key !== "unicode" &&
        key !== "unicodeRules" &&
        key !== "ssrf" &&
        key !== "ssrfRules" &&
        key !== "openRedirect" &&
        key !== "openRedirectRules" &&
        key !== "corsCookie" &&
        key !== "corsCookieRules" &&
        key !== "cors" &&
        key !== "defaultCredentials" &&
        key !== "defaultCredentialRules" &&
        key !== "errorStackDebug" &&
        key !== "errorStackDebugRules" &&
        key !== "errorStack" &&
        key !== "errorExposure" &&
        key !== "weakCrypto" &&
        key !== "weakCryptoRules" &&
        key !== "crypto" &&
        key !== "redos" &&
        key !== "redosRules" &&
        key !== "pathTraversal" &&
        key !== "pathTraversalRules" &&
        key !== "zipSlip" &&
        key !== "jwt" &&
        key !== "jwtRules"
      ) {
        disabledRulesSet.add(key);
      }
    }
  }

  const disabledRules = disabledRulesSet.size > 0 ? Array.from(disabledRulesSet) : undefined;

  const rawLicenses = root.licenses ?? gateObj.licenses ?? rawRulesObj?.licenses;
  let licenses: GateConfig["licenses"] = undefined;
  if (rawLicenses && typeof rawLicenses === "object" && !Array.isArray(rawLicenses)) {
    const licObj = rawLicenses as Record<string, unknown>;
    const allowArr = Array.isArray(licObj.allow)
      ? (licObj.allow as string[])
      : Array.isArray(licObj.allowList)
        ? (licObj.allowList as string[])
        : undefined;
    const denyArr = Array.isArray(licObj.deny)
      ? (licObj.deny as string[])
      : Array.isArray(licObj.denyList)
        ? (licObj.denyList as string[])
        : undefined;

    licenses = {
      ...(typeof licObj.enabled === "boolean" ? { enabled: licObj.enabled } : {}),
      ...(allowArr ? { allowList: allowArr.map(String) } : {}),
      ...(denyArr ? { denyList: denyArr.map(String) } : {}),
      ...(typeof licObj.reportUnknown === "boolean" ? { reportUnknown: licObj.reportUnknown } : {}),
      ...(licObj.packageOverrides && typeof licObj.packageOverrides === "object"
        ? { packageOverrides: licObj.packageOverrides as Record<string, string> }
        : {}),
    };
  }

  const parseOverrideBlock = (raw: unknown): BreakglassOverrideConfig | undefined => {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;
    const bgObj = raw as Record<string, unknown>;
    return {
      ...(typeof bgObj.enabled === "boolean" ? { enabled: bgObj.enabled } : {}),
      ...(typeof bgObj.label === "string" ? { label: bgObj.label.trim() } : {}),
      ...(Array.isArray(bgObj.labels) ? { labels: bgObj.labels.map(String) } : {}),
      ...(Array.isArray(bgObj.allowedRoles)
        ? { allowedRoles: bgObj.allowedRoles.map(String) }
        : {}),
      ...(Array.isArray(bgObj.allowedUsers)
        ? { allowedUsers: bgObj.allowedUsers.map(String) }
        : {}),
      ...(typeof bgObj.expiresInMinutes === "number"
        ? { expiresInMinutes: bgObj.expiresInMinutes }
        : {}),
      ...(typeof bgObj.revokeOnNewCommits === "boolean"
        ? { revokeOnNewCommits: bgObj.revokeOnNewCommits }
        : {}),
      ...(typeof bgObj.requireReason === "boolean" ? { requireReason: bgObj.requireReason } : {}),
    };
  };

  const breakglass = parseOverrideBlock(root.breakglass ?? gateObj.breakglass);
  const override = parseOverrideBlock(root.override ?? gateObj.override);

  const rawMaxInline =
    root.maxInlineComments ??
    gateObj.maxInlineComments ??
    (typeof rawSuggestions === "object" && rawSuggestions !== null
      ? ((rawSuggestions as Record<string, unknown>).maxInlineComments ??
        (rawSuggestions as Record<string, unknown>).maxComments)
      : undefined);

  let maxInlineComments: number | undefined = undefined;
  if (typeof rawMaxInline === "number" && Number.isInteger(rawMaxInline) && rawMaxInline > 0) {
    maxInlineComments = rawMaxInline;
  }

  // #2160: parse IaC exceptions per repository
  const rawIacObj =
    typeof root.iac === "object" && root.iac !== null && !Array.isArray(root.iac)
      ? (root.iac as Record<string, unknown>)
      : typeof rawRulesObj?.iac === "object" &&
          rawRulesObj.iac !== null &&
          !Array.isArray(rawRulesObj.iac)
        ? (rawRulesObj.iac as Record<string, unknown>)
        : undefined;

  const rawIacExceptions = rawIacObj?.exceptions ?? root.iacExceptions ?? gateObj.iacExceptions;

  const iacExceptions: IacExceptionConfig[] = [];
  if (Array.isArray(rawIacExceptions)) {
    for (const item of rawIacExceptions) {
      if (item && typeof item === "object") {
        const obj = item as Record<string, unknown>;
        const reason = typeof obj.reason === "string" ? obj.reason.trim() : "";
        if (reason) {
          iacExceptions.push({
            rule:
              typeof obj.rule === "string"
                ? obj.rule.trim()
                : typeof obj.ruleId === "string"
                  ? obj.ruleId.trim()
                  : undefined,
            file: typeof obj.file === "string" ? obj.file.trim() : undefined,
            path: typeof obj.path === "string" ? obj.path.trim() : undefined,
            line: typeof obj.line === "number" ? obj.line : undefined,
            lines: Array.isArray(obj.lines) ? (obj.lines as number[]) : undefined,
            reason,
          });
        }
      }
    }
  }

  // #2095: parse pullRequestReview configuration
  const rawReviewMode = root.pullRequestReview ?? gateObj.pullRequestReview;
  let pullRequestReview: GateConfig["pullRequestReview"] = undefined;
  if (rawReviewMode && typeof rawReviewMode === "object" && !Array.isArray(rawReviewMode)) {
    const rObj = rawReviewMode as Record<string, unknown>;
    pullRequestReview = {
      ...(typeof rObj.enabled === "boolean" ? { enabled: rObj.enabled } : {}),
      ...(rObj.blockedEvent === "COMMENT" || rObj.blockedEvent === "REQUEST_CHANGES"
        ? { blockedEvent: rObj.blockedEvent }
        : {}),
      ...(typeof rObj.dismissOnPass === "boolean" ? { dismissOnPass: rObj.dismissOnPass } : {}),
      ...(typeof rObj.blockedMessage === "string"
        ? { blockedMessage: rObj.blockedMessage.trim() }
        : {}),
      ...(typeof rObj.passedMessage === "string"
        ? { passedMessage: rObj.passedMessage.trim() }
        : {}),
    };
  }

  // #2166: parse framework policy presets (array of IDs or { [presetId]: boolean })
  const rawPresets = root.presets ?? gateObj.presets ?? rawRulesObj?.presets;
  let presets: GateConfig["presets"] = undefined;
  if (Array.isArray(rawPresets)) {
    presets = normalizePresetIds(
      rawPresets.filter((item): item is string => typeof item === "string"),
    );
  } else if (rawPresets && typeof rawPresets === "object") {
    const map: Record<string, boolean> = {};
    for (const [key, val] of Object.entries(rawPresets as Record<string, unknown>)) {
      if (typeof val === "boolean") {
        map[key.trim().toLowerCase()] = val;
      }
    }
    if (Object.keys(map).length > 0) {
      presets = map;
    }
  }

  // #2167: parse opt-in post-merge default-branch push scan settings
  const rawPostMergeScan =
    root.postMergeScan ??
    root.scanOnPush ??
    gateObj.postMergeScan ??
    gateObj.scanOnPush ??
    rawScannerObj?.postMergeScan ??
    rawScannerObj?.scanOnPush;
  const postMergeScan = typeof rawPostMergeScan === "boolean" ? rawPostMergeScan : undefined;

  const rawPostMerge = root.postMerge ?? gateObj.postMerge ?? rawScannerObj?.postMerge;
  let postMerge: GateConfig["postMerge"] = undefined;
  if (typeof rawPostMerge === "boolean") {
    postMerge = rawPostMerge;
  } else if (rawPostMerge && typeof rawPostMerge === "object" && !Array.isArray(rawPostMerge)) {
    const pmObj = rawPostMerge as Record<string, unknown>;
    if (typeof pmObj.enabled === "boolean") {
      postMerge = { enabled: pmObj.enabled };
    }
  }

  return {
    blockOn,
    reviewOn,
    overrides,
    ...(paths.length > 0 ? { paths } : {}),
    ...(policyScopes.length > 0 ? { policyScopes } : {}),
    minCommentConfidence,
    filterBlocking,
    ...(includeDefaults !== undefined ? { includeDefaults } : {}),
    ...(forceInclude.length > 0 ? { forceInclude } : {}),
    ...(timeoutBudget !== undefined ? { timeoutBudget, timeoutBudgetSeconds: timeoutBudget } : {}),
    ...(requestTimeout !== undefined
      ? { requestTimeout, requestTimeoutSeconds: requestTimeout }
      : {}),
    ...(skipDrafts !== undefined ? { skipDrafts } : {}),
    ...(skipAuthors && skipAuthors.length > 0 ? { skipAuthors } : {}),
    ...(skipLabelEnabled !== undefined ? { skipLabelEnabled } : {}),
    ...(skipLabels && skipLabels.length > 0 ? { skipLabels } : {}),
    ...(verifyCritical !== undefined
      ? { verifyCritical, verifyCriticalFindings: verifyCritical }
      : {}),
    ...(maxVerificationCalls !== undefined ? { maxVerificationCalls } : {}),
    ...(contextLines !== undefined ? { contextLines } : {}),
    ...(suggestions !== undefined ? { suggestions } : {}),
    ...(maxInlineComments !== undefined ? { maxInlineComments } : {}),
    ...(iacRulesEnabled !== undefined ? { iacRulesEnabled } : {}),
    ...(patternRulesEnabled !== undefined ? { patternRulesEnabled } : {}),
    ...(unicodeRulesEnabled !== undefined ? { unicodeRulesEnabled } : {}),
    ...(unicodeAllowPatterns && unicodeAllowPatterns.length > 0 ? { unicodeAllowPatterns } : {}),
    ...(ssrfRulesEnabled !== undefined ? { ssrfRulesEnabled } : {}),
    ...(openRedirectRulesEnabled !== undefined ? { openRedirectRulesEnabled } : {}),
    ...(corsCookieRulesEnabled !== undefined ? { corsCookieRulesEnabled } : {}),
    ...(defaultCredentialRulesEnabled !== undefined ? { defaultCredentialRulesEnabled } : {}),
    ...(errorStackDebugRulesEnabled !== undefined ? { errorStackDebugRulesEnabled } : {}),
    ...(weakCryptoRulesEnabled !== undefined ? { weakCryptoRulesEnabled } : {}),
    ...(redosRulesEnabled !== undefined ? { redosRulesEnabled } : {}),
    ...(pathTraversalRulesEnabled !== undefined ? { pathTraversalRulesEnabled } : {}),
    ...(jwtRulesEnabled !== undefined ? { jwtRulesEnabled } : {}),
    ...(jwtMaxExpirySeconds !== undefined ? { jwtMaxExpirySeconds } : {}),
    ...(disabledRules && disabledRules.length > 0 ? { disabledRules } : {}),
    ...(licenses !== undefined ? { licenses } : {}),
    ...(iacExceptions.length > 0 ? { iacExceptions } : {}),
    ...(breakglass !== undefined ? { breakglass } : {}),
    ...(pullRequestReview !== undefined ? { pullRequestReview } : {}),
    ...(override !== undefined ? { override } : {}),
    ...(presets !== undefined ? { presets } : {}),
    ...(postMergeScan !== undefined ? { postMergeScan } : {}),
    ...(postMerge !== undefined ? { postMerge } : {}),
  };
}

/**
 * Resolves the active framework preset IDs from `.secureflow.json` and
 * persisted repository settings (#2166).
 *
 * - When `.secureflow.json` sets `presets: ["nextjs", ...]`, that list is authoritative.
 * - When `.secureflow.json` sets `presets: { nextjs: true, django: false }`, each key
 *   independently enables or disables that preset on top of `repoPersistedPresets`.
 * - Otherwise `repoPersistedPresets` applies unchanged.
 */
export function resolveActivePresetIds(
  config?: GateConfig | null,
  repoPersistedPresets?: readonly string[] | null,
): string[] {
  const base = normalizePresetIds(repoPersistedPresets);
  const configured = config?.presets;
  if (!configured) {
    return base;
  }

  if (Array.isArray(configured)) {
    return normalizePresetIds(configured);
  }

  const active = new Set<string>(base);
  for (const [rawId, enabled] of Object.entries(configured)) {
    const normalized = normalizePresetIds([rawId]);
    if (normalized.length === 0) continue;
    if (enabled) {
      active.add(normalized[0]);
    } else {
      active.delete(normalized[0]);
    }
  }
  return normalizePresetIds(Array.from(active));
}

/**
 * Resolves whether post-merge default-branch push scanning is enabled (#2167).
 * Opt-in by default (returns false unless enabled in `.secureflow.json` or `POST_MERGE_SCAN_ENABLED=true`).
 */
export function resolvePostMergeScanEnabled(
  configured?: unknown,
  envSource: Record<string, string | undefined> = process.env,
): boolean {
  if (configured && typeof configured === "object" && !Array.isArray(configured)) {
    const obj = configured as Record<string, unknown>;
    const gate =
      obj.gate && typeof obj.gate === "object" && !Array.isArray(obj.gate)
        ? (obj.gate as Record<string, unknown>)
        : undefined;
    const scanner =
      obj.scanner && typeof obj.scanner === "object" && !Array.isArray(obj.scanner)
        ? (obj.scanner as Record<string, unknown>)
        : undefined;

    const candidates = [
      obj.postMergeScan,
      obj.scanOnPush,
      obj.postMerge,
      gate?.postMergeScan,
      gate?.scanOnPush,
      gate?.postMerge,
      scanner?.postMergeScan,
      scanner?.scanOnPush,
      scanner?.postMerge,
    ];

    for (const candidate of candidates) {
      if (typeof candidate === "boolean") {
        return candidate;
      }
      if (candidate && typeof candidate === "object" && !Array.isArray(candidate)) {
        const enabled = (candidate as { enabled?: unknown }).enabled;
        if (typeof enabled === "boolean") {
          return enabled;
        }
      }
    }
  }

  return envSource.POST_MERGE_SCAN_ENABLED === "true";
}

/**
 * Resolves options for IaC security rules from repository gate configuration (#2004, #2160).
 */
export function resolveIacRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
  exceptions: IacExceptionConfig[];
} {
  if (!config) {
    return { enabled: true, disabledRules: [], exceptions: [] };
  }
  return {
    enabled: config.iacRulesEnabled !== false,
    disabledRules: config.disabledRules ?? [],
    exceptions: config.iacExceptions ?? [],
  };
}

/**
 * Resolves options for dependency license compliance rules from repository gate configuration (#2093).
 */
export function resolveLicenseRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
  allowList?: string[] | undefined;
  denyList?: string[] | undefined;
  reportUnknown?: boolean | undefined;
  packageLicenseOverrides?: Record<string, string> | undefined;
} {
  if (!config) {
    return { enabled: true, disabledRules: [] };
  }
  const lic = config.licenses;
  return {
    enabled: lic?.enabled !== false,
    disabledRules: config.disabledRules ?? [],
    ...(lic?.allowList !== undefined ? { allowList: lic.allowList } : {}),
    ...(lic?.denyList !== undefined ? { denyList: lic.denyList } : {}),
    ...(lic?.reportUnknown !== undefined ? { reportUnknown: lic.reportUnknown } : {}),
    ...(lic?.packageOverrides !== undefined
      ? { packageLicenseOverrides: lic.packageOverrides }
      : {}),
  };
}

/**
 * Resolves options for deterministic pattern security rules from gate config (#2088).
 */
export function resolvePatternRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  if (!config) {
    return { enabled: true, disabledRules: [] };
  }
  return {
    enabled: config.patternRulesEnabled !== false,
    disabledRules: config.disabledRules ?? [],
  };
}

/**
 * Resolves options for deterministic Unicode/Trojan Source security rules from gate config (#2089).
 */
export function resolveUnicodeRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
  allowPatterns: string[];
} {
  if (!config) {
    return { enabled: true, disabledRules: [], allowPatterns: [] };
  }
  return {
    enabled: config.unicodeRulesEnabled !== false,
    disabledRules: config.disabledRules ?? [],
    allowPatterns: config.unicodeAllowPatterns ?? [],
  };
}

/**
 * Resolves options for deterministic SSRF security rules from gate config (#2162).
 */
export function resolveSsrfRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  if (!config) {
    return { enabled: true, disabledRules: [] };
  }
  const disabled = config.disabledRules ?? [];
  const isRuleDisabled =
    config.ssrfRulesEnabled === false ||
    disabled.includes("SEC_SSRF") ||
    disabled.includes("ssrf") ||
    disabled.includes("ssrfRules");
  return {
    enabled: !isRuleDisabled,
    disabledRules: disabled,
  };
}

/**
 * Resolves options for deterministic Open Redirect security rules from gate config (#2161).
 */
export function resolveOpenRedirectRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  if (!config) {
    return { enabled: true, disabledRules: [] };
  }
  const disabled = config.disabledRules ?? [];
  const isRuleDisabled =
    config.openRedirectRulesEnabled === false ||
    disabled.includes("SEC_OPEN_REDIRECT") ||
    disabled.includes("open-redirect") ||
    disabled.includes("openRedirect");
  return {
    enabled: !isRuleDisabled,
    disabledRules: disabled,
  };
}

/**
 * Resolves options for deterministic CORS and cookie security rules from gate config (#2163).
 */
export function resolveCorsCookieRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  if (!config) {
    return { enabled: true, disabledRules: [] };
  }
  const disabled = config.disabledRules ?? [];
  const isRuleDisabled =
    config.corsCookieRulesEnabled === false ||
    disabled.includes("cors") ||
    disabled.includes("cors-cookie") ||
    disabled.includes("corsCookie") ||
    disabled.includes("corsCookieRules");
  return {
    enabled: !isRuleDisabled,
    disabledRules: disabled,
  };
}

/**
 * Resolves options for deterministic default/weak credential rules from gate config (#2165).
 */
export function resolveDefaultCredentialRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  if (!config) {
    return { enabled: true, disabledRules: [] };
  }
  const disabled = config.disabledRules ?? [];
  const isRuleDisabled =
    config.defaultCredentialRulesEnabled === false ||
    disabled.includes("default-credentials") ||
    disabled.includes("defaultCredentials") ||
    disabled.includes("defaultCredentialRules");
  return {
    enabled: !isRuleDisabled,
    disabledRules: disabled,
  };
}

/**
 * Resolves options for deterministic error stack and debug rules from repository gate configuration (#2164).
 */
export function resolveErrorStackDebugRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  if (!config) {
    return { enabled: true, disabledRules: [] };
  }
  const disabled = config.disabledRules ?? [];
  const isRuleDisabled =
    config.errorStackDebugRulesEnabled === false ||
    disabled.includes("error-stack") ||
    disabled.includes("errorStack") ||
    disabled.includes("error-exposure") ||
    disabled.includes("errorExposure") ||
    disabled.includes("errorStackDebug") ||
    disabled.includes("errorStackDebugRules");
  return {
    enabled: !isRuleDisabled,
    disabledRules: disabled,
  };
}

/**
 * Resolves options for deterministic weak cryptography rules from repository gate configuration (#2131).
 */
export function resolveWeakCryptoRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  if (!config) {
    return { enabled: true, disabledRules: [] };
  }
  const disabled = config.disabledRules ?? [];
  const isRuleDisabled =
    config.weakCryptoRulesEnabled === false ||
    disabled.includes("weak-crypto") ||
    disabled.includes("weakCrypto") ||
    disabled.includes("weakCryptoRules") ||
    disabled.includes("crypto");
  return {
    enabled: !isRuleDisabled,
    disabledRules: disabled,
  };
}

/**
 * Resolves options for deterministic ReDoS rules from repository gate configuration (#2132).
 */
export function resolveRedosRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  if (!config) {
    return { enabled: true, disabledRules: [] };
  }
  const disabled = config.disabledRules ?? [];
  const isRuleDisabled =
    config.redosRulesEnabled === false ||
    disabled.includes("redos") ||
    disabled.includes("redosRules");
  return {
    enabled: !isRuleDisabled,
    disabledRules: disabled,
  };
}

/**
 * Resolves options for deterministic path traversal and zip slip rules from repository gate configuration (#2133).
 */
export function resolvePathTraversalRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  if (!config) {
    return { enabled: true, disabledRules: [] };
  }
  const disabled = config.disabledRules ?? [];
  const isRuleDisabled =
    config.pathTraversalRulesEnabled === false ||
    disabled.includes("path-traversal") ||
    disabled.includes("pathTraversal") ||
    disabled.includes("pathTraversalRules") ||
    disabled.includes("zip-slip") ||
    disabled.includes("zipSlip");
  return {
    enabled: !isRuleDisabled,
    disabledRules: disabled,
  };
}

/**
 * Resolves options for deterministic JWT misuse security rules from repository gate config (#2134).
 */
export function resolveJwtRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
  maxExpirySeconds: number;
} {
  if (!config) {
    return {
      enabled: true,
      disabledRules: [],
      maxExpirySeconds: DEFAULT_JWT_MAX_EXPIRY_SECONDS,
    };
  }
  const disabled = config.disabledRules ?? [];
  const isRuleDisabled =
    config.jwtRulesEnabled === false ||
    disabled.includes("jwt") ||
    disabled.includes("jwt-rules") ||
    disabled.includes("jwtRules");
  const maxExpirySeconds =
    typeof config.jwtMaxExpirySeconds === "number" &&
    Number.isFinite(config.jwtMaxExpirySeconds) &&
    config.jwtMaxExpirySeconds > 0
      ? config.jwtMaxExpirySeconds
      : DEFAULT_JWT_MAX_EXPIRY_SECONDS;
  return {
    enabled: !isRuleDisabled,
    disabledRules: disabled,
    maxExpirySeconds,
  };
}

/**
 * Resolves options for break-glass emergency override from repository gate configuration (#2094).
 */
export function resolveBreakglassConfig(config?: GateConfig | null): BreakglassOverrideConfig & {
  enabled: boolean;
} {
  if (!config) {
    return { enabled: true };
  }
  const bg = config.breakglass ?? config.override;
  return {
    enabled: bg?.enabled !== false,
    ...(bg?.label !== undefined ? { label: bg.label } : {}),
    ...(bg?.labels !== undefined ? { labels: bg.labels } : {}),
    ...(bg?.allowedRoles !== undefined ? { allowedRoles: bg.allowedRoles } : {}),
    ...(bg?.allowedUsers !== undefined ? { allowedUsers: bg.allowedUsers } : {}),
    ...(bg?.expiresInMinutes !== undefined ? { expiresInMinutes: bg.expiresInMinutes } : {}),
    ...(bg?.revokeOnNewCommits !== undefined ? { revokeOnNewCommits: bg.revokeOnNewCommits } : {}),
    ...(bg?.requireReason !== undefined ? { requireReason: bg.requireReason } : {}),
  };
}

/**
 * Resolves options for pull request review mode from repository gate configuration (#2095).
 */
export function resolvePullRequestReviewConfig(config?: GateConfig | null): {
  enabled: boolean;
  blockedEvent?: "REQUEST_CHANGES" | "COMMENT";
  dismissOnPass?: boolean;
  blockedMessage?: string;
  passedMessage?: string;
} {
  if (!config) {
    return { enabled: false };
  }
  const prReview = config.pullRequestReview;
  return {
    enabled: prReview?.enabled === true,
    blockedEvent: prReview?.blockedEvent,
    dismissOnPass: prReview?.dismissOnPass,
    blockedMessage: prReview?.blockedMessage,
    passedMessage: prReview?.passedMessage,
  };
}

/**
 * Resolves suggestions configuration from gate config or root config (#2005).
 * Opt-in by default: returns { enabled: false, maxSuggestions: 5 } unless configured.
 */
export function resolveSuggestionsConfig(
  config?:
    | boolean
    | {
        enabled?: boolean;
        maxSuggestions?: number;
        limit?: number;
        maxInlineComments?: number;
        maxComments?: number;
        suggestions?:
          | boolean
          | {
              enabled?: boolean;
              maxSuggestions?: number;
              limit?: number;
              maxInlineComments?: number;
              maxComments?: number;
            };
        suggestedChanges?:
          | boolean
          | {
              enabled?: boolean;
              maxSuggestions?: number;
              limit?: number;
              maxInlineComments?: number;
              maxComments?: number;
            };
        inlineComments?:
          | boolean
          | {
              enabled?: boolean;
              maxComments?: number;
              limit?: number;
              maxInlineComments?: number;
            };
      }
    | null,
): SuggestionsConfig {
  if (config === true) {
    return {
      enabled: true,
      maxSuggestions: DEFAULT_MAX_SUGGESTIONS,
      maxInlineComments: DEFAULT_MAX_INLINE_COMMENTS,
    };
  }
  if (!config || typeof config !== "object") {
    return {
      enabled: false,
      maxSuggestions: DEFAULT_MAX_SUGGESTIONS,
      maxInlineComments: DEFAULT_MAX_INLINE_COMMENTS,
    };
  }

  const raw = config.inlineComments ?? config.suggestions ?? config.suggestedChanges ?? config;

  const rawMaxInline =
    config.maxInlineComments ??
    (typeof raw === "object" && raw !== null
      ? ((raw as { maxInlineComments?: number; maxComments?: number; limit?: number })
          .maxInlineComments ??
        (raw as { maxInlineComments?: number; maxComments?: number; limit?: number }).maxComments ??
        (raw as { maxInlineComments?: number; maxComments?: number; limit?: number }).limit)
      : undefined);

  const maxInlineComments =
    typeof rawMaxInline === "number" && Number.isInteger(rawMaxInline) && rawMaxInline > 0
      ? rawMaxInline
      : DEFAULT_MAX_INLINE_COMMENTS;

  if (raw === true) {
    return {
      enabled: true,
      maxSuggestions: DEFAULT_MAX_SUGGESTIONS,
      maxInlineComments,
    };
  }
  if (typeof raw === "object" && raw !== null) {
    const rawObj = raw as {
      enabled?: boolean;
      maxSuggestions?: number;
      limit?: number;
      maxInlineComments?: number;
      maxComments?: number;
    };
    const enabled = rawObj.enabled === true;
    const rawMax = rawObj.maxSuggestions ?? rawObj.limit;
    const maxSuggestions =
      typeof rawMax === "number" && Number.isInteger(rawMax) && rawMax > 0
        ? rawMax
        : DEFAULT_MAX_SUGGESTIONS;
    return { enabled, maxSuggestions, maxInlineComments };
  }

  return {
    enabled: false,
    maxSuggestions: DEFAULT_MAX_SUGGESTIONS,
    maxInlineComments,
  };
}

/**
 * Checks whether an author login matches the configured skipAuthors patterns (#1982).
 * Supports exact case-insensitive login matching and wildcard/glob patterns (e.g. 'dependabot[bot]', '*bot*').
 */
export function isAuthorSkipped(
  authorLogin?: string | null,
  skipAuthors?: string[] | null,
): boolean {
  if (!authorLogin || !skipAuthors || !Array.isArray(skipAuthors) || skipAuthors.length === 0) {
    return false;
  }

  const cleanAuthor = authorLogin.trim().toLowerCase();
  if (!cleanAuthor) return false;

  for (const pattern of skipAuthors) {
    if (typeof pattern !== "string") continue;
    const cleanPattern = pattern.trim().toLowerCase();
    if (!cleanPattern) continue;

    if (cleanPattern.includes("*") || cleanPattern.includes("?")) {
      const regexStr =
        "^" +
        cleanPattern
          .replace(/[.+^${}()|[\]\\]/g, "\\$&")
          .replace(/\*/g, ".*")
          .replace(/\?/g, ".") +
        "$";
      try {
        const regex = new RegExp(regexStr, "i");
        if (regex.test(cleanAuthor)) return true;
      } catch {
        if (cleanAuthor === cleanPattern) return true;
      }
    } else {
      if (cleanAuthor === cleanPattern) return true;
    }
  }

  return false;
}

export type PullRequestLabelLike = string | { name?: unknown } | null | undefined;

/**
 * Returns the matched skip label name when label-based PR skipping is enabled
 * and the PR carries a matching label (defaults to `skip-secureflow`, #2369).
 */
export function findMatchingSkipLabel(
  labels: readonly PullRequestLabelLike[] | null | undefined,
  options?: {
    enabled?: boolean | null;
    skipLabels?: readonly string[] | null;
    repoSkipLabel?: string | null;
  },
): string | null {
  if (options?.enabled === false) {
    return null;
  }
  if (!Array.isArray(labels) || labels.length === 0) {
    return null;
  }

  const targets = new Set<string>();
  const repoLabel = options?.repoSkipLabel?.trim();
  if (repoLabel) {
    targets.add(repoLabel.toLowerCase());
  }
  if (Array.isArray(options?.skipLabels)) {
    for (const lbl of options.skipLabels) {
      if (typeof lbl === "string" && lbl.trim()) {
        targets.add(lbl.trim().toLowerCase());
      }
    }
  }
  if (targets.size === 0) {
    targets.add(DEFAULT_SKIP_LABEL);
  }

  for (const label of labels) {
    const rawName =
      typeof label === "string"
        ? label
        : label && typeof label === "object" && typeof label.name === "string"
          ? label.name
          : null;
    if (!rawName) continue;
    const normalized = rawName.trim().toLowerCase();
    if (normalized && targets.has(normalized)) {
      return rawName.trim();
    }
  }

  return null;
}

/**
 * Loads the gate configuration from `baseRef`.
 * Missing file (404) quietly resolves to defaults.
 * Any other error logs a warning and safely resolves to defaults.
 */
export async function loadBaseGateConfig(
  client: IgnoreConfigClient,
  args: { owner: string; repo: string; baseRef: string },
): Promise<GateConfig> {
  try {
    const { data } = await client.rest.repos.getContent({
      owner: args.owner,
      repo: args.repo,
      path: SECUREFLOW_CONFIG_FILE,
      ref: args.baseRef,
    });

    if (!data || typeof data !== "object" || Array.isArray(data)) {
      return { ...DEFAULT_GATE_CONFIG };
    }

    const { content } = data as { content?: unknown };
    if (typeof content !== "string") {
      return { ...DEFAULT_GATE_CONFIG };
    }

    const utf8 = Buffer.from(content, "base64").toString("utf8");
    return parseSecureFlowConfig(utf8);
  } catch (error) {
    if (!isNotFound(error)) {
      console.warn(
        `[GateConfig] Could not read ${SECUREFLOW_CONFIG_FILE} from ${args.owner}/${args.repo}@${args.baseRef}; using default gate: ${describeError(error)}`,
      );
    }
    return { ...DEFAULT_GATE_CONFIG };
  }
}

/**
 * Loads the trusted gate configuration for this pull request from its base branch.
 */
export async function loadTrustedGateConfig(
  client: IgnoreConfigClient,
  args: { owner: string; repo: string; prNumber: number; baseRef?: string | null },
): Promise<GateConfig> {
  const baseRef = args.baseRef || (await resolveBaseRef(client, args));

  if (!baseRef) {
    console.warn(
      `[GateConfig] No trusted ref for ${args.owner}/${args.repo}#${args.prNumber}; using default gate.`,
    );
    return { ...DEFAULT_GATE_CONFIG };
  }

  return loadBaseGateConfig(client, { owner: args.owner, repo: args.repo, baseRef });
}

export function resolveScanRequestTimeoutMs(
  configured?:
    | number
    | string
    | {
        requestTimeout?: number;
        requestTimeoutSeconds?: number;
        scanner?: { requestTimeout?: number; requestTimeoutSeconds?: number };
      }
    | null,
): number {
  let raw: unknown = configured;
  if (configured && typeof configured === "object") {
    raw =
      configured.requestTimeout ??
      configured.requestTimeoutSeconds ??
      configured.scanner?.requestTimeout ??
      configured.scanner?.requestTimeoutSeconds;
  }
  const val =
    typeof raw === "number"
      ? raw
      : (raw ?? process.env.SCAN_REQUEST_TIMEOUT_SECONDS)?.toString().trim();
  const n = val ? Number(val) : NaN;
  return Number.isInteger(n) && n > 0 ? n * 1000 : DEFAULT_SCAN_REQUEST_TIMEOUT_SECONDS * 1000;
}

/** Gate threshold level including NONE (which turns that gate level off). */
export type GateLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "NONE";

/** Type-specific override configuration. */
export interface GateOverride {
  type: string;
  blockOn?: GateLevel;
  reviewOn?: GateLevel;
}

/** Path-scoped gate rule (#1557). The first matching rule in file order wins per key. */
export interface GatePathRule {
  glob: string;
  blockOn?: GateLevel;
  reviewOn?: GateLevel;
}

export interface ConfidenceConfig {
  minCommentConfidence?: ConfidenceLevel;
  minConfidence?: ConfidenceLevel;
  filterBlocking?: boolean;
}

export interface LicenseComplianceConfig {
  enabled?: boolean;
  allow?: string[];
  allowList?: string[];
  deny?: string[];
  denyList?: string[];
  reportUnknown?: boolean;
  packageOverrides?: Record<string, string>;
}

export interface BreakglassOverrideConfig {
  enabled?: boolean;
  label?: string;
  labels?: string[];
  allowedRoles?: string[];
  allowedUsers?: string[];
  expiresInMinutes?: number;
  revokeOnNewCommits?: boolean;
  requireReason?: boolean;
}

export interface GateConfig {
  blockOn: GateLevel;
  reviewOn: GateLevel;
  overrides?: GateOverride[];
  paths?: GatePathRule[];
  policyScopes?: PolicyScopeRule[];
  minCommentConfidence?: ConfidenceLevel;
  minBlockingConfidence?: ConfidenceLevel;
  filterBlocking?: boolean;
  includeDefaults?: boolean;
  forceInclude?: string[];
  timeoutBudget?: number;
  timeoutBudgetSeconds?: number;
  requestTimeout?: number;
  requestTimeoutSeconds?: number;
  verifyCritical?: boolean;
  verifyCriticalFindings?: boolean;
  maxVerificationCalls?: number;
  contextLines?: number;
  suggestions?:
    | boolean
    | {
        enabled?: boolean;
        maxSuggestions?: number;
        limit?: number;
        maxInlineComments?: number;
        maxComments?: number;
      };
  suggestedChanges?:
    | boolean
    | {
        enabled?: boolean;
        maxSuggestions?: number;
        limit?: number;
        maxInlineComments?: number;
        maxComments?: number;
      };
  inlineComments?:
    | boolean
    | {
        enabled?: boolean;
        maxComments?: number;
        limit?: number;
        maxInlineComments?: number;
      };
  maxInlineComments?: number;
  disabledRules?: string[];
  iacRulesEnabled?: boolean;
  dependencyCveEnabled?: boolean;
  patternRulesEnabled?: boolean;
  unicodeRulesEnabled?: boolean;
  unicodeAllowPatterns?: string[];
  ssrfRulesEnabled?: boolean;
  openRedirectRulesEnabled?: boolean;
  corsCookieRulesEnabled?: boolean;
  defaultCredentialRulesEnabled?: boolean;
  errorStackDebugRulesEnabled?: boolean;
  licenses?: LicenseComplianceConfig;
  iacExceptions?: IacExceptionConfig[];
  breakglass?: BreakglassOverrideConfig;
  override?: BreakglassOverrideConfig;
  postMergeScan?: boolean;
  postMerge?: boolean | { enabled?: boolean };
  pullRequestReview?: {
    enabled?: boolean;
    blockedEvent?: "REQUEST_CHANGES" | "COMMENT";
    dismissOnPass?: boolean;
    blockedMessage?: string;
    passedMessage?: string;
  };
  presets?: string[] | Record<string, boolean>;
}

export interface RulesConfig {
  disabled?: string[];
  disabledRules?: string[];
  iac?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
        exceptions?: IacExceptionConfig[];
      };
  dependencyCve?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  patterns?: boolean | { enabled?: boolean; disabled?: string[]; disabledRules?: string[] };
  unicode?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
        allowPatterns?: string[];
      };
  ssrf?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  openRedirect?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  corsCookie?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  defaultCredentials?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  errorStackDebug?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  [ruleName: string]: unknown;
}

export interface SuggestionsConfig {
  enabled: boolean;
  maxSuggestions: number;
  maxInlineComments?: number;
}

export const DEFAULT_MAX_SUGGESTIONS = 5;
export const DEFAULT_MAX_INLINE_COMMENTS = 5;

export interface SecureFlowConfig {
  gate: GateConfig;
  rules?: RulesConfig;
  disabledRules?: string[];
  iac?: boolean | { enabled?: boolean; disabled?: string[]; disabledRules?: string[] };
  dependencyCve?: boolean | { enabled?: boolean; disabled?: string[]; disabledRules?: string[] };
  patterns?: boolean | { enabled?: boolean; disabled?: string[]; disabledRules?: string[] };
  unicode?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
        allowPatterns?: string[];
      };
  ssrf?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  openRedirect?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  corsCookie?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  defaultCredentials?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  errorStackDebug?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  licenses?: LicenseComplianceConfig;
  breakglass?: BreakglassOverrideConfig;
  override?: BreakglassOverrideConfig;
  policyScopes?: PolicyScopeRule[];
  confidence?: ConfidenceConfig;
  minCommentConfidence?: ConfidenceLevel;
  filterBlocking?: boolean;
  includeDefaults?: boolean;
  forceInclude?: string[];
  timeoutBudget?: number;
  timeoutBudgetSeconds?: number;
  requestTimeout?: number;
  requestTimeoutSeconds?: number;
  skipDrafts?: boolean;
  skipAuthors?: string[];
  contextLines?: number;
  scanner?: {
    timeoutBudget?: number;
    timeoutBudgetSeconds?: number;
    requestTimeout?: number;
    requestTimeoutSeconds?: number;
    verifyCritical?: boolean;
    verifyCriticalFindings?: boolean;
    maxVerificationCalls?: number;
    contextLines?: number;
  };
  verifyCritical?: boolean;
  verifyCriticalFindings?: boolean;
  maxVerificationCalls?: number;
  suggestions?:
    | boolean
    | {
        enabled?: boolean;
        maxSuggestions?: number;
        limit?: number;
        maxInlineComments?: number;
        maxComments?: number;
      };
  suggestedChanges?:
    | boolean
    | {
        enabled?: boolean;
        maxSuggestions?: number;
        limit?: number;
        maxInlineComments?: number;
        maxComments?: number;
      };
  inlineComments?:
    | boolean
    | {
        enabled?: boolean;
        maxComments?: number;
        limit?: number;
        maxInlineComments?: number;
      };
  maxInlineComments?: number;
  ignore?: {
    includeDefaults?: boolean;
    forceInclude?: string[];
  };
}

/** Default gate thresholds when no config exists or on bad configuration. */
export const DEFAULT_GATE_CONFIG: Readonly<GateConfig> = {
  blockOn: "CRITICAL",
  reviewOn: "MEDIUM",
  overrides: [],
  minCommentConfidence: DEFAULT_MIN_COMMENT_CONFIDENCE,
  filterBlocking: false,
};

/** Helper to parse a GateLevel string case-insensitively. */
export function parseGateLevel(value: unknown): GateLevel | null {
  if (typeof value !== "string") return null;
  const upper = value.trim().toUpperCase();
  if (upper === "NONE") return "NONE";
  const parsed = parseSeverity(upper);
  if (
    parsed === "CRITICAL" ||
    parsed === "HIGH" ||
    parsed === "MEDIUM" ||
    parsed === "LOW" ||
    parsed === "NONE"
  ) {
    return parsed;
  }
  return null;
}

/**
 * Normalizes an unknown gate level to a valid GateLevel, falling back to `fallback`.
 */
export function normalizeGateLevel(value: unknown, fallback: GateLevel): GateLevel {
  return parseGateLevel(value) ?? fallback;
}

/**
 * Returns true if the given gate is identical to the default gate.
 */
export function isDefaultGate(gate?: GateConfig | null): boolean {
  if (!gate) return true;
  const sameBlock = gate.blockOn === DEFAULT_GATE_CONFIG.blockOn;
  const sameReview = gate.reviewOn === DEFAULT_GATE_CONFIG.reviewOn;
  const noOverrides = !gate.overrides || gate.overrides.length === 0;
  // #1557: a config with path rules is never the default gate.
  const noPaths = !gate.paths || gate.paths.length === 0;
  // #1868: a config with policyScopes is never the default gate.
  const noScopes = !gate.policyScopes || gate.policyScopes.length === 0;
  // #1924: confidence settings check
  const sameConfidence =
    (gate.minCommentConfidence ?? DEFAULT_GATE_CONFIG.minCommentConfidence) ===
    DEFAULT_GATE_CONFIG.minCommentConfidence;
  const sameFilterBlocking = (gate.filterBlocking ?? false) === false;
  // #1983: default ignore pattern overrides
  const sameIncludeDefaults = gate.includeDefaults === undefined || gate.includeDefaults === true;
  const noForceInclude = !gate.forceInclude || gate.forceInclude.length === 0;
  // #1981: timeout settings check
  const sameTimeoutBudget =
    (gate.timeoutBudget === undefined ||
      gate.timeoutBudget === DEFAULT_SCAN_TIMEOUT_BUDGET_SECONDS) &&
    (gate.timeoutBudgetSeconds === undefined ||
      gate.timeoutBudgetSeconds === DEFAULT_SCAN_TIMEOUT_BUDGET_SECONDS);
  const sameRequestTimeout =
    (gate.requestTimeout === undefined ||
      gate.requestTimeout === DEFAULT_SCAN_REQUEST_TIMEOUT_SECONDS) &&
    (gate.requestTimeoutSeconds === undefined ||
      gate.requestTimeoutSeconds === DEFAULT_SCAN_REQUEST_TIMEOUT_SECONDS);
  // #1982: skipDrafts and skipAuthors checks
  const sameSkipDrafts = gate.skipDrafts === undefined || gate.skipDrafts === false;
  const noSkipAuthors = !gate.skipAuthors || gate.skipAuthors.length === 0;
  // #2007: verifyCritical checks
  const sameVerifyCritical =
    (gate.verifyCritical === undefined || gate.verifyCritical === false) &&
    (gate.verifyCriticalFindings === undefined || gate.verifyCriticalFindings === false);
  const sameMaxVerificationCalls =
    gate.maxVerificationCalls === undefined ||
    gate.maxVerificationCalls === DEFAULT_MAX_VERIFICATION_CALLS;
  // #2006: contextLines check
  const sameContextLines =
    gate.contextLines === undefined || gate.contextLines === DEFAULT_CONTEXT_LINES;
  // #2005: suggestions checks (opt-in, disabled by default)
  const sameSuggestions =
    gate.suggestions === undefined ||
    (typeof gate.suggestions === "boolean" && !gate.suggestions) ||
    (typeof gate.suggestions === "object" && !gate.suggestions?.enabled);
  // #2004: IaC rules and disabledRules checks
  const sameIac = gate.iacRulesEnabled === undefined || gate.iacRulesEnabled === true;
  const sameDepCve = gate.dependencyCveEnabled === undefined || gate.dependencyCveEnabled === true;
  // #2088: pattern rules checks
  const samePatterns = gate.patternRulesEnabled === undefined || gate.patternRulesEnabled === true;
  // #2089: unicode rules checks
  const sameUnicode = gate.unicodeRulesEnabled === undefined || gate.unicodeRulesEnabled === true;
  // #2162: SSRF rules checks
  const sameSsrf = gate.ssrfRulesEnabled === undefined || gate.ssrfRulesEnabled === true;
  // #2161: open redirect rules checks
  const sameOpenRedirect =
    gate.openRedirectRulesEnabled === undefined || gate.openRedirectRulesEnabled === true;
  // #2163: CORS and cookie rules checks
  const sameCorsCookie =
    gate.corsCookieRulesEnabled === undefined || gate.corsCookieRulesEnabled === true;
  // #2165: default credential rules checks
  const sameDefaultCredentials =
    gate.defaultCredentialRulesEnabled === undefined || gate.defaultCredentialRulesEnabled === true;
  // #2164: error stack and debug rules checks
  const sameErrorStackDebug =
    gate.errorStackDebugRulesEnabled === undefined || gate.errorStackDebugRulesEnabled === true;
  const noUnicodeAllowPatterns =
    !gate.unicodeAllowPatterns || gate.unicodeAllowPatterns.length === 0;
  const noDisabledRules = !gate.disabledRules || gate.disabledRules.length === 0;

  return (
    sameBlock &&
    sameReview &&
    noOverrides &&
    noPaths &&
    noScopes &&
    sameConfidence &&
    sameFilterBlocking &&
    sameIncludeDefaults &&
    noForceInclude &&
    sameTimeoutBudget &&
    sameRequestTimeout &&
    sameSkipDrafts &&
    noSkipAuthors &&
    sameVerifyCritical &&
    sameMaxVerificationCalls &&
    sameContextLines &&
    sameSuggestions &&
    sameIac &&
    sameDepCve &&
    samePatterns &&
    sameUnicode &&
    sameSsrf &&
    sameOpenRedirect &&
    sameCorsCookie &&
    sameDefaultCredentials &&
    sameErrorStackDebug &&
    noUnicodeAllowPatterns &&
    noDisabledRules
  );
}

/**
 * Formats a single-line summary of the gate configuration for check-run summaries.
 * e.g. "Gate: block on HIGH+, review on MEDIUM+ (from base branch)"
 */
export function formatGateSummaryLine(gate?: GateConfig | null): string | null {
  if (!gate || isDefaultGate(gate)) return null;

  const parts: string[] = [];
  if (gate.blockOn === "NONE") {
    parts.push("block off");
  } else {
    parts.push(`block on ${gate.blockOn}+`);
  }

  if (gate.reviewOn === "NONE") {
    parts.push("review off");
  } else {
    parts.push(`review on ${gate.reviewOn}+`);
  }

  // #2007: tell the reader that critical verification is on.
  if (gate.verifyCritical || gate.verifyCriticalFindings) {
    parts.push("critical verification on");
  }

  // #1557: tell the reader that path rules are active.
  const pathRuleCount = gate.paths?.length ?? 0;
  if (pathRuleCount > 0) {
    parts.push(`${pathRuleCount} path rule${pathRuleCount === 1 ? "" : "s"} active`);
  }

  // #1868: tell the reader that policy scopes are active.
  const policyScopeCount = gate.policyScopes?.length ?? 0;
  if (policyScopeCount > 0) {
    parts.push(`${policyScopeCount} policy scope${policyScopeCount === 1 ? "" : "s"} active`);
  }

  return `Gate: ${parts.join(", ")} (from base branch)`;
}

function isNotFound(error: unknown): boolean {
  return (
    typeof error === "object" && error !== null && (error as { status?: unknown }).status === 404
  );
}

function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Parses one `gate.paths` entry (#1557). A malformed rule (not an object, a missing or
 * non-string glob, or an unknown level) is skipped with a warning, never thrown.
 */
function parsePathRule(raw: unknown, label: string): GatePathRule | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    console.warn(`[GateConfig] ${label} must be an object; skipping this rule.`);
    return null;
  }

  const rule = raw as Record<string, unknown>;
  if (typeof rule.glob !== "string" || !rule.glob.trim()) {
    console.warn(`[GateConfig] ${label} needs a non-empty string 'glob'; skipping this rule.`);
    return null;
  }

  const parsedRule: GatePathRule = { glob: rule.glob.trim() };

  const rawBlock = rule.blockOn ?? rule.blockAt;
  if (rawBlock !== undefined) {
    const level = parseGateLevel(rawBlock);
    if (level === null) {
      console.warn(
        `[GateConfig] ${label} has unknown blockOn '${String(rawBlock)}'; skipping this rule.`,
      );
      return null;
    }
    parsedRule.blockOn = level;
  }

  const rawReview = rule.reviewOn ?? rule.reviewAt;
  if (rawReview !== undefined) {
    const level = parseGateLevel(rawReview);
    if (level === null) {
      console.warn(
        `[GateConfig] ${label} has unknown reviewOn '${String(rawReview)}'; skipping this rule.`,
      );
      return null;
    }
    parsedRule.reviewOn = level;
  }

  return parsedRule;
}

function parsePathRules(rawPaths: unknown): GatePathRule[] {
  if (rawPaths === undefined || rawPaths === null) return [];
  if (!Array.isArray(rawPaths)) {
    console.warn(`[GateConfig] 'gate.paths' in ${SECUREFLOW_CONFIG_FILE} must be an array.`);
    return [];
  }

  const rules: GatePathRule[] = [];
  rawPaths.forEach((raw, index) => {
    const rule = parsePathRule(raw, `gate.paths[${index}]`);
    if (rule) rules.push(rule);
  });
  return rules;
}

/**
 * Parses raw JSON string into a validated GateConfig with safe fallbacks.
 * A malformed file, invalid JSON, or wrong type logs a warning and returns DEFAULT_GATE_CONFIG.
 * An unknown value for one key uses the default for that key only and logs a warning.
 */
export function parseSecureFlowConfig(rawJson: string): GateConfig {
  let parsed: unknown;
  try {
    parsed = JSON.parse(stripJsonComments(rawJson));
  } catch (err) {
    console.warn(`[GateConfig] Invalid JSON in ${SECUREFLOW_CONFIG_FILE}: ${describeError(err)}`);
    return { ...DEFAULT_GATE_CONFIG };
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    console.warn(`[GateConfig] Top-level value in ${SECUREFLOW_CONFIG_FILE} must be an object.`);
    return { ...DEFAULT_GATE_CONFIG };
  }

  const root = parsed as Record<string, unknown>;
  const rawGate = root.gate;

  if (
    rawGate !== undefined &&
    rawGate !== null &&
    (typeof rawGate !== "object" || Array.isArray(rawGate))
  ) {
    console.warn(`[GateConfig] 'gate' in ${SECUREFLOW_CONFIG_FILE} must be an object.`);
  }

  const gateObj =
    rawGate && typeof rawGate === "object" && !Array.isArray(rawGate)
      ? (rawGate as Record<string, unknown>)
      : {};

  const rawBlock = gateObj.blockOn ?? gateObj.blockAt;
  const rawReview = gateObj.reviewOn ?? gateObj.reviewAt;

  let blockOn: GateLevel = DEFAULT_GATE_CONFIG.blockOn;
  if (rawBlock !== undefined) {
    const parsedBlock = parseGateLevel(rawBlock);
    if (parsedBlock !== null) {
      blockOn = parsedBlock;
    } else {
      console.warn(
        `[GateConfig] Unknown blockOn value '${String(rawBlock)}'; using default ${DEFAULT_GATE_CONFIG.blockOn}.`,
      );
    }
  }

  let reviewOn: GateLevel = DEFAULT_GATE_CONFIG.reviewOn;
  if (rawReview !== undefined) {
    const parsedReview = parseGateLevel(rawReview);
    if (parsedReview !== null) {
      reviewOn = parsedReview;
    } else {
      console.warn(
        `[GateConfig] Unknown reviewOn value '${String(rawReview)}'; using default ${DEFAULT_GATE_CONFIG.reviewOn}.`,
      );
    }
  }

  const overrides: GateOverride[] = [];
  if (Array.isArray(gateObj.overrides)) {
    for (const ov of gateObj.overrides) {
      if (ov && typeof ov === "object" && typeof ov.type === "string" && ov.type.trim()) {
        const rawOvBlock = ov.blockOn ?? ov.blockAt;
        const rawOvReview = ov.reviewOn ?? ov.reviewAt;
        const ovBlock = rawOvBlock !== undefined ? parseGateLevel(rawOvBlock) : undefined;
        const ovReview = rawOvReview !== undefined ? parseGateLevel(rawOvReview) : undefined;

        overrides.push({
          type: ov.type.trim(),
          ...(ovBlock !== null && ovBlock !== undefined ? { blockOn: ovBlock } : {}),
          ...(ovReview !== null && ovReview !== undefined ? { reviewOn: ovReview } : {}),
        });
      }
    }
  }

  const paths = parsePathRules(gateObj.paths);
  const rawPolicyScopes = root.policyScopes ?? gateObj.policyScopes;
  const { scopes: policyScopes } = parsePolicyScopes(rawPolicyScopes);

  const rawConfidenceObj =
    root.confidence && typeof root.confidence === "object" && !Array.isArray(root.confidence)
      ? (root.confidence as Record<string, unknown>)
      : undefined;

  const rawMinConfidence =
    rawConfidenceObj?.minCommentConfidence ??
    rawConfidenceObj?.minConfidence ??
    root.minCommentConfidence ??
    root.minConfidence ??
    gateObj.minCommentConfidence ??
    gateObj.minConfidence;

  let minCommentConfidence = DEFAULT_GATE_CONFIG.minCommentConfidence;
  if (rawMinConfidence !== undefined) {
    const parsedConf = parseConfidence(rawMinConfidence);
    if (parsedConf !== null) {
      minCommentConfidence = parsedConf;
    } else {
      console.warn(
        `[GateConfig] Unknown minCommentConfidence '${String(rawMinConfidence)}'; using default ${minCommentConfidence}.`,
      );
    }
  }

  const rawFilterBlocking =
    rawConfidenceObj?.filterBlocking ??
    rawConfidenceObj?.filterBlockingByConfidence ??
    root.filterBlocking ??
    gateObj.filterBlocking;
  const filterBlocking = typeof rawFilterBlocking === "boolean" ? rawFilterBlocking : false;

  const rawIgnoreObj =
    root.ignore && typeof root.ignore === "object" && !Array.isArray(root.ignore)
      ? (root.ignore as Record<string, unknown>)
      : undefined;

  const rawScannerObj =
    root.scanner && typeof root.scanner === "object" && !Array.isArray(root.scanner)
      ? (root.scanner as Record<string, unknown>)
      : undefined;

  const rawIncludeDefaults =
    root.includeDefaults ??
    gateObj.includeDefaults ??
    rawIgnoreObj?.includeDefaults ??
    rawScannerObj?.includeDefaults;

  const includeDefaults = typeof rawIncludeDefaults === "boolean" ? rawIncludeDefaults : undefined;

  const rawForceInclude =
    root.forceInclude ??
    gateObj.forceInclude ??
    rawIgnoreObj?.forceInclude ??
    rawScannerObj?.forceInclude;

  const forceInclude: string[] = [];
  if (Array.isArray(rawForceInclude)) {
    for (const item of rawForceInclude) {
      if (typeof item === "string" && item.trim()) {
        forceInclude.push(item.trim());
      }
    }
  }

  const rawTimeoutBudget =
    root.timeoutBudget ??
    root.timeoutBudgetSeconds ??
    rawScannerObj?.timeoutBudget ??
    rawScannerObj?.timeoutBudgetSeconds ??
    gateObj.timeoutBudget ??
    gateObj.timeoutBudgetSeconds;

  let timeoutBudget: number | undefined = undefined;
  if (rawTimeoutBudget !== undefined && rawTimeoutBudget !== null) {
    const num =
      typeof rawTimeoutBudget === "number"
        ? rawTimeoutBudget
        : Number(String(rawTimeoutBudget).trim());
    if (Number.isInteger(num) && num > 0) {
      timeoutBudget = num;
    } else {
      console.warn(
        `[GateConfig] Invalid timeoutBudget value '${String(rawTimeoutBudget)}' (expected positive integer in seconds); ignoring.`,
      );
    }
  }

  const rawRequestTimeout =
    root.requestTimeout ??
    root.requestTimeoutSeconds ??
    rawScannerObj?.requestTimeout ??
    rawScannerObj?.requestTimeoutSeconds ??
    gateObj.requestTimeout ??
    gateObj.requestTimeoutSeconds;

  let requestTimeout: number | undefined = undefined;
  if (rawRequestTimeout !== undefined && rawRequestTimeout !== null) {
    const num =
      typeof rawRequestTimeout === "number"
        ? rawRequestTimeout
        : Number(String(rawRequestTimeout).trim());
    if (Number.isInteger(num) && num > 0) {
      requestTimeout = num;
    } else {
      console.warn(
        `[GateConfig] Invalid requestTimeout value '${String(rawRequestTimeout)}' (expected positive integer in seconds); ignoring.`,
      );
    }
  }

  const rawSkipDrafts = root.skipDrafts ?? gateObj.skipDrafts;
  let skipDrafts: boolean | undefined = undefined;
  if (rawSkipDrafts !== undefined) {
    if (typeof rawSkipDrafts === "boolean") {
      skipDrafts = rawSkipDrafts;
    } else {
      console.warn(
        `[GateConfig] Unknown skipDrafts value '${String(rawSkipDrafts)}' (expected boolean); ignoring.`,
      );
    }
  }

  const rawSkipAuthors = root.skipAuthors ?? gateObj.skipAuthors;
  let skipAuthors: string[] | undefined = undefined;
  if (rawSkipAuthors !== undefined) {
    if (Array.isArray(rawSkipAuthors)) {
      const parsedAuthors: string[] = [];
      for (const item of rawSkipAuthors) {
        if (typeof item === "string" && item.trim()) {
          parsedAuthors.push(item.trim());
        } else if (item !== undefined && item !== null) {
          console.warn(
            `[GateConfig] Invalid skipAuthors entry '${String(item)}' (expected string); ignoring.`,
          );
        }
      }
      if (parsedAuthors.length > 0) {
        skipAuthors = parsedAuthors;
      }
    } else {
      console.warn(
        `[GateConfig] Invalid skipAuthors value '${String(rawSkipAuthors)}' (expected array of strings); ignoring.`,
      );
    }
  }

  const rawVerifyCritical =
    root.verifyCritical ??
    root.verifyCriticalFindings ??
    rawScannerObj?.verifyCritical ??
    rawScannerObj?.verifyCriticalFindings ??
    gateObj.verifyCritical ??
    gateObj.verifyCriticalFindings;

  let verifyCritical: boolean | undefined = undefined;
  if (rawVerifyCritical !== undefined) {
    if (typeof rawVerifyCritical === "boolean") {
      verifyCritical = rawVerifyCritical;
    } else {
      console.warn(
        `[GateConfig] Unknown verifyCritical value '${String(rawVerifyCritical)}' (expected boolean); ignoring.`,
      );
    }
  }

  const rawMaxVerificationCalls =
    root.maxVerificationCalls ??
    rawScannerObj?.maxVerificationCalls ??
    gateObj.maxVerificationCalls;

  let maxVerificationCalls: number | undefined = undefined;
  if (rawMaxVerificationCalls !== undefined && rawMaxVerificationCalls !== null) {
    const num =
      typeof rawMaxVerificationCalls === "number"
        ? rawMaxVerificationCalls
        : Number(String(rawMaxVerificationCalls).trim());
    if (Number.isInteger(num) && num > 0) {
      maxVerificationCalls = Math.min(num, MAX_VERIFICATION_CALLS_LIMIT);
    } else {
      console.warn(
        `[GateConfig] Invalid maxVerificationCalls value '${String(rawMaxVerificationCalls)}' (expected positive integer); ignoring.`,
      );
    }
  }

  const rawContextLines = root.contextLines ?? rawScannerObj?.contextLines ?? gateObj.contextLines;
  let contextLines: number | undefined = undefined;
  if (rawContextLines !== undefined && rawContextLines !== null) {
    const num =
      typeof rawContextLines === "number"
        ? rawContextLines
        : Number(String(rawContextLines).trim());
    if (Number.isInteger(num)) {
      if (num < MIN_CONTEXT_LINES) {
        console.warn(
          `[GateConfig] contextLines value ${num} is below minimum ${MIN_CONTEXT_LINES}; clamping to ${MIN_CONTEXT_LINES}.`,
        );
        contextLines = MIN_CONTEXT_LINES;
      } else if (num > MAX_CONTEXT_LINES) {
        console.warn(
          `[GateConfig] contextLines value ${num} exceeds maximum ${MAX_CONTEXT_LINES}; capping at ${MAX_CONTEXT_LINES}.`,
        );
        contextLines = MAX_CONTEXT_LINES;
      } else {
        contextLines = num;
      }
    } else {
      console.warn(
        `[GateConfig] Invalid contextLines value '${String(rawContextLines)}' (expected integer between ${MIN_CONTEXT_LINES} and ${MAX_CONTEXT_LINES}); ignoring.`,
      );
    }
  }

  const rawSuggestions =
    root.suggestions ??
    root.suggestedChanges ??
    (root as Record<string, unknown>).inlineComments ??
    gateObj.suggestions ??
    gateObj.suggestedChanges ??
    (gateObj as Record<string, unknown>).inlineComments;

  let suggestions: GateConfig["suggestions"] = undefined;
  if (rawSuggestions !== undefined) {
    if (typeof rawSuggestions === "boolean") {
      suggestions = rawSuggestions;
    } else if (
      typeof rawSuggestions === "object" &&
      rawSuggestions !== null &&
      !Array.isArray(rawSuggestions)
    ) {
      suggestions = rawSuggestions as {
        enabled?: boolean;
        maxSuggestions?: number;
        limit?: number;
        maxInlineComments?: number;
        maxComments?: number;
      };
    }
  }

  const rawRules = root.rules ?? gateObj.rules;
  const rawRulesObj =
    rawRules && typeof rawRules === "object" && !Array.isArray(rawRules)
      ? (rawRules as Record<string, unknown>)
      : undefined;

  let iacRulesEnabled: boolean | undefined = undefined;
  const rawIac = root.iac ?? gateObj.iac ?? rawRulesObj?.iac;
  if (rawIac === false) {
    iacRulesEnabled = false;
  } else if (typeof rawIac === "object" && rawIac !== null && !Array.isArray(rawIac)) {
    if ((rawIac as Record<string, unknown>).enabled === false) {
      iacRulesEnabled = false;
    }
  }

  let dependencyCveEnabled: boolean | undefined = undefined;
  const rawDepCve = root.dependencyCve ?? gateObj.dependencyCve ?? rawRulesObj?.dependencyCve;
  if (typeof rawDepCve === "boolean") {
    dependencyCveEnabled = rawDepCve;
  } else if (typeof rawDepCve === "object" && rawDepCve !== null && !Array.isArray(rawDepCve)) {
    if (typeof (rawDepCve as Record<string, unknown>).enabled === "boolean") {
      dependencyCveEnabled = (rawDepCve as Record<string, unknown>).enabled as boolean;
    }
  }

  let patternRulesEnabled: boolean | undefined = undefined;
  const rawPatterns =
    root.patterns ??
    (root as Record<string, unknown>).patternRules ??
    gateObj.patterns ??
    (gateObj as Record<string, unknown>).patternRules ??
    rawRulesObj?.patterns ??
    (rawRulesObj as Record<string, unknown>)?.patternRules;
  if (rawPatterns === false || gateObj.patternRulesEnabled === false) {
    patternRulesEnabled = false;
  } else if (
    typeof rawPatterns === "object" &&
    rawPatterns !== null &&
    !Array.isArray(rawPatterns)
  ) {
    if ((rawPatterns as Record<string, unknown>).enabled === false) {
      patternRulesEnabled = false;
    }
  }

  let unicodeRulesEnabled: boolean | undefined = undefined;
  const rawUnicode =
    root.unicode ??
    (root as Record<string, unknown>).unicodeRules ??
    gateObj.unicode ??
    (gateObj as Record<string, unknown>).unicodeRules ??
    rawRulesObj?.unicode ??
    (rawRulesObj as Record<string, unknown>)?.unicodeRules;
  if (rawUnicode === false || gateObj.unicodeRulesEnabled === false) {
    unicodeRulesEnabled = false;
  } else if (typeof rawUnicode === "object" && rawUnicode !== null && !Array.isArray(rawUnicode)) {
    if ((rawUnicode as Record<string, unknown>).enabled === false) {
      unicodeRulesEnabled = false;
    }
  }

  let ssrfRulesEnabled: boolean | undefined = undefined;
  const rawSsrf =
    root.ssrf ??
    (root as Record<string, unknown>).ssrfRules ??
    gateObj.ssrf ??
    (gateObj as Record<string, unknown>).ssrfRules ??
    rawRulesObj?.ssrf ??
    (rawRulesObj as Record<string, unknown>)?.ssrfRules;
  if (rawSsrf === false || gateObj.ssrfRulesEnabled === false) {
    ssrfRulesEnabled = false;
  } else if (typeof rawSsrf === "object" && rawSsrf !== null && !Array.isArray(rawSsrf)) {
    if ((rawSsrf as Record<string, unknown>).enabled === false) {
      ssrfRulesEnabled = false;
    }
  }

  let openRedirectRulesEnabled: boolean | undefined = undefined;
  const rawOpenRedirect =
    root.openRedirect ??
    (root as Record<string, unknown>).openRedirectRules ??
    gateObj.openRedirect ??
    (gateObj as Record<string, unknown>).openRedirectRules ??
    rawRulesObj?.openRedirect ??
    (rawRulesObj as Record<string, unknown>)?.openRedirectRules;
  if (rawOpenRedirect === false || gateObj.openRedirectRulesEnabled === false) {
    openRedirectRulesEnabled = false;
  } else if (
    typeof rawOpenRedirect === "object" &&
    rawOpenRedirect !== null &&
    !Array.isArray(rawOpenRedirect)
  ) {
    if ((rawOpenRedirect as Record<string, unknown>).enabled === false) {
      openRedirectRulesEnabled = false;
    }
  }

  let corsCookieRulesEnabled: boolean | undefined = undefined;
  const rawCorsCookie =
    root.corsCookie ??
    (root as Record<string, unknown>).corsCookieRules ??
    (root as Record<string, unknown>).cors ??
    gateObj.corsCookie ??
    (gateObj as Record<string, unknown>).corsCookieRules ??
    (gateObj as Record<string, unknown>).cors ??
    rawRulesObj?.corsCookie ??
    (rawRulesObj as Record<string, unknown>)?.corsCookieRules ??
    (rawRulesObj as Record<string, unknown>)?.cors;
  if (rawCorsCookie === false || gateObj.corsCookieRulesEnabled === false) {
    corsCookieRulesEnabled = false;
  } else if (
    typeof rawCorsCookie === "object" &&
    rawCorsCookie !== null &&
    !Array.isArray(rawCorsCookie)
  ) {
    if ((rawCorsCookie as Record<string, unknown>).enabled === false) {
      corsCookieRulesEnabled = false;
    }
  }

  let defaultCredentialRulesEnabled: boolean | undefined = undefined;
  const rawDefaultCreds =
    (root as Record<string, unknown>).defaultCredentials ??
    (root as Record<string, unknown>).defaultCredentialRules ??
    (gateObj as Record<string, unknown>).defaultCredentials ??
    (gateObj as Record<string, unknown>).defaultCredentialRules ??
    (rawRulesObj as Record<string, unknown>)?.defaultCredentials ??
    (rawRulesObj as Record<string, unknown>)?.defaultCredentialRules;
  if (rawDefaultCreds === false || gateObj.defaultCredentialRulesEnabled === false) {
    defaultCredentialRulesEnabled = false;
  } else if (
    typeof rawDefaultCreds === "object" &&
    rawDefaultCreds !== null &&
    !Array.isArray(rawDefaultCreds)
  ) {
    if ((rawDefaultCreds as Record<string, unknown>).enabled === false) {
      defaultCredentialRulesEnabled = false;
    }
  }

  let errorStackDebugRulesEnabled: boolean | undefined = undefined;
  const rawErrorStackDebug =
    root.errorStackDebug ??
    (root as Record<string, unknown>).errorStackDebugRules ??
    (root as Record<string, unknown>).errorStack ??
    (root as Record<string, unknown>).errorExposure ??
    gateObj.errorStackDebug ??
    (gateObj as Record<string, unknown>).errorStackDebugRules ??
    (gateObj as Record<string, unknown>).errorStack ??
    (gateObj as Record<string, unknown>).errorExposure ??
    rawRulesObj?.errorStackDebug ??
    (rawRulesObj as Record<string, unknown>)?.errorStackDebugRules ??
    (rawRulesObj as Record<string, unknown>)?.errorStack ??
    (rawRulesObj as Record<string, unknown>)?.errorExposure;
  if (rawErrorStackDebug === false || gateObj.errorStackDebugRulesEnabled === false) {
    errorStackDebugRulesEnabled = false;
  } else if (
    typeof rawErrorStackDebug === "object" &&
    rawErrorStackDebug !== null &&
    !Array.isArray(rawErrorStackDebug)
  ) {
    if ((rawErrorStackDebug as Record<string, unknown>).enabled === false) {
      errorStackDebugRulesEnabled = false;
    }
  }

  const unicodeAllowPatternsSet = new Set<string>();
  const collectAllowPatterns = (arr: unknown) => {
    if (Array.isArray(arr)) {
      for (const item of arr) {
        if (typeof item === "string" && item.trim()) {
          unicodeAllowPatternsSet.add(item.trim());
        }
      }
    }
  };
  if (typeof rawUnicode === "object" && rawUnicode !== null && !Array.isArray(rawUnicode)) {
    collectAllowPatterns((rawUnicode as Record<string, unknown>).allowPatterns);
    collectAllowPatterns((rawUnicode as Record<string, unknown>).allow);
  }
  collectAllowPatterns((root as Record<string, unknown>).unicodeAllowPatterns);
  collectAllowPatterns(gateObj.unicodeAllowPatterns);
  const unicodeAllowPatterns =
    unicodeAllowPatternsSet.size > 0 ? Array.from(unicodeAllowPatternsSet) : undefined;

  const disabledRulesSet = new Set<string>();
  const collectRules = (arr: unknown) => {
    if (Array.isArray(arr)) {
      for (const item of arr) {
        if (typeof item === "string" && item.trim()) {
          disabledRulesSet.add(item.trim());
        }
      }
    }
  };

  collectRules(root.disabledRules);
  collectRules(gateObj.disabledRules);
  collectRules(rawRulesObj?.disabled);
  collectRules(rawRulesObj?.disabledRules);

  if (typeof rawIac === "object" && rawIac !== null && !Array.isArray(rawIac)) {
    collectRules((rawIac as Record<string, unknown>).disabled);
    collectRules((rawIac as Record<string, unknown>).disabledRules);
  }

  if (typeof rawDepCve === "object" && rawDepCve !== null && !Array.isArray(rawDepCve)) {
    collectRules((rawDepCve as Record<string, unknown>).disabled);
    collectRules((rawDepCve as Record<string, unknown>).disabledRules);
  }

  if (typeof rawPatterns === "object" && rawPatterns !== null && !Array.isArray(rawPatterns)) {
    collectRules((rawPatterns as Record<string, unknown>).disabled);
    collectRules((rawPatterns as Record<string, unknown>).disabledRules);
  }

  if (typeof rawUnicode === "object" && rawUnicode !== null && !Array.isArray(rawUnicode)) {
    collectRules((rawUnicode as Record<string, unknown>).disabled);
    collectRules((rawUnicode as Record<string, unknown>).disabledRules);
  }

  if (typeof rawSsrf === "object" && rawSsrf !== null && !Array.isArray(rawSsrf)) {
    collectRules((rawSsrf as Record<string, unknown>).disabled);
    collectRules((rawSsrf as Record<string, unknown>).disabledRules);
  }

  if (
    typeof rawOpenRedirect === "object" &&
    rawOpenRedirect !== null &&
    !Array.isArray(rawOpenRedirect)
  ) {
    collectRules((rawOpenRedirect as Record<string, unknown>).disabled);
    collectRules((rawOpenRedirect as Record<string, unknown>).disabledRules);
  }

  if (
    typeof rawCorsCookie === "object" &&
    rawCorsCookie !== null &&
    !Array.isArray(rawCorsCookie)
  ) {
    collectRules((rawCorsCookie as Record<string, unknown>).disabled);
    collectRules((rawCorsCookie as Record<string, unknown>).disabledRules);
  }

  if (
    typeof rawDefaultCreds === "object" &&
    rawDefaultCreds !== null &&
    !Array.isArray(rawDefaultCreds)
  ) {
    collectRules((rawDefaultCreds as Record<string, unknown>).disabled);
    collectRules((rawDefaultCreds as Record<string, unknown>).disabledRules);
  }

  if (
    typeof rawErrorStackDebug === "object" &&
    rawErrorStackDebug !== null &&
    !Array.isArray(rawErrorStackDebug)
  ) {
    collectRules((rawErrorStackDebug as Record<string, unknown>).disabled);
    collectRules((rawErrorStackDebug as Record<string, unknown>).disabledRules);
  }

  if (rawRulesObj) {
    for (const [key, val] of Object.entries(rawRulesObj)) {
      if (
        val === false &&
        key !== "iac" &&
        key !== "dependencyCve" &&
        key !== "patterns" &&
        key !== "patternRules" &&
        key !== "unicode" &&
        key !== "unicodeRules" &&
        key !== "ssrf" &&
        key !== "ssrfRules" &&
        key !== "openRedirect" &&
        key !== "openRedirectRules"
      ) {
        disabledRulesSet.add(key);
      }
    }
  }

  const disabledRules = disabledRulesSet.size > 0 ? Array.from(disabledRulesSet) : undefined;

  const rawLicenses = root.licenses ?? gateObj.licenses ?? rawRulesObj?.licenses;
  let licenses: GateConfig["licenses"] = undefined;
  if (rawLicenses && typeof rawLicenses === "object" && !Array.isArray(rawLicenses)) {
    const licObj = rawLicenses as Record<string, unknown>;
    const allowArr = Array.isArray(licObj.allow)
      ? (licObj.allow as string[])
      : Array.isArray(licObj.allowList)
        ? (licObj.allowList as string[])
        : undefined;
    const denyArr = Array.isArray(licObj.deny)
      ? (licObj.deny as string[])
      : Array.isArray(licObj.denyList)
        ? (licObj.denyList as string[])
        : undefined;

    licenses = {
      ...(typeof licObj.enabled === "boolean" ? { enabled: licObj.enabled } : {}),
      ...(allowArr ? { allowList: allowArr.map(String) } : {}),
      ...(denyArr ? { denyList: denyArr.map(String) } : {}),
      ...(typeof licObj.reportUnknown === "boolean" ? { reportUnknown: licObj.reportUnknown } : {}),
      ...(licObj.packageOverrides && typeof licObj.packageOverrides === "object"
        ? { packageOverrides: licObj.packageOverrides as Record<string, string> }
        : {}),
    };
  }

  const parseOverrideBlock = (raw: unknown): BreakglassOverrideConfig | undefined => {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;
    const bgObj = raw as Record<string, unknown>;
    return {
      ...(typeof bgObj.enabled === "boolean" ? { enabled: bgObj.enabled } : {}),
      ...(typeof bgObj.label === "string" ? { label: bgObj.label.trim() } : {}),
      ...(Array.isArray(bgObj.labels) ? { labels: bgObj.labels.map(String) } : {}),
      ...(Array.isArray(bgObj.allowedRoles)
        ? { allowedRoles: bgObj.allowedRoles.map(String) }
        : {}),
      ...(Array.isArray(bgObj.allowedUsers)
        ? { allowedUsers: bgObj.allowedUsers.map(String) }
        : {}),
      ...(typeof bgObj.expiresInMinutes === "number"
        ? { expiresInMinutes: bgObj.expiresInMinutes }
        : {}),
      ...(typeof bgObj.revokeOnNewCommits === "boolean"
        ? { revokeOnNewCommits: bgObj.revokeOnNewCommits }
        : {}),
      ...(typeof bgObj.requireReason === "boolean" ? { requireReason: bgObj.requireReason } : {}),
    };
  };

  const breakglass = parseOverrideBlock(root.breakglass ?? gateObj.breakglass);
  const override = parseOverrideBlock(root.override ?? gateObj.override);

  const rawMaxInline =
    root.maxInlineComments ??
    gateObj.maxInlineComments ??
    (typeof rawSuggestions === "object" && rawSuggestions !== null
      ? ((rawSuggestions as Record<string, unknown>).maxInlineComments ??
        (rawSuggestions as Record<string, unknown>).maxComments)
      : undefined);

  let maxInlineComments: number | undefined = undefined;
  if (typeof rawMaxInline === "number" && Number.isInteger(rawMaxInline) && rawMaxInline > 0) {
    maxInlineComments = rawMaxInline;
  }

  // #2160: parse IaC exceptions per repository
  const rawIacObj =
    typeof root.iac === "object" && root.iac !== null && !Array.isArray(root.iac)
      ? (root.iac as Record<string, unknown>)
      : typeof rawRulesObj?.iac === "object" &&
          rawRulesObj.iac !== null &&
          !Array.isArray(rawRulesObj.iac)
        ? (rawRulesObj.iac as Record<string, unknown>)
        : undefined;

  const rawIacExceptions = rawIacObj?.exceptions ?? root.iacExceptions ?? gateObj.iacExceptions;

  const iacExceptions: IacExceptionConfig[] = [];
  if (Array.isArray(rawIacExceptions)) {
    for (const item of rawIacExceptions) {
      if (item && typeof item === "object") {
        const obj = item as Record<string, unknown>;
        const reason = typeof obj.reason === "string" ? obj.reason.trim() : "";
        if (reason) {
          iacExceptions.push({
            rule:
              typeof obj.rule === "string"
                ? obj.rule.trim()
                : typeof obj.ruleId === "string"
                  ? obj.ruleId.trim()
                  : undefined,
            file: typeof obj.file === "string" ? obj.file.trim() : undefined,
            path: typeof obj.path === "string" ? obj.path.trim() : undefined,
            line: typeof obj.line === "number" ? obj.line : undefined,
            lines: Array.isArray(obj.lines) ? (obj.lines as number[]) : undefined,
            reason,
          });
        }
      }
    }
  }

  // #2095: parse pullRequestReview configuration
  const rawReviewMode = root.pullRequestReview ?? gateObj.pullRequestReview;
  let pullRequestReview: GateConfig["pullRequestReview"] = undefined;
  if (rawReviewMode && typeof rawReviewMode === "object" && !Array.isArray(rawReviewMode)) {
    const rObj = rawReviewMode as Record<string, unknown>;
    pullRequestReview = {
      ...(typeof rObj.enabled === "boolean" ? { enabled: rObj.enabled } : {}),
      ...(rObj.blockedEvent === "COMMENT" || rObj.blockedEvent === "REQUEST_CHANGES"
        ? { blockedEvent: rObj.blockedEvent }
        : {}),
      ...(typeof rObj.dismissOnPass === "boolean" ? { dismissOnPass: rObj.dismissOnPass } : {}),
      ...(typeof rObj.blockedMessage === "string"
        ? { blockedMessage: rObj.blockedMessage.trim() }
        : {}),
      ...(typeof rObj.passedMessage === "string"
        ? { passedMessage: rObj.passedMessage.trim() }
        : {}),
    };
  }

  // #2166: parse framework policy presets (array of IDs or { [presetId]: boolean })
  const rawPresets = root.presets ?? gateObj.presets ?? rawRulesObj?.presets;
  let presets: GateConfig["presets"] = undefined;
  if (Array.isArray(rawPresets)) {
    presets = normalizePresetIds(
      rawPresets.filter((item): item is string => typeof item === "string"),
    );
  } else if (rawPresets && typeof rawPresets === "object") {
    const map: Record<string, boolean> = {};
    for (const [key, val] of Object.entries(rawPresets as Record<string, unknown>)) {
      if (typeof val === "boolean") {
        map[key.trim().toLowerCase()] = val;
      }
    }
    if (Object.keys(map).length > 0) {
      presets = map;
    }
  }

  // #2167: parse opt-in post-merge default-branch push scan settings
  const rawPostMergeScan =
    root.postMergeScan ??
    root.scanOnPush ??
    gateObj.postMergeScan ??
    gateObj.scanOnPush ??
    rawScannerObj?.postMergeScan ??
    rawScannerObj?.scanOnPush;
  const postMergeScan = typeof rawPostMergeScan === "boolean" ? rawPostMergeScan : undefined;

  const rawPostMerge = root.postMerge ?? gateObj.postMerge ?? rawScannerObj?.postMerge;
  let postMerge: GateConfig["postMerge"] = undefined;
  if (typeof rawPostMerge === "boolean") {
    postMerge = rawPostMerge;
  } else if (rawPostMerge && typeof rawPostMerge === "object" && !Array.isArray(rawPostMerge)) {
    const pmObj = rawPostMerge as Record<string, unknown>;
    if (typeof pmObj.enabled === "boolean") {
      postMerge = { enabled: pmObj.enabled };
    }
  }

  return {
    blockOn,
    reviewOn,
    overrides,
    ...(paths.length > 0 ? { paths } : {}),
    ...(policyScopes.length > 0 ? { policyScopes } : {}),
    minCommentConfidence,
    filterBlocking,
    ...(includeDefaults !== undefined ? { includeDefaults } : {}),
    ...(forceInclude.length > 0 ? { forceInclude } : {}),
    ...(timeoutBudget !== undefined ? { timeoutBudget, timeoutBudgetSeconds: timeoutBudget } : {}),
    ...(requestTimeout !== undefined
      ? { requestTimeout, requestTimeoutSeconds: requestTimeout }
      : {}),
    ...(skipDrafts !== undefined ? { skipDrafts } : {}),
    ...(skipAuthors && skipAuthors.length > 0 ? { skipAuthors } : {}),
    ...(verifyCritical !== undefined
      ? { verifyCritical, verifyCriticalFindings: verifyCritical }
      : {}),
    ...(maxVerificationCalls !== undefined ? { maxVerificationCalls } : {}),
    ...(contextLines !== undefined ? { contextLines } : {}),
    ...(suggestions !== undefined ? { suggestions } : {}),
    ...(maxInlineComments !== undefined ? { maxInlineComments } : {}),
    ...(iacRulesEnabled !== undefined ? { iacRulesEnabled } : {}),
    ...(dependencyCveEnabled !== undefined ? { dependencyCveEnabled } : {}),
    ...(patternRulesEnabled !== undefined ? { patternRulesEnabled } : {}),
    ...(unicodeRulesEnabled !== undefined ? { unicodeRulesEnabled } : {}),
    ...(unicodeAllowPatterns && unicodeAllowPatterns.length > 0 ? { unicodeAllowPatterns } : {}),
    ...(ssrfRulesEnabled !== undefined ? { ssrfRulesEnabled } : {}),
    ...(openRedirectRulesEnabled !== undefined ? { openRedirectRulesEnabled } : {}),
    ...(corsCookieRulesEnabled !== undefined ? { corsCookieRulesEnabled } : {}),
    ...(defaultCredentialRulesEnabled !== undefined ? { defaultCredentialRulesEnabled } : {}),
    ...(errorStackDebugRulesEnabled !== undefined ? { errorStackDebugRulesEnabled } : {}),
    ...(disabledRules && disabledRules.length > 0 ? { disabledRules } : {}),
    ...(licenses !== undefined ? { licenses } : {}),
    ...(iacExceptions.length > 0 ? { iacExceptions } : {}),
    ...(breakglass !== undefined ? { breakglass } : {}),
    ...(pullRequestReview !== undefined ? { pullRequestReview } : {}),
    ...(override !== undefined ? { override } : {}),
    ...(presets !== undefined ? { presets } : {}),
    ...(postMergeScan !== undefined ? { postMergeScan } : {}),
    ...(postMerge !== undefined ? { postMerge } : {}),
  };
}
