/**
 * Configuration for the server-side PR policy gate.
 *
 * Maintainers can configure the gate with `.secureflow.json` at the repository root,
 * read from the PR's base branch (never from the head branch).
 *
 * Implements Issue #1491 & #1470.
 */

import { parseSeverity, Severity } from "@/lib/severity";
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
import { DEFAULT_CLIENT_ENV_PREFIXES } from "@/lib/rules/client-env-rules";
import { normalizePresetIds } from "@/lib/policies/presets";
import {
  parseRuleDisableConfig,
  resolveRuleFamilyOptions,
  type RuleConfigWarning,
} from "@/lib/rules/disable-resolver";
import { DEFAULT_MAX_LINE_LENGTH, MIN_MAX_LINE_LENGTH } from "./long-line-guard";
import {
  locateExpressionStringsInJson,
  parseGateExpression,
  type GateExpressionAst,
} from "./gate-expression";

export { type PolicyScopeRule, type IacExceptionConfig, type RuleConfigWarning };
export { resolveRuleFamilyOptions };

/** Action taken when a gate expression matches a finding or PR (#3261). */
export type GateExpressionAction = "BLOCK" | "REVIEW" | "ALLOW";

/** A configured CEL-style gate expression rule in `.secureflow.json` (#3261). */
export interface GateExpressionRule {
  id?: string;
  name?: string;
  action: GateExpressionAction;
  expression: string;
  description?: string;
  ast?: GateExpressionAst;
}

/** Validation error reported when loading an invalid gate expression (#3261). */
export interface GateExpressionError {
  id?: string;
  name?: string;
  expression: string;
  /** 1-based line number in `.secureflow.json`. */
  line: number;
  /** 1-based column number in `.secureflow.json`. */
  column: number;
  message: string;
}

export const SECUREFLOW_CONFIG_FILE = ".secureflow.json";

/** Default PR label that skips SecureFlow scanning when present (#2369). */
export const DEFAULT_SKIP_LABEL = "skip-secureflow";

/** Default PR skip label aliases accepted unless overridden (#2369, #2501). */
export const DEFAULT_SKIP_LABELS = [DEFAULT_SKIP_LABEL, "secureflow-skip"] as const;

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

/** Default line proximity window for near-duplicate deterministic/model finding merging (#2926). */
export const DEFAULT_DEDUP_PROXIMITY_LINES = 5;

/** Minimum line proximity window (0 = exact line / overlapping spans only). */
export const MIN_DEDUP_PROXIMITY_LINES = 0;

/** Maximum line proximity window for near-duplicate merging. */
export const MAX_DEDUP_PROXIMITY_LINES = 500;

/**
 * Resolves the line proximity window used when clustering near-duplicate
 * deterministic and model findings sharing a CWE and file (#2926).
 */
export function resolveDedupProximityLines(
  configured?:
    | number
    | string
    | {
        dedupProximityLines?: number;
        mergeProximityLines?: number;
        dedup?: { proximityLines?: number };
        scanner?: { dedupProximityLines?: number; mergeProximityLines?: number };
        gate?: { dedupProximityLines?: number; mergeProximityLines?: number };
      }
    | null,
): number {
  let raw: unknown = configured;
  if (configured && typeof configured === "object") {
    raw =
      configured.dedupProximityLines ??
      configured.mergeProximityLines ??
      configured.dedup?.proximityLines ??
      configured.scanner?.dedupProximityLines ??
      configured.scanner?.mergeProximityLines ??
      configured.gate?.dedupProximityLines ??
      configured.gate?.mergeProximityLines;
  }
  const val =
    typeof raw === "number"
      ? raw
      : (raw ?? process.env.SCAN_DEDUP_PROXIMITY_LINES)?.toString().trim();
  if (val === undefined || val === null || val === "") {
    return DEFAULT_DEDUP_PROXIMITY_LINES;
  }
  const n = typeof val === "number" ? val : Number(val);
  if (!Number.isFinite(n) || !Number.isInteger(n)) {
    console.warn(
      `[GateConfig] Invalid dedupProximityLines value '${String(val)}' (expected integer between ${MIN_DEDUP_PROXIMITY_LINES} and ${MAX_DEDUP_PROXIMITY_LINES}); using default ${DEFAULT_DEDUP_PROXIMITY_LINES}.`,
    );
    return DEFAULT_DEDUP_PROXIMITY_LINES;
  }
  if (n < MIN_DEDUP_PROXIMITY_LINES) {
    console.warn(
      `[GateConfig] dedupProximityLines value ${n} is below minimum ${MIN_DEDUP_PROXIMITY_LINES}; clamping to ${MIN_DEDUP_PROXIMITY_LINES}.`,
    );
    return MIN_DEDUP_PROXIMITY_LINES;
  }
  if (n > MAX_DEDUP_PROXIMITY_LINES) {
    console.warn(
      `[GateConfig] dedupProximityLines value ${n} exceeds maximum ${MAX_DEDUP_PROXIMITY_LINES}; capping at ${MAX_DEDUP_PROXIMITY_LINES}.`,
    );
    return MAX_DEDUP_PROXIMITY_LINES;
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

/** Default per-rule execution timeout budget in milliseconds (#2925). */
export const DEFAULT_RULE_TIMEOUT_MS = 2_000;

/**
 * Resolves the per-rule execution time budget in milliseconds from configuration or environment (#2925).
 * Defaults to 2000ms.
 */
export function resolveRuleTimeoutMs(
  configured?:
    | number
    | string
    | {
        ruleTimeoutMs?: number;
        scanner?: { ruleTimeoutMs?: number };
        gate?: { ruleTimeoutMs?: number };
      }
    | null,
): number {
  let raw: unknown = configured;
  if (configured && typeof configured === "object") {
    raw =
      configured.ruleTimeoutMs ??
      configured.scanner?.ruleTimeoutMs ??
      configured.gate?.ruleTimeoutMs;
  }
  const val =
    typeof raw === "number" ? raw : (raw ?? process.env.SCAN_RULE_TIMEOUT_MS)?.toString().trim();
  const n = val ? Number(val) : NaN;
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : DEFAULT_RULE_TIMEOUT_MS;
}

/** Gate threshold level including NONE (which turns that gate level off). */
export type GateLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "NONE";

/** Gate evaluation dimension: original severity (default) or computed 0–100 risk score (#3265). */
export type GateMode = "severity" | "risk_score";

export const DEFAULT_GATE_MODE: GateMode = "severity";
export const DEFAULT_RISK_GATE_BLOCK_SCORE = 80;
export const DEFAULT_RISK_GATE_REVIEW_SCORE = 50;

/** Type-specific override configuration. */
export interface GateOverride {
  type: string;
  blockOn?: GateLevel;
  reviewOn?: GateLevel;
  blockScore?: number | null;
  reviewScore?: number | null;
}

/** Path-scoped gate rule (#1557). The first matching rule in file order wins per key. */
export interface GatePathRule {
  glob: string;
  blockOn?: GateLevel;
  reviewOn?: GateLevel;
  blockScore?: number | null;
  reviewScore?: number | null;
}

export interface ConfidenceConfig {
  minCommentConfidence?: ConfidenceLevel;
  minBlockingConfidence?: ConfidenceLevel;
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
  mode?: GateMode;
  blockOn: GateLevel;
  reviewOn: GateLevel;
  blockScore?: number | null;
  reviewScore?: number | null;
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
  /** Maximum line length before lines are skipped for regex rules (#2920). */
  maxLineLength?: number;
  /** Maximum total rendered diff size in chars across the PR before excess files are skipped (#2508). */
  maxDiffSize?: number;
  /** Maximum per-chunk diff size in chars (#2508). */
  chunkSize?: number;
  /** Maximum per-chunk token budget (#2508). */
  maxChunkTokens?: number;
  ruleTimeoutMs?: number;
  dedupProximityLines?: number;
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
  /** Post a PR comment when a scan finishes with zero findings (#2721). Defaults to true. */
  commentOnClean?: boolean;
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
  weakCryptoRulesEnabled?: boolean;
  redosRulesEnabled?: boolean;
  pathTraversalRulesEnabled?: boolean;
  /** Toggle deterministic JWT misuse security rules (#2134). Default true. */
  jwtRulesEnabled?: boolean;
  /** Maximum allowed JWT expiry duration in seconds (#2134). Default 86400 (24h). */
  jwtMaxExpirySeconds?: number;
  licenseRulesEnabled?: boolean;
  obfuscationRulesEnabled?: boolean;
  outboundRulesEnabled?: boolean;
  sensitiveFileRulesEnabled?: boolean;
  dependencyRulesEnabled?: boolean;
  workflowRulesEnabled?: boolean;
  /** Toggle deterministic package/container registry publish token rules (#2992). Default true. */
  registryTokenRulesEnabled?: boolean;
  /** Toggle deterministic AI platform API key rules (#2993). Default true. */
  aiPlatformKeyRulesEnabled?: boolean;
  /** Toggle deterministic monitoring/analytics admin key rules (#2994). Default true. */
  monitoringKeyRulesEnabled?: boolean;
  /** Toggle deterministic pre-signed storage URL & SAS token rules (#2995). Default true. */
  presignedUrlRulesEnabled?: boolean;
  /** Toggle deterministic source map (.map sourcesContent) scanning (#2996). Default true. */
  sourceMapRulesEnabled?: boolean;
  /** Toggle deterministic IDE launch & settings config secret scanning (#2997). Default true. */
  ideConfigRulesEnabled?: boolean;
  /** Toggle deterministic committed log & debug output secret scanning (#2998). Default true. */
  logFileRulesEnabled?: boolean;
  /** Toggle deterministic Arduino/ESP32 WiFi, MQTT & Home Assistant secrets.yaml rules (#3073). Default true. */
  iotEmbeddedRulesEnabled?: boolean;
  /** Toggle deterministic data science, W&B, Comet, MLflow & .Renviron credential rules (#3074). Default true. */
  dataScienceRulesEnabled?: boolean;
  /** Toggle deterministic legacy mail/LDAP/FTP/rsync/curl credential rules (#3075). Default true. */
  legacyCredentialRulesEnabled?: boolean;
  /** Toggle deterministic committed shell & editor history file scanning (#3076). Default true. */
  historyFileRulesEnabled?: boolean;
  /** Toggle deterministic Nginx & Apache web server config rules (#2999). Default true. */
  webserverRulesEnabled?: boolean;
  /** Toggle deterministic Docker & Kubernetes registry auth config rules (#3061). Default true. */
  dockerAuthRulesEnabled?: boolean;
  /** Toggle deterministic mass assignment rules (#3191). Default true. */
  massAssignmentRulesEnabled?: boolean;
  /** Toggle deterministic unauthenticated mutating route rules (#3192). Default true. */
  missingAuthRouteRulesEnabled?: boolean;
  /** Custom auth helper names allowed for route auth checks (#3192). */
  missingAuthRouteHelpers?: string[];
  /** Toggle deterministic WebSocket CSWSH origin & auth rules (#3194). Default true. */
  websocketRulesEnabled?: boolean;
  /** Toggle deterministic AndroidManifest.xml security rules (#3195). Default true. */
  androidManifestRulesEnabled?: boolean;
  /** Toggle deterministic dependency confusion & registry configuration rules (#3198). Default true. */
  dependencyConfusionRulesEnabled?: boolean;
  /** Toggle deterministic password manager export rules (#3062). Default true. */
  passwordManagerRulesEnabled?: boolean;
  /** Allowlisted sample/template paths for password manager exports (#3062). */
  passwordManagerAllowlist?: string[];
  /** Toggle deterministic PST, MBOX & EML mail archive scanning (#3063). Default true. */
  mailArchiveRulesEnabled?: boolean;
  /** Warnings for unknown rule IDs or keys detected when parsing config (#2915). */
  ruleConfigWarnings?: RuleConfigWarning[];
  /** Optional sandboxed CEL-style gate expression rules (#3261). */
  expressions?: GateExpressionRule[];
  /** Validation errors reported when parsing invalid gate expressions (#3261). */
  expressionErrors?: GateExpressionError[];
  /** Toggle deterministic Jupyter Notebook (.ipynb) secret rules (#2833). Default true. */
  notebookRulesEnabled?: boolean;
  /** Toggle deterministic API collection & HAR security rules (#2836). Default true. */
  apiCollectionHarRulesEnabled?: boolean;
  /** Toggle deterministic PII & privacy detectors (#2837). Default true. */
  piiRulesEnabled?: boolean;
  /** Configurable severity for PII & privacy detectors (#2837). Default HIGH. */
  piiSeverity?: Severity;
  /** Toggle deterministic GraphQL security rules (#2838). Default true. */
  graphqlRulesEnabled?: boolean;
  /** Toggle deterministic CI pipeline security rules (#2839). Default true. */
  ciPipelineRulesEnabled?: boolean;
  /** Toggle deterministic client-exposed env prefix secret detection rules (#2840). Default true. */
  clientEnvRulesEnabled?: boolean;
  /** Configured client-exposed environment variable prefixes (#2840). */
  clientEnvPrefixes?: string[];
  /** Toggle deterministic git submodule & gitlink security rules (#2846). Default true. */
  submoduleRulesEnabled?: boolean;
  /** Allowlisted submodule hosts (empty = require review on new/changed submodules) (#2846). */
  submoduleAllowedHosts?: string[];
  /** Toggle deterministic Ansible & Serverless security rules (#2848). Default true. */
  ansibleServerlessRulesEnabled?: boolean;
  /** Toggle deterministic extended cloud provider credential rules (#2988). Default true. */
  cloudProviderRulesEnabled?: boolean;
  /** Allowlisted example keys for extended cloud provider detectors (#2988). */
  cloudProviderAllowlist?: string[];
  /** Toggle deterministic business SaaS API token rules (#2989). Default true. */
  saasTokenRulesEnabled?: boolean;
  /** Toggle deterministic payment gateway live/sandbox secret rules (#2990). Default true. */
  paymentGatewayRulesEnabled?: boolean;
  /** Toggle deterministic SQL/CSV user dump password hash rules (#3064). Default true. */
  userDumpRulesEnabled?: boolean;
  /** Toggle deterministic framework config credential rules (#3065). Default true. */
  frameworkConfigRulesEnabled?: boolean;
  /** Toggle deterministic social & gaming platform secret rules (#3067). Default true. */
  socialGamingRulesEnabled?: boolean;
  /** Toggle deterministic application framework session & encryption secret rules (#3066). Default true. */
  frameworkSecretRulesEnabled?: boolean;
  /** Toggle deterministic Apple .p8, Google OAuth & Firebase Admin credential file rules (#3068). Default true. */
  credentialFileRulesEnabled?: boolean;
  /** Toggle deterministic DNS & CDN token rules (#3069). Default true. */
  dnsCdnRulesEnabled?: boolean;
  /** Toggle deterministic broker & search engine credential rules (#3070). Default true. */
  brokerSearchRulesEnabled?: boolean;
  /** Toggle deterministic auth provider & CMS secret rules (#3071). Default true. */
  authCmsSecretRulesEnabled?: boolean;
  /** Toggle deterministic cryptocurrency exchange API credential rules (#3072). Default true. */
  cryptoExchangeRulesEnabled?: boolean;
  /** Toggle deterministic data platform & analytics credential rules (#2991). Default true. */
  dataPlatformRulesEnabled?: boolean;
  /** Toggle deterministic gRPC transport & auth rules (#3000). Default true. */
  grpcRulesEnabled?: boolean;
  /** Allowlisted gRPC target host/port patterns (#3000). */
  grpcAllowedTargets?: string[];
  /** Controls loopback gRPC address behavior: `"downgrade"` (default, LOW severity) or `"skip"` (#3000). */
  grpcLoopbackBehavior?: "downgrade" | "skip";
  /** Skip test files during gRPC rule inspection (#3000). Default false. */
  grpcAllowTestFiles?: boolean;
  licenses?: LicenseComplianceConfig;
  iacExceptions?: IacExceptionConfig[];
  breakglass?: BreakglassOverrideConfig;
  override?: BreakglassOverrideConfig;
  postMergeScan?: boolean;
  postMerge?: boolean | { enabled?: boolean };
  requestChangesOnCritical?: boolean;
  pullRequestReview?: {
    enabled?: boolean;
    triggerOn?: "CRITICAL" | "BLOCKED";
    blockedEvent?: "REQUEST_CHANGES" | "COMMENT";
    dismissOnPass?: boolean;
    blockedMessage?: string;
    passedMessage?: string;
  };
  statusLabelsEnabled?: boolean;
  statusLabels?:
    | boolean
    | {
        enabled?: boolean;
        labels?: {
          blocked?: string;
          warnings?: string;
          clean?: string;
        };
      };
  commitEmailCheckEnabled?: boolean;
  commitEmail?:
    | boolean
    | {
        enabled?: boolean;
        allowedDomains?: string[];
        severity?: string;
        includePrivateRepos?: boolean;
      };
  presets?: string[] | Record<string, boolean>;
  /** Minimum similar dismissals required before suggesting a pattern suppression/downgrade (#3264). */
  dismissalSuggestionThreshold?: number;
  /** Opt-in deterministic codemod autofix settings per repository and per rule (#3263). */
  autofix?: AutofixConfig;
}

export interface AutofixConfig {
  enabled: boolean;
  enabledRules: string[];
  labels?: string[];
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
  notebook?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  apiCollectionHar?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  pii?:
    | boolean
    | {
        enabled?: boolean;
        severity?: Severity | string;
        disabled?: string[];
        disabledRules?: string[];
      };
  graphql?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  ciPipelines?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  clientEnv?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
        prefixes?: string[];
        additionalPrefixes?: string[];
      };
  cloudProviders?:
    | boolean
    | {
        enabled?: boolean;
        allowlist?: string[];
        disabled?: string[];
        disabledRules?: string[];
      };
  saasTokens?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  paymentGateways?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  userDumps?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  frameworkConfig?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  socialGaming?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  frameworkSecrets?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  credentialFiles?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  dnsCdn?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  brokerSearch?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  authCmsSecrets?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  cryptoExchanges?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  dataPlatforms?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  registryTokens?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  aiPlatformKeys?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  monitoringKeys?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  presignedUrls?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  sourceMaps?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  ideConfig?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  logFiles?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  iotEmbedded?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  dataScience?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  legacyCredentials?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  historyFiles?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  webserver?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  dockerAuth?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  missingAuthRoute?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
        authHelpers?: string[];
        helpers?: string[];
      };
  websocket?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  androidManifest?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  dependencyConfusion?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  massAssignment?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  passwordManagers?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
        allowlist?: string[];
      };
  mailArchives?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  grpc?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
        allowedTargets?: string[];
        allowlist?: string[];
        loopbackBehavior?: "downgrade" | "skip";
        skipLoopback?: boolean;
        allowLoopback?: boolean;
        allowTestFiles?: boolean;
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
  notebook?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  apiCollectionHar?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  pii?:
    | boolean
    | {
        enabled?: boolean;
        severity?: Severity | string;
        disabled?: string[];
        disabledRules?: string[];
      };
  graphql?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  ciPipelines?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  clientEnv?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
        prefixes?: string[];
        additionalPrefixes?: string[];
      };
  cloudProviders?:
    | boolean
    | {
        enabled?: boolean;
        allowlist?: string[];
        disabled?: string[];
        disabledRules?: string[];
      };
  saasTokens?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  paymentGateways?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  userDumps?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  frameworkConfig?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  socialGaming?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  frameworkSecrets?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  credentialFiles?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  dnsCdn?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  brokerSearch?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  authCmsSecrets?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  cryptoExchanges?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  dataPlatforms?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  registryTokens?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  aiPlatformKeys?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  monitoringKeys?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  presignedUrls?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  sourceMaps?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  ideConfig?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  logFiles?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  iotEmbedded?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  dataScience?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  legacyCredentials?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  historyFiles?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  webserver?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  dockerAuth?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  missingAuthRoute?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
        authHelpers?: string[];
        helpers?: string[];
      };
  websocket?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  androidManifest?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  dependencyConfusion?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  massAssignment?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  passwordManagers?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
        allowlist?: string[];
      };
  mailArchives?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
      };
  grpc?:
    | boolean
    | {
        enabled?: boolean;
        disabled?: string[];
        disabledRules?: string[];
        allowedTargets?: string[];
        allowlist?: string[];
        loopbackBehavior?: "downgrade" | "skip";
        skipLoopback?: boolean;
        allowLoopback?: boolean;
        allowTestFiles?: boolean;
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
  commentOnClean?: boolean;
  statusLabelsEnabled?: boolean;
  statusLabels?:
    | boolean
    | {
        enabled?: boolean;
        blocked?: string;
        warnings?: string;
        clean?: string;
        labels?: {
          blocked?: string;
          warnings?: string;
          clean?: string;
        };
      };
  commitEmailCheckEnabled?: boolean;
  commitEmail?:
    | boolean
    | {
        enabled?: boolean;
        allowedDomains?: string[];
        allowDomains?: string[];
        severity?: string;
        includePrivateRepos?: boolean;
      };
  contextLines?: number;
  maxLineLength?: number;
  maxDiffSize?: number;
  maxDiffChars?: number;
  chunkSize?: number;
  maxChunkChars?: number;
  maxChunkTokens?: number;
  dedupProximityLines?: number;
  scanner?: {
    timeoutBudget?: number;
    timeoutBudgetSeconds?: number;
    requestTimeout?: number;
    requestTimeoutSeconds?: number;
    verifyCritical?: boolean;
    verifyCriticalFindings?: boolean;
    maxVerificationCalls?: number;
    contextLines?: number;
    maxLineLength?: number;
    maxDiffSize?: number;
    maxDiffChars?: number;
    chunkSize?: number;
    maxChunkChars?: number;
    maxChunkTokens?: number;
    ruleTimeoutMs?: number;
    dedupProximityLines?: number;
    mergeProximityLines?: number;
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
  mode: DEFAULT_GATE_MODE,
  blockOn: "CRITICAL",
  reviewOn: "MEDIUM",
  overrides: [],
  minCommentConfidence: DEFAULT_MIN_COMMENT_CONFIDENCE,
  filterBlocking: false,
};

/** Helper to parse a gate evaluation mode (`severity` default or `risk_score`). */
export function parseGateMode(value: unknown): GateMode | null {
  if (typeof value !== "string") return null;
  const normalized = value
    .trim()
    .toLowerCase()
    .replace(/[\s-]+/g, "_");
  if (normalized === "severity") return "severity";
  if (
    normalized === "risk_score" ||
    normalized === "riskscore" ||
    normalized === "risk" ||
    normalized === "score"
  ) {
    return "risk_score";
  }
  return null;
}

/** Helper to parse a risk-score gate threshold (0–100, or `null` / `"NONE"` to disable). */
export function parseGateScore(value: unknown): number | null | undefined {
  if (value === null) return null;
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed) return undefined;
    if (trimmed.toUpperCase() === "NONE") return null;
    const numeric = Number(trimmed);
    if (Number.isFinite(numeric) && numeric >= 0 && numeric <= 100) {
      return Math.round(numeric);
    }
    return undefined;
  }
  if (typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 100) {
    return Math.round(value);
  }
  return undefined;
}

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
  const sameMode = (gate.mode ?? DEFAULT_GATE_MODE) === DEFAULT_GATE_MODE;
  const sameBlock = gate.blockOn === DEFAULT_GATE_CONFIG.blockOn;
  const sameReview = gate.reviewOn === DEFAULT_GATE_CONFIG.reviewOn;
  const sameRiskScores = gate.blockScore === undefined && gate.reviewScore === undefined;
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
  // #2131: weak cryptography rules checks
  const sameWeakCrypto =
    gate.weakCryptoRulesEnabled === undefined || gate.weakCryptoRulesEnabled === true;
  // #2132: ReDoS rules checks
  const sameRedos = gate.redosRulesEnabled === undefined || gate.redosRulesEnabled === true;
  // #2133: path traversal and zip slip rules checks
  const samePathTraversal =
    gate.pathTraversalRulesEnabled === undefined || gate.pathTraversalRulesEnabled === true;
  // #2134: JWT misuse rules checks
  const sameJwt =
    (gate.jwtRulesEnabled === undefined || gate.jwtRulesEnabled === true) &&
    (gate.jwtMaxExpirySeconds === undefined ||
      gate.jwtMaxExpirySeconds === DEFAULT_JWT_MAX_EXPIRY_SECONDS);
  const noUnicodeAllowPatterns =
    !gate.unicodeAllowPatterns || gate.unicodeAllowPatterns.length === 0;
  const noDisabledRules = !gate.disabledRules || gate.disabledRules.length === 0;
  // #3261: a config with gate expressions (or invalid expression errors) is not the default gate.
  const noExpressions = !gate.expressions || gate.expressions.length === 0;
  const noExpressionErrors = !gate.expressionErrors || gate.expressionErrors.length === 0;

  return (
    sameMode &&
    sameBlock &&
    sameReview &&
    sameRiskScores &&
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
    sameWeakCrypto &&
    sameRedos &&
    samePathTraversal &&
    sameJwt &&
    noUnicodeAllowPatterns &&
    noDisabledRules &&
    noExpressions &&
    noExpressionErrors
  );
}

/**
 * Formats a single-line summary of the gate configuration for check-run summaries.
 * e.g. "Gate: block on HIGH+, review on MEDIUM+ (from base branch)"
 */
export function formatGateSummaryLine(gate?: GateConfig | null): string | null {
  if (!gate || isDefaultGate(gate)) return null;

  const parts: string[] = [];
  if (gate.mode === "risk_score") {
    const effBlock =
      gate.blockScore === undefined ? DEFAULT_RISK_GATE_BLOCK_SCORE : gate.blockScore;
    const effReview =
      gate.reviewScore === undefined ? DEFAULT_RISK_GATE_REVIEW_SCORE : gate.reviewScore;
    parts.push("risk score mode");
    parts.push(effBlock === null ? "block off" : `block on score >= ${effBlock}`);
    parts.push(effReview === null ? "review off" : `review on score >= ${effReview}`);
  } else {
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

  // #3261: tell the reader that gate expression rules are active.
  const expressionCount = gate.expressions?.length ?? 0;
  if (expressionCount > 0) {
    parts.push(`${expressionCount} expression rule${expressionCount === 1 ? "" : "s"} active`);
  }

  return `Gate: ${parts.join(", ")} (from base branch)`;
}

function normalizeGateExpressionAction(raw: unknown): GateExpressionAction | null {
  if (typeof raw !== "string") return null;
  const upper = raw.trim().toUpperCase().replace(/\s+/g, "_");
  if (upper === "BLOCK" || upper === "BLOCKED") return "BLOCK";
  if (upper === "REVIEW" || upper === "REVIEW_REQUIRED") return "REVIEW";
  if (upper === "ALLOW" || upper === "PASS" || upper === "IGNORE" || upper === "SKIP") {
    return "ALLOW";
  }
  return null;
}

/**
 * Formats invalid `.secureflow.json` gate expression errors for Check Run notices (#3261).
 */
export function formatGateExpressionErrorsNotice(
  errors?: readonly GateExpressionError[],
): string | undefined {
  if (!errors || errors.length === 0) return undefined;
  const lines = errors.map((err) => {
    const label = err.name || err.id;
    const prefix = label ? `\`${label}\` ` : "";
    return `- ${prefix}(line ${err.line}, column ${err.column}): ${err.message}`;
  });
  return `⚠️ Invalid gate expression(s) in \`${SECUREFLOW_CONFIG_FILE}\`:\n${lines.join("\n")}`;
}

function parseGateExpressionRules(
  rawEntries: unknown,
  rawJson: string,
): { expressions: GateExpressionRule[]; errors: GateExpressionError[] } {
  const expressions: GateExpressionRule[] = [];
  const errors: GateExpressionError[] = [];

  if (rawEntries === undefined || rawEntries === null) {
    return { expressions, errors };
  }

  if (!Array.isArray(rawEntries)) {
    console.warn(`[GateConfig] 'gate.expressions' in ${SECUREFLOW_CONFIG_FILE} must be an array.`);
    errors.push({
      expression: "",
      line: 1,
      column: 1,
      message: "'gate.expressions' must be an array",
    });
    return { expressions, errors };
  }

  const occurrences = locateExpressionStringsInJson(rawJson);
  const usedOccurrenceIndices = new Set<number>();

  const findLocation = (exprValue: string): { line: number; column: number } => {
    for (let idx = 0; idx < occurrences.length; idx++) {
      if (!usedOccurrenceIndices.has(idx) && occurrences[idx]!.value === exprValue) {
        usedOccurrenceIndices.add(idx);
        return { line: occurrences[idx]!.line, column: occurrences[idx]!.column };
      }
    }
    return { line: 1, column: 1 };
  };

  for (let i = 0; i < rawEntries.length; i++) {
    const item = rawEntries[i];
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      console.warn(`[GateConfig] gate.expressions[${i}] must be an object; skipping.`);
      errors.push({
        expression: "",
        line: 1,
        column: 1,
        message: `gate.expressions[${i}] must be an object`,
      });
      continue;
    }

    const obj = item as Record<string, unknown>;
    const id = typeof obj.id === "string" && obj.id.trim() ? obj.id.trim() : undefined;
    const name = typeof obj.name === "string" && obj.name.trim() ? obj.name.trim() : undefined;
    const description =
      typeof obj.description === "string" && obj.description.trim()
        ? obj.description.trim()
        : undefined;

    const rawExpr = obj.expression ?? obj.condition ?? obj.when ?? obj.expr;
    if (typeof rawExpr !== "string") {
      console.warn(
        `[GateConfig] gate.expressions[${i}] is missing a string 'expression' field; skipping.`,
      );
      errors.push({
        ...(id ? { id } : {}),
        ...(name ? { name } : {}),
        expression: "",
        line: 1,
        column: 1,
        message: `gate.expressions[${i}] is missing a string 'expression' field`,
      });
      continue;
    }

    const loc = findLocation(rawExpr);
    const parsedExpr = parseGateExpression(rawExpr, {
      baseLine: loc.line,
      baseColumn: loc.column,
    });
    if (!parsedExpr.ok) {
      console.warn(
        `[GateConfig] Invalid gate expression at line ${parsedExpr.error.line}, column ${parsedExpr.error.column}: ${parsedExpr.error.message}`,
      );
      errors.push({
        ...(id ? { id } : {}),
        ...(name ? { name } : {}),
        expression: rawExpr,
        line: parsedExpr.error.line,
        column: parsedExpr.error.column,
        message: parsedExpr.error.message,
      });
      continue;
    }

    const action = normalizeGateExpressionAction(
      obj.action ?? obj.effect ?? obj.verdict ?? "BLOCK",
    );
    if (!action) {
      const msg = `Invalid gate expression action '${String(obj.action)}'; expected BLOCK, REVIEW, or ALLOW`;
      console.warn(`[GateConfig] ${msg} (line ${loc.line}, column ${loc.column})`);
      errors.push({
        ...(id ? { id } : {}),
        ...(name ? { name } : {}),
        expression: rawExpr,
        line: loc.line,
        column: loc.column,
        message: msg,
      });
      continue;
    }

    expressions.push({
      ...(id ? { id } : {}),
      ...(name ? { name } : {}),
      action,
      expression: rawExpr,
      ...(description ? { description } : {}),
      ast: parsedExpr.ast,
    });
  }

  return { expressions, errors };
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

  const rawBlockScore = rule.blockScore ?? rule.blockAtScore ?? rule.minBlockScore;
  if (rawBlockScore !== undefined) {
    const parsedScore = parseGateScore(rawBlockScore);
    if (parsedScore === undefined) {
      console.warn(
        `[GateConfig] ${label} has invalid blockScore '${String(rawBlockScore)}'; skipping this rule.`,
      );
      return null;
    }
    parsedRule.blockScore = parsedScore;
  }

  const rawReviewScore = rule.reviewScore ?? rule.reviewAtScore ?? rule.minReviewScore;
  if (rawReviewScore !== undefined) {
    const parsedScore = parseGateScore(rawReviewScore);
    if (parsedScore === undefined) {
      console.warn(
        `[GateConfig] ${label} has invalid reviewScore '${String(rawReviewScore)}'; skipping this rule.`,
      );
      return null;
    }
    parsedRule.reviewScore = parsedScore;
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

  const rawMode = gateObj.mode ?? gateObj.gateMode;
  let mode: GateMode = DEFAULT_GATE_MODE;
  if (rawMode !== undefined) {
    const parsedMode = parseGateMode(rawMode);
    if (parsedMode !== null) {
      mode = parsedMode;
    } else {
      console.warn(
        `[GateConfig] Unknown gate mode '${String(rawMode)}'; using default ${DEFAULT_GATE_MODE}.`,
      );
    }
  }

  const rawBlockScore = gateObj.blockScore ?? gateObj.blockAtScore ?? gateObj.minBlockScore;
  let blockScore: number | null | undefined;
  if (rawBlockScore !== undefined) {
    const parsed = parseGateScore(rawBlockScore);
    if (parsed !== undefined) {
      blockScore = parsed;
    } else {
      console.warn(
        `[GateConfig] Invalid blockScore '${String(rawBlockScore)}'; using default ${DEFAULT_RISK_GATE_BLOCK_SCORE}.`,
      );
    }
  }

  const rawReviewScore = gateObj.reviewScore ?? gateObj.reviewAtScore ?? gateObj.minReviewScore;
  let reviewScore: number | null | undefined;
  if (rawReviewScore !== undefined) {
    const parsed = parseGateScore(rawReviewScore);
    if (parsed !== undefined) {
      reviewScore = parsed;
    } else {
      console.warn(
        `[GateConfig] Invalid reviewScore '${String(rawReviewScore)}'; using default ${DEFAULT_RISK_GATE_REVIEW_SCORE}.`,
      );
    }
  }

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
        const rawOvBlockScore = ov.blockScore ?? ov.blockAtScore ?? ov.minBlockScore;
        const rawOvReviewScore = ov.reviewScore ?? ov.reviewAtScore ?? ov.minReviewScore;
        const ovBlock = rawOvBlock !== undefined ? parseGateLevel(rawOvBlock) : undefined;
        const ovReview = rawOvReview !== undefined ? parseGateLevel(rawOvReview) : undefined;
        const ovBlockScore =
          rawOvBlockScore !== undefined ? parseGateScore(rawOvBlockScore) : undefined;
        const ovReviewScore =
          rawOvReviewScore !== undefined ? parseGateScore(rawOvReviewScore) : undefined;

        overrides.push({
          type: ov.type.trim(),
          ...(ovBlock !== null && ovBlock !== undefined ? { blockOn: ovBlock } : {}),
          ...(ovReview !== null && ovReview !== undefined ? { reviewOn: ovReview } : {}),
          ...(ovBlockScore !== undefined ? { blockScore: ovBlockScore } : {}),
          ...(ovReviewScore !== undefined ? { reviewScore: ovReviewScore } : {}),
        });
      }
    }
  }

  const paths = parsePathRules(gateObj.paths);
  const rawExpressions =
    gateObj.expressions ??
    (Array.isArray(gateObj.rules) ? gateObj.rules : undefined) ??
    root.expressions;
  const { expressions: gateExpressions, errors: gateExpressionErrors } = parseGateExpressionRules(
    rawExpressions,
    rawJson,
  );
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

  const rawMinBlockingConfidence =
    rawConfidenceObj?.minBlockingConfidence ??
    root.minBlockingConfidence ??
    gateObj.minBlockingConfidence;

  let minBlockingConfidence: ConfidenceLevel | undefined;
  if (rawMinBlockingConfidence !== undefined) {
    const parsedBlockingConf = parseConfidence(rawMinBlockingConfidence);
    if (parsedBlockingConf !== null) {
      minBlockingConfidence = parsedBlockingConf;
    } else {
      console.warn(
        `[GateConfig] Unknown minBlockingConfidence '${String(rawMinBlockingConfidence)}'; using default ${minCommentConfidence}.`,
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

  const rawCommentOnClean = root.commentOnClean ?? gateObj.commentOnClean;
  let commentOnClean: boolean | undefined = undefined;
  if (rawCommentOnClean !== undefined) {
    if (typeof rawCommentOnClean === "boolean") {
      commentOnClean = rawCommentOnClean;
    } else {
      console.warn(
        `[GateConfig] Unknown commentOnClean value '${String(rawCommentOnClean)}' (expected boolean); ignoring.`,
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
  const rawMaxLineLength =
    root.maxLineLength ?? rawScannerObj?.maxLineLength ?? gateObj.maxLineLength;
  let maxLineLength: number | undefined = undefined;
  if (rawMaxLineLength !== undefined && rawMaxLineLength !== null) {
    const num =
      typeof rawMaxLineLength === "number"
        ? rawMaxLineLength
        : Number(String(rawMaxLineLength).trim());
    if (Number.isInteger(num) && num >= MIN_MAX_LINE_LENGTH) {
      maxLineLength = num;
    } else {
      console.warn(
        `[GateConfig] Invalid maxLineLength value '${String(rawMaxLineLength)}' (expected integer >= ${MIN_MAX_LINE_LENGTH}); using default ${DEFAULT_MAX_LINE_LENGTH}.`,
      );
    }
  }

  const parsePositiveConfigInt = (rawVal: unknown, fieldName: string): number | undefined => {
    if (rawVal === undefined || rawVal === null) return undefined;
    const num = typeof rawVal === "number" ? rawVal : Number(String(rawVal).trim());
    if (Number.isInteger(num) && num > 0) {
      return num;
    }
    console.warn(
      `[GateConfig] Invalid ${fieldName} value '${String(rawVal)}' (expected positive integer); ignoring.`,
    );
    return undefined;
  };

  const maxDiffSize = parsePositiveConfigInt(
    root.maxDiffSize ??
      root.maxDiffChars ??
      rawScannerObj?.maxDiffSize ??
      rawScannerObj?.maxDiffChars ??
      gateObj.maxDiffSize ??
      gateObj.maxDiffChars,
    "maxDiffSize",
  );
  const chunkSize = parsePositiveConfigInt(
    root.chunkSize ??
      root.maxChunkChars ??
      rawScannerObj?.chunkSize ??
      rawScannerObj?.maxChunkChars ??
      gateObj.chunkSize ??
      gateObj.maxChunkChars,
    "chunkSize",
  );
  const maxChunkTokens = parsePositiveConfigInt(
    root.maxChunkTokens ?? rawScannerObj?.maxChunkTokens ?? gateObj.maxChunkTokens,
    "maxChunkTokens",
  );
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

  const rawRuleTimeoutMs =
    root.ruleTimeoutMs ?? rawScannerObj?.ruleTimeoutMs ?? gateObj.ruleTimeoutMs;
  let ruleTimeoutMs: number | undefined = undefined;
  if (rawRuleTimeoutMs !== undefined && rawRuleTimeoutMs !== null) {
    const num =
      typeof rawRuleTimeoutMs === "number"
        ? rawRuleTimeoutMs
        : Number(String(rawRuleTimeoutMs).trim());
    if (Number.isInteger(num) && num > 0) {
      ruleTimeoutMs = num;
    } else {
      console.warn(
        `[GateConfig] Invalid ruleTimeoutMs value '${String(rawRuleTimeoutMs)}' (expected positive integer ms); ignoring.`,
      );
    }
  }

  const rawDedupObj =
    root.dedup && typeof root.dedup === "object" && !Array.isArray(root.dedup)
      ? (root.dedup as Record<string, unknown>)
      : undefined;
  const rawDedupProximityLines =
    root.dedupProximityLines ??
    root.mergeProximityLines ??
    rawDedupObj?.proximityLines ??
    rawScannerObj?.dedupProximityLines ??
    rawScannerObj?.mergeProximityLines ??
    gateObj.dedupProximityLines ??
    gateObj.mergeProximityLines;
  let dedupProximityLines: number | undefined = undefined;
  if (rawDedupProximityLines !== undefined && rawDedupProximityLines !== null) {
    const num =
      typeof rawDedupProximityLines === "number"
        ? rawDedupProximityLines
        : Number(String(rawDedupProximityLines).trim());
    if (Number.isInteger(num)) {
      if (num < MIN_DEDUP_PROXIMITY_LINES) {
        console.warn(
          `[GateConfig] dedupProximityLines value ${num} is below minimum ${MIN_DEDUP_PROXIMITY_LINES}; clamping to ${MIN_DEDUP_PROXIMITY_LINES}.`,
        );
        dedupProximityLines = MIN_DEDUP_PROXIMITY_LINES;
      } else if (num > MAX_DEDUP_PROXIMITY_LINES) {
        console.warn(
          `[GateConfig] dedupProximityLines value ${num} exceeds maximum ${MAX_DEDUP_PROXIMITY_LINES}; capping at ${MAX_DEDUP_PROXIMITY_LINES}.`,
        );
        dedupProximityLines = MAX_DEDUP_PROXIMITY_LINES;
      } else {
        dedupProximityLines = num;
      }
    } else {
      console.warn(
        `[GateConfig] Invalid dedupProximityLines value '${String(rawDedupProximityLines)}' (expected integer between ${MIN_DEDUP_PROXIMITY_LINES} and ${MAX_DEDUP_PROXIMITY_LINES}); ignoring.`,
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

  const ruleDisable = parseRuleDisableConfig(root, gateObj, rawRulesObj);
  for (const warning of ruleDisable.warnings) {
    console.warn(`[GateConfig] ${warning.message}`);
  }

  const iacRulesEnabled = ruleDisable.familyEnabled.iac;
  const dependencyCveEnabled = ruleDisable.familyEnabled.dependencyCve;
  const patternRulesEnabled = ruleDisable.familyEnabled.patterns;
  const unicodeRulesEnabled = ruleDisable.familyEnabled.unicode;
  const ssrfRulesEnabled = ruleDisable.familyEnabled.ssrf;
  const openRedirectRulesEnabled = ruleDisable.familyEnabled.openRedirect;
  const corsCookieRulesEnabled = ruleDisable.familyEnabled.corsCookie;
  const defaultCredentialRulesEnabled = ruleDisable.familyEnabled.defaultCredentials;
  const errorStackDebugRulesEnabled = ruleDisable.familyEnabled.errorStackDebug;
  const weakCryptoRulesEnabled = ruleDisable.familyEnabled.weakCrypto;
  const redosRulesEnabled = ruleDisable.familyEnabled.redos;
  const pathTraversalRulesEnabled = ruleDisable.familyEnabled.pathTraversal;
  const jwtRulesEnabled = ruleDisable.familyEnabled.jwt;
  const licenseRulesEnabled = ruleDisable.familyEnabled.licenses;
  const obfuscationRulesEnabled = ruleDisable.familyEnabled.obfuscation;
  const outboundRulesEnabled = ruleDisable.familyEnabled.outbound;
  const sensitiveFileRulesEnabled = ruleDisable.familyEnabled.sensitiveFile;
  const dependencyRulesEnabled = ruleDisable.familyEnabled.dependency;
  const workflowRulesEnabled = ruleDisable.familyEnabled.workflow;
  const cloudProviderRulesEnabled = ruleDisable.familyEnabled.cloudProviders;

  let cloudProviderAllowlist: string[] | undefined = undefined;
  const rawCloudProviders = ruleDisable.rawFamilyValues.cloudProviders;
  if (
    rawCloudProviders &&
    typeof rawCloudProviders === "object" &&
    !Array.isArray(rawCloudProviders)
  ) {
    const cpObj = rawCloudProviders as Record<string, unknown>;
    if (Array.isArray(cpObj.allowlist)) {
      cloudProviderAllowlist = cpObj.allowlist
        .filter((v): v is string => typeof v === "string")
        .map((v) => v.trim())
        .filter(Boolean);
    }
  }
  const saasTokenRulesEnabled = ruleDisable.familyEnabled.saasTokens;
  const paymentGatewayRulesEnabled = ruleDisable.familyEnabled.paymentGateways;
  const userDumpRulesEnabled = ruleDisable.familyEnabled.userDumps;
  const frameworkConfigRulesEnabled = ruleDisable.familyEnabled.frameworkConfig;
  const socialGamingRulesEnabled = ruleDisable.familyEnabled.socialGaming;
  const frameworkSecretRulesEnabled = ruleDisable.familyEnabled.frameworkSecrets;
  const credentialFileRulesEnabled = ruleDisable.familyEnabled.credentialFiles;
  const dnsCdnRulesEnabled = ruleDisable.familyEnabled.dnsCdn;
  const brokerSearchRulesEnabled = ruleDisable.familyEnabled.brokerSearch;
  const authCmsSecretRulesEnabled = ruleDisable.familyEnabled.authCmsSecrets;
  const cryptoExchangeRulesEnabled = ruleDisable.familyEnabled.cryptoExchanges;
  const dataPlatformRulesEnabled = ruleDisable.familyEnabled.dataPlatforms;
  const registryTokenRulesEnabled = ruleDisable.familyEnabled.registryTokens;
  const aiPlatformKeyRulesEnabled = ruleDisable.familyEnabled.aiPlatformKeys;
  const monitoringKeyRulesEnabled = ruleDisable.familyEnabled.monitoringKeys;
  const presignedUrlRulesEnabled = ruleDisable.familyEnabled.presignedUrls;
  const sourceMapRulesEnabled = ruleDisable.familyEnabled.sourceMaps;
  const ideConfigRulesEnabled = ruleDisable.familyEnabled.ideConfig;
  const logFileRulesEnabled = ruleDisable.familyEnabled.logFiles;
  const iotEmbeddedRulesEnabled = ruleDisable.familyEnabled.iotEmbedded;
  const dataScienceRulesEnabled = ruleDisable.familyEnabled.dataScience;
  const legacyCredentialRulesEnabled = ruleDisable.familyEnabled.legacyCredentials;
  const historyFileRulesEnabled = ruleDisable.familyEnabled.historyFiles;
  const webserverRulesEnabled = ruleDisable.familyEnabled.webserver;
  const dockerAuthRulesEnabled = ruleDisable.familyEnabled.dockerAuth;
  const massAssignmentRulesEnabled = ruleDisable.familyEnabled.massAssignment;
  const missingAuthRouteRulesEnabled = ruleDisable.familyEnabled.missingAuthRoute;
  let missingAuthRouteHelpers: string[] | undefined = undefined;
  const rawMissingAuthRoute = ruleDisable.rawFamilyValues.missingAuthRoute;
  if (
    rawMissingAuthRoute &&
    typeof rawMissingAuthRoute === "object" &&
    !Array.isArray(rawMissingAuthRoute)
  ) {
    const marObj = rawMissingAuthRoute as Record<string, unknown>;
    const rawList = Array.isArray(marObj.authHelpers)
      ? marObj.authHelpers
      : Array.isArray(marObj.helpers)
        ? marObj.helpers
        : undefined;
    if (rawList) {
      missingAuthRouteHelpers = rawList
        .filter((v): v is string => typeof v === "string")
        .map((v) => v.trim())
        .filter(Boolean);
    }
  }
  const websocketRulesEnabled = ruleDisable.familyEnabled.websocket;
  const androidManifestRulesEnabled = ruleDisable.familyEnabled.androidManifest;
  const dependencyConfusionRulesEnabled = ruleDisable.familyEnabled.dependencyConfusion;
  const passwordManagerRulesEnabled = ruleDisable.familyEnabled.passwordManagers;
  let passwordManagerAllowlist: string[] | undefined = undefined;
  const rawPasswordManagers = ruleDisable.rawFamilyValues.passwordManagers;
  if (
    rawPasswordManagers &&
    typeof rawPasswordManagers === "object" &&
    !Array.isArray(rawPasswordManagers)
  ) {
    const pmObj = rawPasswordManagers as Record<string, unknown>;
    if (Array.isArray(pmObj.allowlist)) {
      passwordManagerAllowlist = pmObj.allowlist
        .filter((v): v is string => typeof v === "string")
        .map((v) => v.trim())
        .filter(Boolean);
    }
  }
  const mailArchiveRulesEnabled = ruleDisable.familyEnabled.mailArchives;
  const grpcRulesEnabled = ruleDisable.familyEnabled.grpc;

  let jwtMaxExpirySeconds: number | undefined = undefined;
  const rawJwt = ruleDisable.rawFamilyValues.jwt;
  if (rawJwt && typeof rawJwt === "object" && !Array.isArray(rawJwt)) {
    const jwtObj = rawJwt as Record<string, unknown>;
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

  // #2833: rules.notebook / notebookRules configuration
  let notebookRulesEnabled: boolean | undefined = undefined;
  const rawNotebook =
    root.notebook ??
    (root as Record<string, unknown>).notebooks ??
    (root as Record<string, unknown>).notebookRules ??
    gateObj.notebook ??
    (gateObj as Record<string, unknown>).notebooks ??
    (gateObj as Record<string, unknown>).notebookRules ??
    rawRulesObj?.notebook ??
    (rawRulesObj as Record<string, unknown>)?.notebooks ??
    (rawRulesObj as Record<string, unknown>)?.notebookRules;
  if (rawNotebook === false || gateObj.notebookRulesEnabled === false) {
    notebookRulesEnabled = false;
  } else if (rawNotebook === true) {
    notebookRulesEnabled = true;
  } else if (rawNotebook && typeof rawNotebook === "object" && !Array.isArray(rawNotebook)) {
    const nbObj = rawNotebook as Record<string, unknown>;
    if (typeof nbObj.enabled === "boolean") {
      notebookRulesEnabled = nbObj.enabled;
    }
  }

  // #2836: rules.apiCollectionHar / apiCollectionHarRules configuration
  let apiCollectionHarRulesEnabled: boolean | undefined = undefined;
  const rawApiCollectionHar =
    root.apiCollectionHar ??
    (root as Record<string, unknown>).apiCollectionHarRules ??
    gateObj.apiCollectionHar ??
    (gateObj as Record<string, unknown>).apiCollectionHarRules ??
    rawRulesObj?.apiCollectionHar ??
    (rawRulesObj as Record<string, unknown>)?.apiCollectionHarRules;
  if (rawApiCollectionHar === false || gateObj.apiCollectionHarRulesEnabled === false) {
    apiCollectionHarRulesEnabled = false;
  } else if (rawApiCollectionHar === true) {
    apiCollectionHarRulesEnabled = true;
  } else if (
    rawApiCollectionHar &&
    typeof rawApiCollectionHar === "object" &&
    !Array.isArray(rawApiCollectionHar)
  ) {
    const achObj = rawApiCollectionHar as Record<string, unknown>;
    if (typeof achObj.enabled === "boolean") {
      apiCollectionHarRulesEnabled = achObj.enabled;
    }
  }

  // #2837: rules.pii / piiRules configuration
  let piiRulesEnabled: boolean | undefined = undefined;
  let piiSeverity: Severity | undefined = undefined;
  const rawPii =
    root.pii ??
    (root as Record<string, unknown>).privacy ??
    (root as Record<string, unknown>).piiRules ??
    gateObj.pii ??
    (gateObj as Record<string, unknown>).privacy ??
    (gateObj as Record<string, unknown>).piiRules ??
    rawRulesObj?.pii ??
    (rawRulesObj as Record<string, unknown>)?.privacy ??
    (rawRulesObj as Record<string, unknown>)?.piiRules;
  if (rawPii === false || gateObj.piiRulesEnabled === false) {
    piiRulesEnabled = false;
  } else if (rawPii === true) {
    piiRulesEnabled = true;
  } else if (rawPii && typeof rawPii === "object" && !Array.isArray(rawPii)) {
    const piiObj = rawPii as Record<string, unknown>;
    if (typeof piiObj.enabled === "boolean") {
      piiRulesEnabled = piiObj.enabled;
    }
    if (typeof piiObj.severity === "string" && piiObj.severity.trim()) {
      const parsedSev = parseSeverity(piiObj.severity.trim());
      if (parsedSev) piiSeverity = parsedSev;
    }
  }
  const rawPiiSeverity = (root as Record<string, unknown>).piiSeverity ?? gateObj.piiSeverity;
  if (typeof rawPiiSeverity === "string" && rawPiiSeverity.trim() && !piiSeverity) {
    const parsedSev = parseSeverity(rawPiiSeverity.trim());
    if (parsedSev) piiSeverity = parsedSev;
  }

  // #2838: rules.graphql / graphqlRules configuration
  let graphqlRulesEnabled: boolean | undefined = undefined;
  const rawGraphql =
    root.graphql ??
    (root as Record<string, unknown>).graphqlRules ??
    gateObj.graphql ??
    (gateObj as Record<string, unknown>).graphqlRules ??
    rawRulesObj?.graphql ??
    (rawRulesObj as Record<string, unknown>)?.graphqlRules;
  if (rawGraphql === false || gateObj.graphqlRulesEnabled === false) {
    graphqlRulesEnabled = false;
  } else if (rawGraphql === true) {
    graphqlRulesEnabled = true;
  } else if (rawGraphql && typeof rawGraphql === "object" && !Array.isArray(rawGraphql)) {
    const gqlObj = rawGraphql as Record<string, unknown>;
    if (typeof gqlObj.enabled === "boolean") {
      graphqlRulesEnabled = gqlObj.enabled;
    }
  }

  // #2839: rules.ciPipelines / ciPipelineRules configuration
  let ciPipelineRulesEnabled: boolean | undefined = undefined;
  const rawCiPipelines =
    root.ciPipelines ??
    (root as Record<string, unknown>).ciPipelineRules ??
    gateObj.ciPipelines ??
    (gateObj as Record<string, unknown>).ciPipelineRules ??
    rawRulesObj?.ciPipelines ??
    (rawRulesObj as Record<string, unknown>)?.ciPipelineRules;
  if (rawCiPipelines === false || gateObj.ciPipelineRulesEnabled === false) {
    ciPipelineRulesEnabled = false;
  } else if (rawCiPipelines === true) {
    ciPipelineRulesEnabled = true;
  } else if (
    rawCiPipelines &&
    typeof rawCiPipelines === "object" &&
    !Array.isArray(rawCiPipelines)
  ) {
    const ciObj = rawCiPipelines as Record<string, unknown>;
    if (typeof ciObj.enabled === "boolean") {
      ciPipelineRulesEnabled = ciObj.enabled;
    }
  }

  // #2840: rules.clientEnv / clientEnvPrefixes configuration
  let clientEnvRulesEnabled: boolean | undefined = undefined;
  const clientEnvPrefixesSet = new Set<string>();
  const collectClientPrefixes = (arr: unknown) => {
    if (Array.isArray(arr)) {
      for (const item of arr) {
        if (typeof item === "string" && item.trim()) {
          clientEnvPrefixesSet.add(item.trim());
        }
      }
    }
  };

  const rawClientEnv =
    root.clientEnv ??
    (root as Record<string, unknown>).clientEnvRules ??
    gateObj.clientEnv ??
    (gateObj as Record<string, unknown>).clientEnvRules ??
    rawRulesObj?.clientEnv ??
    (rawRulesObj as Record<string, unknown>)?.clientEnvRules;

  if (rawClientEnv === false || gateObj.clientEnvRulesEnabled === false) {
    clientEnvRulesEnabled = false;
  } else if (rawClientEnv === true) {
    clientEnvRulesEnabled = true;
  } else if (rawClientEnv && typeof rawClientEnv === "object" && !Array.isArray(rawClientEnv)) {
    const ceObj = rawClientEnv as Record<string, unknown>;
    if (typeof ceObj.enabled === "boolean") {
      clientEnvRulesEnabled = ceObj.enabled;
    }
    if (Array.isArray(ceObj.prefixes)) {
      collectClientPrefixes(ceObj.prefixes);
    } else if (Array.isArray(ceObj.additionalPrefixes)) {
      for (const defPrefix of DEFAULT_CLIENT_ENV_PREFIXES) {
        clientEnvPrefixesSet.add(defPrefix);
      }
    }
    if (Array.isArray(ceObj.additionalPrefixes)) {
      collectClientPrefixes(ceObj.additionalPrefixes);
    }
  }
  collectClientPrefixes((root as Record<string, unknown>).clientEnvPrefixes);
  collectClientPrefixes(gateObj.clientEnvPrefixes);
  collectClientPrefixes((rawRulesObj as Record<string, unknown>)?.clientEnvPrefixes);
  const clientEnvPrefixes =
    clientEnvPrefixesSet.size > 0 ? Array.from(clientEnvPrefixesSet) : undefined;

  // #2846: rules.submodules / rules.submodule configuration
  let submoduleRulesEnabled: boolean | undefined = undefined;
  const submoduleAllowedHostsSet = new Set<string>();
  const rawSubmodules = rawRulesObj?.submodules ?? rawRulesObj?.submodule;
  if (typeof rawSubmodules === "boolean") {
    submoduleRulesEnabled = rawSubmodules;
  } else if (rawSubmodules && typeof rawSubmodules === "object" && !Array.isArray(rawSubmodules)) {
    const subObj = rawSubmodules as Record<string, unknown>;
    if (typeof subObj.enabled === "boolean") {
      submoduleRulesEnabled = subObj.enabled;
    }
    const rawAllow = subObj.allowedHosts ?? subObj.allowHosts;
    if (Array.isArray(rawAllow)) {
      for (const item of rawAllow) {
        if (typeof item === "string" && item.trim()) {
          submoduleAllowedHostsSet.add(item.trim().toLowerCase());
        }
      }
    }
  }
  const submoduleAllowedHosts =
    submoduleAllowedHostsSet.size > 0 ? Array.from(submoduleAllowedHostsSet) : undefined;

  // #2848: rules.ansible / rules.serverless / rules.ansibleServerless configuration
  let ansibleServerlessRulesEnabled: boolean | undefined = undefined;
  const rawAnsibleServerless =
    rawRulesObj?.ansibleServerless ?? rawRulesObj?.ansible ?? rawRulesObj?.serverless;
  if (typeof rawAnsibleServerless === "boolean") {
    ansibleServerlessRulesEnabled = rawAnsibleServerless;
  } else if (
    rawAnsibleServerless &&
    typeof rawAnsibleServerless === "object" &&
    !Array.isArray(rawAnsibleServerless)
  ) {
    const asObj = rawAnsibleServerless as Record<string, unknown>;
    if (typeof asObj.enabled === "boolean") {
      ansibleServerlessRulesEnabled = asObj.enabled;
    }
  }

  // #3000: rules.grpc configuration
  const grpcAllowedTargetsSet = new Set<string>();
  const collectGrpcTargets = (arr: unknown) => {
    if (Array.isArray(arr)) {
      for (const item of arr) {
        if (typeof item === "string" && item.trim()) {
          grpcAllowedTargetsSet.add(item.trim());
        }
      }
    }
  };
  let grpcLoopbackBehavior: "downgrade" | "skip" | undefined = undefined;
  let grpcAllowTestFiles: boolean | undefined = undefined;
  const rawGrpc = ruleDisable.rawFamilyValues.grpc;
  if (rawGrpc && typeof rawGrpc === "object" && !Array.isArray(rawGrpc)) {
    const grpcObj = rawGrpc as Record<string, unknown>;
    collectGrpcTargets(grpcObj.allowedTargets);
    collectGrpcTargets(grpcObj.allowlist);
    if (grpcObj.loopbackBehavior === "skip" || grpcObj.loopbackBehavior === "downgrade") {
      grpcLoopbackBehavior = grpcObj.loopbackBehavior;
    } else if (grpcObj.skipLoopback === true || grpcObj.allowLoopback === true) {
      grpcLoopbackBehavior = "skip";
    }
    if (typeof grpcObj.allowTestFiles === "boolean") {
      grpcAllowTestFiles = grpcObj.allowTestFiles;
    }
  }
  collectGrpcTargets((root as Record<string, unknown>).grpcAllowedTargets);
  collectGrpcTargets(gateObj.grpcAllowedTargets);
  const grpcAllowedTargets =
    grpcAllowedTargetsSet.size > 0 ? Array.from(grpcAllowedTargetsSet) : undefined;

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
  const rawUnicode = ruleDisable.rawFamilyValues.unicode;
  if (typeof rawUnicode === "object" && rawUnicode !== null && !Array.isArray(rawUnicode)) {
    collectAllowPatterns((rawUnicode as Record<string, unknown>).allowPatterns);
    collectAllowPatterns((rawUnicode as Record<string, unknown>).allow);
  }
  collectAllowPatterns((root as Record<string, unknown>).unicodeAllowPatterns);
  collectAllowPatterns(gateObj.unicodeAllowPatterns);
  const unicodeAllowPatterns =
    unicodeAllowPatternsSet.size > 0 ? Array.from(unicodeAllowPatternsSet) : undefined;

  const disabledRules =
    ruleDisable.disabledRules.length > 0 ? ruleDisable.disabledRules : undefined;
  const ruleConfigWarnings = ruleDisable.warnings.length > 0 ? ruleDisable.warnings : undefined;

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

  // #2095, #2728: parse pullRequestReview and requestChangesOnCritical configuration
  const rawRequestChangesOnCritical =
    root.requestChangesOnCritical ?? gateObj.requestChangesOnCritical;
  const requestChangesOnCritical =
    typeof rawRequestChangesOnCritical === "boolean" ? rawRequestChangesOnCritical : undefined;

  const rawReviewMode = root.pullRequestReview ?? gateObj.pullRequestReview;
  let pullRequestReview: GateConfig["pullRequestReview"] = undefined;
  if (rawReviewMode && typeof rawReviewMode === "object" && !Array.isArray(rawReviewMode)) {
    const rObj = rawReviewMode as Record<string, unknown>;
    const rawTrigger =
      typeof rObj.triggerOn === "string" ? rObj.triggerOn.trim().toUpperCase() : undefined;
    pullRequestReview = {
      ...(typeof rObj.enabled === "boolean" ? { enabled: rObj.enabled } : {}),
      ...(rawTrigger === "CRITICAL" || rawTrigger === "BLOCKED"
        ? { triggerOn: rawTrigger as "CRITICAL" | "BLOCKED" }
        : {}),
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
  } else if (requestChangesOnCritical !== undefined) {
    pullRequestReview = {
      enabled: requestChangesOnCritical,
      triggerOn: "CRITICAL",
      dismissOnPass: true,
    };
  }

  // #2727: parse pull request status labels configuration (opt-in, off by default)
  const rawStatusLabelsEnabled = root.statusLabelsEnabled ?? gateObj.statusLabelsEnabled;
  let statusLabelsEnabled: boolean | undefined = undefined;
  if (rawStatusLabelsEnabled !== undefined) {
    if (typeof rawStatusLabelsEnabled === "boolean") {
      statusLabelsEnabled = rawStatusLabelsEnabled;
    } else {
      console.warn(
        `[GateConfig] Unknown statusLabelsEnabled value '${String(rawStatusLabelsEnabled)}' (expected boolean); ignoring.`,
      );
    }
  }

  const rawStatusLabels = root.statusLabels ?? gateObj.statusLabels;
  let statusLabels: GateConfig["statusLabels"] = undefined;
  if (typeof rawStatusLabels === "boolean") {
    statusLabels = rawStatusLabels;
  } else if (
    rawStatusLabels &&
    typeof rawStatusLabels === "object" &&
    !Array.isArray(rawStatusLabels)
  ) {
    const sObj = rawStatusLabels as Record<string, unknown>;
    const rawNested =
      sObj.labels && typeof sObj.labels === "object" && !Array.isArray(sObj.labels)
        ? (sObj.labels as Record<string, unknown>)
        : {};
    const blockedName =
      typeof rawNested.blocked === "string" && rawNested.blocked.trim()
        ? rawNested.blocked.trim()
        : typeof sObj.blocked === "string" && sObj.blocked.trim()
          ? sObj.blocked.trim()
          : undefined;
    const warningsName =
      typeof rawNested.warnings === "string" && rawNested.warnings.trim()
        ? rawNested.warnings.trim()
        : typeof sObj.warnings === "string" && sObj.warnings.trim()
          ? sObj.warnings.trim()
          : undefined;
    const cleanName =
      typeof rawNested.clean === "string" && rawNested.clean.trim()
        ? rawNested.clean.trim()
        : typeof sObj.clean === "string" && sObj.clean.trim()
          ? sObj.clean.trim()
          : undefined;

    const labels =
      blockedName || warningsName || cleanName
        ? {
            ...(blockedName ? { blocked: blockedName } : {}),
            ...(warningsName ? { warnings: warningsName } : {}),
            ...(cleanName ? { clean: cleanName } : {}),
          }
        : undefined;

    statusLabels = {
      ...(typeof sObj.enabled === "boolean" ? { enabled: sObj.enabled } : {}),
      ...(labels ? { labels } : {}),
    };
  }

  // #3001: parse commit email privacy check configuration (opt-in, off by default)
  const rawCommitEmailCheckEnabled =
    root.commitEmailCheckEnabled ?? gateObj.commitEmailCheckEnabled;
  let commitEmailCheckEnabled: boolean | undefined = undefined;
  if (rawCommitEmailCheckEnabled !== undefined) {
    if (typeof rawCommitEmailCheckEnabled === "boolean") {
      commitEmailCheckEnabled = rawCommitEmailCheckEnabled;
    } else {
      console.warn(
        `[GateConfig] Unknown commitEmailCheckEnabled value '${String(rawCommitEmailCheckEnabled)}' (expected boolean); ignoring.`,
      );
    }
  }

  const rawCommitEmail =
    root.commitEmail ??
    gateObj.commitEmail ??
    (rawRulesObj as Record<string, unknown> | undefined)?.commitEmail;
  let commitEmail: GateConfig["commitEmail"] = undefined;
  if (typeof rawCommitEmail === "boolean") {
    commitEmail = rawCommitEmail;
  } else if (
    rawCommitEmail &&
    typeof rawCommitEmail === "object" &&
    !Array.isArray(rawCommitEmail)
  ) {
    const ceObj = rawCommitEmail as Record<string, unknown>;
    const rawDomains = Array.isArray(ceObj.allowedDomains)
      ? ceObj.allowedDomains
      : Array.isArray(ceObj.allowDomains)
        ? ceObj.allowDomains
        : undefined;
    const allowedDomains = rawDomains
      ? Array.from(
          new Set(
            rawDomains
              .filter((d): d is string => typeof d === "string")
              .map((d) => d.trim().replace(/^@+/, "").replace(/\.+$/, "").toLowerCase())
              .filter((d) => d.includes(".")),
          ),
        )
      : undefined;

    commitEmail = {
      ...(typeof ceObj.enabled === "boolean" ? { enabled: ceObj.enabled } : {}),
      ...(allowedDomains && allowedDomains.length > 0 ? { allowedDomains } : {}),
      ...(typeof ceObj.severity === "string" ? { severity: ceObj.severity } : {}),
      ...(typeof ceObj.includePrivateRepos === "boolean"
        ? { includePrivateRepos: ceObj.includePrivateRepos }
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

  const rawTriageObj =
    root.triage && typeof root.triage === "object" && !Array.isArray(root.triage)
      ? (root.triage as Record<string, unknown>)
      : undefined;
  const rawSuggestionThreshold =
    rawTriageObj?.suggestionThreshold ??
    rawTriageObj?.dismissalSuggestionThreshold ??
    root.dismissalSuggestionThreshold ??
    gateObj.dismissalSuggestionThreshold;
  let dismissalSuggestionThreshold: number | undefined;
  if (rawSuggestionThreshold !== undefined) {
    const parsedThreshold =
      typeof rawSuggestionThreshold === "number"
        ? Math.floor(rawSuggestionThreshold)
        : Number(rawSuggestionThreshold);
    if (Number.isFinite(parsedThreshold) && parsedThreshold >= 2 && parsedThreshold <= 100) {
      dismissalSuggestionThreshold = parsedThreshold;
    } else {
      console.warn(
        `[GateConfig] Invalid dismissalSuggestionThreshold '${String(rawSuggestionThreshold)}'; ignoring.`,
      );
    }
  }

  const rawAutofix = root.autofix ?? gateObj.autofix;
  let autofix: AutofixConfig | undefined;
  if (rawAutofix && typeof rawAutofix === "object" && !Array.isArray(rawAutofix)) {
    const afObj = rawAutofix as Record<string, unknown>;
    const enabled = afObj.enabled === true;
    const ruleSet = new Set<string>();
    const rawEnabledRules = afObj.enabledRules ?? afObj.rules;
    if (Array.isArray(rawEnabledRules)) {
      for (const r of rawEnabledRules) {
        if (typeof r === "string" && r.trim()) {
          ruleSet.add(r.trim().toUpperCase());
        }
      }
    } else if (rawEnabledRules && typeof rawEnabledRules === "object") {
      for (const [k, v] of Object.entries(rawEnabledRules as Record<string, unknown>)) {
        if (v === true && k.trim()) {
          ruleSet.add(k.trim().toUpperCase());
        }
      }
    }
    const labels = Array.isArray(afObj.labels)
      ? afObj.labels
          .filter((l): l is string => typeof l === "string" && l.trim().length > 0)
          .map((l) => l.trim())
      : undefined;
    autofix = {
      enabled,
      enabledRules: Array.from(ruleSet),
      ...(labels && labels.length > 0 ? { labels } : {}),
    };
  }

  return {
    ...(mode !== DEFAULT_GATE_MODE ? { mode } : {}),
    blockOn,
    reviewOn,
    ...(blockScore !== undefined ? { blockScore } : {}),
    ...(reviewScore !== undefined ? { reviewScore } : {}),
    overrides,
    ...(paths.length > 0 ? { paths } : {}),
    ...(policyScopes.length > 0 ? { policyScopes } : {}),
    minCommentConfidence,
    ...(minBlockingConfidence !== undefined ? { minBlockingConfidence } : {}),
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
    ...(commentOnClean !== undefined ? { commentOnClean } : {}),
    ...(verifyCritical !== undefined
      ? { verifyCritical, verifyCriticalFindings: verifyCritical }
      : {}),
    ...(maxVerificationCalls !== undefined ? { maxVerificationCalls } : {}),
    ...(contextLines !== undefined ? { contextLines } : {}),
    ...(maxLineLength !== undefined ? { maxLineLength } : {}),
    ...(maxDiffSize !== undefined ? { maxDiffSize } : {}),
    ...(chunkSize !== undefined ? { chunkSize } : {}),
    ...(maxChunkTokens !== undefined ? { maxChunkTokens } : {}),
    ...(ruleTimeoutMs !== undefined ? { ruleTimeoutMs } : {}),
    ...(dedupProximityLines !== undefined ? { dedupProximityLines } : {}),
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
    ...(weakCryptoRulesEnabled !== undefined ? { weakCryptoRulesEnabled } : {}),
    ...(redosRulesEnabled !== undefined ? { redosRulesEnabled } : {}),
    ...(pathTraversalRulesEnabled !== undefined ? { pathTraversalRulesEnabled } : {}),
    ...(jwtRulesEnabled !== undefined ? { jwtRulesEnabled } : {}),
    ...(jwtMaxExpirySeconds !== undefined ? { jwtMaxExpirySeconds } : {}),
    ...(licenseRulesEnabled !== undefined ? { licenseRulesEnabled } : {}),
    ...(obfuscationRulesEnabled !== undefined ? { obfuscationRulesEnabled } : {}),
    ...(outboundRulesEnabled !== undefined ? { outboundRulesEnabled } : {}),
    ...(sensitiveFileRulesEnabled !== undefined ? { sensitiveFileRulesEnabled } : {}),
    ...(dependencyRulesEnabled !== undefined ? { dependencyRulesEnabled } : {}),
    ...(workflowRulesEnabled !== undefined ? { workflowRulesEnabled } : {}),
    ...(cloudProviderRulesEnabled !== undefined ? { cloudProviderRulesEnabled } : {}),
    ...(cloudProviderAllowlist && cloudProviderAllowlist.length > 0
      ? { cloudProviderAllowlist }
      : {}),
    ...(saasTokenRulesEnabled !== undefined ? { saasTokenRulesEnabled } : {}),
    ...(paymentGatewayRulesEnabled !== undefined ? { paymentGatewayRulesEnabled } : {}),
    ...(userDumpRulesEnabled !== undefined ? { userDumpRulesEnabled } : {}),
    ...(frameworkConfigRulesEnabled !== undefined ? { frameworkConfigRulesEnabled } : {}),
    ...(socialGamingRulesEnabled !== undefined ? { socialGamingRulesEnabled } : {}),
    ...(frameworkSecretRulesEnabled !== undefined ? { frameworkSecretRulesEnabled } : {}),
    ...(credentialFileRulesEnabled !== undefined ? { credentialFileRulesEnabled } : {}),
    ...(dnsCdnRulesEnabled !== undefined ? { dnsCdnRulesEnabled } : {}),
    ...(brokerSearchRulesEnabled !== undefined ? { brokerSearchRulesEnabled } : {}),
    ...(authCmsSecretRulesEnabled !== undefined ? { authCmsSecretRulesEnabled } : {}),
    ...(cryptoExchangeRulesEnabled !== undefined ? { cryptoExchangeRulesEnabled } : {}),
    ...(dataPlatformRulesEnabled !== undefined ? { dataPlatformRulesEnabled } : {}),
    ...(registryTokenRulesEnabled !== undefined ? { registryTokenRulesEnabled } : {}),
    ...(aiPlatformKeyRulesEnabled !== undefined ? { aiPlatformKeyRulesEnabled } : {}),
    ...(monitoringKeyRulesEnabled !== undefined ? { monitoringKeyRulesEnabled } : {}),
    ...(presignedUrlRulesEnabled !== undefined ? { presignedUrlRulesEnabled } : {}),
    ...(sourceMapRulesEnabled !== undefined ? { sourceMapRulesEnabled } : {}),
    ...(ideConfigRulesEnabled !== undefined ? { ideConfigRulesEnabled } : {}),
    ...(logFileRulesEnabled !== undefined ? { logFileRulesEnabled } : {}),
    ...(iotEmbeddedRulesEnabled !== undefined ? { iotEmbeddedRulesEnabled } : {}),
    ...(dataScienceRulesEnabled !== undefined ? { dataScienceRulesEnabled } : {}),
    ...(legacyCredentialRulesEnabled !== undefined ? { legacyCredentialRulesEnabled } : {}),
    ...(historyFileRulesEnabled !== undefined ? { historyFileRulesEnabled } : {}),
    ...(webserverRulesEnabled !== undefined ? { webserverRulesEnabled } : {}),
    ...(dockerAuthRulesEnabled !== undefined ? { dockerAuthRulesEnabled } : {}),
    ...(massAssignmentRulesEnabled !== undefined ? { massAssignmentRulesEnabled } : {}),
    ...(missingAuthRouteRulesEnabled !== undefined ? { missingAuthRouteRulesEnabled } : {}),
    ...(missingAuthRouteHelpers && missingAuthRouteHelpers.length > 0
      ? { missingAuthRouteHelpers }
      : {}),
    ...(websocketRulesEnabled !== undefined ? { websocketRulesEnabled } : {}),
    ...(androidManifestRulesEnabled !== undefined ? { androidManifestRulesEnabled } : {}),
    ...(dependencyConfusionRulesEnabled !== undefined ? { dependencyConfusionRulesEnabled } : {}),
    ...(passwordManagerRulesEnabled !== undefined ? { passwordManagerRulesEnabled } : {}),
    ...(passwordManagerAllowlist && passwordManagerAllowlist.length > 0
      ? { passwordManagerAllowlist }
      : {}),
    ...(mailArchiveRulesEnabled !== undefined ? { mailArchiveRulesEnabled } : {}),
    ...(ruleConfigWarnings !== undefined ? { ruleConfigWarnings } : {}),
    ...(gateExpressions.length > 0 ? { expressions: gateExpressions } : {}),
    ...(gateExpressionErrors.length > 0 ? { expressionErrors: gateExpressionErrors } : {}),
    ...(notebookRulesEnabled !== undefined ? { notebookRulesEnabled } : {}),
    ...(apiCollectionHarRulesEnabled !== undefined ? { apiCollectionHarRulesEnabled } : {}),
    ...(piiRulesEnabled !== undefined ? { piiRulesEnabled } : {}),
    ...(piiSeverity !== undefined ? { piiSeverity } : {}),
    ...(graphqlRulesEnabled !== undefined ? { graphqlRulesEnabled } : {}),
    ...(ciPipelineRulesEnabled !== undefined ? { ciPipelineRulesEnabled } : {}),
    ...(clientEnvRulesEnabled !== undefined ? { clientEnvRulesEnabled } : {}),
    ...(clientEnvPrefixes && clientEnvPrefixes.length > 0 ? { clientEnvPrefixes } : {}),
    ...(submoduleRulesEnabled !== undefined ? { submoduleRulesEnabled } : {}),
    ...(submoduleAllowedHosts && submoduleAllowedHosts.length > 0 ? { submoduleAllowedHosts } : {}),
    ...(ansibleServerlessRulesEnabled !== undefined ? { ansibleServerlessRulesEnabled } : {}),
    ...(grpcRulesEnabled !== undefined ? { grpcRulesEnabled } : {}),
    ...(grpcAllowedTargets && grpcAllowedTargets.length > 0 ? { grpcAllowedTargets } : {}),
    ...(grpcLoopbackBehavior !== undefined ? { grpcLoopbackBehavior } : {}),
    ...(grpcAllowTestFiles !== undefined ? { grpcAllowTestFiles } : {}),
    ...(disabledRules && disabledRules.length > 0 ? { disabledRules } : {}),
    ...(licenses !== undefined ? { licenses } : {}),
    ...(iacExceptions.length > 0 ? { iacExceptions } : {}),
    ...(breakglass !== undefined ? { breakglass } : {}),
    ...(requestChangesOnCritical !== undefined ? { requestChangesOnCritical } : {}),
    ...(pullRequestReview !== undefined ? { pullRequestReview } : {}),
    ...(statusLabelsEnabled !== undefined ? { statusLabelsEnabled } : {}),
    ...(statusLabels !== undefined ? { statusLabels } : {}),
    ...(commitEmailCheckEnabled !== undefined ? { commitEmailCheckEnabled } : {}),
    ...(commitEmail !== undefined ? { commitEmail } : {}),
    ...(override !== undefined ? { override } : {}),
    ...(presets !== undefined ? { presets } : {}),
    ...(postMergeScan !== undefined ? { postMergeScan } : {}),
    ...(postMerge !== undefined ? { postMerge } : {}),
    ...(dismissalSuggestionThreshold !== undefined ? { dismissalSuggestionThreshold } : {}),
    ...(autofix !== undefined ? { autofix } : {}),
  };
}

/** Resolves the dismissal pattern suggestion threshold configured in `.secureflow.json` or env (default 3). */
export function resolveDismissalSuggestionThreshold(config?: GateConfig | null): number {
  if (
    typeof config?.dismissalSuggestionThreshold === "number" &&
    Number.isFinite(config.dismissalSuggestionThreshold) &&
    config.dismissalSuggestionThreshold >= 2
  ) {
    return Math.floor(config.dismissalSuggestionThreshold);
  }
  const envVal = Number(process.env.SECUREFLOW_DISMISSAL_SUGGESTION_THRESHOLD);
  return Number.isFinite(envVal) && envVal >= 2 ? Math.floor(envVal) : 3;
}

export const DEFAULT_AUTOFIX_LABELS: readonly string[] = ["security", "secureflow-autofix"];

export const DEFAULT_AUTOFIX_CONFIG: Readonly<AutofixConfig> = {
  enabled: false,
  enabledRules: [],
  labels: [...DEFAULT_AUTOFIX_LABELS],
};

const AUTOFIX_RULE_ALIASES: Readonly<Record<string, readonly string[]>> = {
  AUTOFIX_COOKIE_FLAGS: [
    "AUTOFIX_COOKIE_FLAGS",
    "COOKIE_FLAGS",
    "SEC_COOKIE_MISSING_HTTPONLY",
    "SEC_COOKIE_MISSING_SECURE",
    "SEC_COOKIE_MISSING_SAMESITE",
  ],
  AUTOFIX_TLS_VERIFICATION: [
    "AUTOFIX_TLS_VERIFICATION",
    "TLS_VERIFICATION",
    "SEC_JS_TLS_REJECT_UNAUTHORIZED",
    "JS_TLS_REJECT_UNAUTHORIZED",
  ],
  AUTOFIX_EVAL_JSON_PARSE: [
    "AUTOFIX_EVAL_JSON_PARSE",
    "EVAL_JSON_PARSE",
    "SEC_JS_EVAL_USAGE",
    "JS_EVAL_USAGE",
  ],
};

/**
 * Resolves autofix opt-in configuration, defaulting strictly to disabled (`enabled: false`)
 * until both repository-level and rule-level opt-in are configured.
 */
export function resolveAutofixConfig(config?: GateConfig | null): AutofixConfig {
  const af = config?.autofix;
  if (!af || af.enabled !== true) {
    return {
      enabled: false,
      enabledRules: [],
      labels: [...DEFAULT_AUTOFIX_LABELS],
    };
  }
  return {
    enabled: true,
    enabledRules: af.enabledRules.map((r) => r.trim().toUpperCase()),
    labels: af.labels && af.labels.length > 0 ? af.labels : [...DEFAULT_AUTOFIX_LABELS],
  };
}

/**
 * Returns true only when autofix is explicitly enabled for the repository AND the
 * specific codemod rule (or matching detector rule ID) is opted in.
 */
export function isAutofixAllowed(
  config: GateConfig | null | undefined,
  codemodId: string,
): boolean {
  const resolved = resolveAutofixConfig(config);
  if (!resolved.enabled) return false;
  const accepted = new Set(AUTOFIX_RULE_ALIASES[codemodId] ?? [codemodId.toUpperCase()]);
  return resolved.enabledRules.some((rule) => accepted.has(rule.toUpperCase()));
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
 * Resolves whether clean scans (zero findings) should create a PR summary comment (#2721).
 * Defaults to true unless explicitly configured as false.
 */
export function resolveCommentOnClean(configured?: unknown): boolean {
  if (configured && typeof configured === "object" && !Array.isArray(configured)) {
    const obj = configured as Record<string, unknown>;
    const gate =
      obj.gate && typeof obj.gate === "object" && !Array.isArray(obj.gate)
        ? (obj.gate as Record<string, unknown>)
        : undefined;
    const raw = obj.commentOnClean ?? gate?.commentOnClean;
    if (typeof raw === "boolean") {
      return raw;
    }
  }
  return true;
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
  const base = resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "iac",
  );
  return {
    ...base,
    exceptions: config?.iacExceptions ?? [],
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
  const base = resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "licenses",
  );
  const lic = config?.licenses;
  return {
    enabled: base.enabled && lic?.enabled !== false,
    disabledRules: base.disabledRules,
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
  return resolveRuleFamilyOptions(config as Record<string, unknown> | null | undefined, "patterns");
}

/**
 * Resolves options for deterministic Unicode/Trojan Source security rules from gate config (#2089).
 */
export function resolveUnicodeRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
  allowPatterns: string[];
} {
  const base = resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "unicode",
  );
  return {
    ...base,
    allowPatterns: config?.unicodeAllowPatterns ?? [],
  };
}

/**
 * Resolves options for deterministic SSRF security rules from gate config (#2162).
 */
export function resolveSsrfRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(config as Record<string, unknown> | null | undefined, "ssrf");
}

/**
 * Resolves options for deterministic Open Redirect security rules from gate config (#2161).
 */
export function resolveOpenRedirectRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "openRedirect",
  );
}

/**
 * Resolves options for deterministic CORS and cookie security rules from gate config (#2163).
 */
export function resolveCorsCookieRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "corsCookie",
  );
}

/**
 * Resolves options for deterministic default/weak credential rules from gate config (#2165).
 */
export function resolveDefaultCredentialRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "defaultCredentials",
  );
}

/**
 * Resolves options for deterministic error stack and debug rules from repository gate configuration (#2164).
 */
export function resolveErrorStackDebugRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "errorStackDebug",
  );
}

/**
 * Resolves options for deterministic weak cryptography rules from repository gate configuration (#2131).
 */
export function resolveWeakCryptoRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "weakCrypto",
  );
}

/**
 * Resolves options for deterministic ReDoS rules from repository gate configuration (#2132).
 */
export function resolveRedosRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(config as Record<string, unknown> | null | undefined, "redos");
}

/**
 * Resolves options for deterministic path traversal and zip slip rules from repository gate configuration (#2133).
 */
export function resolvePathTraversalRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "pathTraversal",
  );
}

/**
 * Resolves options for deterministic JWT misuse security rules from repository gate config (#2134).
 */
export function resolveJwtRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
  maxExpirySeconds: number;
} {
  const base = resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "jwt",
  );
  const maxExpirySeconds =
    typeof config?.jwtMaxExpirySeconds === "number" &&
    Number.isFinite(config.jwtMaxExpirySeconds) &&
    config.jwtMaxExpirySeconds > 0
      ? config.jwtMaxExpirySeconds
      : DEFAULT_JWT_MAX_EXPIRY_SECONDS;
  return {
    ...base,
    maxExpirySeconds,
  };
}

export function resolveObfuscationRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "obfuscation",
  );
}

export function resolveOutboundRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(config as Record<string, unknown> | null | undefined, "outbound");
}

export function resolveSensitiveFileRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "sensitiveFile",
  );
}

export function resolveDependencyRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "dependency",
  );
}

export function resolveWorkflowRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(config as Record<string, unknown> | null | undefined, "workflow");
}

/**
 * Resolves options and documented example allowlist for extended cloud provider detectors (#2988).
 */
export function resolveCloudProviderRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
  allowlist: string[];
} {
  const base = resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "cloudProviders",
  );
  return {
    ...base,
    allowlist: config?.cloudProviderAllowlist ?? [],
  };
}

/**
 * Resolves options for deterministic business SaaS API token rules (#2989).
 */
export function resolveSaasTokenRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "saasTokens",
  );
}

/**
 * Resolves options for deterministic payment gateway secret rules (#2990).
 */
export function resolvePaymentGatewayRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "paymentGateways",
  );
}

/**
 * Resolves options for deterministic SQL & CSV user dump password hash rules (#3064).
 */
export function resolveUserDumpRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "userDumps",
  );
}

/**
 * Resolves options for deterministic framework configuration credential rules (#3065).
 */
export function resolveFrameworkConfigRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "frameworkConfig",
  );
}

/**
 * Resolves options for deterministic social & gaming platform app secret rules (#3067).
 */
export function resolveSocialGamingRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "socialGaming",
  );
}

/**
 * Resolves options for deterministic application framework secret rules (#3066).
 */
export function resolveFrameworkSecretRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "frameworkSecrets",
  );
}

/**
 * Resolves options for deterministic Apple .p8, Google OAuth, and Firebase Admin credential file rules (#3068).
 */
export function resolveCredentialFileRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "credentialFiles",
  );
}

/**
 * Resolves options for deterministic DNS & CDN provider token rules (#3069).
 */
export function resolveDnsCdnRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(config as Record<string, unknown> | null | undefined, "dnsCdn");
}

/**
 * Resolves options for deterministic message broker & search engine credential rules (#3070).
 */
export function resolveBrokerSearchRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "brokerSearch",
  );
}

/**
 * Resolves options for deterministic auth provider & CMS secret rules (#3071).
 */
export function resolveAuthCmsSecretRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "authCmsSecrets",
  );
}

/**
 * Resolves options for deterministic cryptocurrency exchange API credential rules (#3072).
 */
export function resolveCryptoExchangeRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "cryptoExchanges",
  );
}

/**
 * Resolves options for deterministic data platform & analytics credential rules (#2991).
 */
export function resolveDataPlatformRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "dataPlatforms",
  );
}

/**
 * Resolves options for deterministic registry publish token rules (#2992).
 */
export function resolveRegistryTokenRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "registryTokens",
  );
}

/**
 * Resolves options for deterministic AI platform API key rules (#2993).
 */
export function resolveAiPlatformKeyRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "aiPlatformKeys",
  );
}

/**
 * Resolves options for deterministic monitoring/analytics admin key rules (#2994).
 */
export function resolveMonitoringKeyRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "monitoringKeys",
  );
}

/**
 * Resolves options for deterministic pre-signed URL & SAS token rules (#2995).
 */
export function resolvePresignedUrlRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "presignedUrls",
  );
}

/**
 * Resolves options for deterministic source map inspection rules (#2996).
 */
export function resolveSourceMapRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "sourceMaps",
  );
}

/**
 * Resolves options for deterministic IDE launch/settings secret rules (#2997).
 */
export function resolveIdeConfigRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "ideConfig",
  );
}

/**
 * Resolves options for deterministic committed log file secret rules (#2998).
 */
export function resolveLogFileRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(config as Record<string, unknown> | null | undefined, "logFiles");
}

/**
 * Resolves options for deterministic IoT / embedded credential rules (#3073).
 */
export function resolveIotEmbeddedRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "iotEmbedded",
  );
}

/**
 * Resolves options for deterministic data science credential rules (#3074).
 */
export function resolveDataScienceRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "dataScience",
  );
}

/**
 * Resolves options for deterministic legacy mail/LDAP/FTP/rsync/curl credential rules (#3075).
 */
export function resolveLegacyCredentialRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "legacyCredentials",
  );
}

/**
 * Resolves options for deterministic committed history file rules (#3076).
 */
export function resolveHistoryFileRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "historyFiles",
  );
}

/**
 * Resolves options for deterministic Nginx & Apache web server rules (#2999).
 */
export function resolveWebServerRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "webserver",
  );
}

/**
 * Resolves options for deterministic Docker & Kubernetes registry auth rules (#3061).
 */
export function resolveDockerAuthRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "dockerAuth",
  );
}

/**
 * Resolves options for deterministic CWE-915 mass assignment rules (#3191).
 */
export function resolveMassAssignmentRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "massAssignment",
  );
}

/**
 * Resolves options and custom auth helpers for deterministic unauthenticated route rules (#3192).
 */
export function resolveMissingAuthRouteRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
  authHelpers: string[];
} {
  const base = resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "missingAuthRoute",
  );
  return {
    ...base,
    authHelpers: config?.missingAuthRouteHelpers ?? [],
  };
}

/**
 * Resolves options for deterministic WebSocket CSWSH origin & auth rules (#3194).
 */
export function resolveWebSocketRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "websocket",
  );
}

/**
 * Resolves options for deterministic AndroidManifest.xml security rules (#3195).
 */
export function resolveAndroidManifestRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "androidManifest",
  );
}

/**
 * Resolves options for deterministic dependency confusion & registry config rules (#3198).
 */
export function resolveDependencyConfusionRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "dependencyConfusion",
  );
}

/**
 * Resolves options and sample allowlist for deterministic password manager export rules (#3062).
 */
export function resolvePasswordManagerRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
  allowlist: string[];
} {
  const base = resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "passwordManagers",
  );
  return {
    ...base,
    allowlist: config?.passwordManagerAllowlist ?? [],
  };
}

/**
 * Resolves options for deterministic PST, MBOX, and EML mail archive scanning (#3063).
 */
export function resolveMailArchiveRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  return resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "mailArchives",
  );
}

/**
 * Resolves options for deterministic gRPC security rules (#3000).
 */
export function resolveGrpcRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
  allowedTargets: string[];
  loopbackBehavior: "downgrade" | "skip";
  allowTestFiles: boolean;
} {
  const base = resolveRuleFamilyOptions(
    config as Record<string, unknown> | null | undefined,
    "grpc",
  );
  return {
    ...base,
    allowedTargets: config?.grpcAllowedTargets ? [...config.grpcAllowedTargets] : [],
    loopbackBehavior: config?.grpcLoopbackBehavior ?? "downgrade",
    allowTestFiles: config?.grpcAllowTestFiles ?? false,
  };
}

/**
 * Resolves options for deterministic Jupyter Notebook (.ipynb) secret rules (#2833).
 */
export function resolveNotebookRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  if (!config) {
    return { enabled: true, disabledRules: [] };
  }
  const disabled = config.disabledRules ?? [];
  const isRuleDisabled =
    config.notebookRulesEnabled === false ||
    disabled.includes("notebook") ||
    disabled.includes("notebooks") ||
    disabled.includes("ipynb");
  return {
    enabled: !isRuleDisabled,
    disabledRules: disabled,
  };
}

/**
 * Resolves options for deterministic Postman/HAR credential rules (#2836).
 */
export function resolveApiCollectionHarRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  if (!config) {
    return { enabled: true, disabledRules: [] };
  }
  const disabled = config.disabledRules ?? [];
  const isRuleDisabled =
    config.apiCollectionHarRulesEnabled === false ||
    disabled.includes("apiCollectionHar") ||
    disabled.includes("api-collection-har") ||
    disabled.includes("postman") ||
    disabled.includes("har");
  return {
    enabled: !isRuleDisabled,
    disabledRules: disabled,
  };
}

/**
 * Resolves options for deterministic PII & privacy detectors (#2837).
 */
export function resolvePiiRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
  severity: Severity;
} {
  if (!config) {
    return { enabled: true, disabledRules: [], severity: "HIGH" };
  }
  const disabled = config.disabledRules ?? [];
  const isRuleDisabled =
    config.piiRulesEnabled === false ||
    disabled.includes("pii") ||
    disabled.includes("privacy") ||
    disabled.includes("piiRules") ||
    disabled.includes("pii-rules");
  return {
    enabled: !isRuleDisabled,
    disabledRules: disabled,
    severity: config.piiSeverity ?? "HIGH",
  };
}

/**
 * Resolves options for deterministic GraphQL security rules (#2838).
 */
export function resolveGraphqlRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  if (!config) {
    return { enabled: true, disabledRules: [] };
  }
  const disabled = config.disabledRules ?? [];
  const isRuleDisabled =
    config.graphqlRulesEnabled === false ||
    disabled.includes("graphql") ||
    disabled.includes("graphqlRules") ||
    disabled.includes("graphql-rules");
  return {
    enabled: !isRuleDisabled,
    disabledRules: disabled,
  };
}

/**
 * Resolves options for deterministic CI pipeline rules (#2839).
 */
export function resolveCiPipelineRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  if (!config) {
    return { enabled: true, disabledRules: [] };
  }
  const disabled = config.disabledRules ?? [];
  const isRuleDisabled =
    config.ciPipelineRulesEnabled === false ||
    disabled.includes("ci-pipelines") ||
    disabled.includes("ciPipelines") ||
    disabled.includes("ci-pipeline") ||
    disabled.includes("ciPipeline");
  return {
    enabled: !isRuleDisabled,
    disabledRules: disabled,
  };
}

/**
 * Resolves options for deterministic client-exposed env prefix secret detection (#2840).
 */
export function resolveClientEnvRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
  prefixes: string[];
} {
  if (!config) {
    return {
      enabled: true,
      disabledRules: [],
      prefixes: [...DEFAULT_CLIENT_ENV_PREFIXES],
    };
  }
  const disabled = config.disabledRules ?? [];
  const isRuleDisabled =
    config.clientEnvRulesEnabled === false ||
    disabled.includes("client-env") ||
    disabled.includes("clientEnv") ||
    disabled.includes("clientEnvRules");
  const prefixes =
    config.clientEnvPrefixes && config.clientEnvPrefixes.length > 0
      ? [...config.clientEnvPrefixes]
      : [...DEFAULT_CLIENT_ENV_PREFIXES];
  return {
    enabled: !isRuleDisabled,
    disabledRules: disabled,
    prefixes,
  };
}

/**
 * Resolves options for git submodule & gitlink security rules from `.secureflow.json` (#2846).
 */
export function resolveSubmoduleRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
  allowedHosts: string[];
} {
  if (!config) {
    return { enabled: true, disabledRules: [], allowedHosts: [] };
  }
  const disabled = config.disabledRules ?? [];
  const isRuleDisabled =
    config.submoduleRulesEnabled === false ||
    disabled.includes("submodule") ||
    disabled.includes("submodules");
  return {
    enabled: !isRuleDisabled,
    disabledRules: disabled,
    allowedHosts: config.submoduleAllowedHosts ?? [],
  };
}

/**
 * Resolves options for deterministic Ansible & Serverless security rules from `.secureflow.json` (#2848).
 */
export function resolveAnsibleServerlessRuleOptions(config?: GateConfig | null): {
  enabled: boolean;
  disabledRules: string[];
} {
  if (!config) {
    return { enabled: true, disabledRules: [] };
  }
  const disabled = config.disabledRules ?? [];
  const isDisabled =
    config.ansibleServerlessRulesEnabled === false ||
    disabled.includes("ansible-serverless") ||
    disabled.includes("ansibleServerless");
  return {
    enabled: !isDisabled,
    disabledRules: disabled,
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
 * Resolves options for pull request review mode from repository gate configuration (#2095, #2728).
 * Disabled by default unless explicitly opted in via `.secureflow.json` or repository settings.
 */
export function resolvePullRequestReviewConfig(
  config?: GateConfig | null,
  repoOverride?: { requestChangesOnCritical?: boolean | null } | null,
): {
  enabled: boolean;
  triggerOn?: "CRITICAL" | "BLOCKED";
  blockedEvent?: "REQUEST_CHANGES" | "COMMENT";
  dismissOnPass?: boolean;
  blockedMessage?: string;
  passedMessage?: string;
} {
  const prReview = config?.pullRequestReview;
  const repoEnabled = repoOverride?.requestChangesOnCritical === true;

  if (prReview?.enabled === false) {
    return { enabled: false };
  }

  const enabled =
    prReview?.enabled === true || config?.requestChangesOnCritical === true || repoEnabled;
  if (!enabled) {
    return { enabled: false };
  }

  const triggerOn: "CRITICAL" | "BLOCKED" =
    prReview?.triggerOn ??
    (config?.requestChangesOnCritical === true || repoEnabled ? "CRITICAL" : "BLOCKED");

  return {
    enabled: true,
    triggerOn,
    blockedEvent: prReview?.blockedEvent,
    dismissOnPass: prReview?.dismissOnPass,
    blockedMessage: prReview?.blockedMessage,
    passedMessage: prReview?.passedMessage,
  };
}

/**
 * Resolves options for pull request status labels (#2727).
 * Off by default unless explicitly enabled in `.secureflow.json` or repository settings.
 */
export function resolveStatusLabelsConfig(
  config?: GateConfig | null,
  repoOverride?: { statusLabelsEnabled?: boolean | null } | null,
): {
  enabled: boolean;
  labels?: {
    blocked?: string;
    warnings?: string;
    clean?: string;
  };
} {
  const rawStatusLabels = config?.statusLabels;
  const configExplicitEnabled =
    typeof rawStatusLabels === "boolean"
      ? rawStatusLabels
      : typeof rawStatusLabels?.enabled === "boolean"
        ? rawStatusLabels.enabled
        : typeof config?.statusLabelsEnabled === "boolean"
          ? config.statusLabelsEnabled
          : undefined;

  const enabled =
    configExplicitEnabled !== undefined
      ? configExplicitEnabled
      : Boolean(repoOverride?.statusLabelsEnabled);

  const labels =
    rawStatusLabels && typeof rawStatusLabels === "object" ? rawStatusLabels.labels : undefined;

  return {
    enabled,
    ...(labels ? { labels } : {}),
  };
}

export interface ResolvedCommitEmailConfig {
  enabled: boolean;
  allowedDomains: string[];
  includePrivateRepos: boolean;
  severity?: string;
}

/**
 * Resolves commit email privacy check configuration (#3001).
 * Opt-in by default (`enabled: false`). Private repositories are skipped by default (`includePrivateRepos: false`).
 * Domain allowlists from `.secureflow.json` and repository settings are merged and normalized.
 */
export function resolveCommitEmailConfig(
  config?: Pick<GateConfig, "commitEmailCheckEnabled" | "commitEmail"> | null,
  repoOverride?: {
    commitEmailCheckEnabled?: boolean | null;
    commitEmailAllowedDomains?: readonly string[] | null;
  } | null,
): ResolvedCommitEmailConfig {
  const rawCommitEmail = config?.commitEmail;
  let configEnabled: boolean | undefined = config?.commitEmailCheckEnabled;
  if (typeof rawCommitEmail === "boolean") {
    configEnabled = rawCommitEmail;
  } else if (
    rawCommitEmail &&
    typeof rawCommitEmail === "object" &&
    typeof rawCommitEmail.enabled === "boolean"
  ) {
    configEnabled = rawCommitEmail.enabled;
  }

  const enabled =
    configEnabled !== undefined ? configEnabled : Boolean(repoOverride?.commitEmailCheckEnabled);

  const domainsSet = new Set<string>();
  const addDomains = (items?: readonly string[] | null) => {
    if (!Array.isArray(items)) return;
    for (const item of items) {
      if (typeof item !== "string") continue;
      for (const part of item.split(/[\s,;]+/)) {
        const cleaned = part.trim().replace(/^@+/, "").replace(/\.+$/, "").toLowerCase();
        if (cleaned && cleaned.includes(".")) {
          domainsSet.add(cleaned);
        }
      }
    }
  };

  addDomains(repoOverride?.commitEmailAllowedDomains);
  if (rawCommitEmail && typeof rawCommitEmail === "object") {
    addDomains(rawCommitEmail.allowedDomains);
  }

  const includePrivateRepos =
    rawCommitEmail && typeof rawCommitEmail === "object"
      ? Boolean(rawCommitEmail.includePrivateRepos)
      : false;

  const severity =
    rawCommitEmail && typeof rawCommitEmail === "object" ? rawCommitEmail.severity : undefined;

  return {
    enabled,
    allowedDomains: Array.from(domainsSet),
    includePrivateRepos,
    ...(severity !== undefined ? { severity } : {}),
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
  const hasExplicitSkipLabels = Array.isArray(options?.skipLabels) && options.skipLabels.length > 0;
  if (repoLabel) {
    targets.add(repoLabel.toLowerCase());
    if (!hasExplicitSkipLabels && repoLabel.toLowerCase() === DEFAULT_SKIP_LABEL) {
      for (const alias of DEFAULT_SKIP_LABELS) {
        targets.add(alias.toLowerCase());
      }
    }
  }
  if (Array.isArray(options?.skipLabels)) {
    for (const lbl of options.skipLabels) {
      if (typeof lbl === "string" && lbl.trim()) {
        targets.add(lbl.trim().toLowerCase());
      }
    }
  }
  if (targets.size === 0) {
    for (const alias of DEFAULT_SKIP_LABELS) {
      targets.add(alias.toLowerCase());
    }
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
