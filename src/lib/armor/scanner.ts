import Groq from "groq-sdk";
import { createLlmProvider, LlmProviderError } from "@/ai/provider";
import { resolveAiConfig } from "@/ai/model-config";
import { resolveLocalFallbackModels } from "@/ai/local-model";
import fs from "fs";
import path from "path";
import {
  computeDynamicFingerprint,
  dynamicFingerprintEngine,
  ensureExpandedSignaturesLoaded,
  PayloadSignature,
} from "./fingerprint";
import { normalizeFindingTypeLabel } from "@/lib/finding-taxonomy";
import { normalizeSeverity, type Severity, type StoredSeverity } from "@/lib/severity";
import type { RiskSignalContribution } from "@/lib/scanner/finding-risk-score";
import { applyPolicySeverityOverrides } from "@/lib/policies/severity-override";
import { tagShadowFindings } from "@/lib/policies/enforcement-mode";
import {
  parseUnifiedPatch,
  renderNumberedLines,
  renderDiffWithContext,
  changedLineNumbers,
  type RenderDiffOptions,
} from "./diff";
import { maskIngressFileContent } from "./secret-masking";
import { sanitizeDiffPromptInput } from "./prompt-injection-guard";
import { SCANNER_SYSTEM_PROMPT, buildScannerUserPrompt } from "@/ai/prompt-templates";
import { verifyPromptRegistryLock } from "@/ai/prompt-integrity";
import { SCANNER_PROMPT_VERSION } from "@/lib/scanner/detection-limits";
import { filterNoisySecretFindings } from "./secret-entropy";
import { runDeterministicPrecheck, mergePrecheckWithLlmFindings } from "./precheck";
import { runDependencySecurityRules } from "@/lib/rules/dependency-rules";
import { runWorkflowSecurityRules } from "@/lib/rules/workflow-rules";
import { runIacSecurityRules } from "@/lib/rules/iac-rules";
import { runLicenseSecurityRules } from "@/lib/rules/license-rules";
import { runPatternSecurityRules } from "@/lib/rules/pattern-rules";
import { runUnicodeSecurityRules } from "@/lib/rules/unicode-rules";
import { runObfuscationSecurityRules } from "@/lib/rules/obfuscation-rules";
import { runOutboundSecurityRules } from "@/lib/rules/outbound-rules";
import { runSensitiveFileRules } from "@/lib/rules/sensitive-file-rules";
import { runWeakCryptoRules } from "@/lib/rules/weak-crypto-rules";
import { runRedosSecurityRules } from "@/lib/rules/redos-rules";
import { runPathTraversalRules } from "@/lib/rules/path-traversal-rules";
import { runJwtSecurityRules } from "@/lib/rules/jwt-rules";
import { filterFileChangesForLongLines, type LongLineSummary } from "@/lib/scanner/long-line-guard";
import { inspectNotebooks } from "@/lib/rules/notebook-rules";
import { runApiCollectionHarRules } from "@/lib/rules/api-collection-har-rules";
import { runPiiSecurityRules } from "@/lib/rules/pii-rules";
import { runGraphqlSecurityRules } from "@/lib/rules/graphql-rules";
import { runCiPipelineSecurityRules } from "@/lib/rules/ci-pipeline-rules";
import { runSubmoduleSecurityRules } from "@/lib/rules/submodule-rules";
import { runAnsibleServerlessRules } from "@/lib/rules/ansible-serverless-rules";
import { runMobileConfigRules } from "@/lib/rules/mobile-config-rules";
import { runFrontendSecurityRules } from "@/lib/rules/frontend-security-rules";
import { runCloudProviderRules } from "@/lib/rules/cloud-provider-rules";
import { runSaasTokenRules } from "@/lib/rules/saas-token-rules";
import { runPaymentGatewayRules } from "@/lib/rules/payment-gateway-rules";
import { runUserDumpRules } from "@/lib/rules/user-dump-rules";
import { runFrameworkConfigRules } from "@/lib/rules/framework-config-rules";
import { runSocialGamingSecretRules } from "@/lib/rules/social-gaming-secrets-rules";
import { runFrameworkSecretRules } from "@/lib/rules/framework-secrets-rules";
import { runCredentialFileRules } from "@/lib/rules/credential-file-rules";
import { runDnsCdnRules } from "@/lib/rules/dns-cdn-rules";
import { runBrokerSearchRules } from "@/lib/rules/broker-search-rules";
import { runAuthCmsSecretRules } from "@/lib/rules/auth-cms-secrets-rules";
import { runCryptoExchangeRules } from "@/lib/rules/crypto-exchange-rules";
import { runDataPlatformRules } from "@/lib/rules/data-platform-rules";
import { runRegistryTokenRules } from "@/lib/rules/registry-token-rules";
import { runAiPlatformKeyRules } from "@/lib/rules/ai-platform-key-rules";
import { runMonitoringAdminKeyRules } from "@/lib/rules/monitoring-key-rules";
import { runPresignedUrlSecurityRules } from "@/lib/rules/presigned-url-rules";
import { inspectSourceMaps } from "@/lib/rules/sourcemap-rules";
import { inspectIdeConfigs } from "@/lib/rules/ide-config-rules";
import { inspectLogFiles } from "@/lib/rules/log-file-rules";
import { runIotEmbeddedRules } from "@/lib/rules/iot-embedded-rules";
import { runDataScienceCredentialRules } from "@/lib/rules/data-science-credential-rules";
import { inspectLegacyCredentials } from "@/lib/rules/legacy-credential-rules";
import { inspectHistoryFiles } from "@/lib/rules/history-file-rules";
import { runWebServerConfigRules } from "@/lib/rules/webserver-rules";
import { runGrpcSecurityRules } from "@/lib/rules/grpc-rules";
import { runDockerAuthConfigRules } from "@/lib/rules/docker-auth-rules";
import { runPasswordManagerExportRules } from "@/lib/rules/password-manager-rules";
import { inspectMailArchives } from "@/lib/rules/mail-archive-rules";
import { runMassAssignmentRules } from "@/lib/rules/mass-assignment-rules";
import { runMissingAuthRouteRules } from "@/lib/rules/missing-auth-route-rules";
import { runWebSocketSecurityRules } from "@/lib/rules/websocket-security-rules";
import { runAndroidManifestRules } from "@/lib/rules/android-manifest-rules";
import { runDependencyConfusionRules } from "@/lib/rules/dependency-confusion-rules";
import {
  isCacheBackendConfigured,
  partitionFilesByContentCache,
  resolveCacheTenantId,
  setCachedFileScanResult,
  type FileCacheKeyDescriptor,
  type FileScanCacheDeps,
  type FileScanPartitionStats,
} from "@/lib/scanner/file-scan-cache";
import { runHelperContextSecurityRules } from "@/lib/rules/helper-context-rules";
import { resolveHelperContextForFile } from "./helper-context";
import { logger } from "@/lib/logger";
import { withSpan } from "@/lib/tracing";
import { detectFileLanguage } from "@/lib/scanner/language-detector";
import { buildLanguageSecurityHintsSection } from "./language-hints";
import {
  type ConfidenceLevel,
  confidenceSchema,
  normalizeConfidence,
  DEFAULT_CONFIDENCE,
} from "@/lib/confidence";
import {
  resolveScanTimeoutBudgetMs,
  resolveScanRequestTimeoutMs,
  resolveContextLines,
  resolveRuleTimeoutMs,
  resolveDedupProximityLines,
  DEFAULT_CONTEXT_LINES,
  MAX_CONTEXT_LINES,
} from "@/lib/scanner/gate-config";
import {
  runSingleRuleWithGuard,
  runDeterministicRulesWithGuard,
  type GuardedRuleSkipReport,
} from "@/lib/rules/rule-guard";
import { deduplicateFindings, type FindingMergeDecision } from "@/lib/scanner/finding-dedup";
export { SCANNER_PROMPT_VERSION } from "@/lib/scanner/detection-limits";

export type ScanFinding = {
  type: string;
  severity: Severity | StoredSeverity;
  description: string;
  fileLocation: string;
  codeSnippet: string;
  lineStart?: number;
  lineEnd?: number;
  dynamicFingerprint?: string;
  signatureVersion?: string;
  matchedSignatures?: string[];
  isZeroDay?: boolean;
  language?: string;
  framework?: string;
  confidence?: ConfidenceLevel;
  confidenceReason?: string;
  remediation?: string;
  fingerprint?: string;
  cwe?: string;
  verificationStatus?: "CONFIRMED" | "REJECTED" | "UNVERIFIED";
  verificationReason?: string;
  verificationRawResponse?: string;
  policyName?: string;
  category?: string;
  complianceTags?: string[];
  helpUrl?: string;
  guidance?: string;
  /** Primary detection engine that surfaced this finding (#2926). */
  detectionSource?: "deterministic" | "model";
  /** All contributing detection sources when near-duplicates are merged (#2926). */
  sources?: Array<"deterministic" | "model">;
  /** Attached LLM explanation when a model duplicate merges into a deterministic finding (#2926). */
  modelExplanation?: string;
  /** Prompt template version that produced or audited this finding (#3202). */
  promptVersion?: string;
  /** True when the finding originated from a shadow-mode policy (#3201). */
  isShadow?: boolean;
  shadowPolicyId?: string;
  shadowPolicyName?: string;
  /** Contextual 0–100 risk score and contributing signals alongside original severity (#3265). */
  riskScore?: number;
  riskSignals?: RiskSignalContribution[];
  /** Opt-in read-only provider verification status (#3267). */
  livenessStatus?: "active" | "inactive" | "unknown";
  livenessCheckedAt?: string;
};

export interface FileChange {
  filename: string;
  patch: string;
  content?: string;
}

export class ScannerTimeoutError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ScannerTimeoutError";
  }
}

export { maskSecrets, maskFindingText } from "./secret-masking";
import { maskFindingText } from "./secret-masking";
export {
  applyInlineSuppression,
  buildInlineSuppressionAuditMetadata,
  extractDirectivesFromContent,
  extractDirectivesFromPatch,
  sanitizeSuppressionReason,
  type InlineDirective,
  type SuppressedFinding,
  type RejectedSuppression,
  type RejectedSuppressionStatus,
  type InlineSuppressionResult,
} from "./inline-suppression";
import { applyInlineSuppression, type InlineSuppressionResult } from "./inline-suppression";
import { awaitMockLlmLatency, isMockLlmEnabled } from "@/lib/scanner/mock-llm";

import {
  DEFAULT_SCAN_MODEL,
  SCAN_FALLBACK_MODELS,
  SCAN_MODEL_FALLBACK_CATALOG,
  isValidGroqModelName,
  resolveScanModel,
  resolveScanFallbackModels,
  getScanModelChain,
  markScanModelUnavailable,
  getUnavailableScanModels,
  resetUnavailableScanModels,
  DEFAULT_DIFF_MAX_CHARS,
  DEFAULT_DIFF_FILE_MAX_CHARS,
  DEFAULT_DIFF_CHUNK_MAX_CHARS,
  DEFAULT_DIFF_CHUNK_MAX_TOKENS,
  DEFAULT_SCAN_CHUNK_CONCURRENCY,
  MAX_SCAN_CHUNK_CONCURRENCY,
  resolveDiffMaxChars,
  resolveDiffFileMaxChars,
  resolveDiffChunkMaxChars,
  resolveDiffChunkMaxTokens,
  resolveScanChunkConcurrency,
} from "@/lib/scanner/detection-limits";
import {
  dedupeScanFindings,
  estimateTextTokens,
  packFileBlocksIntoChunks,
  runWithConcurrency,
  splitFileIntoBudgetBlocks,
} from "./diff-chunker";
import {
  extractRetryAfterMs,
  RateLimitAbortError,
  SharedLlmRateLimitBudget,
  sharedLlmRateLimitBudget,
  resetSharedLlmRateLimitBudget,
} from "./llm-rate-limit";
export {
  DEFAULT_SCAN_MODEL,
  SCAN_FALLBACK_MODELS,
  SCAN_MODEL_FALLBACK_CATALOG,
  isValidGroqModelName,
  resolveScanModel,
  resolveScanFallbackModels,
  getScanModelChain,
  markScanModelUnavailable,
  getUnavailableScanModels,
  resetUnavailableScanModels,
  DEFAULT_DIFF_MAX_CHARS,
  DEFAULT_DIFF_FILE_MAX_CHARS,
  DEFAULT_DIFF_CHUNK_MAX_CHARS,
  DEFAULT_DIFF_CHUNK_MAX_TOKENS,
  DEFAULT_SCAN_CHUNK_CONCURRENCY,
  MAX_SCAN_CHUNK_CONCURRENCY,
  resolveDiffMaxChars,
  resolveDiffFileMaxChars,
  resolveDiffChunkMaxChars,
  resolveDiffChunkMaxTokens,
  resolveScanChunkConcurrency,
  dedupeScanFindings,
  estimateTextTokens,
  packFileBlocksIntoChunks,
  splitFileIntoBudgetBlocks,
  SharedLlmRateLimitBudget,
  sharedLlmRateLimitBudget,
  resetSharedLlmRateLimitBudget,
};
export interface SkippedFile {
  filename: string;
  reason: "oversized" | "deadline" | "binary" | "truncated" | "error" | string;
}

const MAX_RETRY_WAIT_MS = 15_000;
const MAX_RATE_LIMIT_RETRIES = 5;
const MAX_SANITIZE_ITERATIONS = 5;
const MAX_SANITIZED_LENGTH = 100_000;

export class FatalScanError extends Error {
  public readonly fatal = true;
  public readonly status?: number;

  constructor(message: string, options?: { status?: number; cause?: unknown }) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "FatalScanError";
    this.status = options?.status;
  }
}

/**
 * Classifies unrecoverable LLM/configuration failures that must abort the entire
 * chunk pool early rather than failing every chunk individually (#2735).
 */
export function isFatalLlmError(error: unknown): boolean {
  if (!error || typeof error !== "object") return false;
  if (error instanceof FatalScanError) return true;
  const err = error as {
    fatal?: boolean;
    status?: number;
    code?: string;
    name?: string;
    message?: string;
  };
  if (err.fatal === true) return true;
  if (err.status === 400 || err.status === 401 || err.status === 403 || err.status === 422) {
    return true;
  }
  if (
    err.name === "AuthenticationError" ||
    err.name === "PermissionDeniedError" ||
    err.name === "BadRequestError"
  ) {
    return true;
  }
  const codeOrMessage = `${err.code ?? ""} ${err.message ?? ""}`.toLowerCase();
  return (
    codeOrMessage.includes("invalid_api_key") ||
    codeOrMessage.includes("invalid api key") ||
    codeOrMessage.includes("unauthorized") ||
    codeOrMessage.includes("insufficient_quota") ||
    codeOrMessage.includes("account deactivated")
  );
}

function isModelUnavailableError(error: unknown): boolean {
  if (!error || typeof error !== "object") return false;
  const err = error as {
    status?: number;
    code?: string;
    name?: string;
    message?: string;
  };
  if (
    err.status === 404 ||
    err.status === 500 ||
    err.status === 502 ||
    err.status === 503 ||
    err.status === 504
  ) {
    return true;
  }
  if (err.name === "APIConnectionError") return true;
  const codeOrMessage = `${err.code ?? ""} ${err.message ?? ""}`.toLowerCase();
  return (
    codeOrMessage.includes("model_not_found") ||
    codeOrMessage.includes("model_decommissioned") ||
    codeOrMessage.includes("does not exist") ||
    codeOrMessage.includes("unavailable") ||
    codeOrMessage.includes("overloaded") ||
    codeOrMessage.includes("econnrefused") ||
    codeOrMessage.includes("enotfound")
  );
}

import {
  IGNORED_EXTENSIONS,
  IGNORED_DIRECTORIES,
  IGNORED_BASENAMES,
  DEFAULT_LOCKFILES,
  DEFAULT_IGNORE_PATTERNS,
  DEFAULT_IGNORE_DIRECTORIES,
  isDefaultIgnored,
  isForceIncluded,
  isSkippedByDefault,
  resolveDefaultSkippedFiles,
  ignoreReasonFor,
  shouldIgnorePath,
  parseExpiryDateUtc,
  parseIgnoreRuleLine,
  parseSecureFlowIgnore,
  type IgnoreRuleEntry,
  type ExpiredIgnoreRule,
  type SecureFlowIgnoreConfig,
  type ParseSecureFlowIgnoreOptions,
  type IgnoreCheckOptions,
} from "./ignore-rules";

export {
  IGNORED_EXTENSIONS,
  IGNORED_DIRECTORIES,
  IGNORED_BASENAMES,
  DEFAULT_LOCKFILES,
  DEFAULT_IGNORE_PATTERNS,
  DEFAULT_IGNORE_DIRECTORIES,
  isDefaultIgnored,
  isForceIncluded,
  isSkippedByDefault,
  resolveDefaultSkippedFiles,
  ignoreReasonFor,
  shouldIgnorePath,
  parseExpiryDateUtc,
  parseIgnoreRuleLine,
  parseSecureFlowIgnore,
  type IgnoreRuleEntry,
  type ExpiredIgnoreRule,
  type SecureFlowIgnoreConfig,
  type ParseSecureFlowIgnoreOptions,
  type IgnoreCheckOptions,
};

import { globToRegexSource, compileIgnorePatterns } from "./ignore-rules";
export { globToRegexSource, compileIgnorePatterns } from "./ignore-rules";

export function shouldIgnore(filename: string, customIgnores: RegExp[] = []): boolean {
  return shouldIgnorePath(filename, customIgnores);
}

const MAX_CODE_POINT = 0x10ffff;

function decodeNumericReference(digits: string, radix: 10 | 16): string | null {
  if (!digits) return null;

  const valid = radix === 16 ? /^[0-9a-f]+$/i : /^[0-9]+$/;
  if (!valid.test(digits)) return null;

  const codePoint = parseInt(digits, radix);

  if (!Number.isInteger(codePoint) || codePoint < 0 || codePoint > MAX_CODE_POINT) {
    return null;
  }

  if (codePoint >= 0xd800 && codePoint <= 0xdfff) return null;

  return String.fromCodePoint(codePoint);
}

function decode(str: string): string {
  if (!str) return "";
  return str.replace(/&[#\w]+;/g, (entity) => {
    if (entity === "&lt;") return "<";
    if (entity === "&gt;") return ">";
    if (entity === "&amp;") return "&";
    if (entity === "&quot;") return '"';
    if (entity === "&apos;") return "'";

    const hexMatch = entity.match(/^&#[xX](.+);$/);
    if (hexMatch) {
      return decodeNumericReference(hexMatch[1], 16) ?? entity;
    }

    const decMatch = entity.match(/^&#(.+);$/);
    if (decMatch) {
      return decodeNumericReference(decMatch[1], 10) ?? entity;
    }

    return entity;
  });
}

function decodeOneLayer(input: string): string {
  let out = decode(input);

  out = out.replace(/[\u200B\u200C\u200D\uFEFF\u00AD\u2060\u180E]/g, "");
  out = out.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g, "");
  out = out.normalize("NFKC");

  return out;
}

export function sanitizeRecursively(input: string): string {
  let current = input;

  for (let i = 0; i < MAX_SANITIZE_ITERATIONS; i++) {
    const next = decodeOneLayer(current);

    if (next.length > MAX_SANITIZED_LENGTH) {
      return next.slice(0, MAX_SANITIZED_LENGTH);
    }

    if (next === current) {
      break;
    }

    current = next;
  }

  return current;
}

export function extractAddedLines(patch: string, options?: RenderDiffOptions): string {
  if (!options) {
    return renderNumberedLines(parseUnifiedPatch(patch));
  }
  return renderDiffWithContext(patch, options);
}

/**
 * Ensures findings are only reported on lines that were actually changed or added (#2006).
 * Unchanged context lines are never allowed to have reported findings.
 */
export function filterFindingsToChangedLines(
  findings: ScanFinding[],
  files: FileChange[],
): ScanFinding[] {
  const changedLinesByFile = new Map<string, Set<number>>();
  for (const file of files) {
    if (file.patch) {
      changedLinesByFile.set(file.filename, changedLineNumbers(parseUnifiedPatch(file.patch)));
    }
  }

  return findings.filter((finding) => {
    const changed = changedLinesByFile.get(finding.fileLocation);
    if (!changed || changed.size === 0) {
      return true;
    }

    if (typeof finding.lineStart === "number") {
      if (changed.has(finding.lineStart)) {
        return true;
      }
      if (typeof finding.lineEnd === "number" && finding.lineEnd >= finding.lineStart) {
        for (let l = finding.lineStart; l <= finding.lineEnd; l++) {
          if (changed.has(l)) {
            finding.lineStart = l;
            return true;
          }
        }
      }
      logger.debug(
        `🛡️ Filtered finding on unchanged context line ${finding.lineStart} in ${finding.fileLocation}: only changed lines are reported (#2006).`,
      );
      return false;
    }

    return true;
  });
}

export function filterFalsePositives(
  findings: ScanFinding[],
  customPlaceholders: string[] = [],
): ScanFinding[] {
  const safePlaceholders = [
    "your_",
    "actual_",
    "secret_here",
    "placeholder",
    "user:password",
    "auth_secret",
    "localhost",
    "127.0.0.1",
    "example",
    "dummy",
    "replace_me",
    "changeme",
    "<",
    ">",
    "{",
    "}",
    "[",
    "]",
  ];

  const combinedPlaceholders = [
    ...safePlaceholders,
    ...customPlaceholders.map((p) => p.toLowerCase()),
  ];

  return findings.filter((finding) => {
    const lowerSnippet = (finding.codeSnippet || "").toLowerCase();
    const lowerFile = finding.fileLocation.toLowerCase();

    if (lowerFile.includes(".env.example") || lowerFile.includes(".env.sample")) {
      if (combinedPlaceholders.some((safeWord) => lowerSnippet.includes(safeWord))) {
        logger.debug(
          `🧹 Filtered false positive in ${finding.fileLocation}: Contained mock placeholder syntax.`,
        );
        return false;
      }

      if (/=\s*(""|''|)$/.test(lowerSnippet)) {
        logger.debug(`🧹 Filtered false positive in ${finding.fileLocation}: Value is empty.`);
        return false;
      }
    }

    if (lowerFile.includes("seed.ts")) {
      if (combinedPlaceholders.some((safeWord) => lowerSnippet.includes(safeWord))) return false;
      if (
        (lowerSnippet.includes("console.error") || lowerSnippet.includes("console.log")) &&
        !lowerSnippet.includes("process.env")
      ) {
        return false;
      }
    }

    if (lowerFile.includes("schema.prisma")) {
      if (/\bint\b/.test(lowerSnippet) || /\bstring\b/.test(lowerSnippet)) return false;
    }

    return true;
  });
}

export interface ScannerPolicy {
  id?: string;
  name?: string;
  severity?: string;
  defaultSeverity?: string;
  severityOverride?: string | null;
  enforcementMode?: string;
  rules?: unknown;
  description: string;
  [key: string]: unknown;
}

export class ArmorIQScanner {
  constructor() {
    const report = ensureExpandedSignaturesLoaded();

    if (report.error) {
      logger.error(`[Scanner] Expanded signature registry was not loaded: ${report.error}`);
    } else if (report.loaded) {
      logger.info(`[Scanner] Loaded ${report.count} expanded signatures`);
    }
  }

  rotateSignatureDatabase(signatures: PayloadSignature[], version?: string): void {
    dynamicFingerprintEngine.rotateSignatures(signatures, version);
  }

  updateSignatureDatabase(signatures: PayloadSignature[], version?: string): void {
    dynamicFingerprintEngine.updateSignatureDatabase(signatures, version);
  }

  getSignatureVersion(): string {
    return dynamicFingerprintEngine.getActiveVersion();
  }

  public lastSuppressionResult: InlineSuppressionResult | null = null;
  public lastSkippedFiles: SkippedFile[] = [];
  public lastExcludedFiles: string[] = [];
  public lastAnalyzedFiles: string[] = [];
  public lastDefaultSkippedCount: number = 0;
  public lastDefaultSkippedFiles: string[] = [];
  public lastLongLineSummary: LongLineSummary | null = null;
  public lastModelUsed: string | null = null;
  public lastPromptVersion: string = SCANNER_PROMPT_VERSION;
  public lastSkippedRules: GuardedRuleSkipReport[] = [];
  public lastMergeDecisions: FindingMergeDecision[] = [];
  public lastFileCacheStats: FileScanPartitionStats = {
    totalFiles: 0,
    cacheHits: 0,
    cacheMisses: 0,
    savedRuleEvaluations: 0,
    savedAiCalls: 0,
  };
  public lastTokenUsage: {
    promptTokens: number;
    completionTokens: number;
    totalTokens: number;
    reported: boolean;
  } = {
    promptTokens: 0,
    completionTokens: 0,
    totalTokens: 0,
    reported: false,
  };

  async scanPullRequest(
    files: FileChange[],
    activePolicies: ScannerPolicy[] = [],
    customIgnores: string[] = [],
    customPlaceholders: string[] = [],
    repositoryId: string = "default-repo",
    ignoreOptions?: IgnoreCheckOptions,
    timeoutOptions?: {
      timeoutBudgetMs?: number;
      requestTimeoutMs?: number;
      contextLines?: number;
      ruleTimeoutMs?: number;
      dedupProximityLines?: number;
      deterministicOnly?: boolean;
      maxChunkChars?: number;
      maxChunkTokens?: number;
      maxDiffChars?: number;
      maxDiffSize?: number;
      concurrency?: number;
      model?: string;
      fallbackModels?: readonly string[];
      maxLineLength?: number;
      rateLimitBudget?: SharedLlmRateLimitBudget;
      tenantId?: string;
      installationId?: string | number;
      rulesetVersion?: string;
      policyVersion?: string;
      promptVersion?: string;
      disabledRules?: readonly string[];
      useFileCache?: boolean;
      cacheTtlSeconds?: number;
      fileCacheDeps?: FileScanCacheDeps;
      helperContextDepth?: number;
      helperContextMaxTokens?: number;
      relatedFiles?: Readonly<Record<string, string>>;
      resolveFileContent?: (repoPath: string) => string | null | undefined;
      workspaceRoot?: string;
    },
  ): Promise<ScanFinding[]> {
    this.lastTokenUsage = {
      promptTokens: 0,
      completionTokens: 0,
      totalTokens: 0,
      reported: false,
    };
    this.lastModelUsed = null;
    this.lastExcludedFiles = [];
    this.lastLongLineSummary = null;
    const { files: safeFiles, summary: longLineSummary } = filterFileChangesForLongLines(files, {
      maxLineLength: timeoutOptions?.maxLineLength,
    });
    this.lastLongLineSummary = longLineSummary;
    this.lastSkippedRules = [];
    this.lastMergeDecisions = [];
    const deterministicOnly = timeoutOptions?.deterministicOnly === true;
    const scanStartedAt = Date.now();
    const promptIntegrity = verifyPromptRegistryLock();
    if (!promptIntegrity.valid) {
      logger.warn("Prompt template lock drift detected; update prompt version or lockfile", {
        violations: promptIntegrity.violations,
      });
    }
    const effectiveTotalScanMs = timeoutOptions?.timeoutBudgetMs ?? resolveScanTimeoutBudgetMs();
    const effectiveRequestTimeoutMs =
      timeoutOptions?.requestTimeoutMs ?? resolveScanRequestTimeoutMs();
    const effectiveContextLines = resolveContextLines(timeoutOptions?.contextLines);
    const effectiveRuleTimeoutMs = resolveRuleTimeoutMs(timeoutOptions?.ruleTimeoutMs);
    const effectiveDedupProximityLines = resolveDedupProximityLines(
      timeoutOptions?.dedupProximityLines,
    );
    const deadlineExceeded = () => Date.now() - scanStartedAt > effectiveTotalScanMs;

    const allFindings: ScanFinding[] = [];
    const skippedFiles: SkippedFile[] = [];
    const excludedFiles: string[] = [];
    const analyzedFiles: string[] = [];
    const detectedFileMap = new Map<string, { language: string; framework?: string }>();
    const ABSOLUTE_MAX_FILE_SIZE = resolveDiffFileMaxChars();
    const MAX_TOTAL_DIFF_CHARS = resolveDiffMaxChars(
      timeoutOptions?.maxDiffChars ?? timeoutOptions?.maxDiffSize,
    );
    const MAX_COMBINED_LENGTH = resolveDiffChunkMaxChars(timeoutOptions?.maxChunkChars);
    const MAX_CHUNK_TOKENS = resolveDiffChunkMaxTokens(timeoutOptions?.maxChunkTokens);
    let cumulativeDiffChars = 0;
    const chunkConcurrency = resolveScanChunkConcurrency(timeoutOptions?.concurrency);
    const rateLimitBudget = timeoutOptions?.rateLimitBudget ?? sharedLlmRateLimitBudget;
    const deadlineAt = scanStartedAt + effectiveTotalScanMs;
    const fileBlockEntries: Array<{ filename: string; blocks: string[] }> = [];
    const addSkippedFile = (filename: string, reason: SkippedFile["reason"]) => {
      if (!skippedFiles.some((item) => item.filename === filename)) {
        skippedFiles.push({ filename, reason });
      }
    };

    let combinedIgnores = [...customIgnores];
    let combinedPlaceholders = [...customPlaceholders];

    if (combinedIgnores.length === 0 && combinedPlaceholders.length === 0) {
      try {
        const ignorePath = path.join(process.cwd(), ".secureflowignore");
        if (fs.existsSync(ignorePath)) {
          const content = fs.readFileSync(ignorePath, "utf8");
          const parsed = parseSecureFlowIgnore(content);
          combinedIgnores = parsed.ignoredPaths;
          combinedPlaceholders = parsed.placeholders;
        }
      } catch {
        // Ignore fs or path resolution issues
      }
    }

    const compiledCustomIgnores = compileIgnorePatterns(combinedIgnores);

    let policyInstructions = `CORE RULES:\n1. Hardcoded secrets (actual active production string values).\n2. Contextual leaks (explicitly logging secret variables to the console or exposing them to clients).`;

    if (activePolicies && activePolicies.length > 0) {
      policyInstructions += `\n\nCUSTOM POLICIES TO ENFORCE:\n`;
      activePolicies.forEach((policy, index) => {
        const label = policy.name ? `${policy.name}` : `Policy ${index + 1}`;
        const sevLabel = policy.severity ? ` (Effective Severity: ${policy.severity})` : "";
        policyInstructions += `- Rule ${index + 1} [${label}]${sevLabel}: ${policy.description}\n`;
      });
    } else {
      policyInstructions += `\n\nCRITICAL: DO NOT focus on or flag general vulnerabilities like SQL injection, XSS, or logic flaws. ONLY FOCUS ON THE DEFAULT SECRET-RELATED ISSUES ABOVE.`;
    }

    let deadlineHit = false;
    const skippedRules: GuardedRuleSkipReport[] = [];
    this.lastFileCacheStats = {
      totalFiles: safeFiles.length,
      cacheHits: 0,
      cacheMisses: safeFiles.length,
      savedRuleEvaluations: 0,
      savedAiCalls: 0,
    };

    const fileCacheEnabled =
      timeoutOptions?.useFileCache !== false &&
      (Boolean(timeoutOptions?.fileCacheDeps) || isCacheBackendConfigured());

    let filesToProcess = safeFiles;
    let rawFilesToProcess = files;
    let cachedFileFindings: ScanFinding[] = [];
    let cacheDescriptors = new Map<string, FileCacheKeyDescriptor>();
    const cachedFilenameSet = new Set<string>();

    if (fileCacheEnabled && safeFiles.length > 0) {
      const tenantId = resolveCacheTenantId({
        tenantId: timeoutOptions?.tenantId,
        installationId: timeoutOptions?.installationId,
        repositoryId,
      });
      const partition = await partitionFilesByContentCache(
        {
          tenantId,
          files: safeFiles,
          rulesetVersion: timeoutOptions?.rulesetVersion,
          policyVersion: timeoutOptions?.policyVersion,
          promptVersion: timeoutOptions?.promptVersion ?? this.lastPromptVersion,
          activePolicies,
          disabledRules: timeoutOptions?.disabledRules,
          customIgnores: combinedIgnores,
          customPlaceholders: combinedPlaceholders,
          detectionConfig: {
            contextLines: effectiveContextLines,
            maxChunkChars: MAX_COMBINED_LENGTH,
            maxChunkTokens: MAX_CHUNK_TOKENS,
            maxDiffChars: MAX_TOTAL_DIFF_CHARS,
            model: timeoutOptions?.model ?? null,
          },
          deterministicOnly,
        },
        timeoutOptions?.fileCacheDeps,
      );

      this.lastFileCacheStats = partition.stats;
      cachedFileFindings = partition.cachedFindings;
      cacheDescriptors = partition.descriptorsByFilename;
      for (const cf of partition.cachedFiles) {
        cachedFilenameSet.add(cf.filename);
        analyzedFiles.push(cf.filename);
      }
      filesToProcess = partition.uncachedFiles;
      rawFilesToProcess = files.filter((f) => !cachedFilenameSet.has(f.filename));
    }

    let deterministicFindings: ScanFinding[] = [];
    let notebookInspection: ReturnType<typeof inspectNotebooks> = {
      findings: [],
      skippedNotebooks: [],
    };
    let sourceMapInspection: ReturnType<typeof inspectSourceMaps> = {
      findings: [],
      skippedMaps: [],
    };
    let logInspection: ReturnType<typeof inspectLogFiles> = {
      findings: [],
      skippedLogs: [],
    };
    let mailArchiveInspection: ReturnType<typeof inspectMailArchives> = {
      findings: [],
      skippedArchives: [],
    };
    const skippedNotebookFilenames = new Set<string>();
    let allDeterministicFindings: ScanFinding[] = [];

    if (filesToProcess.length > 0) {
      const precheckOutcome = await runSingleRuleWithGuard(
        {
          ruleName: "deterministic-precheck",
          run: () =>
            runDeterministicPrecheck(filesToProcess, {
              customPlaceholders: combinedPlaceholders,
              customIgnores: combinedIgnores,
              repositoryId,
            }),
        },
        effectiveRuleTimeoutMs,
      );
      if (precheckOutcome.skipped) {
        skippedRules.push(precheckOutcome.skipped);
        logger.warn(`[Scanner] ${precheckOutcome.skipped.detail}`);
      }
      deterministicFindings = precheckOutcome.findings;

      notebookInspection = inspectNotebooks(filesToProcess, {
        repositoryId,
        customPlaceholders: combinedPlaceholders,
      });
      for (const sn of notebookInspection.skippedNotebooks) {
        if (sn.reason === "oversized-notebook" || sn.reason === "malformed-notebook") {
          skippedNotebookFilenames.add(sn.filename);
          addSkippedFile(sn.filename, sn.reason);
        }
        logger.warn(`[Scanner] Notebook skipped (${sn.reason}): ${sn.filename} — ${sn.detail}`);
      }

      // Source maps are frequently single-line JSON and live in build directories, so
      // inspect raw uncached `files` prior to long-line filtering (#2996).
      sourceMapInspection = inspectSourceMaps(rawFilesToProcess, {
        repositoryId,
        customPlaceholders: combinedPlaceholders,
      });
      for (const sm of sourceMapInspection.skippedMaps) {
        addSkippedFile(sm.filename, sm.notice);
        logger.warn(`[Scanner] ${sm.notice}`);
      }

      logInspection = inspectLogFiles(filesToProcess, {
        repositoryId,
        customPlaceholders: combinedPlaceholders,
      });
      for (const sl of logInspection.skippedLogs) {
        addSkippedFile(sl.filename, sl.notice);
        logger.warn(`[Scanner] ${sl.notice}`);
      }

      mailArchiveInspection = inspectMailArchives(rawFilesToProcess, {
        repositoryId,
        customPlaceholders: combinedPlaceholders,
      });
      for (const ma of mailArchiveInspection.skippedArchives) {
        addSkippedFile(ma.filename, ma.notice);
        logger.warn(`[Scanner] ${ma.notice}`);
      }

      const guardedRuleSuite = await withSpan("rule.scan", async (ruleSpan) => {
        ruleSpan.setAttribute("secureflow.repository_id", repositoryId);
        ruleSpan.setAttribute("secureflow.files_scanned", rawFilesToProcess.length);
        const suite = await runDeterministicRulesWithGuard(
          [
            {
              ruleName: "dependency-rules",
              run: () => runDependencySecurityRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "workflow-rules",
              run: () => runWorkflowSecurityRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "iac-rules",
              run: () => runIacSecurityRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "license-rules",
              run: () => runLicenseSecurityRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "pattern-rules",
              run: () => runPatternSecurityRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "unicode-rules",
              run: () => runUnicodeSecurityRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "obfuscation-rules",
              run: () => runObfuscationSecurityRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "outbound-rules",
              run: () => runOutboundSecurityRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "sensitive-file-rules",
              run: () => runSensitiveFileRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "weak-crypto-rules",
              run: () => runWeakCryptoRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "redos-rules",
              run: () => runRedosSecurityRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "path-traversal-rules",
              run: () => runPathTraversalRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "jwt-rules",
              run: () => runJwtSecurityRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "api-artifact-rules",
              run: () =>
                runApiCollectionHarRules(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }),
            },
            {
              ruleName: "pii-rules",
              run: () =>
                runPiiSecurityRules(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }),
            },
            {
              ruleName: "graphql-rules",
              run: () => runGraphqlSecurityRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "ci-pipeline-rules",
              run: () =>
                runCiPipelineSecurityRules(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }),
            },
            {
              ruleName: "submodule-rules",
              run: () => runSubmoduleSecurityRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "ansible-serverless-rules",
              run: () => runAnsibleServerlessRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "mobile-config-rules",
              run: () => runMobileConfigRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "frontend-rules",
              run: () => runFrontendSecurityRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "cloud-provider-rules",
              run: () =>
                runCloudProviderRules(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }),
            },
            {
              ruleName: "saas-token-rules",
              run: () =>
                runSaasTokenRules(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }),
            },
            {
              ruleName: "payment-gateway-rules",
              run: () =>
                runPaymentGatewayRules(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }),
            },
            {
              ruleName: "user-dump-rules",
              run: () => runUserDumpRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "framework-config-rules",
              run: () =>
                runFrameworkConfigRules(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }),
            },
            {
              ruleName: "social-gaming-secrets-rules",
              run: () =>
                runSocialGamingSecretRules(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }),
            },
            {
              ruleName: "framework-secrets-rules",
              run: () =>
                runFrameworkSecretRules(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }),
            },
            {
              ruleName: "credential-file-rules",
              run: () =>
                runCredentialFileRules(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }),
            },
            {
              ruleName: "dns-cdn-rules",
              run: () =>
                runDnsCdnRules(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }),
            },
            {
              ruleName: "broker-search-rules",
              run: () =>
                runBrokerSearchRules(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }),
            },
            {
              ruleName: "auth-cms-secrets-rules",
              run: () =>
                runAuthCmsSecretRules(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }),
            },
            {
              ruleName: "crypto-exchange-rules",
              run: () =>
                runCryptoExchangeRules(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }),
            },
            {
              ruleName: "data-platform-rules",
              run: () =>
                runDataPlatformRules(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }),
            },
            {
              ruleName: "registry-token-rules",
              run: () =>
                runRegistryTokenRules(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }),
            },
            {
              ruleName: "ai-platform-key-rules",
              run: () =>
                runAiPlatformKeyRules(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }),
            },
            {
              ruleName: "monitoring-key-rules",
              run: () =>
                runMonitoringAdminKeyRules(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }),
            },
            {
              ruleName: "presigned-url-rules",
              run: () =>
                runPresignedUrlSecurityRules(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }),
            },
            {
              ruleName: "ide-config-rules",
              run: () =>
                inspectIdeConfigs(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }).findings,
            },
            {
              ruleName: "log-file-rules",
              run: () =>
                inspectLogFiles(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }).findings,
            },
            {
              ruleName: "iot-embedded-rules",
              run: () =>
                runIotEmbeddedRules(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }),
            },
            {
              ruleName: "data-science-credential-rules",
              run: () =>
                runDataScienceCredentialRules(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }),
            },
            {
              ruleName: "legacy-credential-rules",
              run: () =>
                inspectLegacyCredentials(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }),
            },
            {
              ruleName: "history-file-rules",
              run: () =>
                inspectHistoryFiles(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }),
            },
            {
              ruleName: "webserver-rules",
              run: () => runWebServerConfigRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "grpc-rules",
              run: () => runGrpcSecurityRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "docker-auth-rules",
              run: () =>
                runDockerAuthConfigRules(rawFilesToProcess, {
                  repositoryId,
                  customPlaceholders: combinedPlaceholders,
                }),
            },
            {
              ruleName: "password-manager-rules",
              run: () => runPasswordManagerExportRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "dependency-confusion-rules",
              run: () => runDependencyConfusionRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "android-manifest-rules",
              run: () => runAndroidManifestRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "websocket-security-rules",
              run: () => runWebSocketSecurityRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "missing-auth-route-rules",
              run: () => runMissingAuthRouteRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "mass-assignment-rules",
              run: () => runMassAssignmentRules(rawFilesToProcess, { repositoryId }),
            },
            {
              ruleName: "helper-context-rules",
              run: () =>
                runHelperContextSecurityRules(safeFiles, {
                  repositoryId,
                  depth: timeoutOptions?.helperContextDepth,
                  maxTokens: timeoutOptions?.helperContextMaxTokens,
                  relatedFiles: timeoutOptions?.relatedFiles,
                  resolveFileContent: timeoutOptions?.resolveFileContent,
                  workspaceRoot: timeoutOptions?.workspaceRoot,
                }),
            },
          ],
          { budgetMs: effectiveRuleTimeoutMs },
        );
        ruleSpan.setAttribute("secureflow.findings_count", suite.findings.length);
        ruleSpan.setAttribute("secureflow.rules_skipped", suite.skippedRules.length);
        return suite;
      });

      skippedRules.push(...guardedRuleSuite.skippedRules);
      this.lastSkippedRules = skippedRules;

      allDeterministicFindings = [
        ...deterministicFindings,
        ...guardedRuleSuite.findings,
        ...notebookInspection.findings,
        ...sourceMapInspection.findings,
        ...logInspection.findings,
        ...mailArchiveInspection.findings,
      ];
    } else {
      this.lastSkippedRules = skippedRules;
    }

    const deterministicFilesWithSecrets = new Set(deterministicFindings.map((f) => f.fileLocation));

    const { skippedByDefault, skippedCount, exemptSecretFiles } = resolveDefaultSkippedFiles(
      filesToProcess,
      combinedIgnores,
      {
        includeDefaults: ignoreOptions?.includeDefaults,
        forceInclude: Array.isArray(ignoreOptions?.forceInclude)
          ? (ignoreOptions?.forceInclude as string[])
          : undefined,
        hasDeterministicSecrets: (file) => deterministicFilesWithSecrets.has(file.filename),
      },
    );

    this.lastDefaultSkippedCount = skippedCount;
    this.lastDefaultSkippedFiles = Array.from(skippedByDefault);

    for (const file of filesToProcess) {
      if (deadlineExceeded()) {
        deadlineHit = true;
        console.warn(
          `⏱️ Scan deadline (${Math.round(effectiveTotalScanMs / 1000)}s) exceeded — skipping remaining files starting at ${file.filename}. Returning partial findings.`,
        );
        skippedFiles.push({ filename: file.filename, reason: "deadline" });
        break;
      }

      if (skippedNotebookFilenames.has(file.filename)) {
        continue;
      }

      if (skippedByDefault.has(file.filename)) {
        logger.debug(`🛡️ Skipping default-ignored file: ${file.filename}`);
        continue;
      }

      if (!exemptSecretFiles.has(file.filename)) {
        const ignoreReason = ignoreReasonFor(file.filename, compiledCustomIgnores, ignoreOptions);
        if (ignoreReason) {
          logger.debug(`🛡️ Skipping ignored file (${ignoreReason}): ${file.filename}`);
          if (ignoreReason === "custom" && !excludedFiles.includes(file.filename)) {
            excludedFiles.push(file.filename);
          }
          continue;
        }
      }

      if (!file.patch || file.patch.trim() === "") {
        continue;
      }

      const addedLines = renderDiffWithContext(file.patch, {
        contextLines: effectiveContextLines,
        fullContent: file.content,
        markContext: true,
      });

      if (!addedLines || addedLines.trim().length === 0) {
        continue;
      }

      if (addedLines.length > ABSOLUTE_MAX_FILE_SIZE) {
        console.warn(
          `Skipping ${file.filename}: diff exceeds ${ABSOLUTE_MAX_FILE_SIZE} characters.`,
        );
        skippedFiles.push({ filename: file.filename, reason: "oversized" });
        continue;
      }

      if (
        addedLines.length > MAX_TOTAL_DIFF_CHARS ||
        (cumulativeDiffChars > 0 && cumulativeDiffChars + addedLines.length > MAX_TOTAL_DIFF_CHARS)
      ) {
        console.warn(
          `Skipping ${file.filename}: PR diff exceeds max diff limit of ${MAX_TOTAL_DIFF_CHARS} characters.`,
        );
        addSkippedFile(file.filename, "max_diff_exceeded");
        continue;
      }

      cumulativeDiffChars += addedLines.length;

      let fileContext = "";
      const lowerFile = file.filename.toLowerCase();

      if (lowerFile.includes(".env.example") || lowerFile.includes(".env.sample")) {
        fileContext =
          "THIS IS A TEMPLATE. SECRETS ARE MOCK PLACEHOLDERS. ONLY FLAG REAL, HIGH-ENTROPY KEYS.";
      } else if (lowerFile.includes("seed.ts")) {
        fileContext =
          "THIS IS A DATABASE SEED SCRIPT. It contains string descriptions of security policies. DO NOT flag the text inside 'name', 'description', or 'conditions' strings as vulnerabilities.";
      } else if (lowerFile.includes("schema.prisma")) {
        fileContext =
          "THIS IS A DATABASE SCHEMA. It does not execute logic. Do not flag data types (like Int) or relation queries as logic flaws.";
      } else if (
        lowerFile.endsWith(".sol") ||
        lowerFile.endsWith(".leo") ||
        lowerFile.endsWith(".rs")
      ) {
        fileContext =
          "THIS IS A SMART CONTRACT OR PRIVACY-PRESERVING ZERO-KNOWLEDGE CIRCUIT. " +
          "For Solidity (.sol): check for reentrancy (state change after external call), tx.origin auth bypass, unchecked arithmetic, and delegatecall storage collision. " +
          "For Rust (.rs) Soroban/Solana: check for unchecked arithmetic, missing CPI signer verification, and account ownership validation. " +
          "For Aleo Leo (.leo) or Circom: check for under-constrained signals, missing range checks on field elements, and soundness bugs. " +
          "Reduce false positives for decentralized architecture patterns (e.g., public state is intentional in contracts).";
      } else if (lowerFile.endsWith(".circom")) {
        fileContext =
          "THIS IS A CIRCOM ZERO-KNOWLEDGE CIRCUIT. " +
          "Check for under-constrained signals (signals used in witness but not constrained), " +
          "missing binary range checks (signal * (signal - 1) === 0 for binary signals), " +
          "and soundness bugs where a malicious prover could satisfy constraints with an invalid witness.";
      }

      analyzedFiles.push(file.filename);
      if (deterministicOnly) {
        continue;
      }
      const detectedContext = detectFileLanguage(file.filename, file.patch);
      detectedFileMap.set(file.filename, detectedContext);
      const contextHeader = `[File Context: Language=${detectedContext.language}${detectedContext.framework ? `, Framework=${detectedContext.framework}` : ""}]`;
      const helperContextResult = resolveHelperContextForFile(file, safeFiles, {
        depth: timeoutOptions?.helperContextDepth,
        maxTokens: timeoutOptions?.helperContextMaxTokens,
        relatedFiles: timeoutOptions?.relatedFiles,
        resolveFileContent: timeoutOptions?.resolveFileContent,
        workspaceRoot: timeoutOptions?.workspaceRoot,
      });

      const splitResult = splitFileIntoBudgetBlocks({
        filename: file.filename,
        patch: file.patch,
        content: file.content,
        contextLines: effectiveContextLines,
        language: detectedContext.language,
        framework: detectedContext.framework,
        fileContext,
        contextHeader,
        helperContext: helperContextResult.formattedContext,
        maxChunkChars: MAX_COMBINED_LENGTH,
        maxChunkTokens: MAX_CHUNK_TOKENS,
        sanitizeAndMask: (rendered) =>
          sanitizeDiffPromptInput(maskIngressFileContent(sanitizeRecursively(rendered))).sanitized,
      });

      if (splitResult.truncated) {
        addSkippedFile(file.filename, "truncated");
      }

      if (splitResult.blocks.length > 0) {
        fileBlockEntries.push({
          filename: file.filename,
          blocks: splitResult.blocks,
        });
      }
    }

    interface ChunkBatchOutput {
      findings: ScanFinding[];
      modelUsed?: string;
      usage?: {
        promptTokens: number;
        completionTokens: number;
        totalTokens: number;
      };
    }

    const processBatch = async (
      batchContent: string,
      batchFiles: string[],
      poolSignal?: AbortSignal,
    ): Promise<ChunkBatchOutput> => {
      if (!batchContent.trim()) return { findings: [] };

      const languageHintsSection = buildLanguageSecurityHintsSection(batchFiles);
      const prompt = buildScannerUserPrompt({
        policyInstructions,
        languageHintsSection,
        batchContent,
      });

      let findings: ScanFinding[] = [];
      let batchModelUsed: string | undefined;
      let batchUsage: ChunkBatchOutput["usage"];
      if (isMockLlmEnabled()) {
        await awaitMockLlmLatency();
        return { findings };
      }

      let success = false;
      const aiConfig = resolveAiConfig();
      const llmProvider = createLlmProvider(aiConfig);
      const modelChain = llmProvider.capabilities.supportsCloudFallbackCatalog
        ? getScanModelChain(
            timeoutOptions?.model,
            timeoutOptions?.fallbackModels,
            getUnavailableScanModels(),
          )
        : Array.from(
            new Set(
              [
                resolveScanModel(timeoutOptions?.model ?? aiConfig.model),
                ...(timeoutOptions?.fallbackModels?.length
                  ? timeoutOptions.fallbackModels
                  : resolveLocalFallbackModels()),
              ]
                .map((m) => m.trim())
                .filter(Boolean),
            ),
          );
      let lastError: unknown = null;

      for (let modelIdx = 0; modelIdx < modelChain.length; modelIdx++) {
        const currentModel = modelChain[modelIdx];
        let retries = 3;
        let rateLimitRetries = MAX_RATE_LIMIT_RETRIES;

        while (!success && retries > 0 && rateLimitRetries > 0) {
          if (poolSignal?.aborted) {
            throw poolSignal.reason instanceof Error
              ? poolSignal.reason
              : new RateLimitAbortError();
          }

          const hasTurn = await rateLimitBudget.waitForTurn({
            signal: poolSignal,
            deadlineAt,
          });
          if (!hasTurn || deadlineExceeded()) {
            throw new ScannerTimeoutError(
              `LLM scan deadline exceeded after ${effectiveTotalScanMs / 1000} seconds`,
            );
          }

          const controller = new AbortController();
          const onPoolAbort = () => controller.abort(poolSignal?.reason);
          poolSignal?.addEventListener("abort", onPoolAbort, { once: true });
          const timeoutId = setTimeout(() => controller.abort(), effectiveRequestTimeoutMs);

          try {
            logger.info(
              `🔍 Triggering consolidated security scan using [${currentModel}] for files: [${batchFiles.join(", ")}]...`,
            );

            const providerResponse = await withSpan("llm.request", async (llmSpan) => {
              llmSpan.setAttribute("llm.provider", llmProvider.name ?? "adapter");
              llmSpan.setAttribute("llm.model", currentModel);
              llmSpan.setAttribute("llm.files_count", batchFiles.length);

              const providerResponsePromise = llmProvider.chatCompletion({
                messages: [
                  {
                    role: "system",
                    content: SCANNER_SYSTEM_PROMPT,
                  },
                  {
                    role: "user",
                    content: `${prompt}\n\nPlease provide the raw JSON output now, starting immediately with '{':`,
                  },
                ],
                model: currentModel,
                temperature: 0.1,
                maxTokens: llmProvider.capabilities.recommendedScanMaxTokens,
                timeoutMs: effectiveRequestTimeoutMs,
                signal: controller.signal,
              });

              let raceTimeoutId: ReturnType<typeof setTimeout> | undefined;
              const timeoutPromise = new Promise<never>((_, reject) => {
                raceTimeoutId = setTimeout(
                  () =>
                    reject(
                      new ScannerTimeoutError(
                        `LLM scan timed out after ${effectiveRequestTimeoutMs / 1000} seconds`,
                      ),
                    ),
                  effectiveRequestTimeoutMs,
                );
              });

              let response;
              try {
                response = await Promise.race([
                  providerResponsePromise.finally(() => clearTimeout(timeoutId)),
                  timeoutPromise,
                ]);
              } finally {
                if (raceTimeoutId !== undefined) clearTimeout(raceTimeoutId);
              }

              const usage = response.usage;
              if (usage?.reported) {
                if (typeof usage.promptTokens === "number") {
                  llmSpan.setAttribute("llm.prompt_tokens", usage.promptTokens);
                }
                if (typeof usage.completionTokens === "number") {
                  llmSpan.setAttribute(
                    "llm.completionTokens" in usage
                      ? usage.completionTokens
                      : usage.completionTokens,
                  );
                }
                if (typeof usage.totalTokens === "number") {
                  llmSpan.setAttribute("llm.total_tokens", usage.totalTokens);
                }
              }

              return response;
            });

            rateLimitBudget.recordSuccess();

            if (providerResponse.usage?.reported) {
              batchUsage = {
                promptTokens: providerResponse.usage.promptTokens,
                completionTokens: providerResponse.usage.completionTokens,
                totalTokens: providerResponse.usage.totalTokens,
              };
            }

            const responseText = providerResponse.content || '{"findings": []}';
            const withoutThoughts = responseText.replace(/<think>[\s\S]*?(<\/think>|$)/gi, "");
            const jsonMatch = withoutThoughts.match(/[\{\[][\s\S]*[\}\]]/);

            if (!jsonMatch) {
              throw new SyntaxError("LLM refused to scan or returned non-JSON text.");
            }

            const cleanJsonString = jsonMatch[0];

            let result: Record<string, unknown> | unknown[];
            try {
              result = JSON.parse(cleanJsonString);
            } catch (parseError) {
              console.error(
                "\n[🚨 LLM RETURNED INVALID JSON 🚨]\nRaw Output:\n" +
                  responseText +
                  "\n--------------------------\n",
              );
              throw parseError;
            }

            let rawFindings: unknown[] = [];

            if (Array.isArray(result)) {
              rawFindings = result;
            } else if (
              result &&
              typeof result === "object" &&
              "findings" in result &&
              Array.isArray((result as { findings: unknown[] }).findings)
            ) {
              rawFindings = (result as { findings: unknown[] }).findings;
            } else if (result && typeof result === "object") {
              const obj = result as Record<string, unknown>;
              for (const key of Object.keys(obj)) {
                const val = obj[key];
                if (Array.isArray(val)) {
                  rawFindings.push(...val);
                }
              }
            }

            const sanitizedFindings: ScanFinding[] = rawFindings.map((fItem: unknown) => {
              const f = (fItem && typeof fItem === "object" ? fItem : {}) as Record<
                string,
                unknown
              >;
              let normalizedSnippet = "";

              if (typeof f.codeSnippet === "string") {
                normalizedSnippet = f.codeSnippet;
              } else if (f.codeSnippet !== null && f.codeSnippet !== undefined) {
                normalizedSnippet =
                  typeof f.codeSnippet === "object"
                    ? JSON.stringify(f.codeSnippet, null, 2)
                    : String(f.codeSnippet);
              }

              const fileLoc = String(f.fileLocation || "Unknown file path");
              const findingType = normalizeFindingTypeLabel(f.type);

              const dynFp = computeDynamicFingerprint(
                repositoryId,
                fileLoc,
                findingType,
                normalizedSnippet,
              );

              const rawConfidence = f.confidence;
              const confidence = confidenceSchema.parse(rawConfidence);
              const confidenceReason =
                typeof f.confidenceReason === "string" && f.confidenceReason.trim()
                  ? f.confidenceReason.trim()
                  : typeof f.confidence_reason === "string" && f.confidence_reason.trim()
                    ? f.confidence_reason.trim()
                    : typeof f.reason === "string" && f.reason.trim()
                      ? f.reason.trim()
                      : undefined;

              return {
                type: findingType,
                severity: normalizeSeverity(f.severity),
                ...(typeof (f as any).policyName === "string" && (f as any).policyName.trim()
                  ? { policyName: (f as any).policyName.trim() }
                  : {}),
                confidence,
                ...(confidenceReason ? { confidenceReason } : {}),
                description: String(f.description || "No description provided."),
                fileLocation: fileLoc,
                codeSnippet: normalizedSnippet,
                lineStart: typeof f.lineStart === "number" ? f.lineStart : undefined,
                lineEnd: typeof f.lineEnd === "number" ? f.lineEnd : undefined,
                dynamicFingerprint: dynFp.fingerprint,
                signatureVersion: dynFp.signatureVersion,
                matchedSignatures: dynFp.matchedSignatures.map((s) => s.id),
                isZeroDay: dynFp.isZeroDayDetected,
                language: (
                  detectedFileMap.get(fileLoc) || detectFileLanguage(fileLoc, normalizedSnippet)
                ).language,
                ...((detectedFileMap.get(fileLoc) || detectFileLanguage(fileLoc, normalizedSnippet))
                  .framework
                  ? {
                      framework: (
                        detectedFileMap.get(fileLoc) ||
                        detectFileLanguage(fileLoc, normalizedSnippet)
                      ).framework,
                    }
                  : {}),
              };
            });

            findings = filterFindingsToChangedLines(
              filterFalsePositives(sanitizedFindings, combinedPlaceholders).map((f) => ({
                ...f,
                description: maskFindingText(f.description),
                codeSnippet: maskFindingText(f.codeSnippet),
              })),
              files,
            );
            batchModelUsed = currentModel;
            success = true;
          } catch (error: unknown) {
            if (poolSignal?.aborted) {
              throw poolSignal.reason instanceof Error
                ? poolSignal.reason
                : new RateLimitAbortError();
            }

            if (isFatalLlmError(error)) {
              console.error(`❌ Fatal LLM scan error:`, error);
              throw error;
            }

            lastError = error;
            const errObj = error as {
              name?: string;
              status?: number;
              headers?: Record<string, unknown> | { get?: (k: string) => string | null };
            };

            if (error instanceof SyntaxError) {
              console.warn(
                `⚠️ Failed to parse extracted JSON. Retrying... (${retries} attempts left)`,
              );
              retries--;
              continue;
            }

            if (error instanceof ScannerTimeoutError || errObj?.name === "AbortError") {
              throw new ScannerTimeoutError(
                `LLM scan timed out after ${effectiveRequestTimeoutMs / 1000} seconds`,
              );
            }
            if (errObj?.status === 429 || errObj?.name === "RateLimitError") {
              const attemptNum = MAX_RATE_LIMIT_RETRIES - rateLimitRetries + 1;
              const requestedWait = extractRetryAfterMs(errObj.headers, attemptNum, {
                maxWaitMs: MAX_RETRY_WAIT_MS,
              });
              const remainingBudget = effectiveTotalScanMs - (Date.now() - scanStartedAt);
              const waitTime = Math.max(
                0,
                Math.min(requestedWait, MAX_RETRY_WAIT_MS, remainingBudget),
              );

              if (remainingBudget <= 0) {
                console.warn(
                  `⏱️ Scan deadline exceeded during rate-limit backoff — aborting retries for this batch.`,
                );
                break;
              }

              rateLimitBudget.recordRateLimit(waitTime);
              console.warn(
                `⏳ Rate limit reached. Slowing pool for ${(waitTime / 1000).toFixed(2)}s...`,
              );
              rateLimitRetries--;
              if (rateLimitRetries === 0 && modelIdx < modelChain.length - 1) {
                console.warn(
                  `🔄 Rate limit persisted on model [${currentModel}]. Switching to fallback model [${modelChain[modelIdx + 1]}]...`,
                );
                break;
              }
            } else if (
              error instanceof Groq.APIConnectionTimeoutError ||
              errObj?.name === "APIConnectionTimeoutError"
            ) {
              console.warn(
                `⏱️ LLM request exceeded ${effectiveRequestTimeoutMs / 1000}s timeout. Retrying... (${retries} attempts left)`,
              );
              retries--;
              if (deadlineExceeded()) {
                console.warn(
                  `⏱️ Scan deadline exceeded after a request timeout — aborting retries for this batch.`,
                );
                break;
              }
              if (retries === 0 && modelIdx < modelChain.length - 1) {
                console.warn(
                  `🔄 Request timeouts persisted on model [${currentModel}]. Switching to fallback model [${modelChain[modelIdx + 1]}]...`,
                );
                break;
              }
            } else if (
              (isModelUnavailableError(error) ||
                (error instanceof LlmProviderError && error.shouldFallbackModel)) &&
              modelIdx < modelChain.length - 1
            ) {
              markScanModelUnavailable(currentModel);
              console.warn(
                `🔄 Model [${currentModel}] is unavailable. Switching to fallback model [${modelChain[modelIdx + 1]}]...`,
              );
              break;
            } else {
              console.error(`❌ Consolidated scan failed completely:`, error);
              throw error;
            }
          } finally {
            clearTimeout(timeoutId);
            poolSignal?.removeEventListener("abort", onPoolAbort);
          }
        }

        if (success) {
          break;
        }
      }

      if (!success) {
        const lastErrMessage =
          (lastError as { message?: string })?.message || String(lastError || "Unknown error");
        throw (
          lastError ||
          new Error(
            `ScanFailedAnalysisEngineUnavailable: LLM scan failed after all retries. Last error: ${lastErrMessage}`,
          )
        );
      }

      return { findings, modelUsed: batchModelUsed, usage: batchUsage };
    };

    const plannedChunks = packFileBlocksIntoChunks(
      fileBlockEntries,
      MAX_COMBINED_LENGTH,
      MAX_CHUNK_TOKENS,
    );

    if (plannedChunks.length > 0) {
      interface ChunkTaskResult {
        findings: ScanFinding[];
        skipped: Array<{ filename: string; reason: SkippedFile["reason"] }>;
        modelUsed?: string;
        usage?: ChunkBatchOutput["usage"];
        hitDeadline?: boolean;
      }

      const chunkResults = await runWithConcurrency(
        plannedChunks.map((chunk) => async (poolSignal: AbortSignal): Promise<ChunkTaskResult> => {
          if (poolSignal.aborted) {
            throw poolSignal.reason instanceof Error
              ? poolSignal.reason
              : new RateLimitAbortError();
          }

          if (deadlineExceeded()) {
            console.warn(
              `⏱️ Scan deadline exceeded before chunk (${chunk.files.join(", ")}) could run — dropped from results.`,
            );
            return {
              findings: [],
              hitDeadline: true,
              skipped: chunk.files.map((fn) => ({ filename: fn, reason: "deadline" as const })),
            };
          }

          try {
            const batch = await processBatch(chunk.content, chunk.files, poolSignal);
            return {
              findings: batch.findings,
              modelUsed: batch.modelUsed,
              usage: batch.usage,
              skipped: [],
            };
          } catch (error) {
            if (poolSignal.aborted || isFatalLlmError(error)) {
              throw error;
            }

            if (error instanceof ScannerTimeoutError || deadlineExceeded()) {
              console.warn(
                `⏱️ Scan deadline exceeded for chunk [${chunk.files.join(", ")}]. Preserving partial findings.`,
              );
              return {
                findings: [],
                hitDeadline: true,
                skipped: chunk.files.map((fn) => ({ filename: fn, reason: "deadline" as const })),
              };
            }

            console.warn(
              `⚠️ LLM scan batch failed for [${chunk.files.join(", ")}]. Preserving deterministic findings:`,
              error,
            );
            return {
              findings: [],
              skipped: chunk.files.map((fn) => ({ filename: fn, reason: "error" as const })),
            };
          }
        }),
        chunkConcurrency,
      );

      for (const res of chunkResults) {
        if (res.hitDeadline) deadlineHit = true;
        for (const skip of res.skipped) {
          addSkippedFile(skip.filename, skip.reason);
        }
        if (res.modelUsed) {
          this.lastModelUsed = res.modelUsed;
        }
        if (res.usage) {
          this.lastTokenUsage.promptTokens += res.usage.promptTokens;
          this.lastTokenUsage.completionTokens += res.usage.completionTokens;
          this.lastTokenUsage.totalTokens += res.usage.totalTokens;
          this.lastTokenUsage.reported = true;
        }
      }

      allFindings.push(...dedupeScanFindings(chunkResults.flatMap((res) => res.findings)));
    }

    if (deadlineHit) {
      console.warn(
        `⚠️ scanPullRequest() returned partial results: ${allFindings.length} finding(s) from a scan that hit its ${effectiveTotalScanMs / 1000}s deadline.`,
      );
    }

    const mergedPrecheckAndLlm = mergePrecheckWithLlmFindings(
      allDeterministicFindings,
      allFindings,
    );
    const dedupResult = deduplicateFindings(mergedPrecheckAndLlm, {
      repositoryId,
      proximityLines: effectiveDedupProximityLines,
    });
    this.lastMergeDecisions = dedupResult.mergeDecisions;

    // Persist newly scanned per-file results to the content-addressed cache (#3275)
    if (fileCacheEnabled && filesToProcess.length > 0 && skippedRules.length === 0) {
      const skippedNames = new Set(skippedFiles.map((s) => s.filename));
      await Promise.all(
        filesToProcess.map(async (scannedFile) => {
          if (
            skippedNames.has(scannedFile.filename) ||
            excludedFiles.includes(scannedFile.filename)
          ) {
            return;
          }
          const desc = cacheDescriptors.get(scannedFile.filename);
          if (!desc) return;
          const perFileFindings = dedupResult.findings.filter(
            (f) => f.fileLocation === scannedFile.filename,
          );
          await setCachedFileScanResult(
            desc,
            perFileFindings,
            { ttlSeconds: timeoutOptions?.cacheTtlSeconds },
            timeoutOptions?.fileCacheDeps,
          );
        }),
      );
    }

    const mergedWithCached = [...dedupResult.findings, ...cachedFileFindings];
    const combinedFindings = tagShadowFindings(
      applyPolicySeverityOverrides(mergedWithCached, activePolicies),
      activePolicies,
    ).map((finding) => ({
      ...finding,
      promptVersion: finding.promptVersion ?? this.lastPromptVersion,
    }));
    const suppressionResult = applyInlineSuppression(combinedFindings, files);
    this.lastSuppressionResult = suppressionResult;
    this.lastSkippedFiles = skippedFiles;
    this.lastExcludedFiles = excludedFiles;
    this.lastAnalyzedFiles = analyzedFiles;

    return suppressionResult.activeFindings;
  }
}

export { detectSecretsInFiles, mergeFindings } from "./secret-detector";
export { runDeterministicPrecheck, mergePrecheckWithLlmFindings } from "./precheck";
export {
  runDependencySecurityRules,
  scanDependencyManifest,
  isDependencyManifest,
} from "@/lib/rules/dependency-rules";
export {
  runWorkflowSecurityRules,
  scanWorkflowFile,
  isWorkflowFile,
} from "@/lib/rules/workflow-rules";
export { runIacSecurityRules, scanIacFile, isIacFile, IAC_RULE_IDS } from "@/lib/rules/iac-rules";
export {
  runAzureIacRules,
  scanFileWithAzureIacRules,
  scanSourceForAzureIac,
  classifyAzureTemplateFormat,
  AZURE_IAC_RULE_IDS,
} from "@/lib/rules/azure-iac-rules";
export {
  runLicenseSecurityRules,
  scanFileWithLicenseRules,
  LICENSE_RULE_IDS,
  type LicenseRuleOptions,
} from "@/lib/rules/license-rules";
export {
  runPatternSecurityRules,
  scanFileWithPatternRules,
  getLanguageFamily,
  PATTERN_RULE_IDS,
  PATTERN_RULES,
} from "@/lib/rules/pattern-rules";
export {
  runUnicodeSecurityRules,
  scanFileWithUnicodeRules,
  UNICODE_RULE_IDS,
  BIDI_CODEPOINTS,
  ZERO_WIDTH_CODEPOINTS,
  HOMOGLYPH_MAP,
  isLegitimatelyNonLatinFile,
} from "@/lib/rules/unicode-rules";
export {
  runObfuscationSecurityRules,
  scanFileWithObfuscationRules,
  checkLineForObfuscation,
  OBFUSCATION_RULE_IDS,
  MIN_BLOB_LENGTH,
  LOCKFILE_NAMES,
} from "@/lib/rules/obfuscation-rules";
export {
  runOutboundSecurityRules,
  scanFileWithOutboundRules,
  checkLineForOutboundDestinations,
  OUTBOUND_RULE_IDS,
  URL_SHORTENER_HOSTS,
  PASTE_SITE_HOSTS,
} from "@/lib/rules/outbound-rules";
export {
  runSensitiveFileRules,
  checkFileForSensitiveName,
  isSensitiveFilename,
  isExampleFile,
  SENSITIVE_FILE_RULE_IDS,
  SENSITIVE_EXTENSIONS,
  DATABASE_DUMP_EXTENSIONS,
  SENSITIVE_EXACT_NAMES,
} from "@/lib/rules/sensitive-file-rules";
export {
  runWeakCryptoRules,
  scanFileWithWeakCryptoRules,
  scanSourceForWeakCrypto,
  mergeWeakCryptoWithFindings,
  WEAK_CRYPTO_RULE_IDS,
} from "@/lib/rules/weak-crypto-rules";
export {
  runRedosSecurityRules,
  scanFileWithRedosRules,
  scanSourceForRedos,
  analyzeRegexForRedos,
  REDOS_RULE_IDS,
  DEFAULT_MAX_REGEX_LENGTH,
  DEFAULT_ANALYSIS_BUDGET_MS,
} from "@/lib/rules/redos-rules";
export {
  runPathTraversalRules,
  scanFileWithPathTraversalRules,
  scanSourceForPathTraversal,
  PATH_TRAVERSAL_RULE_IDS,
} from "@/lib/rules/path-traversal-rules";
export {
  runJwtSecurityRules,
  scanFileWithJwtRules,
  scanSourceForJwtMisuse,
  parseJwtDurationSeconds,
  JWT_RULE_IDS,
  DEFAULT_JWT_MAX_EXPIRY_SECONDS,
  MIN_RECOMMENDED_SECRET_LENGTH,
} from "@/lib/rules/jwt-rules";
export {
  inspectNotebooks,
  runNotebookSecurityRules,
  isNotebookFile,
  NOTEBOOK_RULE_IDS,
  DEFAULT_MAX_NOTEBOOK_BYTES,
  DEFAULT_MAX_OUTPUT_BYTES,
} from "@/lib/rules/notebook-rules";
export {
  runApiCollectionHarRules,
  API_COLLECTION_HAR_RULE_IDS,
} from "@/lib/rules/api-collection-har-rules";
export {
  runPiiSecurityRules,
  isValidLuhn,
  isValidVerhoeff,
  isPaymentCardCandidate,
  isAadhaarCandidate,
  isUsSsnCandidate,
  PII_RULE_IDS,
  PII_PRIVACY_CATEGORY,
} from "@/lib/rules/pii-rules";
export { runGraphqlSecurityRules, GRAPHQL_RULE_IDS } from "@/lib/rules/graphql-rules";
export {
  runCiPipelineSecurityRules,
  detectCiPipelineSystem,
  isCiSecretStoreReference,
  CI_PIPELINE_RULE_IDS,
} from "@/lib/rules/ci-pipeline-rules";
export {
  runSubmoduleSecurityRules,
  parseGitmodulesChanges,
  analyzeSubmoduleUrl,
  isGitmodulesFile,
  isGitlinkPatch,
  isHostAllowlisted,
  SUBMODULE_RULE_IDS,
} from "@/lib/rules/submodule-rules";
export {
  runAnsibleServerlessRules,
  scanFileWithAnsibleServerlessRules,
  scanSourceForAnsibleAndServerless,
  ANSIBLE_SERVERLESS_RULE_IDS,
} from "@/lib/rules/ansible-serverless-rules";
export {
  runMobileConfigRules,
  scanFileWithMobileConfigRules,
  scanSourceForMobileConfig,
  classifyMobileConfigFormat,
  MOBILE_CONFIG_RULE_IDS,
} from "@/lib/rules/mobile-config-rules";
export {
  runFrontendSecurityRules,
  scanFileWithFrontendSecurityRules,
  scanSourceForFrontendSecurity,
  mergeFrontendSecurityWithFindings,
  FRONTEND_SECURITY_RULE_IDS,
} from "@/lib/rules/frontend-security-rules";
export { runRegistryTokenRules, REGISTRY_TOKEN_RULE_IDS } from "@/lib/rules/registry-token-rules";
export { runAiPlatformKeyRules, AI_PLATFORM_KEY_RULE_IDS } from "@/lib/rules/ai-platform-key-rules";
export { runWebServerConfigRules, WEBSERVER_RULE_IDS } from "@/lib/rules/webserver-rules";
export {
  runGrpcSecurityRules,
  GRPC_RULE_IDS,
  isLoopbackTarget,
  isTargetAllowlisted,
} from "@/lib/rules/grpc-rules";
export {
  inspectLogFiles,
  runLogFileSecurityRules,
  isLogOrDebugFile,
  LOG_FILE_RULE_IDS,
} from "@/lib/rules/log-file-rules";
export {
  runIotEmbeddedRules,
  isHomeAssistantSecretsFile,
  IOT_EMBEDDED_RULE_IDS,
} from "@/lib/rules/iot-embedded-rules";
export {
  runDataScienceCredentialRules,
  DATA_SCIENCE_RULE_IDS,
  DATA_SCIENCE_ROTATION_URLS,
} from "@/lib/rules/data-science-credential-rules";
export {
  inspectLegacyCredentials,
  runLegacyCredentialRules,
  LEGACY_CREDENTIAL_RULE_IDS,
} from "@/lib/rules/legacy-credential-rules";
export {
  inspectHistoryFiles,
  runHistoryFileSecurityRules,
  isShellHistoryFile,
  HISTORY_FILE_RULE_IDS,
} from "@/lib/rules/history-file-rules";
export {
  inspectIdeConfigs,
  runIdeConfigSecurityRules,
  classifyIdeConfigFile,
  IDE_CONFIG_RULE_IDS,
} from "@/lib/rules/ide-config-rules";
export {
  inspectMailArchives,
  runMailArchiveRules,
  detectMailArchiveFormat,
  MAIL_ARCHIVE_RULE_IDS,
} from "@/lib/rules/mail-archive-rules";
export {
  inspectSourceMaps,
  runSourceMapSecurityRules,
  isSourceMapFile,
  SOURCEMAP_RULE_IDS,
} from "@/lib/rules/sourcemap-rules";
export { runDockerAuthConfigRules, DOCKER_AUTH_RULE_IDS } from "@/lib/rules/docker-auth-rules";
export {
  runMassAssignmentRules,
  MASS_ASSIGNMENT_RULE_IDS,
} from "@/lib/rules/mass-assignment-rules";
export {
  runMissingAuthRouteRules,
  MISSING_AUTH_ROUTE_RULE_IDS,
  DEFAULT_ROUTE_AUTH_HELPERS,
} from "@/lib/rules/missing-auth-route-rules";
export {
  runWebSocketSecurityRules,
  WEBSOCKET_RULE_IDS,
} from "@/lib/rules/websocket-security-rules";
export {
  runAndroidManifestRules,
  scanSourceForAndroidManifest,
  ANDROID_MANIFEST_RULE_IDS,
} from "@/lib/rules/android-manifest-rules";
export {
  runDependencyConfusionRules,
  DEPENDENCY_CONFUSION_RULE_IDS,
} from "@/lib/rules/dependency-confusion-rules";
export {
  runPasswordManagerExportRules,
  detectPasswordManagerExport,
  isAllowlistedPasswordManagerSample,
  PASSWORD_MANAGER_RULE_IDS,
} from "@/lib/rules/password-manager-rules";
export {
  runPresignedUrlSecurityRules,
  PRESIGNED_URL_RULE_IDS,
} from "@/lib/rules/presigned-url-rules";
export {
  runMonitoringAdminKeyRules,
  MONITORING_KEY_RULE_IDS,
} from "@/lib/rules/monitoring-key-rules";
export {
  runDataPlatformRules,
  DATA_PLATFORM_RULE_IDS,
  isSupabaseAnonJwt,
  isSupabaseServiceRoleJwt,
} from "@/lib/rules/data-platform-rules";
export {
  runPaymentGatewayRules,
  PAYMENT_GATEWAY_RULE_IDS,
} from "@/lib/rules/payment-gateway-rules";
export { runUserDumpRules, USER_DUMP_RULE_IDS } from "@/lib/rules/user-dump-rules";
export { runDnsCdnRules, DNS_CDN_RULE_IDS } from "@/lib/rules/dns-cdn-rules";
export { runBrokerSearchRules, BROKER_SEARCH_RULE_IDS } from "@/lib/rules/broker-search-rules";
export {
  runAuthCmsSecretRules,
  AUTH_CMS_SECRET_RULE_IDS,
} from "@/lib/rules/auth-cms-secrets-rules";
export {
  runCryptoExchangeRules,
  CRYPTO_EXCHANGE_RULE_IDS,
} from "@/lib/rules/crypto-exchange-rules";
export {
  runCredentialFileRules,
  CREDENTIAL_FILE_RULE_IDS,
  CREDENTIAL_FILE_REVOCATION_URLS,
} from "@/lib/rules/credential-file-rules";
export {
  runSocialGamingSecretRules,
  SOCIAL_GAMING_RULE_IDS,
  SOCIAL_GAMING_REVOCATION_URLS,
} from "@/lib/rules/social-gaming-secrets-rules";
export {
  runFrameworkSecretRules,
  FRAMEWORK_SECRET_RULE_IDS,
} from "@/lib/rules/framework-secrets-rules";
export {
  runFrameworkConfigRules,
  FRAMEWORK_CONFIG_RULE_IDS,
} from "@/lib/rules/framework-config-rules";
export {
  runSaasTokenRules,
  SAAS_TOKEN_RULE_IDS,
  SAAS_PROVIDER_REVOCATION_URLS,
} from "@/lib/rules/saas-token-rules";
export {
  runCloudProviderRules,
  CLOUD_PROVIDER_RULE_IDS,
  CLOUD_PROVIDER_DETECTORS,
  maskCloudProviderCredential,
} from "@/lib/rules/cloud-provider-rules";
export {
  buildLanguageSecurityHintsSection,
  selectLanguageSecurityHints,
  DEFAULT_LANGUAGE_HINTS_MAX_TOKENS,
  LANGUAGE_HINTS_HEADER,
} from "./language-hints";
export const scanner = new ArmorIQScanner();

/**
 * Filter low-entropy / placeholder secret findings using deterministic entropy heuristics (#2375).
 */
export function sanitizeScannerSecretFindings<
  T extends { type: string; codeSnippet: string; fileLocation: string },
>(findings: readonly T[], minEntropy?: number) {
  return filterNoisySecretFindings(findings, { minEntropy });
}
