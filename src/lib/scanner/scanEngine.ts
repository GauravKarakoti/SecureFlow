/**
 * Scan Engine — Processes scan jobs with chunked file processing and progress reporting.
 *
 * Refactors the synchronous scanPullRequest flow into an async, queue-compatible
 * pipeline that reports progress as files are scanned.
 *
 * Usage (from worker):
 *    import { processScanJob } from '@/lib/scanner/scanEngine';
 *    const result = await processScanJob(jobData, onProgress);
 */

import { scanner, ScannerTimeoutError } from "@/lib/armor/scanner";
import { estimateDiffTokens } from "@/lib/armor/diff";
import { iq } from "@/lib/armor/iq";
import { computeFingerprint } from "@/lib/armor/fingerprint";
import { developerReceivesAISecurityExplanations } from "@/ai/flows/developer-receives-ai-security-explanations";
import { maskFindingText } from "@/lib/armor/secret-masking";
import prisma from "@/lib/prisma";
import { runWithTenantContext } from "@/lib/db/tenant-rls";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import {
  enrichFindingsWithSecretLiveness,
  isSecretLivenessEnabledForInstallation,
  type SecretLivenessInstallationConfig,
} from "@/lib/security/secret-liveness";
import { severityBadge } from "@/lib/severity";
import { formatRiskSignalsSummary, scoreAndOrderFindings } from "./finding-risk-score";
import { resolvePolicyGuidance } from "@/lib/policies/built-in";
import {
  renderExcludedFilesSection,
  renderInlineSuppressionsSection,
} from "@/lib/github/scan-report";
import {
  applyInlineSuppression,
  buildInlineSuppressionAuditMetadata,
  type SuppressedFinding as InlineSuppressedFinding,
  type RejectedSuppression as InlineRejectedSuppression,
} from "@/lib/armor/inline-suppression";
import {
  upsertSecureFlowComment,
  SECUREFLOW_COMMENT_MARKER,
  formatScanMetadata,
} from "@/lib/github/sticky-comment";
import { buildCheckRunRequestedActions } from "@/lib/github/check-run-actions";
import { App } from "octokit";
import {
  resolveMaxLineLength,
  filterFileChangesForLongLines,
  formatLongLineSkipNotice,
} from "./long-line-guard";
import { logger } from "@/lib/logger";
import {
  SCAN_CHECK_NAME,
  buildCheckRunDetailsUrl,
  buildScanCheckRunOutput,
  postScanCheckRun,
} from "./check-run";
import {
  assertCurrentPullRequestHead,
  getLatestPullRequestHeadSync,
  markSupersededPullRequestFindings,
  SupersededScanError,
} from "./pull-request-head";
import { getZeroScanReason, type ZeroScanReason } from "./zero-scan";
import {
  allocateScanPhaseBudget,
  evaluateScanDegradation,
  type ScanBudgetAllocation,
  type ScanDegradationDecision,
} from "./budget-planner";
import {
  compileIgnorePatterns,
  ignoreReasonFor,
  resolveDefaultSkippedFiles,
} from "@/lib/armor/ignore-rules";
import { runDeterministicPrecheck } from "@/lib/armor/precheck";
import { runDependencySecurityRules } from "@/lib/rules/dependency-rules";
import { runDependencyCveChecks } from "@/lib/rules/dependency-cve-rules";
import { runWorkflowSecurityRules } from "@/lib/rules/workflow-rules";
import { runIacSecurityRules } from "@/lib/rules/iac-rules";
import { runLicenseSecurityRules } from "@/lib/rules/license-rules";
import { runPatternSecurityRules } from "@/lib/rules/pattern-rules";
import { runUnicodeSecurityRules } from "@/lib/rules/unicode-rules";
import { runObfuscationSecurityRules } from "@/lib/rules/obfuscation-rules";
import { runOutboundSecurityRules } from "@/lib/rules/outbound-rules";
import { runSensitiveFileRules } from "@/lib/rules/sensitive-file-rules";
import { runSsrfSecurityRules } from "@/lib/rules/ssrf-rules";
import { runOpenRedirectRules } from "@/lib/rules/open-redirect-rules";
import { runCorsCookieSecurityRules } from "@/lib/rules/cors-cookie-rules";
import { runDefaultCredentialRules } from "@/lib/rules/default-credential-rules";
import { runErrorStackDebugRules } from "@/lib/rules/error-stack-debug-rules";
import { mergeWeakCryptoWithFindings, runWeakCryptoRules } from "@/lib/rules/weak-crypto-rules";
import { runRedosSecurityRules } from "@/lib/rules/redos-rules";
import { runPathTraversalRules } from "@/lib/rules/path-traversal-rules";
import { runJwtSecurityRules } from "@/lib/rules/jwt-rules";
import { runSingleRuleWithGuard, type GuardedRuleSkipReport } from "@/lib/rules/rule-guard";
import {
  runRulePacksInSandbox,
  type DisabledRulePackReport,
} from "@/lib/rule-packs/sandbox-worker";
import type { HostRulePackPolicy } from "@/lib/rule-packs/manifest";
import { inspectNotebooks } from "@/lib/rules/notebook-rules";
import { runApiCollectionHarRules } from "@/lib/rules/api-collection-har-rules";
import { runPiiSecurityRules } from "@/lib/rules/pii-rules";
import { runGraphqlSecurityRules } from "@/lib/rules/graphql-rules";
import { runCiPipelineSecurityRules } from "@/lib/rules/ci-pipeline-rules";
import { runClientEnvSecurityRules } from "@/lib/rules/client-env-rules";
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
  formatRuleConfigWarningsNotice,
  formatRuleConfigWarningsSection,
} from "@/lib/rules/disable-resolver";
import {
  resolveRuleTimeoutMs,
  resolveIacRuleOptions,
  resolvePatternRuleOptions,
  resolveUnicodeRuleOptions,
  resolveLicenseRuleOptions,
  resolveSsrfRuleOptions,
  resolveOpenRedirectRuleOptions,
  resolveCorsCookieRuleOptions,
  resolveDefaultCredentialRuleOptions,
  resolveErrorStackDebugRuleOptions,
  resolveWeakCryptoRuleOptions,
  resolveRedosRuleOptions,
  resolvePathTraversalRuleOptions,
  resolveJwtRuleOptions,
  resolveObfuscationRuleOptions,
  resolveOutboundRuleOptions,
  resolveSensitiveFileRuleOptions,
  resolveDependencyRuleOptions,
  resolveWorkflowRuleOptions,
  resolveCloudProviderRuleOptions,
  resolveSaasTokenRuleOptions,
  resolvePaymentGatewayRuleOptions,
  resolveUserDumpRuleOptions,
  resolveFrameworkConfigRuleOptions,
  resolveSocialGamingRuleOptions,
  resolveFrameworkSecretRuleOptions,
  resolveCredentialFileRuleOptions,
  resolveDnsCdnRuleOptions,
  resolveBrokerSearchRuleOptions,
  resolveAuthCmsSecretRuleOptions,
  resolveCryptoExchangeRuleOptions,
  resolveDataPlatformRuleOptions,
  resolveNotebookRuleOptions,
  resolveApiCollectionHarRuleOptions,
  resolvePiiRuleOptions,
  resolveGraphqlRuleOptions,
  resolveCiPipelineRuleOptions,
  resolveClientEnvRuleOptions,
  resolveSubmoduleRuleOptions,
  resolveAnsibleServerlessRuleOptions,
  resolveRegistryTokenRuleOptions,
  resolveAiPlatformKeyRuleOptions,
  resolveMonitoringKeyRuleOptions,
  resolvePresignedUrlRuleOptions,
  resolveSourceMapRuleOptions,
  resolveIdeConfigRuleOptions,
  resolveLogFileRuleOptions,
  resolveIotEmbeddedRuleOptions,
  resolveDataScienceRuleOptions,
  resolveLegacyCredentialRuleOptions,
  resolveHistoryFileRuleOptions,
  resolveWebServerRuleOptions,
  resolveGrpcRuleOptions,
  resolveDockerAuthRuleOptions,
  resolvePasswordManagerRuleOptions,
  resolveMailArchiveRuleOptions,
  resolveMassAssignmentRuleOptions,
  resolveMissingAuthRouteRuleOptions,
  resolveWebSocketRuleOptions,
  resolveAndroidManifestRuleOptions,
  resolveDependencyConfusionRuleOptions,
  formatGateExpressionErrorsNotice,
  resolveActivePresetIds,
  resolveDedupProximityLines,
} from "./gate-config";
import {
  resolvePresetsByIds,
  toScannerActivePolicies,
  runPresetSecurityRules,
  extractPresetFromComplianceTags,
} from "@/lib/policies/presets";
// From the side-effect-free helper, not `@/lib/queue/worker`: that module
// constructs the webhook BullMQ Worker when it is imported, so importing the
// credentials from it started a queue consumer in whatever process loaded this.
import { getGitHubAppCredentials } from "@/lib/github/app-auth";
import { fetchPullRequestFiles } from "@/lib/github/pull-request-files";
import type { ScanJobData } from "@/lib/queue/scanQueue";
import { updateScanJobProgress } from "@/lib/queue/scanQueue";
import {
  parseInstallationId,
  progressPercent,
  scanResultCreateData,
  ScanPersistenceError,
  storedPolicyDecision,
  storedRiskScore,
  type EnrichedScanFinding,
} from "./scan-persistence";
import { deduplicateFindings } from "./finding-dedup";
import { SCANNER_PROMPT_VERSION } from "@/lib/scanner/detection-limits";
import { resolvePullRequestRecord, splitRepositoryFullName } from "./pull-request-record";
import {
  loadTrustedIgnoreConfig,
  type IgnoreConfigClient,
  type SecureFlowIgnoreConfig,
  type ExpiredIgnoreRule,
} from "./ignore-config";
import {
  loadTrustedYamlConfig,
  resolveYamlPolicyOverrides,
  mergeYamlIgnoreGlobs,
  filterFindingsByMinSeverity,
  applyYamlBlockingSeverity,
  formatYamlConfigErrorSection,
  type NormalizedSecureFlowYamlConfig,
  type PolicyLike,
} from "./yaml-config";
import { BUILT_IN_POLICIES } from "@/lib/policies/built-in";
import { applyPolicySeverityOverrides } from "@/lib/policies/severity-override";
import { tagShadowFindings } from "@/lib/policies/enforcement-mode";
import {
  loadTrustedGateConfig,
  formatGateSummaryLine,
  DEFAULT_GATE_CONFIG,
  type GateConfig,
  resolveScanTimeoutBudgetMs,
  resolveScanRequestTimeoutMs,
  resolveVerifyCritical,
  resolveContextLines,
  resolveSuggestionsConfig,
  resolveBreakglassConfig,
  resolvePullRequestReviewConfig,
  resolveCommentOnClean,
  resolveStatusLabelsConfig,
} from "./gate-config";
import {
  syncPullRequestReview,
  shouldRequestChangesForScan,
} from "@/lib/github/pull-request-review";
import { syncPullRequestStatusLabels } from "@/lib/github/pull-request-labels";
import {
  evaluateBreakglassOverride,
  recordOverrideAuditLog,
  type OverrideEvaluationResult,
} from "./breakglass-override";
import { buildEffectiveGateConfig } from "./installation-settings";
import {
  aggregatePackageDecisions,
  evaluateMonorepoPackageGates,
  loadMonorepoPackagesFromBase,
  type MonorepoPackageEvaluation,
  type MonorepoResolutionResult,
} from "./monorepo-config";
import { resolveRuntimeEffectivePolicyForRepo } from "@/lib/policies/org-inheritance-service";
import { verifyCriticalFindings } from "./critical-verification";
import { commentableLineNumbers, parseUnifiedPatch } from "@/lib/armor/diff";
import {
  buildInlineReviewComments,
  postSuggestedChangesReview,
} from "@/lib/github/suggested-changes";
import { evaluateSuppressionRules } from "@/lib/suppression-rules/matcher";
import {
  getActiveSuppressionRules,
  recordSuppressionRuleEvents,
} from "@/lib/suppression-rules/service";
import {
  groupFilesByPolicyScope,
  resolvePoliciesForFile,
  collectAppliedScopes,
  formatAppliedScopesSection,
  type AppliedScopeSummary,
} from "./policy-scopes";
import { notifyHighSeverityFindings } from "@/lib/integrations/slack";
import { notifyBlockedScan } from "@/lib/integrations/notification-dispatcher";
import { dispatchCriticalChatAlert } from "@/lib/integrations/chat-webhook";
import { dispatchScanChatAlerts } from "@/lib/integrations/chat-alert-channels";
import { activeSuppressionWhere, handleExpiredDismissals } from "../triage/expiry-server";
import {
  assignFindingsToHunks,
  buildHunkHashDescriptors,
  computeScanCacheHash,
  getCachedHunk,
  getCachedScan,
  partitionFileChangesByHunkCache,
  scanCacheKey,
  setCachedHunk,
  setCachedScan,
  scanDetectionConfig,
  type StoredHunkHashRecord,
} from "./scan-cache";
import { resolveCacheTenantId } from "./file-scan-cache";
import { getPolicyVersion } from "@/lib/policies/policy-cache";
import { autoResolveFixedFindings, syncFindingLifecycle } from "@/lib/findings/auto-resolve";
import { reopenReintroducedSecrets } from "@/lib/findings/secret-rotation";
import { recalculateRepositoryGradeAfterScan } from "@/lib/repositories/health-service";
import { isConfidenceAtLeast } from "@/lib/confidence";
import { computeScanDurationMs } from "@/lib/scans/telemetry";

/** Maximum files to process in a single batch before yielding. */
const CHUNK_SIZE = 10;

/** Delay between chunks to avoid overwhelming the LLM API. */
const CHUNK_DELAY_MS = 100;

/**
 * Maximum number of findings enriched with AI explanations concurrently.
 *
 * Previously all findings were enriched with Promise.all, firing every AI call
 * at once. On a PR with many findings this immediately exhausted the Groq rate
 * limit (429) and caused all retries to fire simultaneously — a thundering herd.
 * Processing in batches of this size keeps the request rate within limits.
 */
const AI_ENRICHMENT_CONCURRENCY = 3;

export interface ScanJobResult {
  scanJobId: string;
  scannedFiles: number;
  vulnerabilitiesFound: number;
  riskScore: number;
  policyDecision: "PASS" | "REVIEW" | "BLOCK";
  verdict: string;
  findings: EnrichedScanFinding[];
  skippedFiles?: Array<{ filename: string; reason: string }>;
  excludedFiles?: string[];
  reusedFromCache?: boolean;
  hunkHashes?: StoredHunkHashRecord[];
  cacheStats?: {
    totalHunks: number;
    cachedHunks: number;
    scannedHunks: number;
    cachedFiles: number;
    scannedFiles: number;
  };
  expiredIgnoreRules?: ExpiredIgnoreRule[];
  appliedPolicyScopes?: AppliedScopeSummary[];
  activePresets?: Array<{ id: string; name: string; framework: string }>;
  yamlConfigErrors?: string[];
  yamlConfig?: NormalizedSecureFlowYamlConfig | null;
  analyzedFiles?: string[];
  zeroScanReason?: ZeroScanReason;
  defaultSkippedCount?: number;
  isPartial?: boolean;
  timedOut?: boolean;
  deterministicOnly?: boolean;
  modelUsed?: string | null;
  tokensUsed?: {
    promptTokens: number;
    completionTokens: number;
    totalTokens: number;
    reported?: boolean;
  };
  startedAt?: string;
  completedAt?: string;
  durationMs?: number | null;
}

export interface ScanProgress {
  phase: "starting" | "scanning" | "enriching" | "posting" | "completed";
  scannedFiles: number;
  totalFiles: number;
  vulnerabilitiesFound: number;
  progress: number;
}

type ProgressCallback = (progress: ScanProgress) => void;

export class ScanIncompleteError extends Error {
  constructor(
    readonly failedFiles: readonly string[],
    readonly cause: unknown,
  ) {
    const reason = cause instanceof Error ? cause.message : String(cause);
    super(`Scan incomplete: ${failedFiles.length} file(s) could not be analysed (${reason})`);
    this.name = "ScanIncompleteError";
  }
}

export interface ProcessScanJobOptions {
  /** Called before publication/persistence to fence a cancelled or expired execution. */
  assertExecution?: () => void;
  report?: boolean;
  persist?: boolean;
  enrich?: boolean;
  deterministicOnly?: boolean;
}

export async function processScanJob(
  data: ScanJobData,
  onProgress: ProgressCallback = () => {},
  options: ProcessScanJobOptions = {},
): Promise<ScanJobResult> {
  const rawInstallId = data.installationId;
  if (rawInstallId !== undefined && rawInstallId !== null && String(rawInstallId).trim() !== "") {
    return runWithTenantContext(String(rawInstallId), () =>
      processScanJobInternal(data, onProgress, options),
    );
  }
  return processScanJobInternal(data, onProgress, options);
}

async function processScanJobInternal(
  data: ScanJobData,
  onProgress: ProgressCallback = () => {},
  options: ProcessScanJobOptions = {},
): Promise<ScanJobResult> {
  const jobStartedAt = new Date();
  const { report = true, persist = true, enrich = true } = options;
  const deterministicOnly = options.deterministicOnly ?? data.deterministicOnly ?? false;
  const {
    scanJobId,
    repositoryId,
    installationId,
    repositoryFullName,
    prNumber,
    headSha,
    baseRef,
    fileChanges: initialFileChanges,
    activePolicies,
    customIgnores: initialCustomIgnores,
    customPlaceholders: initialCustomPlaceholders,
    userId,
  } = data;

  const correlationId = data.correlationId || data.scanJobId;
  const log = logger.child({ correlationId, scanJobId: data.scanJobId });

  log.info(`[ScanEngine] Starting scan for ${repositoryFullName}#${prNumber}`);

  onProgress({
    phase: "starting",
    scannedFiles: 0,
    totalFiles: initialFileChanges.length,
    vulnerabilitiesFound: 0,
    progress: 0,
  });

  const { appId, privateKey, Octokit: customOctokit } = getGitHubAppCredentials();
  const appClient = new App({
    appId,
    privateKey,
    ...(customOctokit ? { Octokit: customOctokit } : {}),
  });
  const octokit = await appClient.getInstallationOctokit(parseInstallationId(installationId));

  const assertTrackedHead = () => {
    if (!headSha || !repositoryFullName || !prNumber || prNumber <= 0) return;
    const latestTrackedSha = getLatestPullRequestHeadSync(repositoryFullName, prNumber);
    if (latestTrackedSha && latestTrackedSha !== headSha) {
      throw new SupersededScanError(
        `Scan for commit ${headSha} superseded by newer commit ${latestTrackedSha}`,
        { expectedSha: headSha, latestSha: latestTrackedSha },
      );
    }
  };
  const assertCurrentHead = async () => {
    assertTrackedHead();
    const { owner, repo } = splitRepositoryFullName(repositoryFullName);
    await assertCurrentPullRequestHead(
      (coordinates) => octokit.rest.pulls.get(coordinates),
      { owner, repo, pull_number: prNumber },
      headSha,
    );
  };
  options.assertExecution?.();
  assertTrackedHead();
  if (report || persist) await assertCurrentHead();

  let repositoryGateConfig: GateConfig = { ...DEFAULT_GATE_CONFIG };
  let repositoryIgnoreConfig: SecureFlowIgnoreConfig = {
    ignoredPaths: [],
    placeholders: [],
    rules: [],
    expiredRules: [],
    warnings: [],
  };
  let repositoryYamlConfig: NormalizedSecureFlowYamlConfig | null = null;
  let yamlConfigErrors: string[] = [];
  try {
    const { owner, repo } = splitRepositoryFullName(repositoryFullName);
    const client = octokit as unknown as IgnoreConfigClient;
    repositoryIgnoreConfig = await loadTrustedIgnoreConfig(client, {
      owner,
      repo,
      prNumber,
      baseRef,
    });
    repositoryGateConfig = await loadTrustedGateConfig(client, {
      owner,
      repo,
      prNumber,
      baseRef,
    });
    const yamlOutcome = await loadTrustedYamlConfig(client, {
      owner,
      repo,
      prNumber,
      baseRef,
    });
    if (yamlOutcome.valid) {
      repositoryYamlConfig = yamlOutcome.config;
    } else {
      yamlConfigErrors = yamlOutcome.errors;
      log.warn(
        `[ScanEngine] Invalid .secureflow.yml for ${repositoryFullName}; falling back to dashboard policies`,
        {
          errors: yamlOutcome.errors,
        },
      );
    }
  } catch (err) {
    log.warn(`[ScanEngine] Could not load ignore configuration for ${repositoryFullName}:`, {
      error: err instanceof Error ? err.message : String(err),
    });
    console.warn(
      `[ScanEngine] Could not load ignore configuration for ${repositoryFullName}:`,
      err,
    );
  }

  // Hierarchical settings resolution: Built-in -> Installation -> Repository (.secureflow.json) (#2010)
  let instSettingsDto: Parameters<typeof buildEffectiveGateConfig>[1] = null;
  let secretLivenessConfig: SecretLivenessInstallationConfig | null = null;
  try {
    const instId = String(installationId || "default");
    const instRecord =
      (await (prisma as any).installationSettings?.findUnique?.({
        where: { installationId: instId },
      })) ||
      (instId !== "default"
        ? await (prisma as any).installationSettings?.findUnique?.({
            where: { installationId: "default" },
          })
        : null);

    if (instRecord) {
      secretLivenessConfig = {
        installationId: instRecord.installationId,
        secretLivenessVerificationEnabled: Boolean(instRecord.secretLivenessVerificationEnabled),
        secretLivenessAcknowledgedBy: instRecord.secretLivenessAcknowledgedBy ?? null,
        secretLivenessAcknowledgedAt: instRecord.secretLivenessAcknowledgedAt ?? null,
        secretLivenessAcknowledgedText: instRecord.secretLivenessAcknowledgedText ?? null,
      };
      instSettingsDto = {
        installationId: instRecord.installationId,
        gateBlockOn: instRecord.gateBlockOn,
        gateReviewOn: instRecord.gateReviewOn,
        minCommentConfidence: instRecord.minCommentConfidence,
        minBlockingConfidence: instRecord.minBlockingConfidence,
        filterBlocking: instRecord.filterBlocking,
        includeDefaults: instRecord.includeDefaults,
        skipDrafts: instRecord.skipDrafts,
        skipAuthors: instRecord.skipAuthors,
        lockedSettings: instRecord.lockedSettings,
      };
      repositoryGateConfig = buildEffectiveGateConfig(repositoryGateConfig, instSettingsDto);
    } else {
      repositoryGateConfig = buildEffectiveGateConfig(repositoryGateConfig, null);
    }
  } catch (err) {
    log.warn(`[ScanEngine] Could not load installation settings for ${repositoryFullName}:`, {
      error: err instanceof Error ? err.message : String(err),
    });
  }

  let monorepoResolution: MonorepoResolutionResult | null = null;
  try {
    const { owner, repo } = splitRepositoryFullName(repositoryFullName);
    const client = octokit as unknown as IgnoreConfigClient;
    if (
      baseRef &&
      fileChanges.length > 0 &&
      typeof client?.rest?.repos?.getContent === "function"
    ) {
      const candidate = await loadMonorepoPackagesFromBase(client, {
        owner,
        repo,
        baseRef,
        files: fileChanges,
        repoDefaultConfig: repositoryGateConfig,
      });
      if (candidate.isMonorepo) {
        monorepoResolution = candidate;
      }
    }
  } catch {
    // Non-fatal; fall back to repository-wide gate
  }

  repositoryGateConfig = applyYamlBlockingSeverity(repositoryGateConfig, repositoryYamlConfig);

  if (repositoryIgnoreConfig.warnings && repositoryIgnoreConfig.warnings.length > 0) {
    for (const warning of repositoryIgnoreConfig.warnings) {
      log.warn(`[ScanEngine] ${warning}`);
    }
  }

  let repoPersistedPresets: string[] = [];
  let repoStatusLabelsEnabled: boolean | null = null;
  let repoRequestChangesOnCritical = false;
  let repoUserId: string | null = null;
  let repoOwner: string | null = null;
  let repoSkipDrafts: boolean | null = null;
  let repoCommitEmailCheckEnabled: boolean | null = null;
  if (repositoryId) {
    try {
      const repoRecord = await (prisma as any).repository?.findUnique?.({
        where: { id: repositoryId },
        select: {
          userId: true,
          owner: true,
          enabledPresets: true,
          statusLabelsEnabled: true,
          requestChangesOnCritical: true,
          skipDrafts: true,
          commitEmailCheckEnabled: true,
        },
      });
      if (typeof repoRecord?.userId === "string") repoUserId = repoRecord.userId;
      if (typeof repoRecord?.owner === "string") repoOwner = repoRecord.owner;
      if (Array.isArray(repoRecord?.enabledPresets)) {
        repoPersistedPresets = repoRecord.enabledPresets;
      }
      if (typeof repoRecord?.statusLabelsEnabled === "boolean") {
        repoStatusLabelsEnabled = repoRecord.statusLabelsEnabled;
      }
      if (typeof repoRecord?.requestChangesOnCritical === "boolean") {
        repoRequestChangesOnCritical = repoRecord.requestChangesOnCritical;
      }
      if (typeof repoRecord?.skipDrafts === "boolean") {
        repoSkipDrafts = repoRecord.skipDrafts;
      }
      if (typeof repoRecord?.commitEmailCheckEnabled === "boolean") {
        repoCommitEmailCheckEnabled = repoRecord.commitEmailCheckEnabled;
      }
    } catch {
      repoPersistedPresets = [];
    }
  }

  // Resolve Organization Default Policy Set inheritance & locked setting enforcement (#3277)
  const effectiveOrgPolicy = await resolveRuntimeEffectivePolicyForRepo({
    userId: repoUserId,
    repositoryId,
    ownerSlug: repoOwner ?? repositoryFullName.split("/")[0] ?? "default",
    repoConfig: repositoryGateConfig,
    repoColumns: {
      skipDrafts: repoSkipDrafts,
      requestChangesOnCritical: repoRequestChangesOnCritical,
      commitEmailCheckEnabled: repoCommitEmailCheckEnabled,
      enabledPresets: repoPersistedPresets,
    },
  });

  if (effectiveOrgPolicy) {
    repositoryGateConfig = {
      ...repositoryGateConfig,
      blockOn: effectiveOrgPolicy.settings.gateBlockOn.value,
      reviewOn: effectiveOrgPolicy.settings.gateReviewOn.value,
      minCommentConfidence: effectiveOrgPolicy.settings.minCommentConfidence.value,
      minBlockingConfidence: effectiveOrgPolicy.settings.minBlockingConfidence.value,
      filterBlocking: effectiveOrgPolicy.settings.filterBlocking.value,
      includeDefaults: effectiveOrgPolicy.settings.includeDefaults.value,
      skipDrafts: effectiveOrgPolicy.settings.skipDrafts.value,
      requestChangesOnCritical: effectiveOrgPolicy.settings.requestChangesOnCritical.value,
      commitEmailCheckEnabled: effectiveOrgPolicy.settings.commitEmailCheckEnabled.value,
    };
    repoPersistedPresets = effectiveOrgPolicy.settings.enabledPresets.value;
    repoRequestChangesOnCritical = effectiveOrgPolicy.settings.requestChangesOnCritical.value;

    if (effectiveOrgPolicy.blockedAttempts.length > 0) {
      for (const attempt of effectiveOrgPolicy.blockedAttempts) {
        log.warn(`[ScanEngine] ${attempt.message}`);
      }
    }
  }
  const activePresetIds = resolveActivePresetIds(repositoryGateConfig, repoPersistedPresets);
  const activePresets = resolvePresetsByIds(activePresetIds);
  const activePresetSummary = activePresets.map((p) => ({
    id: p.id,
    name: p.name,
    framework: p.framework,
  }));
  let additionalCatalogPolicies: PolicyLike[] = [];
  if (
    repositoryYamlConfig &&
    Object.values(repositoryYamlConfig.policyOverrides).some(Boolean) &&
    typeof (prisma as { policyTemplate?: { findMany?: unknown } })?.policyTemplate?.findMany ===
      "function"
  ) {
    try {
      additionalCatalogPolicies = (await (
        prisma as { policyTemplate: { findMany: () => Promise<PolicyLike[]> } }
      ).policyTemplate.findMany()) as PolicyLike[];
    } catch {
      additionalCatalogPolicies = [];
    }
  }

  const yamlPolicyResolution = resolveYamlPolicyOverrides(
    (activePolicies as any[]) || [],
    repositoryYamlConfig,
    BUILT_IN_POLICIES,
    additionalCatalogPolicies,
  );
  const effectiveActivePolicies = [
    ...yamlPolicyResolution.activePolicies,
    ...toScannerActivePolicies(activePresetIds),
  ];

  const customIgnores = mergeYamlIgnoreGlobs(
    [...(initialCustomIgnores ?? []), ...repositoryIgnoreConfig.ignoredPaths],
    repositoryYamlConfig,
  );
  const customPlaceholders = [
    ...(initialCustomPlaceholders ?? []),
    ...repositoryIgnoreConfig.placeholders,
  ];
  const compiledCustomIgnores = compileIgnorePatterns(customIgnores);

  let fileChanges = initialFileChanges;
  const fetchedUnscannedFiles: Array<{ filename: string; reason: string }> = [];
  if (
    (!fileChanges || fileChanges.length === 0) &&
    typeof (octokit as any)?.paginate?.iterator === "function"
  ) {
    const { owner, repo } = splitRepositoryFullName(repositoryFullName);
    const result = await fetchPullRequestFiles(octokit as any, {
      owner,
      repo,
      pullNumber: prNumber,
    });
    fileChanges = result.files
      .filter((f: any) => f.patch && f.status !== "removed")
      .map((f: any) => ({ filename: f.filename, patch: f.patch }));
    if (result.unscannedFiles && result.unscannedFiles.length > 0) {
      fetchedUnscannedFiles.push(...result.unscannedFiles);
    }
  }
  fileChanges = fileChanges ?? [];

  const totalFiles = fileChanges.length;
  log.info(`[ScanEngine] Scanning ${totalFiles} files`);

  let policyVersion = "1.0.0";
  if (userId) {
    try {
      policyVersion = await getPolicyVersion(userId);
    } catch {
      policyVersion = "1.0.0";
    }
  }

  const tenantId = resolveCacheTenantId({
    installationId,
    repositoryId,
    userId,
  });

  const cacheHash = computeScanCacheHash({
    tenantId,
    files: fileChanges,
    activePolicies: effectiveActivePolicies,
    policyVersion,
    customIgnores,
    customPlaceholders,
    policyScopes: repositoryGateConfig.policyScopes,
    detectionConfig: scanDetectionConfig(repositoryGateConfig),
  });
  const cacheKey = deterministicOnly
    ? `${scanCacheKey(cacheHash)}:deterministic`
    : scanCacheKey(cacheHash);

  let reusedFromCache = false;
  let allFindings: EnrichedScanFinding[] = [];
  let allAnalyzedFiles: string[] = [];
  const allSkippedFiles: Array<{ filename: string; reason: string }> = [
    ...(data.skippedFiles ?? []),
    ...fetchedUnscannedFiles,
  ];
  let budgetExceeded = false;

  const ignoreOptions = {
    includeDefaults: repositoryGateConfig.includeDefaults,
    forceInclude: repositoryGateConfig.forceInclude,
  };

  const configuredMaxLineLength = resolveMaxLineLength(repositoryGateConfig);
  const { files: safeRuleFiles, summary: longLineSummary } = filterFileChangesForLongLines(
    fileChanges,
    { maxLineLength: configuredMaxLineLength },
  );
  if (longLineSummary.totalSkippedLines > 0) {
    logger.info(
      `[ScanEngine] Skipped ${longLineSummary.totalSkippedLines} long line(s) (>${configuredMaxLineLength} chars) across ${longLineSummary.files.length} file(s)`,
    );
  }

  const precheckFindings = runDeterministicPrecheck(safeRuleFiles, {
    customPlaceholders,
    customIgnores,
    repositoryId,
  });
  const precheckFilesWithSecrets = new Set(precheckFindings.map((f) => f.fileLocation));

  const {
    skippedByDefault,
    skippedCount: defaultSkippedCount,
    exemptSecretFiles,
  } = resolveDefaultSkippedFiles(fileChanges, customIgnores, {
    includeDefaults: repositoryGateConfig.includeDefaults,
    forceInclude: repositoryGateConfig.forceInclude,
    hasDeterministicSecrets: (file) => precheckFilesWithSecrets.has(file.filename),
  });

  const appliedPolicyScopes = collectAppliedScopes(fileChanges, repositoryGateConfig.policyScopes);
  const detectionCfg = scanDetectionConfig(repositoryGateConfig);
  const resolveFilePolicies = (filename: string) =>
    resolvePoliciesForFile(
      filename,
      effectiveActivePolicies as any[],
      repositoryGateConfig.policyScopes,
    ).policies;

  const excludedFilesSet = new Set<string>();
  const scannableFileChanges = fileChanges.filter((f) => {
    if (!Boolean(f.patch?.trim()) || skippedByDefault.has(f.filename)) {
      return false;
    }
    if (exemptSecretFiles.has(f.filename)) {
      return true;
    }
    const reason = ignoreReasonFor(f.filename, compiledCustomIgnores, ignoreOptions);
    if (reason !== null) {
      if (reason === "custom") {
        excludedFilesSet.add(f.filename);
      }
      return false;
    }
    return true;
  });

  let hunkHashes: StoredHunkHashRecord[] = [];
  let cacheStats = {
    totalHunks: 0,
    cachedHunks: 0,
    scannedHunks: 0,
    cachedFiles: 0,
    scannedFiles: 0,
  };
  const scanTokens = { promptTokens: 0, completionTokens: 0, totalTokens: 0, reported: false };
  let scanModelUsed: string | null = null;
  const scannerInlineSuppressed: InlineSuppressedFinding[] = [];
  const scannerInlineRejected: InlineRejectedSuppression[] = [];

  const cachedFindings = await getCachedScan(cacheKey);
  if (cachedFindings) {
    reusedFromCache = true;
    allFindings = cachedFindings.map((f) => ({ ...f }));
    allAnalyzedFiles = fileChanges.map((f) => f.filename);
    const fullHitDescriptors = buildHunkHashDescriptors({
      tenantId,
      files: scannableFileChanges,
      activePolicies: effectiveActivePolicies,
      policyVersion,
      customIgnores,
      customPlaceholders,
      policyScopes: repositoryGateConfig.policyScopes,
      detectionConfig: detectionCfg,
      resolvePoliciesForFile: resolveFilePolicies,
    });
    hunkHashes = fullHitDescriptors.map((d) => ({
      filename: d.file.filename,
      hunkIndex: d.hunk.hunkIndex,
      hash: d.hash,
      cacheKey: d.cacheKey,
      newStart: d.hunk.newStart,
      newCount: d.hunk.newCount,
      cacheHit: true,
    }));
    cacheStats = {
      totalHunks: hunkHashes.length,
      cachedHunks: hunkHashes.length,
      scannedHunks: 0,
      cachedFiles: scannableFileChanges.length,
      scannedFiles: 0,
    };
    log.info(
      `[ScanEngine] Reusing ${allFindings.length} scan findings from cache for ${repositoryFullName}#${prNumber}`,
    );

    onProgress({
      phase: "scanning",
      scannedFiles: totalFiles,
      totalFiles,
      vulnerabilitiesFound: allFindings.length,
      progress: 80,
    });
  } else {
    const hunkPartition = await partitionFileChangesByHunkCache(
      {
        tenantId,
        files: scannableFileChanges,
        activePolicies: effectiveActivePolicies,
        policyVersion,
        customIgnores,
        customPlaceholders,
        policyScopes: repositoryGateConfig.policyScopes,
        detectionConfig: detectionCfg,
        resolvePoliciesForFile: resolveFilePolicies,
      },
      {
        getHunk: (key) => getCachedHunk(key),
      },
    );

    hunkHashes = hunkPartition.hunkHashes;
    allFindings.push(...hunkPartition.cachedFindings);
    allAnalyzedFiles.push(...hunkPartition.cachedFiles);
    cacheStats = {
      totalHunks: hunkPartition.totalHunks,
      cachedHunks: hunkPartition.cachedHunks,
      scannedHunks: hunkPartition.scannedHunks,
      cachedFiles: hunkPartition.cachedFiles.length,
      scannedFiles: hunkPartition.uncachedFiles.length,
    };

    if (hunkPartition.totalHunks > 0 && hunkPartition.uncachedFiles.length === 0) {
      reusedFromCache = true;
      log.info(
        `[ScanEngine] Reusing ${allFindings.length} scan findings across ${hunkPartition.cachedHunks} cached hunk(s) for ${repositoryFullName}#${prNumber}`,
      );
      onProgress({
        phase: "scanning",
        scannedFiles: totalFiles,
        totalFiles,
        vulnerabilitiesFound: allFindings.length,
        progress: 80,
      });

      await setCachedScan(cacheKey, allFindings).catch((err) => {
        log.warn("[ScanEngine] Failed to save findings to scan cache", { error: err });
      });
    } else {
      const filesToScan =
        hunkPartition.totalHunks > 0 ? hunkPartition.uncachedFiles : scannableFileChanges;

      if (hunkPartition.cachedHunks > 0) {
        log.info(
          `[ScanEngine] Incremental hunk cache: reusing ${hunkPartition.cachedHunks}/${hunkPartition.totalHunks} hunk(s), scanning ${filesToScan.length} file(s) with uncached hunks`,
        );
      }

      onProgress({
        phase: "scanning",
        scannedFiles: hunkPartition.cachedFiles.length,
        totalFiles,
        vulnerabilitiesFound: allFindings.length,
        progress: progressPercent(hunkPartition.cachedFiles.length, totalFiles),
      });

      let scannedFiles = hunkPartition.cachedFiles.length;
      const timeoutBudgetMs = resolveScanTimeoutBudgetMs(repositoryGateConfig);
      const requestTimeoutMs = resolveScanRequestTimeoutMs(repositoryGateConfig);
      const scanStartedAt = Date.now();
      budgetExceeded = false;

      const freshLlmFindings: EnrichedScanFinding[] = [];
      const scannedFilenames = new Set<string>();

      const fileGroups = groupFilesByPolicyScope(
        filesToScan,
        effectiveActivePolicies as any[],
        repositoryGateConfig.policyScopes,
      );

      for (const group of fileGroups) {
        for (let i = 0; i < group.files.length; i += CHUNK_SIZE) {
          options.assertExecution?.();
          assertTrackedHead();
          const chunk = group.files.slice(i, i + CHUNK_SIZE);

          if (budgetExceeded || Date.now() - scanStartedAt >= timeoutBudgetMs) {
            budgetExceeded = true;
            for (const f of chunk) {
              allSkippedFiles.push({
                filename: f.filename,
                reason: `Scan time budget of ${Math.round(timeoutBudgetMs / 1000)}s exceeded`,
              });
            }
            continue;
          }

          try {
            const hasCustomIgnoreOptions =
              repositoryGateConfig.includeDefaults !== undefined ||
              (repositoryGateConfig.forceInclude && repositoryGateConfig.forceInclude.length > 0);

            const hasCustomTimeouts =
              repositoryGateConfig.timeoutBudget !== undefined ||
              repositoryGateConfig.timeoutBudgetSeconds !== undefined ||
              repositoryGateConfig.requestTimeout !== undefined ||
              repositoryGateConfig.requestTimeoutSeconds !== undefined ||
              repositoryGateConfig.contextLines !== undefined ||
              repositoryGateConfig.maxLineLength !== undefined ||
              repositoryGateConfig.maxDiffSize !== undefined ||
              repositoryGateConfig.chunkSize !== undefined ||
              repositoryGateConfig.maxChunkTokens !== undefined ||
              repositoryGateConfig.ruleTimeoutMs !== undefined ||
              repositoryGateConfig.dedupProximityLines !== undefined;

            const remainingBudgetMs = Math.max(0, timeoutBudgetMs - (Date.now() - scanStartedAt));
            const timeoutOptions = {
              timeoutBudgetMs: remainingBudgetMs,
              requestTimeoutMs,
              contextLines: repositoryGateConfig.contextLines,
              ...(repositoryGateConfig.maxLineLength !== undefined
                ? { maxLineLength: configuredMaxLineLength }
                : {}),
              ...(repositoryGateConfig.maxDiffSize !== undefined
                ? { maxDiffChars: repositoryGateConfig.maxDiffSize }
                : {}),
              ...(repositoryGateConfig.chunkSize !== undefined
                ? { maxChunkChars: repositoryGateConfig.chunkSize }
                : {}),
              ...(repositoryGateConfig.maxChunkTokens !== undefined
                ? { maxChunkTokens: repositoryGateConfig.maxChunkTokens }
                : {}),
              ...(repositoryGateConfig.ruleTimeoutMs !== undefined
                ? { ruleTimeoutMs: repositoryGateConfig.ruleTimeoutMs }
                : {}),
              ...(repositoryGateConfig.dedupProximityLines !== undefined
                ? { dedupProximityLines: repositoryGateConfig.dedupProximityLines }
                : {}),
              ...(deterministicOnly ? { deterministicOnly: true } : {}),
            };

            const chunkFindings =
              hasCustomIgnoreOptions || hasCustomTimeouts || deterministicOnly
                ? await scanner.scanPullRequest(
                    chunk,
                    group.policies as any[],
                    customIgnores,
                    customPlaceholders,
                    repositoryId || "default-repo",
                    ignoreOptions,
                    timeoutOptions,
                  )
                : await scanner.scanPullRequest(
                    chunk,
                    group.policies as any[],
                    customIgnores,
                    customPlaceholders,
                  );

            for (const cf of chunkFindings) {
              freshLlmFindings.push(cf);
              const dup = allFindings.some(
                (existing) =>
                  existing.fileLocation === cf.fileLocation &&
                  existing.lineStart === cf.lineStart &&
                  existing.type === cf.type &&
                  existing.description === cf.description,
              );
              if (!dup) {
                allFindings.push(cf);
              }
            }

            const chunkModelUsed = (scanner as { lastModelUsed?: string | null }).lastModelUsed;
            if (!deterministicOnly && chunkModelUsed) {
              scanModelUsed = chunkModelUsed;
            }
            const chunkUsage = (
              scanner as {
                lastTokenUsage?: {
                  promptTokens?: number;
                  completionTokens?: number;
                  totalTokens?: number;
                  reported?: boolean;
                };
              }
            ).lastTokenUsage;
            if (!deterministicOnly && chunkUsage) {
              const hasUsage =
                chunkUsage.reported === true ||
                (chunkUsage.promptTokens ?? 0) > 0 ||
                (chunkUsage.completionTokens ?? 0) > 0 ||
                (chunkUsage.totalTokens ?? 0) > 0;
              if (hasUsage) {
                scanTokens.promptTokens += chunkUsage.promptTokens ?? 0;
                scanTokens.completionTokens += chunkUsage.completionTokens ?? 0;
                scanTokens.totalTokens += chunkUsage.totalTokens ?? 0;
                scanTokens.reported = true;
              }
            }

            for (const f of chunk) {
              scannedFilenames.add(f.filename);
            }

            if (scanner.lastSkippedFiles && scanner.lastSkippedFiles.length > 0) {
              allSkippedFiles.push(...scanner.lastSkippedFiles);
            }
            const chunkSuppressed = (
              scanner as {
                lastSuppressionResult?: {
                  suppressedFindings?: InlineSuppressedFinding[];
                  rejectedSuppressions?: InlineRejectedSuppression[];
                };
              }
            ).lastSuppressionResult;
            if (chunkSuppressed?.suppressedFindings?.length) {
              scannerInlineSuppressed.push(...chunkSuppressed.suppressedFindings);
            }
            if (chunkSuppressed?.rejectedSuppressions?.length) {
              scannerInlineRejected.push(...chunkSuppressed.rejectedSuppressions);
            }
            const scannerExcluded = (scanner as { lastExcludedFiles?: string[] }).lastExcludedFiles;
            if (Array.isArray(scannerExcluded)) {
              for (const fn of scannerExcluded) {
                excludedFilesSet.add(fn);
              }
            }
            if (scanner.lastAnalyzedFiles && scanner.lastAnalyzedFiles.length > 0) {
              allAnalyzedFiles.push(...scanner.lastAnalyzedFiles);
            } else if (scanner.lastAnalyzedFiles === undefined) {
              const scannableChunkFiles = chunk
                .filter(
                  (f) =>
                    !skippedByDefault.has(f.filename) &&
                    (exemptSecretFiles.has(f.filename) ||
                      ignoreReasonFor(f.filename, compiledCustomIgnores, ignoreOptions) === null),
                )
                .map((f) => f.filename);
              allAnalyzedFiles.push(...scannableChunkFiles);
            }
          } catch (err) {
            options.assertExecution?.();
            const isTimeout =
              err instanceof ScannerTimeoutError ||
              (err instanceof Error &&
                (err.name === "ScannerTimeoutError" ||
                  /timed out|timeout|deadline/i.test(err.message))) ||
              Date.now() - scanStartedAt >= timeoutBudgetMs;

            if (isTimeout) {
              budgetExceeded = true;
              log.warn(
                `[ScanEngine] Scan timeout budget exceeded for chunk ${i}-${i + chunk.length}:`,
                {
                  error: err instanceof Error ? err.message : String(err),
                },
              );
              for (const f of chunk) {
                allSkippedFiles.push({
                  filename: f.filename,
                  reason: `Scan timeout budget of ${Math.round(timeoutBudgetMs / 1000)}s exceeded`,
                });
              }
              continue;
            }

            log.error(`[ScanEngine] Error scanning chunk ${i}-${i + chunk.length}:`, {
              error: err instanceof Error ? err.message : String(err),
            });
            throw new ScanIncompleteError(
              chunk.map((file) => file.filename),
              err,
            );
          }

          scannedFiles += chunk.length;
          const vulnCount = allFindings.length;
          const progress = progressPercent(scannedFiles, totalFiles);

          onProgress({
            phase: "scanning",
            scannedFiles,
            totalFiles,
            vulnerabilitiesFound: vulnCount,
            progress,
          });

          await updateScanJobProgress(scanJobId, {
            scannedFiles,
            vulnerabilitiesFound: vulnCount,
          }).catch(() => {});

          if (scannedFiles < totalFiles) {
            await new Promise((resolve) => setTimeout(resolve, CHUNK_DELAY_MS));
          }
        }
      }

      if (hunkPartition.missedHunksByFile.size > 0) {
        const hunkWrites: Promise<void>[] = [];
        const skippedSet = new Set(allSkippedFiles.map((s) => s.filename));
        for (const [filename, missedDescriptors] of hunkPartition.missedHunksByFile.entries()) {
          if (!scannedFilenames.has(filename) || skippedSet.has(filename)) continue;
          const fileFindings = freshLlmFindings.filter((f) => f.fileLocation === filename);
          const attributed = assignFindingsToHunks(
            fileFindings,
            missedDescriptors.map((d) => d.hunk),
          );
          for (const desc of missedDescriptors) {
            hunkWrites.push(
              setCachedHunk(desc.cacheKey, attributed.get(desc.hunk.hunkIndex) ?? []).catch(
                (err) => {
                  log.warn("[ScanEngine] Failed to save hunk cache entry", { error: err });
                },
              ),
            );
          }
        }
        await Promise.all(hunkWrites);
      }

      const anyFileTimedOut = filesToScan.some((f) => !scannedFilenames.has(f.filename));
      if (!budgetExceeded && !anyFileTimedOut) {
        await setCachedScan(cacheKey, allFindings).catch((err) => {
          log.warn("[ScanEngine] Failed to save findings to scan cache", { error: err });
        });
      }
    }
  }

  allAnalyzedFiles = Array.from(new Set(allAnalyzedFiles));

  const ruleBudgetMs = resolveRuleTimeoutMs(repositoryGateConfig);
  const skippedRules: GuardedRuleSkipReport[] = [...(scanner.lastSkippedRules ?? [])];
  const runGuardedRule = async <T>(
    ruleName: string,
    fn: () => T[] | Promise<T[]>,
  ): Promise<T[]> => {
    const outcome = await runSingleRuleWithGuard({ ruleName, run: fn }, ruleBudgetMs);
    if (outcome.skipped) {
      skippedRules.push(outcome.skipped);
      log.warn(`[ScanEngine] ${outcome.skipped.detail}`, {
        ruleName: outcome.skipped.ruleName,
        reason: outcome.skipped.reason,
        elapsedMs: outcome.skipped.elapsedMs,
        budgetMs: outcome.skipped.budgetMs,
      });
    }
    return outcome.findings;
  };

  // Ensure deterministic dependency security checks are present (#2003)
  const dependencyOptions = resolveDependencyRuleOptions(repositoryGateConfig);
  const dependencyRuleFindings = await runGuardedRule("dependency-rules", () =>
    runDependencySecurityRules(safeRuleFiles, {
      repositoryId,
      enabled: dependencyOptions.enabled,
      disabledRules: dependencyOptions.disabledRules,
    }),
  );
  for (const df of dependencyRuleFindings) {
    const alreadyExists = allFindings.some(
      (f) =>
        f.fileLocation === df.fileLocation &&
        f.lineStart === df.lineStart &&
        f.matchedSignatures?.some((s) => df.matchedSignatures?.includes(s)),
    );
    if (!alreadyExists) {
      allFindings.push(df);
    }
  }

  // Ensure deterministic workflow security rules are present (#2002)
  const workflowOptions = resolveWorkflowRuleOptions(repositoryGateConfig);
  const workflowRuleFindings = await runGuardedRule("workflow-rules", () =>
    runWorkflowSecurityRules(safeRuleFiles, {
      repositoryId,
      enabled: workflowOptions.enabled,
      disabledRules: workflowOptions.disabledRules,
    }),
  );
  for (const wf of workflowRuleFindings) {
    const alreadyExists = allFindings.some(
      (f) =>
        f.fileLocation === wf.fileLocation &&
        f.lineStart === wf.lineStart &&
        f.matchedSignatures?.some((s) => wf.matchedSignatures?.includes(s)),
    );
    if (!alreadyExists) {
      allFindings.push(wf);
    }
  }

  // Ensure deterministic IaC security rules are present (#2004, #2160)
  const iacOptions = resolveIacRuleOptions(repositoryGateConfig);
  const iacRuleFindings = await runGuardedRule("iac-rules", () =>
    runIacSecurityRules(safeRuleFiles, {
      repositoryId,
      enabled: iacOptions.enabled,
      disabledRules: iacOptions.disabledRules,
      exceptions: iacOptions.exceptions,
    }),
  );
  for (const iac of iacRuleFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === iac.fileLocation && f.lineStart === iac.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === iac.dynamicFingerprint) ||
        ((f as any).fingerprint && (f as any).fingerprint === (iac as any).fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        iac.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) {
        allFindings[existingIndex] = iac;
      }
    } else {
      allFindings.push(iac);
    }
  }

  // Ensure deterministic License compliance rules are present (#2093)
  const licenseOptions = resolveLicenseRuleOptions(repositoryGateConfig);
  const licenseRuleFindings = await runGuardedRule("license-rules", () =>
    runLicenseSecurityRules(safeRuleFiles, {
      repositoryId,
      enabled: licenseOptions.enabled,
      disabledRules: licenseOptions.disabledRules,
      allowList: licenseOptions.allowList,
      denyList: licenseOptions.denyList,
      reportUnknown: licenseOptions.reportUnknown,
      packageLicenseOverrides: licenseOptions.packageLicenseOverrides,
    }),
  );
  for (const lic of licenseRuleFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === lic.fileLocation && f.lineStart === lic.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === lic.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === lic.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        lic.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) {
        allFindings[existingIndex] = lic;
      }
    } else {
      allFindings.push(lic);
    }
  }

  // Ensure deterministic dangerous pattern security rules are present (#2088)
  const patternOptions = resolvePatternRuleOptions(repositoryGateConfig);
  const patternRuleFindings = await runGuardedRule("pattern-rules", () =>
    runPatternSecurityRules(safeRuleFiles, {
      repositoryId,
      enabled: patternOptions.enabled,
      disabledRules: patternOptions.disabledRules,
    }),
  );
  for (const pat of patternRuleFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === pat.fileLocation && f.lineStart === pat.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === pat.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === pat.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        pat.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) {
        allFindings[existingIndex] = pat;
      }
    } else {
      allFindings.push(pat);
    }
  }

  // Ensure deterministic hidden Unicode / Trojan Source rules are present (#2089)
  const unicodeOptions = resolveUnicodeRuleOptions(repositoryGateConfig);
  const unicodeRuleFindings = await runGuardedRule("unicode-rules", () =>
    runUnicodeSecurityRules(safeRuleFiles, {
      repositoryId,
      enabled: unicodeOptions.enabled,
      disabledRules: unicodeOptions.disabledRules,
      allowPatterns: unicodeOptions.allowPatterns,
    }),
  );
  for (const uni of unicodeRuleFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === uni.fileLocation && f.lineStart === uni.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === uni.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === uni.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        uni.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) {
        allFindings[existingIndex] = uni;
      }
    } else {
      allFindings.push(uni);
    }
  }

  // Ensure obfuscation detection rules are present (#2090)
  const obfuscationOptions = resolveObfuscationRuleOptions(repositoryGateConfig);
  const obfuscationFindings = await runGuardedRule("obfuscation-rules", () =>
    runObfuscationSecurityRules(safeRuleFiles, {
      repositoryId,
      enabled: obfuscationOptions.enabled,
      disabledRules: obfuscationOptions.disabledRules,
    }),
  );
  for (const obf of obfuscationFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === obf.fileLocation && f.lineStart === obf.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === obf.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === obf.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        obf.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) allFindings[existingIndex] = obf;
    } else {
      allFindings.push(obf);
    }
  }

  // Ensure outbound-destination detection rules are present (#2091)
  const outboundOptions = resolveOutboundRuleOptions(repositoryGateConfig);
  const outboundFindings = await runGuardedRule("outbound-rules", () =>
    runOutboundSecurityRules(safeRuleFiles, {
      repositoryId,
      enabled: outboundOptions.enabled,
      disabledRules: outboundOptions.disabledRules,
    }),
  );
  for (const out of outboundFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === out.fileLocation && f.lineStart === out.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === out.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === out.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        out.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) allFindings[existingIndex] = out;
    } else {
      allFindings.push(out);
    }
  }

  // Ensure sensitive filename detection rules are present (#2092)
  const sensitiveFileOptions = resolveSensitiveFileRuleOptions(repositoryGateConfig);
  const sensitiveFileFindings = await runGuardedRule("sensitive-file-rules", () =>
    runSensitiveFileRules(safeRuleFiles, {
      repositoryId,
      enabled: sensitiveFileOptions.enabled,
      disabledRules: sensitiveFileOptions.disabledRules,
    }),
  );
  for (const sf of sensitiveFileFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === sf.fileLocation && f.lineStart === sf.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === sf.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === sf.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        sf.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) allFindings[existingIndex] = sf;
    } else {
      allFindings.push(sf);
    }
  }

  // Ensure deterministic SSRF detection rules are present (#2162)
  const ssrfOptions = resolveSsrfRuleOptions(repositoryGateConfig);
  const ssrfFindings = await runGuardedRule("ssrf-rules", () =>
    runSsrfSecurityRules(safeRuleFiles, {
      repositoryId,
      enabled: ssrfOptions.enabled,
      disabledRules: ssrfOptions.disabledRules,
    }),
  );
  for (const ssrf of ssrfFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === ssrf.fileLocation && f.lineStart === ssrf.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === ssrf.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === ssrf.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        ssrf.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) allFindings[existingIndex] = ssrf;
    } else {
      allFindings.push(ssrf);
    }
  }

  // Ensure deterministic Open Redirect detection rules are present (#2161)
  const openRedirectOptions = resolveOpenRedirectRuleOptions(repositoryGateConfig);
  const openRedirectFindings = await runGuardedRule("open-redirect-rules", () =>
    runOpenRedirectRules(safeRuleFiles, {
      repositoryId,
      enabled: openRedirectOptions.enabled,
      disabledRules: openRedirectOptions.disabledRules,
    }),
  );
  for (const orf of openRedirectFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === orf.fileLocation && f.lineStart === orf.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === orf.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === orf.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        orf.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) allFindings[existingIndex] = orf;
    } else {
      allFindings.push(orf);
    }
  }

  // Ensure deterministic CORS and cookie security rules are present (#2163)
  const corsCookieOptions = resolveCorsCookieRuleOptions(repositoryGateConfig);
  const corsCookieFindings = await runGuardedRule("cors-cookie-rules", () =>
    runCorsCookieSecurityRules(safeRuleFiles, {
      repositoryId,
      enabled: corsCookieOptions.enabled,
      disabledRules: corsCookieOptions.disabledRules,
    }),
  );
  for (const ccf of corsCookieFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === ccf.fileLocation && f.lineStart === ccf.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === ccf.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === ccf.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        ccf.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) allFindings[existingIndex] = ccf;
    } else {
      allFindings.push(ccf);
    }
  }

  // Ensure deterministic default/weak credential rules run and never duplicate precheck (#2165)
  const defaultCredOptions = resolveDefaultCredentialRuleOptions(repositoryGateConfig);
  const defaultCredentialFindings = await runGuardedRule("default-credential-rules", () =>
    runDefaultCredentialRules(safeRuleFiles, {
      repositoryId,
      enabled: defaultCredOptions.enabled,
      disabledRules: defaultCredOptions.disabledRules,
      customPlaceholders,
      customIgnores,
      precheckFindings,
    }),
  );
  for (const dcf of defaultCredentialFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === dcf.fileLocation && f.lineStart === dcf.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === dcf.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === dcf.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic =
        existing.matchedSignatures?.includes("precheck-deterministic") ||
        existing.matchedSignatures?.some((s) => dcf.matchedSignatures?.includes(s));
      if (!isDeterministic) allFindings[existingIndex] = dcf;
    } else {
      allFindings.push(dcf);
    }
  }

  // Ensure deterministic business SaaS API token rules run (#2989)
  const saasTokenOptions = resolveSaasTokenRuleOptions(repositoryGateConfig);
  const saasTokenFindings = await runGuardedRule("saas-token-rules", () =>
    runSaasTokenRules(safeRuleFiles, {
      repositoryId,
      enabled: saasTokenOptions.enabled,
      disabledRules: saasTokenOptions.disabledRules,
      customPlaceholders,
    }),
  );
  for (const stf of saasTokenFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === stf.fileLocation && f.lineStart === stf.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === stf.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === stf.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        stf.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) allFindings[existingIndex] = stf;
    } else {
      allFindings.push(stf);
    }
  }

  const mergeGuardedFindings = (incoming: typeof allFindings) => {
    for (const candidate of incoming) {
      const existingIndex = allFindings.findIndex(
        (f) =>
          (f.fileLocation === candidate.fileLocation && f.lineStart === candidate.lineStart) ||
          (f.dynamicFingerprint && f.dynamicFingerprint === candidate.dynamicFingerprint) ||
          (f.fingerprint && f.fingerprint === candidate.fingerprint),
      );
      if (existingIndex >= 0) {
        const existing = allFindings[existingIndex];
        const isDeterministic = existing.matchedSignatures?.some((s) =>
          candidate.matchedSignatures?.includes(s),
        );
        if (!isDeterministic) allFindings[existingIndex] = candidate;
      } else {
        allFindings.push(candidate);
      }
    }
  };

  // Ensure deterministic payment gateway credential rules run (#2990)
  const paymentGatewayOptions = resolvePaymentGatewayRuleOptions(repositoryGateConfig);
  const paymentGatewayFindings = await runGuardedRule("payment-gateway-rules", () =>
    runPaymentGatewayRules(safeRuleFiles, {
      repositoryId,
      enabled: paymentGatewayOptions.enabled,
      disabledRules: paymentGatewayOptions.disabledRules,
      customPlaceholders,
    }),
  );
  mergeGuardedFindings(paymentGatewayFindings);

  // Ensure deterministic SQL & CSV user dump password hash rules run (#3064)
  const userDumpOptions = resolveUserDumpRuleOptions(repositoryGateConfig);
  const userDumpFindings = await runGuardedRule("user-dump-rules", () =>
    runUserDumpRules(safeRuleFiles, {
      repositoryId,
      enabled: userDumpOptions.enabled,
      disabledRules: userDumpOptions.disabledRules,
    }),
  );
  mergeGuardedFindings(userDumpFindings);

  // Ensure deterministic framework config credential rules run (#3065)
  const frameworkConfigOptions = resolveFrameworkConfigRuleOptions(repositoryGateConfig);
  const frameworkConfigFindings = await runGuardedRule("framework-config-rules", () =>
    runFrameworkConfigRules(safeRuleFiles, {
      repositoryId,
      enabled: frameworkConfigOptions.enabled,
      disabledRules: frameworkConfigOptions.disabledRules,
      customPlaceholders,
    }),
  );
  mergeGuardedFindings(frameworkConfigFindings);

  // Ensure deterministic social & gaming platform app secret rules run (#3067)
  const socialGamingOptions = resolveSocialGamingRuleOptions(repositoryGateConfig);
  const socialGamingFindings = await runGuardedRule("social-gaming-secrets-rules", () =>
    runSocialGamingSecretRules(safeRuleFiles, {
      repositoryId,
      enabled: socialGamingOptions.enabled,
      disabledRules: socialGamingOptions.disabledRules,
      customPlaceholders,
    }),
  );
  mergeGuardedFindings(socialGamingFindings);

  // Ensure deterministic application framework session & encryption secret rules run (#3066)
  const frameworkSecretOptions = resolveFrameworkSecretRuleOptions(repositoryGateConfig);
  const frameworkSecretFindings = await runGuardedRule("framework-secrets-rules", () =>
    runFrameworkSecretRules(safeRuleFiles, {
      repositoryId,
      enabled: frameworkSecretOptions.enabled,
      disabledRules: frameworkSecretOptions.disabledRules,
      customPlaceholders,
    }),
  );
  mergeGuardedFindings(frameworkSecretFindings);

  // Ensure deterministic Apple .p8, Google OAuth & Firebase Admin credential file rules run (#3068)
  const credentialFileOptions = resolveCredentialFileRuleOptions(repositoryGateConfig);
  const credentialFileFindings = await runGuardedRule("credential-file-rules", () =>
    runCredentialFileRules(safeRuleFiles, {
      repositoryId,
      enabled: credentialFileOptions.enabled,
      disabledRules: credentialFileOptions.disabledRules,
      customPlaceholders,
    }),
  );
  mergeGuardedFindings(credentialFileFindings);

  // Ensure deterministic DNS & CDN token rules run (#3069)
  const dnsCdnOptions = resolveDnsCdnRuleOptions(repositoryGateConfig);
  const dnsCdnFindings = await runGuardedRule("dns-cdn-rules", () =>
    runDnsCdnRules(safeRuleFiles, {
      repositoryId,
      enabled: dnsCdnOptions.enabled,
      disabledRules: dnsCdnOptions.disabledRules,
      customPlaceholders,
    }),
  );
  mergeGuardedFindings(dnsCdnFindings);

  // Ensure deterministic message broker & search engine credential rules run (#3070)
  const brokerSearchOptions = resolveBrokerSearchRuleOptions(repositoryGateConfig);
  const brokerSearchFindings = await runGuardedRule("broker-search-rules", () =>
    runBrokerSearchRules(safeRuleFiles, {
      repositoryId,
      enabled: brokerSearchOptions.enabled,
      disabledRules: brokerSearchOptions.disabledRules,
      customPlaceholders,
    }),
  );
  mergeGuardedFindings(brokerSearchFindings);

  // Ensure deterministic auth provider & CMS secret rules run (#3071)
  const authCmsOptions = resolveAuthCmsSecretRuleOptions(repositoryGateConfig);
  const authCmsFindings = await runGuardedRule("auth-cms-secrets-rules", () =>
    runAuthCmsSecretRules(safeRuleFiles, {
      repositoryId,
      enabled: authCmsOptions.enabled,
      disabledRules: authCmsOptions.disabledRules,
      customPlaceholders,
    }),
  );
  mergeGuardedFindings(authCmsFindings);

  // Ensure deterministic cryptocurrency exchange credential rules run (#3072)
  const cryptoExchangeOptions = resolveCryptoExchangeRuleOptions(repositoryGateConfig);
  const cryptoExchangeFindings = await runGuardedRule("crypto-exchange-rules", () =>
    runCryptoExchangeRules(safeRuleFiles, {
      repositoryId,
      enabled: cryptoExchangeOptions.enabled,
      disabledRules: cryptoExchangeOptions.disabledRules,
      customPlaceholders,
    }),
  );
  mergeGuardedFindings(cryptoExchangeFindings);

  // Ensure deterministic data platform & analytics credential rules run (#2991)
  const dataPlatformOptions = resolveDataPlatformRuleOptions(repositoryGateConfig);
  const dataPlatformFindings = await runGuardedRule("data-platform-rules", () =>
    runDataPlatformRules(safeRuleFiles, {
      repositoryId,
      enabled: dataPlatformOptions.enabled,
      disabledRules: dataPlatformOptions.disabledRules,
      customPlaceholders,
    }),
  );
  mergeGuardedFindings(dataPlatformFindings);

  // Ensure deterministic Docker & Kubernetes registry auth config rules run (#3061)
  const dockerAuthOptions = resolveDockerAuthRuleOptions(repositoryGateConfig);
  const dockerAuthFindings = await runGuardedRule("docker-auth-rules", () =>
    runDockerAuthConfigRules(safeRuleFiles, {
      repositoryId,
      enabled: dockerAuthOptions.enabled,
      disabledRules: dockerAuthOptions.disabledRules,
      customPlaceholders,
    }),
  );
  mergeGuardedFindings(dockerAuthFindings);

  // Ensure deterministic mass assignment rules run (#3191)
  const massAssignmentOptions = resolveMassAssignmentRuleOptions(repositoryGateConfig);
  const massAssignmentFindings = await runGuardedRule("mass-assignment-rules", () =>
    runMassAssignmentRules(safeRuleFiles, {
      repositoryId,
      enabled: massAssignmentOptions.enabled,
      disabledRules: massAssignmentOptions.disabledRules,
    }),
  );
  mergeGuardedFindings(massAssignmentFindings);

  // Ensure deterministic unauthenticated mutating route rules run (#3192)
  const missingAuthRouteOptions = resolveMissingAuthRouteRuleOptions(repositoryGateConfig);
  const missingAuthRouteFindings = await runGuardedRule("missing-auth-route-rules", () =>
    runMissingAuthRouteRules(safeRuleFiles, {
      repositoryId,
      enabled: missingAuthRouteOptions.enabled,
      disabledRules: missingAuthRouteOptions.disabledRules,
      authHelpers: missingAuthRouteOptions.authHelpers,
    }),
  );
  mergeGuardedFindings(missingAuthRouteFindings);

  // Ensure deterministic WebSocket origin & authentication rules run (#3194)
  const websocketOptions = resolveWebSocketRuleOptions(repositoryGateConfig);
  const websocketFindings = await runGuardedRule("websocket-security-rules", () =>
    runWebSocketSecurityRules(safeRuleFiles, {
      repositoryId,
      enabled: websocketOptions.enabled,
      disabledRules: websocketOptions.disabledRules,
    }),
  );
  mergeGuardedFindings(websocketFindings);

  // Ensure deterministic AndroidManifest.xml security rules run (#3195)
  const androidManifestOptions = resolveAndroidManifestRuleOptions(repositoryGateConfig);
  const androidManifestFindings = await runGuardedRule("android-manifest-rules", () =>
    runAndroidManifestRules(safeRuleFiles, {
      repositoryId,
      enabled: androidManifestOptions.enabled,
      disabledRules: androidManifestOptions.disabledRules,
    }),
  );
  mergeGuardedFindings(androidManifestFindings);

  // Ensure deterministic dependency confusion & registry configuration rules run (#3198)
  const dependencyConfusionOptions = resolveDependencyConfusionRuleOptions(repositoryGateConfig);
  const dependencyConfusionFindings = await runGuardedRule("dependency-confusion-rules", () =>
    runDependencyConfusionRules(safeRuleFiles, {
      repositoryId,
      enabled: dependencyConfusionOptions.enabled,
      disabledRules: dependencyConfusionOptions.disabledRules,
    }),
  );
  mergeGuardedFindings(dependencyConfusionFindings);
  // Ensure deterministic password manager vault export rules run (#3062)
  const passwordManagerOptions = resolvePasswordManagerRuleOptions(repositoryGateConfig);
  const passwordManagerFindings = await runGuardedRule("password-manager-rules", () =>
    runPasswordManagerExportRules(safeRuleFiles, {
      repositoryId,
      enabled: passwordManagerOptions.enabled,
      disabledRules: passwordManagerOptions.disabledRules,
      allowlist: passwordManagerOptions.allowlist,
    }),
  );
  mergeGuardedFindings(passwordManagerFindings);

  // Ensure deterministic extended cloud provider credential rules run (#2988)
  const cloudProviderOptions = resolveCloudProviderRuleOptions(repositoryGateConfig);
  const cloudProviderFindings = await runGuardedRule("cloud-provider-rules", () =>
    runCloudProviderRules(safeRuleFiles, {
      repositoryId,
      enabled: cloudProviderOptions.enabled,
      disabledRules: cloudProviderOptions.disabledRules,
      customPlaceholders,
      allowlist: cloudProviderOptions.allowlist,
    }),
  );
  for (const cpf of cloudProviderFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === cpf.fileLocation && f.lineStart === cpf.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === cpf.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === cpf.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        cpf.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) allFindings[existingIndex] = cpf;
    } else {
      allFindings.push(cpf);
    }
  }

  // Ensure enabled framework policy preset rules run deterministically (#2166)
  const presetFindings = await runGuardedRule("preset-rules", () =>
    runPresetSecurityRules(safeRuleFiles, {
      activePresetIds,
      repositoryId,
    }),
  );
  for (const pf of presetFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === pf.fileLocation && f.lineStart === pf.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === pf.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === pf.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        pf.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) allFindings[existingIndex] = pf;
    } else {
      allFindings.push(pf);
    }
  }

  // Ensure deterministic Error Stack Trace and Debug Mode rules are present (#2164)
  const errorStackDebugOptions = resolveErrorStackDebugRuleOptions(repositoryGateConfig);
  const errorStackDebugFindings = await runGuardedRule("error-stack-debug-rules", () =>
    runErrorStackDebugRules(safeRuleFiles, {
      repositoryId,
      enabled: errorStackDebugOptions.enabled,
      disabledRules: errorStackDebugOptions.disabledRules,
    }),
  );
  for (const esdf of errorStackDebugFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === esdf.fileLocation && f.lineStart === esdf.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === esdf.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === esdf.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        esdf.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) allFindings[existingIndex] = esdf;
    } else {
      allFindings.push(esdf);
    }
  }

  // Query OSV.dev batch endpoint for newly added/changed manifest and lockfile CVEs (#2355)
  try {
    const cveFindings = await runDependencyCveChecks(fileChanges, {
      repositoryId,
      activePolicies: effectiveActivePolicies,
      gateConfig: repositoryGateConfig,
    });
    for (const cve of cveFindings) {
      const alreadyExists = allFindings.some(
        (f) =>
          f.fileLocation === cve.fileLocation &&
          f.lineStart === cve.lineStart &&
          f.matchedSignatures?.some((s) => cve.matchedSignatures?.includes(s)),
      );
      if (!alreadyExists) {
        allFindings.push(cve);
      }
    }
  } catch (cveErr) {
    log.warn(`[ScanEngine] OSV dependency CVE check skipped:`, {
      error: cveErr instanceof Error ? cveErr.message : String(cveErr),
    });
  }

  // Ensure deterministic Weak Cryptography & Insecure Randomness rules merge with LLM findings (#2131)
  const weakCryptoOptions = resolveWeakCryptoRuleOptions(repositoryGateConfig);
  const weakCryptoFindings = await runGuardedRule("weak-crypto-rules", () =>
    runWeakCryptoRules(safeRuleFiles, {
      repositoryId,
      enabled: weakCryptoOptions.enabled,
      disabledRules: weakCryptoOptions.disabledRules,
    }),
  );
  const mergedWithCrypto = mergeWeakCryptoWithFindings(allFindings, weakCryptoFindings);
  allFindings.splice(0, allFindings.length, ...mergedWithCrypto);

  // Ensure deterministic ReDoS rules are present (#2132)
  const redosOptions = resolveRedosRuleOptions(repositoryGateConfig);
  const redosFindings = await runGuardedRule("redos-rules", () =>
    runRedosSecurityRules(safeRuleFiles, {
      repositoryId,
      enabled: redosOptions.enabled,
      disabledRules: redosOptions.disabledRules,
    }),
  );
  for (const rf of redosFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === rf.fileLocation && f.lineStart === rf.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === rf.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === rf.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        rf.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) allFindings[existingIndex] = rf;
    } else {
      allFindings.push(rf);
    }
  }

  // Ensure deterministic Path Traversal and Zip Slip rules are present (#2133)
  const pathTraversalOptions = resolvePathTraversalRuleOptions(repositoryGateConfig);
  const pathTraversalFindings = await runGuardedRule("path-traversal-rules", () =>
    runPathTraversalRules(safeRuleFiles, {
      repositoryId,
      enabled: pathTraversalOptions.enabled,
      disabledRules: pathTraversalOptions.disabledRules,
    }),
  );
  for (const ptf of pathTraversalFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === ptf.fileLocation && f.lineStart === ptf.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === ptf.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === ptf.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        ptf.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) allFindings[existingIndex] = ptf;
    } else {
      allFindings.push(ptf);
    }
  }

  // Ensure deterministic JWT misuse detection rules are present (#2134)
  const jwtOptions = resolveJwtRuleOptions(repositoryGateConfig);
  const jwtFindings = await runGuardedRule("jwt-rules", () =>
    runJwtSecurityRules(safeRuleFiles, {
      repositoryId,
      enabled: jwtOptions.enabled,
      disabledRules: jwtOptions.disabledRules,
      maxExpirySeconds: jwtOptions.maxExpirySeconds,
    }),
  );
  for (const jwtf of jwtFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === jwtf.fileLocation && f.lineStart === jwtf.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === jwtf.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === jwtf.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        jwtf.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) allFindings[existingIndex] = jwtf;
    } else {
      allFindings.push(jwtf);
    }
  }

  // Ensure deterministic Jupyter Notebook (.ipynb) secret rules are present (#2833)
  const notebookOptions = resolveNotebookRuleOptions(repositoryGateConfig);
  const notebookInspection = inspectNotebooks(fileChanges, {
    repositoryId,
    enabled: notebookOptions.enabled,
    disabledRules: notebookOptions.disabledRules,
    customPlaceholders,
  });
  for (const sn of notebookInspection.skippedNotebooks) {
    logger.warn(`[ScanEngine] Notebook skipped (${sn.reason}): ${sn.filename} — ${sn.detail}`);
  }
  for (const nbf of notebookInspection.findings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === nbf.fileLocation && f.lineStart === nbf.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === nbf.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === nbf.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        nbf.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) allFindings[existingIndex] = nbf;
    } else {
      allFindings.push(nbf);
    }
  }

  const mergeDeterministicFindings = (incoming: typeof allFindings) => {
    for (const candidate of incoming) {
      const existingIndex = allFindings.findIndex(
        (f) =>
          (f.fileLocation === candidate.fileLocation && f.lineStart === candidate.lineStart) ||
          (f.dynamicFingerprint && f.dynamicFingerprint === candidate.dynamicFingerprint) ||
          (f.fingerprint && f.fingerprint === candidate.fingerprint),
      );
      if (existingIndex >= 0) {
        const existing = allFindings[existingIndex];
        const isDeterministic = existing.matchedSignatures?.some((s) =>
          candidate.matchedSignatures?.includes(s),
        );
        if (!isDeterministic) allFindings[existingIndex] = candidate;
      } else {
        allFindings.push(candidate);
      }
    }
  };

  // Ensure deterministic source map (sourcesContent) inspection is present (#2996)
  const sourceMapOptions = resolveSourceMapRuleOptions(repositoryGateConfig);
  const sourceMapInspection = inspectSourceMaps(fileChanges, {
    repositoryId,
    enabled: sourceMapOptions.enabled,
    disabledRules: sourceMapOptions.disabledRules,
    customPlaceholders,
  });
  for (const sm of sourceMapInspection.skippedMaps) {
    allSkippedFiles.push({ filename: sm.filename, reason: sm.notice });
    logger.warn(`[ScanEngine] ${sm.notice}`);
  }
  mergeDeterministicFindings(sourceMapInspection.findings);

  // Ensure deterministic committed log & debug output secret scanning is present (#2998)
  const logFileOptions = resolveLogFileRuleOptions(repositoryGateConfig);
  const logInspection = inspectLogFiles(fileChanges, {
    repositoryId,
    enabled: logFileOptions.enabled,
    disabledRules: logFileOptions.disabledRules,
    customPlaceholders,
  });
  for (const sl of logInspection.skippedLogs) {
    logger.warn(`[ScanEngine] ${sl.notice}`);
  }
  mergeDeterministicFindings(logInspection.findings);

  // Ensure deterministic PST, MBOX & EML mail archive scanning is present (#3063)
  const mailArchiveOptions = resolveMailArchiveRuleOptions(repositoryGateConfig);
  const mailArchiveInspection = inspectMailArchives(fileChanges, {
    repositoryId,
    enabled: mailArchiveOptions.enabled,
    disabledRules: mailArchiveOptions.disabledRules,
    customPlaceholders,
  });
  for (const ma of mailArchiveInspection.skippedArchives) {
    allSkippedFiles.push({ filename: ma.filename, reason: ma.notice });
    logger.warn(`[ScanEngine] ${ma.notice}`);
  }
  mergeDeterministicFindings(mailArchiveInspection.findings);

  // Ensure deterministic IoT/embedded WiFi, MQTT & Home Assistant secrets.yaml rules are present (#3073)
  const iotOptions = resolveIotEmbeddedRuleOptions(repositoryGateConfig);
  const iotFindings = runIotEmbeddedRules(fileChanges, {
    repositoryId,
    enabled: iotOptions.enabled,
    disabledRules: iotOptions.disabledRules,
    customPlaceholders,
  });
  mergeDeterministicFindings(iotFindings);

  // Ensure deterministic data science, experiment tracking & .Renviron credential rules are present (#3074)
  const dataScienceOptions = resolveDataScienceRuleOptions(repositoryGateConfig);
  const dataScienceFindings = runDataScienceCredentialRules(fileChanges, {
    repositoryId,
    enabled: dataScienceOptions.enabled,
    disabledRules: dataScienceOptions.disabledRules,
    customPlaceholders,
  });
  mergeDeterministicFindings(dataScienceFindings);

  // Ensure deterministic legacy mail, LDAP, FTP/SFTP, rsync & curl credential rules are present (#3075)
  const legacyCredOptions = resolveLegacyCredentialRuleOptions(repositoryGateConfig);
  const legacyCredFindings = inspectLegacyCredentials(fileChanges, {
    repositoryId,
    enabled: legacyCredOptions.enabled,
    disabledRules: legacyCredOptions.disabledRules,
    customPlaceholders,
  });
  mergeDeterministicFindings(legacyCredFindings);

  // Ensure deterministic committed shell/editor history file checks are present (#3076)
  const historyFileOptions = resolveHistoryFileRuleOptions(repositoryGateConfig);
  const historyFindings = inspectHistoryFiles(fileChanges, {
    repositoryId,
    enabled: historyFileOptions.enabled,
    disabledRules: historyFileOptions.disabledRules,
    customPlaceholders,
  });
  mergeDeterministicFindings(historyFindings);

  // Ensure deterministic Postman & HAR credential rules are present (#2836)
  const apiArtifactOptions = resolveApiCollectionHarRuleOptions(repositoryGateConfig);
  const apiArtifactFindings = runApiCollectionHarRules(fileChanges, {
    repositoryId,
    enabled: apiArtifactOptions.enabled,
    disabledRules: apiArtifactOptions.disabledRules,
    customPlaceholders,
  });
  for (const af of apiArtifactFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === af.fileLocation && f.lineStart === af.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === af.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === af.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        af.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) allFindings[existingIndex] = af;
    } else {
      allFindings.push(af);
    }
  }

  // Ensure deterministic PII & privacy detectors are present (#2837)
  const piiOptions = resolvePiiRuleOptions(repositoryGateConfig);
  const piiFindings = runPiiSecurityRules(fileChanges, {
    repositoryId,
    enabled: piiOptions.enabled,
    disabledRules: piiOptions.disabledRules,
    severity: piiOptions.severity,
    customPlaceholders,
  });
  for (const piif of piiFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === piif.fileLocation && f.lineStart === piif.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === piif.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === piif.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        piif.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) allFindings[existingIndex] = piif;
    } else {
      allFindings.push(piif);
    }
  }

  // Ensure deterministic GraphQL security rules are present (#2838)
  const graphqlOptions = resolveGraphqlRuleOptions(repositoryGateConfig);
  const graphqlFindings = runGraphqlSecurityRules(fileChanges, {
    repositoryId,
    enabled: graphqlOptions.enabled,
    disabledRules: graphqlOptions.disabledRules,
  });
  for (const gqlf of graphqlFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === gqlf.fileLocation && f.lineStart === gqlf.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === gqlf.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === gqlf.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        gqlf.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) allFindings[existingIndex] = gqlf;
    } else {
      allFindings.push(gqlf);
    }
  }

  // Ensure deterministic non-GitHub-Actions CI pipeline rules are present (#2839)
  const ciPipelineOptions = resolveCiPipelineRuleOptions(repositoryGateConfig);
  const ciPipelineFindings = runCiPipelineSecurityRules(fileChanges, {
    repositoryId,
    enabled: ciPipelineOptions.enabled,
    disabledRules: ciPipelineOptions.disabledRules,
    customPlaceholders,
  });
  for (const cipf of ciPipelineFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === cipf.fileLocation && f.lineStart === cipf.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === cipf.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === cipf.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        cipf.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) allFindings[existingIndex] = cipf;
    } else {
      allFindings.push(cipf);
    }
  }

  // Ensure deterministic client-exposed env prefix secret detection runs (#2840)
  const clientEnvOptions = resolveClientEnvRuleOptions(repositoryGateConfig);
  const clientEnvFindings = runClientEnvSecurityRules(fileChanges, {
    repositoryId,
    enabled: clientEnvOptions.enabled,
    disabledRules: clientEnvOptions.disabledRules,
    prefixes: clientEnvOptions.prefixes,
    customPlaceholders,
  });
  for (const cef of clientEnvFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === cef.fileLocation && f.lineStart === cef.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === cef.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === cef.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic =
        existing.matchedSignatures?.includes("precheck-deterministic") ||
        existing.matchedSignatures?.some((s) => cef.matchedSignatures?.includes(s));
      if (!isDeterministic) allFindings[existingIndex] = cef;
    } else {
      allFindings.push(cef);
    }
  }

  // Ensure deterministic git submodule & gitlink security rules are present (#2846)
  const submoduleOptions = resolveSubmoduleRuleOptions(repositoryGateConfig);
  const submoduleFindings = runSubmoduleSecurityRules(fileChanges, {
    repositoryId,
    enabled: submoduleOptions.enabled,
    disabledRules: submoduleOptions.disabledRules,
    allowedHosts: submoduleOptions.allowedHosts,
  });
  for (const smf of submoduleFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === smf.fileLocation && f.lineStart === smf.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === smf.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === smf.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        smf.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) allFindings[existingIndex] = smf;
    } else {
      allFindings.push(smf);
    }
  }

  // Ensure deterministic Ansible & Serverless security rules are present (#2848)
  const ansibleServerlessOptions = resolveAnsibleServerlessRuleOptions(repositoryGateConfig);
  const ansibleServerlessFindings = runAnsibleServerlessRules(fileChanges, {
    repositoryId,
    enabled: ansibleServerlessOptions.enabled,
    disabledRules: ansibleServerlessOptions.disabledRules,
  });
  for (const asf of ansibleServerlessFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === asf.fileLocation && f.lineStart === asf.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === asf.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === asf.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        asf.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) allFindings[existingIndex] = asf;
    } else {
      allFindings.push(asf);
    }
  }

  // Ensure deterministic mobile config security rules are present (#2849)
  const mobileFindings = runMobileConfigRules(fileChanges, { repositoryId });
  for (const mcf of mobileFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === mcf.fileLocation && f.lineStart === mcf.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === mcf.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === mcf.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        mcf.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) allFindings[existingIndex] = mcf;
    } else {
      allFindings.push(mcf);
    }
  }

  // Ensure deterministic frontend security rules are present (#2851)
  const frontendFindings = runFrontendSecurityRules(fileChanges, { repositoryId });
  for (const fef of frontendFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === fef.fileLocation && f.lineStart === fef.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === fef.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === fef.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        fef.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) allFindings[existingIndex] = fef;
    } else {
      allFindings.push(fef);
    }
  }

  const mergeDeterministicFindings = (incoming: typeof allFindings) => {
    for (const candidate of incoming) {
      const existingIndex = allFindings.findIndex(
        (f) =>
          (f.fileLocation === candidate.fileLocation && f.lineStart === candidate.lineStart) ||
          (f.dynamicFingerprint && f.dynamicFingerprint === candidate.dynamicFingerprint) ||
          (f.fingerprint && f.fingerprint === candidate.fingerprint),
      );
      if (existingIndex >= 0) {
        const existing = allFindings[existingIndex];
        const isDeterministic = existing.matchedSignatures?.some((s) =>
          candidate.matchedSignatures?.includes(s),
        );
        if (!isDeterministic) allFindings[existingIndex] = candidate;
      } else {
        allFindings.push(candidate);
      }
    }
  };

  // Ensure deterministic AI platform API key rules are present (#2993)
  const aiKeyOptions = resolveAiPlatformKeyRuleOptions(repositoryGateConfig);
  const aiKeyFindings = runAiPlatformKeyRules(fileChanges, {
    repositoryId,
    enabled: aiKeyOptions.enabled,
    disabledRules: aiKeyOptions.disabledRules,
    customPlaceholders,
  });
  mergeDeterministicFindings(aiKeyFindings);

  // Ensure deterministic monitoring/analytics admin key rules are present (#2994)
  const monitoringKeyOptions = resolveMonitoringKeyRuleOptions(repositoryGateConfig);
  const monitoringKeyFindings = runMonitoringAdminKeyRules(fileChanges, {
    repositoryId,
    enabled: monitoringKeyOptions.enabled,
    disabledRules: monitoringKeyOptions.disabledRules,
    customPlaceholders,
  });
  mergeDeterministicFindings(monitoringKeyFindings);

  // Ensure deterministic pre-signed storage URL & SAS rules are present (#2995)
  const presignedOptions = resolvePresignedUrlRuleOptions(repositoryGateConfig);
  const presignedFindings = runPresignedUrlSecurityRules(fileChanges, {
    repositoryId,
    enabled: presignedOptions.enabled,
    disabledRules: presignedOptions.disabledRules,
    customPlaceholders,
  });
  mergeDeterministicFindings(presignedFindings);

  // Ensure deterministic IDE launch & settings secret scanning is present (#2997)
  const ideConfigOptions = resolveIdeConfigRuleOptions(repositoryGateConfig);
  const ideInspection = inspectIdeConfigs(fileChanges, {
    repositoryId,
    enabled: ideConfigOptions.enabled,
    disabledRules: ideConfigOptions.disabledRules,
    customPlaceholders,
  });
  for (const malformedFile of ideInspection.malformedFiles) {
    logger.warn(`[ScanEngine] Skipped malformed IDE configuration file: ${malformedFile}`);
  }
  mergeDeterministicFindings(ideInspection.findings);

  // Ensure deterministic web server config rules (nginx/Apache) are present (#2999)
  const webServerOptions = resolveWebServerRuleOptions(repositoryGateConfig);
  const webServerFindings = runWebServerConfigRules(fileChanges, {
    repositoryId,
    enabled: webServerOptions.enabled,
    disabledRules: webServerOptions.disabledRules,
  });
  mergeDeterministicFindings(webServerFindings);

  // Ensure deterministic gRPC transport & authentication rules are present (#3000)
  const grpcOptions = resolveGrpcRuleOptions(repositoryGateConfig);
  const grpcFindings = runGrpcSecurityRules(fileChanges, {
    repositoryId,
    enabled: grpcOptions.enabled,
    disabledRules: grpcOptions.disabledRules,
    allowedTargets: grpcOptions.allowedTargets,
    loopbackBehavior: grpcOptions.loopbackBehavior,
    allowTestFiles: grpcOptions.allowTestFiles,
  });
  mergeDeterministicFindings(grpcFindings);

  // Ensure deterministic registry publish token rules are present (#2992)
  const registryTokenOptions = resolveRegistryTokenRuleOptions(repositoryGateConfig);
  const registryTokenFindings = runRegistryTokenRules(fileChanges, {
    repositoryId,
    enabled: registryTokenOptions.enabled,
    disabledRules: registryTokenOptions.disabledRules,
    customPlaceholders,
  });
  for (const rtf of registryTokenFindings) {
    const existingIndex = allFindings.findIndex(
      (f) =>
        (f.fileLocation === rtf.fileLocation && f.lineStart === rtf.lineStart) ||
        (f.dynamicFingerprint && f.dynamicFingerprint === rtf.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === rtf.fingerprint),
    );
    if (existingIndex >= 0) {
      const existing = allFindings[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        rtf.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) allFindings[existingIndex] = rtf;
    } else {
      allFindings.push(rtf);
    }
  }

  onProgress({
    phase: "enriching",
    scannedFiles: totalFiles,
    totalFiles,
    vulnerabilitiesFound: allFindings.length,
    progress: 90,
  });

  if (isSecretLivenessEnabledForInstallation(secretLivenessConfig)) {
    try {
      const livenessOutcome = await enrichFindingsWithSecretLiveness(allFindings, fileChanges, {
        installationId: secretLivenessConfig?.installationId ?? String(installationId || "default"),
        settings: secretLivenessConfig,
        repositoryId,
      });
      allFindings.splice(0, allFindings.length, ...livenessOutcome.findings);
    } catch (livenessErr) {
      log.warn("[ScanEngine] Non-blocking secret liveness verification failure:", {
        error: livenessErr instanceof Error ? livenessErr.message : String(livenessErr),
      });
    }
  }

  const configuredRulePacks = (
    repositoryGateConfig as { rulePacks?: unknown[]; rulePackPolicy?: HostRulePackPolicy }
  )?.rulePacks;
  const disabledRulePacks: DisabledRulePackReport[] = [];
  if (Array.isArray(configuredRulePacks) && configuredRulePacks.length > 0) {
    options.assertExecution?.();
    const packResult = await runRulePacksInSandbox(configuredRulePacks, fileChanges, {
      repositoryId,
      policy: (repositoryGateConfig as { rulePackPolicy?: HostRulePackPolicy })?.rulePackPolicy,
    });
    if (packResult.findings.length > 0) {
      allFindings.push(...packResult.findings);
    }
    if (packResult.disabledPacks.length > 0) {
      disabledRulePacks.push(...packResult.disabledPacks);
    }
  }

  if (repositoryYamlConfig?.minSeverity) {
    const overriddenBeforeFilter = tagShadowFindings(
      applyPolicySeverityOverrides(allFindings, effectiveActivePolicies),
      effectiveActivePolicies,
    );
    allFindings.splice(0, allFindings.length, ...overriddenBeforeFilter);

    const filteredByMinSeverity = filterFindingsByMinSeverity(
      allFindings,
      repositoryYamlConfig.minSeverity,
    );
    allFindings.splice(0, allFindings.length, ...filteredByMinSeverity);
  } else {
    const overriddenFindings = tagShadowFindings(
      applyPolicySeverityOverrides(allFindings, effectiveActivePolicies),
      effectiveActivePolicies,
    );
    allFindings.splice(0, allFindings.length, ...overriddenFindings);
  }

  const dedupProximityLines = resolveDedupProximityLines(repositoryGateConfig);
  const dedupResult = deduplicateFindings(allFindings, {
    repositoryId,
    proximityLines: dedupProximityLines,
  });
  if (dedupResult.mergeDecisions.length > 0) {
    log.debug("[ScanEngine] Recorded near-duplicate finding merge decisions", {
      proximityLines: dedupProximityLines,
      decisions: dedupResult.mergeDecisions,
    });
  }
  if (dedupResult.telemetry.collapsedCount > 0) {
    logger.info("[ScanEngine] Deduplicated overlapping findings", {
      ...dedupResult.telemetry,
      mergeDecisionsCount: dedupResult.mergeDecisions.length,
    });
  }
  allFindings.splice(0, allFindings.length, ...dedupResult.findings);

  allFindings.forEach((f) => {
    f.fingerprint = computeFingerprint(repositoryId, f.fileLocation, f.type, f.codeSnippet);
  });

  const now = new Date();
  if (repositoryId) {
    await handleExpiredDismissals(repositoryId, allFindings, now, {
      prismaClient: prisma,
      repoFullName: repositoryFullName,
      userId,
    });
  }

  const suppressedFingerprints = new Set<string>();
  if (repositoryId) {
    const dismissed = await prisma.findingTriage.findMany({
      where: {
        repositoryId,
        ...activeSuppressionWhere(now),
      },
      select: { fingerprint: true },
    });
    dismissed.forEach((t: { fingerprint: string }) => suppressedFingerprints.add(t.fingerprint));
  }

  const nonDismissedFindings = allFindings.filter(
    (f) => !f.fingerprint || !suppressedFingerprints.has(f.fingerprint),
  );

  // Evaluate inline comments (`secureflow-ignore ...`) across all remaining findings
  // (covering deterministic rules merged after chunk scanning as well as cached findings) (#2923).
  const inlineEval = applyInlineSuppression(nonDismissedFindings as any[], fileChanges);
  const inlineSuppressedMap = new Map<string, InlineSuppressedFinding>();
  for (const s of [...scannerInlineSuppressed, ...inlineEval.suppressedFindings]) {
    const key = `${s.fileLocation}:${s.line ?? ""}:${s.type}:${s.reason}`;
    if (!inlineSuppressedMap.has(key)) inlineSuppressedMap.set(key, s);
  }
  const inlineSuppressedFindings = Array.from(inlineSuppressedMap.values());

  const inlineRejectedMap = new Map<string, InlineRejectedSuppression>();
  for (const r of [...scannerInlineRejected, ...inlineEval.rejectedSuppressions]) {
    const key = `${r.fileLocation}:${r.line ?? ""}:${r.findingType ?? ""}:${r.reason}`;
    if (!inlineRejectedMap.has(key)) inlineRejectedMap.set(key, r);
  }
  const inlineRejectedSuppressions = Array.from(inlineRejectedMap.values());

  let activeFindings = inlineEval.activeFindings as typeof nonDismissedFindings;
  let ruleSuppressedFindings: EnrichedScanFinding[] = [];

  try {
    const activeRules = await getActiveSuppressionRules(new Date());
    if (activeRules.length > 0) {
      const suppressionEval = evaluateSuppressionRules(
        nonDismissedFindings,
        activeRules,
        repositoryId,
        new Date(),
      );
      activeFindings = suppressionEval.activeFindings;
      ruleSuppressedFindings = suppressionEval.suppressedFindings;

      if (suppressionEval.ruleMatches.length > 0) {
        await recordSuppressionRuleEvents(
          suppressionEval.ruleMatches.map((m) => ({
            ruleId: m.rule.id,
            repositoryId,
            findingFingerprint: m.finding.fingerprint,
            fileLocation: m.finding.fileLocation,
          })),
        );
      }
    }
  } catch (err) {
    log.error("[ScanEngine] Failed evaluating suppression rules:", {
      error: err instanceof Error ? err.message : String(err),
    });
  }

  const enrichedFindings: EnrichedScanFinding[] = [];

  for (let i = 0; i < activeFindings.length; i += AI_ENRICHMENT_CONCURRENCY) {
    options.assertExecution?.();
    assertTrackedHead();
    const batch = activeFindings.slice(i, i + AI_ENRICHMENT_CONCURRENCY);

    const batchResults = await Promise.all(
      batch.map(async (finding): Promise<EnrichedScanFinding> => {
        if (!enrich) return finding;
        try {
          const aiResponse = await developerReceivesAISecurityExplanations({
            findingType: finding.type,
            severity: finding.severity,
            description: finding.description,
            fileLocation: finding.fileLocation,
            codeSnippet: finding.codeSnippet || "",
          });
          return {
            ...finding,
            explanation: maskFindingText(aiResponse.explanation),
            remediation: maskFindingText(aiResponse.remediationSuggestions),
            promptInjectionSuspected: aiResponse.promptInjectionSuspected,
          };
        } catch (err) {
          options.assertExecution?.();
          log.error(`[ScanEngine] Failed to enrich finding:`, {
            error: err instanceof Error ? err.message : String(err),
          });
          console.error(`[ScanEngine] Failed to enrich finding:`, err);
          return finding;
        }
      }),
    );

    enrichedFindings.push(...batchResults);
  }

  // #2007: Run verification pass for CRITICAL findings before evaluating gate
  if (
    repositoryGateConfig.verifyCritical ||
    repositoryGateConfig.verifyCriticalFindings ||
    resolveVerifyCritical(repositoryGateConfig)
  ) {
    await verifyCriticalFindings(enrichedFindings, {
      gateConfig: repositoryGateConfig,
      fileChanges,
      policies: (activePolicies as any[]) || [],
    });
    for (let j = 0; j < activeFindings.length; j++) {
      if (enrichedFindings[j]) {
        activeFindings[j].verificationStatus = enrichedFindings[j].verificationStatus;
        activeFindings[j].verificationReason = enrichedFindings[j].verificationReason;
        activeFindings[j].verificationRawResponse = enrichedFindings[j].verificationRawResponse;
      }
    }
  }

  options.assertExecution?.();
  if (report || persist) await assertCurrentHead();

  // Compute deterministic contextual risk scores and apply stable risk ordering
  // before evaluating gates or building Check Run / PR outputs (#3265).
  const scoredOrderedFindings = scoreAndOrderFindings(enrichedFindings, {
    changedFiles: fileChanges,
  });
  enrichedFindings.splice(0, enrichedFindings.length, ...scoredOrderedFindings);

  const breakglassConfig = resolveBreakglassConfig(repositoryGateConfig);
  const { owner, repo } = splitRepositoryFullName(repositoryFullName);
  const hasExpressions = (repositoryGateConfig.expressions?.length ?? 0) > 0;

  let prLabels: string[] = Array.isArray((data as { prLabels?: unknown }).prLabels)
    ? ((data as { prLabels?: unknown[] }).prLabels ?? []).map((l) => String(l))
    : [];
  let prAuthor =
    typeof (data as { prAuthor?: unknown }).prAuthor === "string"
      ? String((data as { prAuthor?: unknown }).prAuthor)
      : "";
  const prBranch =
    (typeof (data as { headRef?: unknown }).headRef === "string" &&
      String((data as { headRef?: unknown }).headRef)) ||
    baseRef ||
    "";

  if ((hasExpressions || breakglassConfig.enabled) && octokit?.rest?.issues?.get) {
    try {
      const issueRes = await octokit.rest.issues.get({ owner, repo, issue_number: prNumber });
      if (issueRes?.data?.labels && prLabels.length === 0) {
        prLabels = issueRes.data.labels.map((l: any) => (typeof l === "string" ? l : l.name || ""));
      }
      if (!prAuthor && typeof issueRes?.data?.user?.login === "string") {
        prAuthor = issueRes.data.user.login;
      }
    } catch {
      // Fall back to already known metadata when issues.get is unavailable
    }
  }

  const monorepoEvaluations: MonorepoPackageEvaluation<EnrichedScanFinding>[] = monorepoResolution
    ? evaluateMonorepoPackageGates(monorepoResolution, enrichedFindings, (pkgGate) =>
        applyYamlBlockingSeverity(
          buildEffectiveGateConfig(pkgGate, instSettingsDto),
          repositoryYamlConfig,
        ),
      )
    : [];

  const gateEvalDetails =
    monorepoEvaluations.length > 0
      ? null
      : iq.evaluateFindingsWithDetails(enrichedFindings, repositoryGateConfig, {
          author: prAuthor,
          labels: prLabels,
          branch: prBranch,
        });

  let decision =
    monorepoEvaluations.length > 0
      ? aggregatePackageDecisions(monorepoEvaluations)
      : gateEvalDetails!.decision;

  // #2094: Evaluate break-glass emergency override label
  let overrideResult: OverrideEvaluationResult = { isOverridden: false, status: "NO_OVERRIDE" };

  if (breakglassConfig.enabled) {
    try {
      // Fetch comments for PR from GitHub API if available (labels were fetched above)
      let prComments: Array<{
        author: string;
        body: string;
        createdAt: string | Date;
        authorAssociation?: string;
      }> = [];

      if (octokit?.rest?.issues?.listComments) {
        const commentsRes = await octokit.rest.issues.listComments({
          owner,
          repo,
          issue_number: prNumber,
          per_page: 50,
        });
        if (Array.isArray(commentsRes?.data)) {
          prComments = commentsRes.data.map((c: any) => ({
            author: c.user?.login || "",
            body: c.body || "",
            createdAt: c.created_at,
            authorAssociation: c.author_association,
          }));
        }
      }

      overrideResult = evaluateBreakglassOverride(
        {
          labels: prLabels,
          comments: prComments,
          currentHeadSha: headSha,
          sender: { login: userId || "" },
        },
        breakglassConfig,
      );

      if (overrideResult.isOverridden) {
        decision = "PASS";
        await recordOverrideAuditLog({
          repositoryId,
          repositoryFullName,
          prNumber,
          actor: overrideResult.actor || userId || "unknown",
          reason: overrideResult.reason || "Emergency release override",
          headSha,
          expiresAt: overrideResult.expiresAt || new Date(Date.now() + 2 * 60 * 60 * 1000),
        });
      }
    } catch (overrideErr) {
      log.warn("[ScanEngine] Error evaluating break-glass override", { error: overrideErr });
    }
  }

  const analyzedFilesCount = reusedFromCache ? totalFiles : allAnalyzedFiles.length;
  const zeroScanReason =
    analyzedFilesCount === 0 ? getZeroScanReason(fileChanges, customIgnores) : undefined;

  onProgress({
    phase: "posting",
    scannedFiles: totalFiles,
    totalFiles,
    vulnerabilitiesFound: enrichedFindings.length,
    progress: 95,
  });

  let postedCheckRunId: number | undefined;
  let scanCheckRunParams: Parameters<typeof postScanCheckRun>[1] | null = null;
  const postedMonorepoCheckRuns: Array<{
    runId: number;
    params: Parameters<typeof postScanCheckRun>[1];
  }> = [];

  if (report) {
    try {
      const { owner, repo } = splitRepositoryFullName(repositoryFullName);
      const gateSummary = formatGateSummaryLine(repositoryGateConfig);

      const ruleConfigWarnings = repositoryGateConfig.ruleConfigWarnings ?? [];
      const ruleWarningNotice = formatRuleConfigWarningsNotice(ruleConfigWarnings);
      const gateExprErrorNotice = formatGateExpressionErrorsNotice(
        repositoryGateConfig.expressionErrors,
      );

      const checkNoticeParts: string[] = [];
      if (gateSummary) checkNoticeParts.push(gateSummary);
      if (ruleWarningNotice) checkNoticeParts.push(ruleWarningNotice);
      if (gateExprErrorNotice) checkNoticeParts.push(gateExprErrorNotice);
      if (reusedFromCache) {
        checkNoticeParts.push(
          "♻️ Cached scan result reused (identical diff and active policy set).",
        );
      }
      if (allSkippedFiles.length > 0) {
        checkNoticeParts.push(
          `⚠️ ${allSkippedFiles.length} file(s) were not scanned (oversized or scan deadline exceeded).`,
        );
      }
      if (skippedRules.length > 0) {
        const names = Array.from(new Set(skippedRules.map((r) => r.ruleName))).join(", ");
        checkNoticeParts.push(
          `⚠️ ${skippedRules.length} deterministic rule check(s) exceeded their time budget or failed and were skipped (${names}).`,
        );
      }
      if (disabledRulePacks.length > 0) {
        const packSummaries = disabledRulePacks
          .map((p) => `${p.packId}${p.version ? `@${p.version}` : ""} (${p.reason})`)
          .join(", ");
        checkNoticeParts.push(
          `⚠️ ${disabledRulePacks.length} custom rule pack(s) were disabled for this scan: ${packSummaries}.`,
        );
      }
      const checkNotice = checkNoticeParts.length > 0 ? checkNoticeParts.join("\n\n") : undefined;

      const isPartialScan = budgetExceeded || allSkippedFiles.length > 0;

      const commentableLinesByFile = new Map<string, Set<number>>();
      for (const file of fileChanges) {
        if (file.patch) {
          commentableLinesByFile.set(
            file.filename,
            commentableLineNumbers(parseUnifiedPatch(file.patch)),
          );
        }
      }

      options.assertExecution?.();
      assertTrackedHead();

      let actorForCheckActions: {
        id?: string;
        role?: string;
        roles?: string[];
        organizationRole?: string | null;
      } | null = userId ? { id: userId, role: "USER" } : null;
      if (userId && typeof (prisma as any)?.user?.findUnique === "function") {
        try {
          const ownerRecord = await (prisma as any).user.findUnique({
            where: { id: userId },
            select: { id: true, role: true, roles: true, organizationRole: true },
          });
          if (ownerRecord) actorForCheckActions = ownerRecord;
        } catch {
          // Non-fatal fallback
        }
      }

      const buildActionsForFindings = (findingsCount: number) =>
        findingsCount > 0 && typeof buildCheckRunRequestedActions === "function"
          ? buildCheckRunRequestedActions({
              findingsCount,
              repositoryId: repositoryId ?? null,
              actor: actorForCheckActions,
            })
          : [];

      const gateExplanationFields = gateEvalDetails?.explanation
        ? { gateExplanation: gateEvalDetails.explanation }
        : {};

      if (monorepoEvaluations.length > 0) {
        for (const pkgEval of monorepoEvaluations) {
          const pkgNoticeParts: string[] = [
            `Monorepo package: \`${pkgEval.packageLabel}\` (config: \`${pkgEval.configPath}\`)`,
          ];
          if (pkgEval.gateSummary) pkgNoticeParts.push(pkgEval.gateSummary);
          if (ruleWarningNotice) pkgNoticeParts.push(ruleWarningNotice);
          if (reusedFromCache) {
            pkgNoticeParts.push(
              "♻️ Cached scan result reused (identical diff and active policy set).",
            );
          }

          const pkgActions = buildActionsForFindings(pkgEval.findings.length);
          const pkgParams: Parameters<typeof postScanCheckRun>[1] = {
            owner,
            repo,
            headSha,
            checkName: pkgEval.checkRunName,
            decision: overrideResult.isOverridden ? "PASS" : pkgEval.decision,
            findingsCount: pkgEval.findings.length,
            fileCount: pkgEval.files.length,
            notice: pkgNoticeParts.join("\n\n"),
            findings: pkgEval.findings,
            commentableLinesByFile,
            isPartial: isPartialScan,
            unscannedFiles: allSkippedFiles,
            conclusion: overrideResult.isOverridden
              ? "success"
              : isPartialScan
                ? "neutral"
                : pkgEval.conclusion,
            isOverridden: overrideResult.isOverridden,
            overrideReason: overrideResult.reason,
            overrideActor: overrideResult.actor,
            ...gateExplanationFields,
            ...(pkgActions.length > 0 ? { actions: pkgActions } : {}),
            ...(repositoryId ? { repositoryId } : {}),
          };
          const pkgRunRes = await postScanCheckRun(octokit as any, pkgParams);
          const pkgRunId =
            (pkgRunRes as { data?: { id?: unknown }; id?: unknown } | undefined)?.data?.id ??
            (pkgRunRes as { id?: unknown } | undefined)?.id;
          if (typeof pkgRunId === "number" && Number.isFinite(pkgRunId)) {
            postedMonorepoCheckRuns.push({ runId: pkgRunId, params: pkgParams });
            if (postedCheckRunId === undefined) postedCheckRunId = pkgRunId;
          }
        }
      } else {
        const requestedActions = buildActionsForFindings(enrichedFindings.length);
        scanCheckRunParams = {
          owner,
          repo,
          headSha,
          decision,
          findingsCount: enrichedFindings.length,
          fileCount: analyzedFilesCount,
          emptyReason: analyzedFilesCount === 0 ? zeroScanReason : undefined,
          notice: checkNotice,
          findings: enrichedFindings,
          commentableLinesByFile,
          isPartial: isPartialScan,
          unscannedFiles: allSkippedFiles,
          conclusion: overrideResult.isOverridden
            ? "success"
            : isPartialScan
              ? "neutral"
              : undefined,
          isOverridden: overrideResult.isOverridden,
          overrideReason: overrideResult.reason,
          overrideActor: overrideResult.actor,
          ...gateExplanationFields,
          ...(requestedActions.length > 0 ? { actions: requestedActions } : {}),
          ...(repositoryId ? { repositoryId } : {}),
        };
        const checkRunRes = await postScanCheckRun(octokit as any, scanCheckRunParams);
        const rawRunId =
          (checkRunRes as { data?: { id?: unknown }; id?: unknown } | undefined)?.data?.id ??
          (checkRunRes as { id?: unknown } | undefined)?.id;
        if (typeof rawRunId === "number" && Number.isFinite(rawRunId)) {
          postedCheckRunId = rawRunId;
        }
      }

      const expiredRules = repositoryIgnoreConfig.expiredRules ?? [];
      const previouslyDismissedCount = allFindings.length - nonDismissedFindings.length;

      const minConfidence = repositoryGateConfig.minCommentConfidence ?? "MEDIUM";
      const visibleFindings = enrichedFindings.filter((f) =>
        isConfidenceAtLeast(f.confidence, minConfidence),
      );
      const hiddenByConfidenceCount = enrichedFindings.length - visibleFindings.length;

      const excludedFilesList = Array.from(excludedFilesSet);
      const commentOnClean = resolveCommentOnClean(repositoryGateConfig);
      if (
        enrichedFindings.length > 0 ||
        allSkippedFiles.length > 0 ||
        excludedFilesList.length > 0 ||
        expiredRules.length > 0 ||
        ruleSuppressedFindings.length > 0 ||
        longLineSummary.totalSkippedLines > 0 ||
        inlineSuppressedFindings.length > 0 ||
        inlineRejectedSuppressions.length > 0 ||
        analyzedFilesCount === 0 ||
        defaultSkippedCount > 0 ||
        yamlConfigErrors.length > 0 ||
        ruleConfigWarnings.length > 0 ||
        !commentOnClean
      ) {
        const scanTime = new Date().toISOString();
        let body = `${SECUREFLOW_COMMENT_MARKER}\n### 🛡️ SecureFlow AI Security Report\n\n`;
        if (typeof formatScanMetadata === "function") {
          body += formatScanMetadata({ commitSha: headSha, scanTime });
        } else {
          if (headSha) {
            body += `Scanned commit: \`${headSha}\`\n`;
          }
          body += `Scan time: \`${scanTime}\`\n\n`;
        }
        if (yamlConfigErrors.length > 0) {
          body += `${formatYamlConfigErrorSection(yamlConfigErrors)}\n\n`;
        }
        if (ruleConfigWarnings.length > 0) {
          body += `${formatRuleConfigWarningsSection(ruleConfigWarnings)}\n\n`;
        }
        if (enrichedFindings.length > 0) {
          if (overrideResult.isOverridden) {
            body += `> ⚠️ **SECURITY GATE OVERRIDDEN** by @${overrideResult.actor || "authorized-user"}\n> **Reason:** ${overrideResult.reason}\n> **Expires:** ${overrideResult.expiresAt?.toISOString() || "in 2 hours"}\n\n`;
          }
          body += `⚠️ Detected **${enrichedFindings.length}** potential issues matching your code policies.\n\n`;
        } else if (analyzedFilesCount === 0) {
          body += `⚪ Nothing to scan: ${zeroScanReason}.\n\n`;
        } else if (allSkippedFiles.length > 0) {
          body += `⚠️ **Partial scan completed:** No vulnerabilities detected in scanned files, but **${allSkippedFiles.length}** file(s) were skipped or truncated.\n\n`;
        } else {
          body += `✅ No security vulnerabilities detected in scanned files.\n\n`;
        }

        if (defaultSkippedCount > 0) {
          body += `ℹ️ **${defaultSkippedCount} file${defaultSkippedCount === 1 ? "" : "s"}** skipped by default ignore patterns.\n\n`;
        }

        const longLineNotice = formatLongLineSkipNotice(longLineSummary);
        if (longLineNotice) {
          body += longLineNotice;
        }

        if (excludedFilesList.length > 0) {
          body += renderExcludedFilesSection(excludedFilesList);
        }

        if (hiddenByConfidenceCount > 0) {
          body += `🛡️ **${hiddenByConfidenceCount} lower-confidence finding${hiddenByConfidenceCount === 1 ? "" : "s"}** below the \`${minConfidence}\` confidence threshold ${hiddenByConfidenceCount === 1 ? "was" : "were"} hidden from this comment (all findings remain visible in dashboard).\n\n`;
        }

        if (expiredRules.length > 0) {
          body += `### ⚠️ Expired Ignore Rules (${expiredRules.length})\n\n`;
          expiredRules.forEach((rule) => {
            const reasonText = rule.reason ? ` — reason: ${rule.reason}` : "";
            body += `- ⚠️ ignore rule \`${rule.pattern}\` expired on ${rule.expires}${reasonText}\n`;
          });
          body += `\n`;
        }

        if (appliedPolicyScopes.length > 0) {
          body += formatAppliedScopesSection(appliedPolicyScopes);
        }

        if (activePresetSummary.length > 0) {
          body += `### 🧩 Active Framework Presets (${activePresetSummary.length})\n\n`;
          for (const preset of activePresetSummary) {
            body += `- **${preset.name}** (\`${preset.id}\` — ${preset.framework})\n`;
          }
          body += `\n`;
        }

        if (allSkippedFiles.length > 0) {
          body += `> ⚠️ **${allSkippedFiles.length} file(s) were not scanned** (too large or scan deadline exceeded):\n`;
          allSkippedFiles.forEach((f) => {
            body += `> - \`${f.filename}\` (${f.reason})\n`;
          });
          body += `\n`;
        }

        if (previouslyDismissedCount > 0) {
          body += `🛡️ **${previouslyDismissedCount} previously dismissed** finding(s) were suppressed for this repository.\n\n`;
        }

        if (ruleSuppressedFindings.length > 0) {
          body += `🛡️ **${ruleSuppressedFindings.length}** finding(s) were suppressed by installation suppression rule(s).\n\n`;
        }

        const inlineSummarySections = renderInlineSuppressionsSection(
          inlineSuppressedFindings,
          inlineRejectedSuppressions,
        );
        if (inlineSummarySections.summaryNotes) {
          body += inlineSummarySections.summaryNotes;
        }
        if (inlineSummarySections.footerSections) {
          body += inlineSummarySections.footerSections;
        }

        // Post suggested changes as a single batched inline review when enabled (#2005, #2363).
        // Any finding outside the diff or rejected by review posting remains in the summary comment.
        const suggestionsConfig = resolveSuggestionsConfig(repositoryGateConfig);
        let inlineComments: ReturnType<typeof buildInlineReviewComments>["inlineComments"] = [];
        let findingsForSummary = visibleFindings;
        let inlinePosted = false;

        if (
          suggestionsConfig.enabled &&
          visibleFindings.length > 0 &&
          fileChanges.length > 0 &&
          typeof octokit?.rest?.pulls?.createReview === "function"
        ) {
          const inlineResult = buildInlineReviewComments(visibleFindings, commentableLinesByFile, {
            suggestionsConfig,
          });
          inlineComments = inlineResult.inlineComments;

          if (inlineComments.length > 0) {
            options.assertExecution?.();
            const reviewResult = await postSuggestedChangesReview(octokit, {
              owner,
              repo,
              pullNumber: prNumber,
              commitId: headSha,
              comments: inlineComments,
            });
            inlinePosted = reviewResult.success;
            if (inlinePosted) {
              findingsForSummary = inlineResult.summaryFindings as typeof visibleFindings;
            }
          }
        }

        if (
          inlinePosted &&
          inlineComments.length > 0 &&
          findingsForSummary.length < visibleFindings.length
        ) {
          body += `📍 **${inlineComments.length}** finding(s) are annotated inline on the exact changed lines with one-click suggestions.\n\n`;
        }

        const appUrl = (process.env.NEXT_PUBLIC_APP_URL || "").replace(/\/+$/, "");

        findingsForSummary.forEach((f) => {
          body += `#### ${severityBadge(f.severity)} | **${f.type}** in \`${f.fileLocation}\`\n`;
          if (typeof f.riskScore === "number" && Number.isFinite(f.riskScore)) {
            const riskSummary = formatRiskSignalsSummary(f.riskSignals, true);
            body += `**Risk Score:** ${Math.round(f.riskScore)}/100${riskSummary ? ` — ${riskSummary}` : ""}\n\n`;
          }
          const presetName =
            (f as any).presetName ||
            extractPresetFromComplianceTags((f as any).complianceTags)?.presetName;
          if (presetName) {
            const policyLabel = (f as any).policyName ? ` — \`${(f as any).policyName}\`` : "";
            body += `**Preset:** ${presetName}${policyLabel}\n\n`;
          }
          const findingId = (f as any).id;
          if (findingId) {
            body += `🔗 [View Finding Details](${appUrl}/dashboard/findings/${findingId})\n\n`;
          }
          const policyInfo = resolvePolicyGuidance(f);
          const helpUrl = (f as any).helpUrl || policyInfo.helpUrl;
          const guidance = (f as any).guidance || policyInfo.guidance;
          if (helpUrl) {
            body += `📖 [How to fix](${helpUrl})${guidance ? ` — ${guidance}` : ""}\n\n`;
          }
          if (f.verificationStatus === "UNVERIFIED") {
            body += `> ℹ️ **Verification: UNVERIFIED (Non-blocking)**${f.verificationReason ? ` — Reason: ${f.verificationReason}` : ""}\n\n`;
          } else if (f.verificationStatus === "CONFIRMED") {
            body += `> 🛡️ **Verification: CONFIRMED**${f.verificationReason ? ` — Reason: ${f.verificationReason}` : ""}\n\n`;
          }
          if (f.confidence) {
            const reasonSuffix = f.confidenceReason ? ` — ${f.confidenceReason}` : "";
            body += `> **Confidence:** ${f.confidence}${reasonSuffix}\n\n`;
          }
          if (f.promptInjectionSuspected) {
            body += `> ⚠️ **AI explanation may be unreliable for this finding — verify manually.**\n\n`;
          }
          body += `> ${f.explanation ?? f.description}\n\n`;
          body += `---\n\n`;
        });

        options.assertExecution?.();
        assertTrackedHead();
        await upsertSecureFlowComment(octokit, {
          owner,
          repo,
          issueNumber: prNumber,
          body,
          ...(enrichedFindings.length === 0 && !commentOnClean ? { onlyIfExists: true } : {}),
        });
      }

      const prReviewConfig = resolvePullRequestReviewConfig(repositoryGateConfig, {
        requestChangesOnCritical: repoRequestChangesOnCritical,
      });
      const createReview = octokit?.rest?.pulls?.createReview;
      if (prReviewConfig.enabled && typeof createReview === "function") {
        const reviewEval = shouldRequestChangesForScan({
          config: prReviewConfig,
          decision,
          findings: enrichedFindings,
          isOverridden: overrideResult.isOverridden,
        });
        options.assertExecution?.();
        await syncPullRequestReview({
          client: octokit as any,
          owner,
          repo,
          prNumber,
          isBlocked: reviewEval.shouldBlockReview,
          findingsCount: reviewEval.matchingFindingsCount,
          config: prReviewConfig,
          headSha,
        });
      }

      const statusLabelsConfig = resolveStatusLabelsConfig(repositoryGateConfig, {
        statusLabelsEnabled: repoStatusLabelsEnabled,
      });
      if (statusLabelsConfig.enabled && prNumber > 0) {
        options.assertExecution?.();
        assertTrackedHead();
        await syncPullRequestStatusLabels({
          client: octokit as any,
          owner,
          repo,
          prNumber,
          decision,
          findingsCount: enrichedFindings.length,
          isPartial: isPartialScan,
          config: statusLabelsConfig,
        });
      }
    } catch (err) {
      if (err instanceof SupersededScanError || (err as Error)?.name === "SupersededScanError") {
        throw err;
      }
      options.assertExecution?.();
      log.error(`[ScanEngine] Failed to post to GitHub:`, {
        error: err instanceof Error ? err.message : String(err),
      });
      console.error(`[ScanEngine] Failed to post to GitHub:`, err);
    }
  }

  let persistenceError: string | null = null;
  let dbPrRecord: any = null;
  let createdScanResult: any = null;

  if (persist && repositoryId) {
    try {
      options.assertExecution?.();
      const dbPr = await resolvePullRequestRecord({
        store: prisma.pullRequest as never,
        fetchPullRequest: (params) => octokit.rest.pulls.get(params) as never,
        repositoryId,
        repositoryFullName,
        prNumber,
      });
      dbPrRecord = dbPr;

      const suppressedFindings = allFindings.filter(
        (f) => f.fingerprint && suppressedFingerprints.has(f.fingerprint),
      );
      const findingsToPersist = [
        ...enrichedFindings,
        ...suppressedFindings,
        ...ruleSuppressedFindings,
      ];

      const isPartialScan = budgetExceeded || allSkippedFiles.length > 0;
      const scanGateConfig = isPartialScan
        ? {
            ...repositoryGateConfig,
            isPartialScan: true,
            isPartial: true,
            skippedFiles: allSkippedFiles.map((f) => f.filename),
          }
        : repositoryGateConfig;

      const persistCompletedAt = new Date();
      options.assertExecution?.();
      assertTrackedHead();
      createdScanResult = await prisma.scanResult.create({
        data: scanResultCreateData({
          pullRequestId: dbPr.id,
          headSha,
          gateConfig: scanGateConfig,
          hunkHashes: hunkHashes.length > 0 ? hunkHashes : undefined,
          reusedFromCache,
          cacheStats,
          decision,
          scoredFindings: activeFindings,
          findingsToPersist,
          startedAt: jobStartedAt,
          completedAt: persistCompletedAt,
          durationMs: computeScanDurationMs(jobStartedAt, persistCompletedAt),
          tokenUsage: scanTokens.reported ? scanTokens : null,
          modelUsed: scanModelUsed,
          promptVersion:
            (scanner as { lastPromptVersion?: string }).lastPromptVersion ?? SCANNER_PROMPT_VERSION,
        }),
      });
      await markSupersededPullRequestFindings({
        db: prisma as any,
        pullRequestId: dbPr.id,
        latestHeadSha: headSha,
        excludeScanResultId: createdScanResult?.id,
      }).catch((err) => {
        log.warn("[ScanEngine] Failed to mark superseded PR findings:", {
          error: err instanceof Error ? err.message : String(err),
        });
      });

      if (
        report &&
        createdScanResult?.id &&
        typeof octokit?.rest?.checks?.update === "function" &&
        typeof buildCheckRunDetailsUrl === "function" &&
        typeof buildScanCheckRunOutput === "function"
      ) {
        const { owner, repo } = splitRepositoryFullName(repositoryFullName);
        const scanDetailsUrl = buildCheckRunDetailsUrl({
          scanResultId: createdScanResult.id,
          pullRequestId: dbPr.id,
          repositoryId,
        });
        if (scanDetailsUrl) {
          const runsToUpdate =
            postedMonorepoCheckRuns.length > 0
              ? postedMonorepoCheckRuns
              : postedCheckRunId && scanCheckRunParams
                ? [{ runId: postedCheckRunId, params: scanCheckRunParams }]
                : [];
          for (const entry of runsToUpdate) {
            try {
              const builtWithScanUrl = buildScanCheckRunOutput({
                ...entry.params,
                detailsUrl: scanDetailsUrl,
              });
              await octokit.rest.checks.update({
                owner,
                repo,
                check_run_id: entry.runId,
                name: entry.params.checkName ?? SCAN_CHECK_NAME,
                head_sha: headSha,
                status: "completed",
                conclusion: builtWithScanUrl.conclusion,
                details_url: scanDetailsUrl,
                output: {
                  title: builtWithScanUrl.title,
                  summary: builtWithScanUrl.summary,
                },
              });
            } catch {
              // Non-fatal; Check Run verdict already posted
            }
          }
        }
      }

      if (
        (prisma as any).storedScanInput &&
        typeof (prisma as any).storedScanInput.create === "function" &&
        fileChanges.length > 0
      ) {
        const effectiveContext = resolveContextLines(repositoryGateConfig.contextLines);
        const tokenEstimate = fileChanges.reduce(
          (sum, f) =>
            sum +
            estimateDiffTokens(f.patch, {
              contextLines: effectiveContext,
              fullContent: (f as any).content,
            }),
          0,
        );
        await (prisma as any).storedScanInput
          .create({
            data: {
              repositoryId,
              pullRequestId: dbPr.id,
              headSha,
              filesJson: JSON.stringify(fileChanges),
              tokenEstimate,
            },
          })
          .catch((err: any) => {
            log.warn(`[ScanEngine] Failed to persist stored scan input:`, {
              error: err instanceof Error ? err.message : String(err),
            });
          });
      }

      await syncFindingLifecycle({
        repositoryId,
        pullRequestId: dbPr.id,
        headSha,
        currentFindings: allFindings,
        userId,
        repoFullName: repositoryFullName,
      }).catch((err) => {
        log.warn(`[ScanEngine] Failed to sync finding lifecycle:`, {
          error: err instanceof Error ? err.message : String(err),
        });
      });

      // A resolved secret that is detected again is open again, and any rotation
      // confirmation no longer holds (#2466).
      await reopenReintroducedSecrets({
        repositoryId,
        currentFindings: allFindings,
        userId,
        repoFullName: repositoryFullName,
      }).catch((err) => {
        log.warn(`[ScanEngine] Failed to reopen reintroduced secrets:`, {
          error: err instanceof Error ? err.message : String(err),
        });
      });

      await autoResolveFixedFindings({
        repositoryId,
        pullRequestId: dbPr.id,
        headSha,
        currentFindings: allFindings,
        fileChanges,
        isPartialScan,
        userId,
        repoFullName: repositoryFullName,
      }).catch((err) => {
        log.warn(`[ScanEngine] Failed to auto-resolve fixed findings:`, {
          error: err instanceof Error ? err.message : String(err),
        });
      });

      await recalculateRepositoryGradeAfterScan(repositoryId);

      if (userId) {
        options.assertExecution?.();
        await prisma.auditLog.create({
          data: sanitizeAuditLogInput({
            userId,
            action: reusedFromCache
              ? "Background Scan Completed (reused from cache)"
              : "Background Scan Completed",
            resource: `${repositoryFullName}#${prNumber}`,
            decision,
            metadata: {
              correlationId,
              scanJobId,
              deliveryId: data.deliveryId,
              findingsCount: enrichedFindings.length,
              totalFiles,
              riskScore: storedRiskScore(activeFindings),
              reusedFromCache,
              cacheHit: reusedFromCache,
              cacheStatus: reusedFromCache
                ? "reused from cache"
                : cacheStats.cachedHunks > 0
                  ? "partial hunk cache hit"
                  : "fresh scan",
              cacheStats,
              ...buildInlineSuppressionAuditMetadata({
                suppressedFindings: inlineSuppressedFindings,
                rejectedSuppressions: inlineRejectedSuppressions,
              }),
            },
          }),
        });
      }
    } catch (err) {
      if (err instanceof SupersededScanError || (err as Error)?.name === "SupersededScanError") {
        throw err;
      }
      options.assertExecution?.();
      persistenceError = err instanceof Error ? err.message : String(err);
      log.error(`[ScanEngine] Failed to persist results:`, { error: persistenceError });
      console.error(`[ScanEngine] Failed to persist results:`, err);
    }
  }

  if (userId && enrichedFindings.length > 0) {
    try {
      const owner = await prisma.user.findUnique({
        where: { id: userId },
        select: { slackWebhookUrl: true },
      });

      await notifyHighSeverityFindings(owner?.slackWebhookUrl, {
        repositoryFullName,
        prNumber,
        findings: enrichedFindings,
      });

      // Dispatch Slack or Discord webhook alert for newly introduced critical findings
      await dispatchCriticalChatAlert({
        userId,
        repositoryId,
        repositoryFullName,
        pullRequestId: dbPrRecord?.id,
        prNumber,
        findings: enrichedFindings,
        currentScanResultId: createdScanResult?.id,
      });

      // Dispatch multi-channel chat alerts (Slack, Discord, Teams) matching channel minSeverity (#2357)
      await dispatchScanChatAlerts({
        scanJobId,
        deliveryId: data.deliveryId,
        correlationId,
        userId,
        repositoryFullName,
        prNumber,
        findings: enrichedFindings,
      });
    } catch (err) {
      options.assertExecution?.();
      log.error(`[ScanEngine] Slack notification step failed:`, {
        error: err instanceof Error ? err.message : String(err),
      });
    }

    const isBlockedDecision = decision === "BLOCKED" || storedPolicyDecision(decision) === "BLOCK";

    if (isBlockedDecision) {
      try {
        await notifyBlockedScan({
          scanJobId,
          deliveryId: data.deliveryId,
          correlationId,
          userId,
          repositoryFullName,
          prNumber,
          findings: enrichedFindings,
          decision,
        });
      } catch (err) {
        options.assertExecution?.();
        log.error(`[ScanEngine] Blocked scan notification failed:`, {
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
  }

  onProgress({
    phase: "completed",
    scannedFiles: totalFiles,
    totalFiles,
    vulnerabilitiesFound: enrichedFindings.length,
    progress: 100,
  });

  const riskScore = storedRiskScore(activeFindings);

  log.info(
    `[ScanEngine] Scan complete: ${enrichedFindings.length} findings, risk=${riskScore}, decision=${decision}`,
  );

  if (persistenceError) {
    throw new ScanPersistenceError(persistenceError);
  }

  const jobCompletedAt = new Date();
  const excludedFilesList = Array.from(excludedFilesSet);

  return {
    scanJobId,
    scannedFiles: analyzedFilesCount,
    analyzedFiles: allAnalyzedFiles,
    vulnerabilitiesFound: enrichedFindings.length,
    riskScore,
    policyDecision: storedPolicyDecision(decision),
    verdict: decision,
    findings: enrichedFindings,
    skippedFiles: allSkippedFiles,
    ...(excludedFilesList.length > 0 ? { excludedFiles: excludedFilesList } : {}),
    isPartial: budgetExceeded || allSkippedFiles.length > 0,
    timedOut: budgetExceeded,
    deterministicOnly,
    modelUsed: scanModelUsed,
    tokensUsed: scanTokens,
    startedAt: jobStartedAt.toISOString(),
    completedAt: jobCompletedAt.toISOString(),
    durationMs: computeScanDurationMs(jobStartedAt, jobCompletedAt),
    reusedFromCache,
    hunkHashes,
    cacheStats,
    expiredIgnoreRules: repositoryIgnoreConfig.expiredRules ?? [],
    appliedPolicyScopes,
    activePresets: activePresetSummary,
    zeroScanReason,
    defaultSkippedCount,
    ...(longLineSummary.totalSkippedLines > 0 ? { skippedLongLines: longLineSummary } : {}),
    ...(yamlConfigErrors.length > 0 ? { yamlConfigErrors } : {}),
    ...(repositoryYamlConfig ? { yamlConfig: repositoryYamlConfig } : {}),
  };
}

/**
 * Plan scan-phase timing budget and graceful degradation mode for a scan job (#2326).
 */
export function planScanExecutionBudget(
  totalBudgetMs: number,
  fileCount: number,
  elapsedMs = 0,
): { allocation: ScanBudgetAllocation; degradation: ScanDegradationDecision } {
  const allocation = allocateScanPhaseBudget({ totalBudgetMs, fileCount });
  const degradation = evaluateScanDegradation({ elapsedMs, allocation });
  return { allocation, degradation };
}
