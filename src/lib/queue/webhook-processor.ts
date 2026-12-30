import { type Job, DelayedError } from "bullmq";
import {
  withSpan,
  extractTraceContext,
  extractTraceIdFromContext,
  getActiveTraceContext,
  runWithTraceContext,
  type Context,
} from "@/lib/tracing";
import { attachScanCacheMetadata } from "@/lib/scans/cache-status";
import {
  SCAN_CHECK_NAME,
  buildCheckRunDetailsUrl,
  buildScanCheckRunOutput,
  postScanCheckRun,
  postScanErrorCheckRun,
  postScanCancelledCheckRun,
  postScanSkippedCheckRun,
  postScanTimeoutCheckRun,
  createCheckRunStageTracker,
  isTimeoutCheckRunError,
  type CheckRunStageTracker,
} from "../scanner/check-run";
import { getZeroScanReason, formatZeroScanComment } from "@/lib/scanner/zero-scan";
import { runWithTenantContext } from "@/lib/db/tenant-rls";
import { riskContextComplianceTags, scoreAndOrderFindings } from "@/lib/scanner/finding-risk-score";
import { SCANNER_PROMPT_VERSION } from "@/lib/scanner/detection-limits";
import {
  registerInFlightScan,
  unregisterInFlightScan,
  getInFlightScans,
  type ActiveScan,
  recoverActiveScanJob,
  ScanInterruptedError,
} from "./in-flight-scans";
import { resolveInstallationConcurrencyLimit } from "./fair-scheduler";
import { acquireInstallationScanSlot } from "./installation-scan-capacity";
import { z } from "zod";
import { redis } from "./redis";
import type { WebhookJobData } from "./webhookQueue";
import {
  claimWebhookScanJob,
  completeWebhookScanJob,
  failWebhookScanJob,
  renewWebhookScanJobLease,
  DEFAULT_SCAN_JOB_LEASE_TIMEOUT_MS,
  resolveLeaseTimeoutMs,
} from "./webhook-scan-job";
import {
  executeBaselineWebhookEvent,
  queueBaselineScansForRepositories,
  type InstallRepositoryRef,
} from "@/lib/baseline/baseline-install";
import { isGitHubApiRateLimitError } from "@/lib/github/throttling";
import { acquireLock, releaseLock, startLockHeartbeat, ScanLeaseLostError } from "./lock";
import { scanner } from "@/lib/armor/scanner";
import {
  extractCommitMessagesFromPayload,
  fetchPullRequestCommitMessages,
  isPrMetadataLocation,
  scanPullRequestMetadataAndCommits,
} from "@/lib/armor/pr-metadata-scanner";
import { buildInlineSuppressionAuditMetadata } from "@/lib/armor/inline-suppression";
import { processScanJob, type ScanJobResult } from "@/lib/scanner/scanEngine";
import { formatLongLineSkipNotice, type LongLineSummary } from "@/lib/scanner/long-line-guard";
import { applyYamlBlockingSeverity, formatYamlConfigErrorSection } from "@/lib/scanner/yaml-config";
import {
  assertLatestPullRequestHead,
  getLatestPullRequestHeadSync,
  markSupersededPullRequestFindings,
  SupersededScanError,
} from "@/lib/scanner/pull-request-head";
import {
  clearArchivedPullRequest,
  handlePullRequestClosedEvent,
  isPullRequestArchived,
  isPullRequestArchivedSync,
} from "@/lib/github/pull-request-archive";
import { syncPullRequestStatusLabels } from "@/lib/github/pull-request-labels";
import { isMergedPayload } from "@/lib/github/pull-request-facts";
import type { ScanJobData } from "@/lib/queue/scanQueue";
import { maskFindingText } from "@/lib/armor/secret-masking";
import { iq } from "@/lib/armor/iq";
import { confidenceSchema, DEFAULT_CONFIDENCE } from "@/lib/confidence";
import {
  loadTrustedGateConfig,
  formatGateSummaryLine,
  formatGateExpressionErrorsNotice,
  isAuthorSkipped,
  findMatchingSkipLabel,
  resolveCommentOnClean,
  resolveStatusLabelsConfig,
  resolvePullRequestReviewConfig,
  resolveCommitEmailConfig,
  resolveActivePresetIds,
} from "@/lib/scanner/gate-config";
import {
  COMMIT_EMAIL_PRIVACY_RULE_ID,
  fetchPullRequestCommitIdentities,
  inspectCommitEmails,
  isPrivateRepository,
  type CommitEmailFinding,
  type PullRequestCommitIdentityInput,
} from "@/lib/github/commit-email-privacy";
import {
  syncPullRequestReview,
  shouldRequestChangesForScan,
} from "@/lib/github/pull-request-review";
import { buildEffectiveGateConfig } from "@/lib/scanner/installation-settings";
import {
  aggregatePackageDecisions,
  evaluateMonorepoPackageGates,
  loadMonorepoPackagesFromBase,
  type MonorepoPackageEvaluation,
} from "@/lib/scanner/monorepo-config";
import { resolveRuntimeEffectivePolicyForRepo } from "@/lib/policies/org-inheritance-service";
import { autoResolveFixedFindings, syncFindingLifecycle } from "@/lib/findings/auto-resolve";
import { reopenReintroducedSecrets } from "@/lib/findings/secret-rotation";
import { recalculateRepositoryGradeAfterScan } from "@/lib/repositories/health-service";
import { formatAppliedScopesSection } from "@/lib/scanner/policy-scopes";
import type { IgnoreConfigClient } from "@/lib/scanner/ignore-config";
import { computeFingerprint } from "@/lib/armor/fingerprint";
import { commentableLineNumbers, parseUnifiedPatch } from "@/lib/armor/diff";
import { developerReceivesAISecurityExplanations } from "@/ai/flows/developer-receives-ai-security-explanations";
import { App } from "octokit";
import {
  fetchPullRequestFiles,
  formatCoverageNotice,
  isPullRequestFilesPaginationError,
} from "@/lib/github/pull-request-files";
import {
  DEFAULT_PR_COMMENT_FORMAT,
  normalizePrCommentFormat,
  renderScanReportSummary,
  renderScanReportWithBaseOwners,
  renderCleanScanComment,
  renderExcludedFilesSection,
  renderUnscannedFilesSection,
  loadPreviouslyNotifiedCriticalFingerprints,
  SECUREFLOW_COMMENT_MARKER,
  type PrCommentFormat,
  type ScanReportFinding,
} from "@/lib/github/scan-report";
import { upsertSecureFlowComment, formatScanMetadata } from "@/lib/github/sticky-comment";
import {
  buildInlineReviewComments,
  postSuggestedChangesReview,
  resolveSuggestionsConfig,
} from "@/lib/github/suggested-changes";
import {
  attachAiPatchSuggestions,
  resolveAiPatchSuggestionsConfig,
} from "@/lib/github/ai-patch-suggestions";
import {
  buildSarifDocument,
  pullRequestRef,
  uploadSarifAnalysis,
  type CodeScanningClient,
  type CodeScanningFinding,
} from "@/lib/github/code-scanning";
import {
  buildPullRequestFacts,
  classifyPullRequestAction,
  pullRequestUpdateData,
} from "@/lib/github/pull-request-facts";
import prisma from "@/lib/prisma";
import { getGitHubAppCredentials } from "@/lib/github/app-auth";
import { isSecureFlowCheckRun, isSecureFlowCheckSuite } from "@/lib/github/webhook-verification";
import { computeScanDurationMs, normalizeTokenUsageFields } from "@/lib/scans/telemetry";
import { releaseWebhookDelivery } from "@/lib/github/webhook-dedup";
import { handlePullRequestSynchronize } from "@/lib/sbom/pull-request-manifests";
import {
  handleIssueCommentRescan,
  parseIssueCommentRescanPayload,
} from "@/lib/github/rescan-command";
import {
  handleIssueCommentExplain,
  parseIssueCommentExplainPayload,
} from "@/lib/github/explain-command";
import { handleCheckRunRequestedAction } from "@/lib/github/check-run-actions";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import { resolveFindingCategories } from "@/lib/owasp";
import { encryptFinding } from "@/lib/security/finding-encryption";
import { severityBadge, toStoredSeverity, totalRiskScore } from "@/lib/severity";
import {
  normalizeFindingTypeEnum,
  normalizePolicyDecisionEnum,
  normalizePrStatusEnum,
} from "@/lib/finding-taxonomy";
import { logger, sanitizeLogValue } from "@/lib/logger";
import { getActivePoliciesForUser } from "@/lib/policies/policy-cache";
import {
  partitionEnforcedAndShadowFindings,
  tagShadowFindings,
} from "@/lib/policies/enforcement-mode";
import { notifyHighSeverityFindings } from "@/lib/integrations/slack";
import { notifyBlockedScan } from "@/lib/integrations/notification-dispatcher";
import { dispatchCriticalChatAlert } from "@/lib/integrations/chat-webhook";
import { dispatchScanChatAlerts } from "@/lib/integrations/chat-alert-channels";
import { dispatchIncidentAlerts, resolveIncidentAlerts } from "@/lib/integrations/incident-alerts";
import { publishVoiceAlert } from "@/lib/voice-alert-events";
import { publishScanStatusEvent } from "@/lib/scan-status-events";
import {
  dispatchOutboundWebhooksForUser,
  buildScanCompletedPayload,
  buildScanBlockedPayload,
  buildFindingCreatedPayload,
} from "@/lib/webhooks/outbound-dispatcher";
import { mapWithConcurrency } from "@/lib/utils/concurrency";
import { activeSuppressionWhere, handleExpiredDismissals } from "../triage/expiry-server";
import {
  extractPrNumberFromMergeGroup,
  fetchMergeGroupFiles,
  isMergeGroupDiffUnchanged,
} from "@/lib/github/merge-group";
import { evaluateSuppressionRules } from "@/lib/suppression-rules/matcher";
import {
  getActiveSuppressionRules,
  recordSuppressionRuleEvents,
} from "@/lib/suppression-rules/service";
import { recordWebhookDelivery, WEBHOOK_REASON_CODES } from "@/lib/webhooks/delivery-recorder";
import {
  executePostMergePushScan,
  parsePushEventContext,
  type PostMergeOctokitClient,
} from "@/lib/scanner/post-merge";
import {
  formatBudgetExhaustedNotice,
  getInstallationTokenBudgetStatus,
  recordInstallationTokenUsage,
} from "@/lib/limits/token-budget";
import { SCM_PULL_REQUEST_EVENT, executeScmWebhookJob } from "@/lib/webhooks/scm-worker";

// Sanitize user-controlled strings before logging to prevent log injection
// (CWE-117). The implementation moved to src/lib/logger.ts so every module gets
// it rather than only this one (#563); the local alias keeps the ~40 call sites
// below unchanged.
const sanitize = sanitizeLogValue;

// 1. Strict input validation schemas
const repoSchema = z
  .object({
    id: z.union([z.number(), z.string()]),
    full_name: z.string(),
    name: z.string().optional(),
    owner: z
      .object({
        login: z.string(),
      })
      .passthrough()
      .optional(),
  })
  .passthrough();

export const payloadSchema = z
  .object({
    action: z.string().optional(),
    pull_request: z
      .object({
        id: z.union([z.number(), z.string()]),
        number: z.number(),
        title: z.string().optional(),
        state: z.string().optional(),
        draft: z.boolean().optional(),
        labels: z
          .array(
            z
              .object({
                name: z.string(),
              })
              .passthrough(),
          )
          .optional(),
        merged: z.boolean().optional(),
        merged_at: z.string().nullable().optional(),
        head: z
          .object({
            sha: z.string(),
          })
          .passthrough()
          .optional(),
        user: z
          .object({
            login: z.string(),
            avatar_url: z.string().optional(),
          })
          .passthrough()
          .optional(),
      })
      .passthrough()
      .optional(),
    merge_group: z
      .object({
        head_sha: z.string(),
        head_ref: z.string().optional(),
        base_sha: z.string().optional(),
        base_ref: z.string().optional(),
        head_commit: z
          .object({
            id: z.string().optional(),
            message: z.string().optional(),
          })
          .passthrough()
          .optional(),
      })
      .passthrough()
      .optional(),
    repository: repoSchema.optional(),
    check_run: z
      .object({
        id: z.union([z.number(), z.string()]),
        name: z.string().optional(),
        head_sha: z.string().optional(),
        status: z.string().optional(),
        conclusion: z.string().nullable().optional(),
        app: z
          .object({
            id: z.union([z.number(), z.string()]).optional(),
            name: z.string().optional(),
            slug: z.string().optional(),
          })
          .passthrough()
          .optional(),
        pull_requests: z.array(z.record(z.string(), z.unknown())).optional(),
      })
      .passthrough()
      .optional(),
    check_suite: z
      .object({
        id: z.union([z.number(), z.string()]),
        head_sha: z.string().optional(),
        app: z
          .object({
            id: z.union([z.number(), z.string()]).optional(),
            name: z.string().optional(),
            slug: z.string().optional(),
          })
          .passthrough()
          .optional(),
        pull_requests: z.array(z.record(z.string(), z.unknown())).optional(),
      })
      .passthrough()
      .optional(),
    requested_action: z
      .object({
        identifier: z.string(),
      })
      .passthrough()
      .optional(),
    installation: z
      .object({
        id: z.union([z.number(), z.string()]),
      })
      .passthrough()
      .optional(),
    repositories: z.array(repoSchema).optional(),
    repositories_added: z.array(repoSchema).optional(),
    // Present on `installation_repositories` deliveries with action 'removed'.
    // Previously absent from the schema entirely, which is part of why that
    // action fell through to code expecting `repositories_added`.
    repositories_removed: z.array(repoSchema).optional(),
    sender: z
      .object({
        id: z.union([z.number(), z.string()]),
        login: z.string().optional(),
        type: z.string().optional(),
      })
      .passthrough()
      .optional(),
  })
  .passthrough();

/** Cap on how much of a Zod error is embedded in a thrown message. */
export const MAX_VALIDATION_ERROR_LENGTH = 500;

/**
 * Trim `text` so a failure reason stays a reasonable size.
 *
 * The formatted Zod error for a large webhook payload can run to many kilobytes,
 * and BullMQ writes the failure reason into Redis on every failed attempt.
 */
export function truncateForError(
  text: string,
  maxLength: number = MAX_VALIDATION_ERROR_LENGTH,
): string {
  if (text.length <= maxLength) return text;
  return `${text.slice(0, maxLength)}… (truncated, ${text.length} chars total)`;
}

/**
 * Re-exported from `@/lib/github/app-auth`, where they now live so the SBOM
 * and webhook helpers this module drives can read the App credentials without
 * importing back into it.
 */
export { WebhookConfigurationError, getGitHubAppCredentials } from "@/lib/github/app-auth";

export interface RepoLike {
  id: number | string;
  full_name: string;
  [key: string]: unknown;
}

export type RepositoryListIntent = "add" | "remove" | "ignore";

export interface RepositoryListSelection {
  intent: RepositoryListIntent;
  repositories: RepoLike[];
}

/**
 * Work out which repository list an installation-flavoured delivery carries.
 *
 * GitHub does not always send the field the old code assumed:
 *  - `installation` / 'created' normally carries `repositories`, but omits it in
 *    some selected-repository flows;
 *  - `installation_repositories` / 'added' carries `repositories_added`;
 *  - `installation_repositories` / 'removed' carries `repositories_removed`,
 *    which the old code did not handle at all;
 *  - `installation` / 'deleted' (the App was uninstalled) and 'suspend' carry
 *    the installation's `repositories`, which must stop being treated as
 *    active; 'unsuspend' carries the same list back. These were ignored, so an
 *    uninstalled App left every repository `isActive` on the dashboard and in
 *    analytics indefinitely.
 *
 * Returning an empty list rather than throwing means a delivery with nothing to
 * do is a no-op, not three retries and a DLQ entry.
 */
export function selectRepositoryList(
  event: string | null | undefined,
  action: string | null | undefined,
  payload: {
    repositories?: unknown;
    repositories_added?: unknown;
    repositories_removed?: unknown;
  },
): RepositoryListSelection {
  const asList = (value: unknown): RepoLike[] =>
    Array.isArray(value)
      ? (value.filter(
          (r) => r && typeof r === "object" && "id" in r && "full_name" in r,
        ) as RepoLike[])
      : [];

  if (event === "installation") {
    if (action === "created" || action === "unsuspend") {
      return { intent: "add", repositories: asList(payload.repositories) };
    }
    if (action === "deleted" || action === "suspend") {
      return { intent: "remove", repositories: asList(payload.repositories) };
    }
  }

  if (event === "installation_repositories") {
    if (action === "added") {
      return { intent: "add", repositories: asList(payload.repositories_added) };
    }
    if (action === "removed") {
      return { intent: "remove", repositories: asList(payload.repositories_removed) };
    }
  }

  return { intent: "ignore", repositories: [] };
}

/**
 * The name and owner a repository row should carry, from a webhook's repository.
 *
 * GitHub keeps a repository's numeric id across a rename or a transfer, so the
 * row is found by `githubId` either way — but the webhook paths only ever wrote
 * the name on create. Their upserts updated `isActive` alone and the PR path
 * never updated the row at all, so a renamed or transferred repository kept its
 * old `fullName` on the dashboard, in analytics, in audit rows and in every
 * scan's `repositoryFullName` until someone happened to run a manual sync
 * (`sync-user-repos.ts` already refreshes both fields). `userId` is
 * deliberately not part of this, for the reason given there (#657).
 */
export function repositoryIdentity(repo: { full_name: string; owner?: unknown }): {
  fullName: string;
  owner: string;
} {
  const login =
    repo.owner && typeof repo.owner === "object"
      ? (repo.owner as { login?: unknown }).login
      : undefined;
  return {
    fullName: repo.full_name,
    owner: typeof login === "string" && login !== "" ? login : repo.full_name.split("/")[0]!,
  };
}

/**
 * Returns true when a `pull_request` webhook payload originates from a fork
 * repository (`head.repo.fork === true` or mismatched head vs. base repo identity).
 * External fork senders must never be allowed to claim unlinked base repositories.
 */
export function isForkPullRequest(payload: Record<string, any> | null | undefined): boolean {
  const pr = payload?.pull_request;
  if (!pr || typeof pr !== "object") return false;
  if (pr.head?.repo?.fork === true) return true;

  const headRepoId = pr.head?.repo?.id;
  const baseRepoId = pr.base?.repo?.id ?? payload?.repository?.id;
  if (
    headRepoId !== undefined &&
    baseRepoId !== undefined &&
    String(headRepoId) !== String(baseRepoId)
  ) {
    return true;
  }

  const headFullName =
    typeof pr.head?.repo?.full_name === "string" ? pr.head.repo.full_name.trim().toLowerCase() : "";
  const baseFullName =
    typeof (pr.base?.repo?.full_name ?? payload?.repository?.full_name) === "string"
      ? (pr.base?.repo?.full_name ?? payload?.repository?.full_name).trim().toLowerCase()
      : "";
  if (headFullName && baseFullName && headFullName !== baseFullName) {
    return true;
  }

  return false;
}

export interface PullRequestContext {
  pullRequest: Record<string, any>;
  repository: Record<string, any>;
  ownerLogin: string;
  repoName: string;
  headSha: string;
  prNumber: number;
}

/**
 * Whether a delivery should also get a dependency (SBOM) scan of the manifests
 * it changes.
 *
 * Only `synchronize` — new commits on an existing pull request — which is the
 * trigger the webhook route used when it ran this inline. #927 moved every
 * delivery to this worker and dropped the route's call, so without this the
 * manifest scan had no caller at all.
 */
export function shouldScanPullRequestManifests(
  event: string | null | undefined,
  action: string | null | undefined,
): boolean {
  return (
    (event === "pull_request" && action === "synchronize") ||
    ((event === "check_run" || event === "check_suite") && action === "rerequested")
  );
}

/**
 * Assert that a `pull_request` delivery carries everything the handler needs.
 *
 * Every one of these fields is `.optional()` in the schema, so a partial payload
 * used to validate cleanly and then throw deep inside the handler — after the
 * pending PR comment had already been posted, leaving a permanent
 * "⏳ Evaluating..." comment that nothing ever updated.
 */
export function assertPullRequestContext(payload: {
  pull_request?: any;
  repository?: any;
}): PullRequestContext {
  const missing: string[] = [];

  const pullRequest = payload.pull_request;
  const repository = payload.repository;

  if (!pullRequest) missing.push("pull_request");
  if (!repository) missing.push("repository");

  const prNumber = pullRequest?.number;
  if (typeof prNumber !== "number") missing.push("pull_request.number");

  const headSha = pullRequest?.head?.sha;
  if (typeof headSha !== "string" || headSha === "") missing.push("pull_request.head.sha");

  // `name` is optional in the schema but always derivable from `full_name`.
  const repoName =
    typeof repository?.name === "string" && repository.name !== ""
      ? repository.name
      : typeof repository?.full_name === "string"
        ? repository.full_name.split("/")[1]
        : undefined;
  if (!repoName) missing.push("repository.name");

  const ownerLogin =
    typeof repository?.owner?.login === "string" && repository.owner.login !== ""
      ? repository.owner.login
      : typeof repository?.full_name === "string"
        ? repository.full_name.split("/")[0]
        : undefined;
  if (!ownerLogin) missing.push("repository.owner.login");

  if (missing.length > 0) {
    throw new Error(`Incomplete pull_request payload; missing: ${missing.join(", ")}`);
  }

  return {
    pullRequest,
    repository,
    ownerLogin: ownerLogin as string,
    repoName: repoName as string,
    headSha: headSha as string,
    prNumber: prNumber as number,
  };
}

/**
 * The set of new-file line numbers an inline review comment may anchor on.
 *
 * GitHub only accepts an inline comment on a line that appears in the diff
 * (added `+` lines or context lines); a comment on any other line is rejected
 * and fails the whole `pulls.createReview` call, taking every other comment in
 * the batch with it.
 *
 * This was a second, independent diff parser until #589. It disagreed with the
 * scanner's `extractAddedLines` on marker-less empty context lines, on `+++`
 * file headers and on the no-newline marker — so the line number the model was
 * shown was not always the line number this set contained, and findings were
 * either demoted to the summary body or anchored one line off. Both now read
 * the same walk in `@/lib/armor/diff`, which makes the disagreement structurally
 * impossible rather than fixed-for-now.
 */
/**
 * AI explanations requested at once for one pull request.
 *
 * Enrichment used `Promise.all(activeFindings.map(...))`, so a PR with forty
 * findings opened forty simultaneous completions against Groq. That is the
 * burst its per-minute limits reject; `withRetry` backs off, but every call is
 * retrying against the same limit at the same moment, and once the retries run
 * out the finding is stored — and posted on the PR — with the canned
 * "Groq API rate limit reached (429)" text in place of an explanation.
 */
export const AI_EXPLANATION_CONCURRENCY = 3;

export function getCommentableLines(patch: string): Set<number> {
  return commentableLineNumbers(parseUnifiedPatch(patch));
}

async function resolveSkipActorInfo(
  octokit: any,
  args: {
    owner: string;
    repo: string;
    prNumber: number;
    matchedSkipLabel: string | null;
    payload: any;
    pullRequest: any;
  },
): Promise<{ actor: string | null; labelAppliedAt: string | null }> {
  const fallbackActor =
    (typeof args.payload?.sender?.login === "string" && args.payload.sender.login.trim()) ||
    (typeof args.pullRequest?.user?.login === "string" && args.pullRequest.user.login.trim()) ||
    null;

  if (!args.matchedSkipLabel) {
    return { actor: fallbackActor, labelAppliedAt: null };
  }

  const targetLabel = args.matchedSkipLabel.trim().toLowerCase();
  const payloadLabelName =
    typeof args.payload?.label?.name === "string"
      ? args.payload.label.name.trim().toLowerCase()
      : "";
  if (args.payload?.action === "labeled" && payloadLabelName === targetLabel) {
    return {
      actor: fallbackActor,
      labelAppliedAt: new Date().toISOString(),
    };
  }

  try {
    const listEvents = octokit?.rest?.issues?.listEvents;
    if (typeof listEvents === "function") {
      const response = await listEvents({
        owner: args.owner,
        repo: args.repo,
        issue_number: args.prNumber,
        per_page: 100,
      });
      const events = Array.isArray(response?.data) ? response.data : [];
      for (let i = events.length - 1; i >= 0; i--) {
        const evt = events[i];
        const evtLabel =
          typeof evt?.label?.name === "string" ? evt.label.name.trim().toLowerCase() : "";
        if (evt?.event === "labeled" && evtLabel === targetLabel) {
          const eventActor =
            typeof evt?.actor?.login === "string" && evt.actor.login.trim()
              ? evt.actor.login.trim()
              : fallbackActor;
          const eventTime = typeof evt?.created_at === "string" ? evt.created_at : null;
          return { actor: eventActor, labelAppliedAt: eventTime };
        }
      }
    }
  } catch {
    // Non-blocking: fall back to webhook sender / PR author if GitHub events lookup fails
  }

  return { actor: fallbackActor, labelAppliedAt: null };
}

/**
 * Lease on the per-PR scan lock, renewed by a heartbeat while the scan runs.
 *
 * Deliberately short. A scan has no fixed upper bound (each LLM call may take up
 * to two minutes and is retried), so a flat lease long enough to outlast the
 * slowest one expires under a slow scan and lets a second job start on the same
 * PR, and it also keeps a PR blocked for that whole time after a worker crash.
 * With renewal the lease only has to outlast a missed heartbeat or two.
 */
const PR_SCAN_LOCK_TTL_MS = 60_000;
const PR_SCAN_LOCK_RENEW_MS = 20_000;

/** How long a job that lost the race for a PR waits before trying again. */
const PR_SCAN_LOCK_RETRY_DELAY_MS = 15_000;

/** How long a job waits when its installation reached its concurrency limit (#1980). */
export const INSTALLATION_CONCURRENCY_RETRY_DELAY_MS = 5_000;

export interface RunPullRequestScanParams {
  job: Job<WebhookJobData>;
  payload: any;
  pullRequest: any;
  repository: any;
  installation: any;
  event: string | undefined;
  action: string | undefined;
  deliveryId: string | undefined;
  correlationId: string;
  log: any;
  isRerun?: boolean;
  checkRunId?: number;
  parentContext?: Context;
}

export async function runPullRequestScan(params: RunPullRequestScanParams): Promise<{
  dbRepoId?: string;
  dbPrId?: string;
  superseded?: boolean;
}> {
  const rawInstallId = params.installation?.id;
  if (rawInstallId !== undefined && rawInstallId !== null && String(rawInstallId).trim() !== "") {
    return runWithTenantContext(String(rawInstallId), () => runPullRequestScanInternal(params));
  }
  return runPullRequestScanInternal(params);
}

async function runPullRequestScanInternal({
  job,
  payload,
  pullRequest,
  repository,
  installation,
  event,
  action,
  deliveryId,
  correlationId,
  log,
  isRerun = false,
  checkRunId,
  parentContext,
}: RunPullRequestScanParams): Promise<{
  dbRepoId?: string;
  dbPrId?: string;
  superseded?: boolean;
}> {
  const scanStartedAt = new Date();
  const traceId = extractTraceIdFromContext(parentContext) ?? getActiveTraceContext().traceId;
  let dbRepoId: string | undefined;
  let dbPrId: string | undefined;
  const expectedHeadSha =
    typeof pullRequest?.head?.sha === "string" ? pullRequest.head.sha : undefined;
  let octokitRef: any = null;

  if (
    action !== "reopened" &&
    (pullRequest?.state === "closed" ||
      isMergedPayload(pullRequest) ||
      isPullRequestArchivedSync(repository?.full_name, pullRequest?.number) ||
      (await isPullRequestArchived({
        repositoryFullName: repository?.full_name,
        prNumber: pullRequest?.number,
        githubId: pullRequest?.id,
        db: prisma as any,
        redis: redis as any,
      })))
  ) {
    log.info(
      `[Worker] PR #${sanitize(pullRequest?.number)} on ${sanitize(repository?.full_name)} is closed or merged; scans are archived, skipping Check Run and comment updates.`,
    );
    if (deliveryId) {
      await recordWebhookDelivery({
        deliveryId,
        eventType: event || "pull_request",
        action: action ?? null,
        repository: repository?.full_name ?? null,
        outcome: "ignored",
        reasonCode: WEBHOOK_REASON_CODES.SUPERSEDED_SCAN,
        error: "Pull request is closed or merged; scans are archived",
      });
    }
    return { dbRepoId, dbPrId, superseded: true };
  }

  // Enforce per-installation concurrency limit (#1980)
  const installationId = installation?.id ? String(installation.id) : undefined;
  if (installationId) {
    const limit = resolveInstallationConcurrencyLimit();
    const activeForInst = (typeof getInFlightScans === "function" ? getInFlightScans() : []).filter(
      (s) => String(s?.installationId) === installationId,
    ).length;
    if (activeForInst >= limit) {
      log.warn(
        `[Worker] Installation ${installationId} reached concurrency limit of ${limit} (active: ${activeForInst}). Delaying job...`,
      );
      await job.moveToDelayed(Date.now() + INSTALLATION_CONCURRENCY_RETRY_DELAY_MS, job.token);
      throw new DelayedError();
    }
  }

  const lockKey = `pr-scan:${repository.full_name}:${pullRequest.number}`;
  const lockToken = await acquireLock(lockKey, PR_SCAN_LOCK_TTL_MS);
  if (!lockToken) {
    log.warn(
      `[Worker] PR #${pullRequest.number} on ${repository.full_name} is currently locked by a concurrent scan. Delaying job...`,
    );
    await job.moveToDelayed(Date.now() + PR_SCAN_LOCK_RETRY_DELAY_MS, job.token);
    throw new DelayedError();
  }

  // Keep the lease alive for as long as the scan actually runs.
  const lockHeartbeat = startLockHeartbeat(
    lockKey,
    lockToken,
    PR_SCAN_LOCK_TTL_MS,
    PR_SCAN_LOCK_RENEW_MS,
  );

  const assertExecution = () => {
    if (inFlightScan.interrupted) throw new ScanInterruptedError();
    if (lockHeartbeat.lost) throw new ScanLeaseLostError();
    if (
      action !== "reopened" &&
      isPullRequestArchivedSync(repository?.full_name, pullRequest?.number)
    ) {
      throw new SupersededScanError(
        `Pull request #${pullRequest.number} is closed or merged; scans are archived`,
        { expectedSha: expectedHeadSha, archived: true },
      );
    }
    if (expectedHeadSha && repository?.full_name && pullRequest?.number) {
      const trackedSha = getLatestPullRequestHeadSync(repository.full_name, pullRequest.number);
      if (trackedSha && trackedSha !== expectedHeadSha) {
        throw new SupersededScanError(
          `Scan for commit ${expectedHeadSha} superseded by newer commit ${trackedSha}`,
          { expectedSha: expectedHeadSha, latestSha: trackedSha },
        );
      }
    }
  };
  const assertLatestHead = async () => {
    assertExecution();
    if (
      action !== "reopened" &&
      (await isPullRequestArchived({
        repositoryFullName: repository?.full_name,
        prNumber: pullRequest?.number,
        githubId: pullRequest?.id,
        db: prisma as any,
        redis: redis as any,
      }))
    ) {
      throw new SupersededScanError(
        `Pull request #${pullRequest.number} is closed or merged; scans are archived`,
        { expectedSha: expectedHeadSha, archived: true },
      );
    }
    if (!expectedHeadSha || !repository?.full_name || !pullRequest?.number) return;
    await assertLatestPullRequestHead({
      repositoryFullName: repository.full_name,
      prNumber: pullRequest.number,
      expectedSha: expectedHeadSha,
      redis: redis as any,
      db: prisma as any,
      fetchPullRequest:
        typeof octokitRef?.rest?.pulls?.get === "function"
          ? (coordinates) => octokitRef.rest.pulls.get(coordinates)
          : undefined,
    });
  };
  const scanTrackingId = `pr-scan:${repository.full_name}:${pullRequest.number}:${deliveryId || job.id || Date.now()}`;
  const inFlightScan: ActiveScan = {
    id: scanTrackingId,
    scanJobId: (job.data as any)?.scanJobId,
    job,
    repositoryFullName: repository.full_name,
    owner:
      repository.owner?.login || (repository.full_name ? repository.full_name.split("/")[0] : ""),
    repo: repository.name || (repository.full_name ? repository.full_name.split("/")[1] : ""),
    prNumber: pullRequest.number,
    headSha: pullRequest.head?.sha,
    installationId: installation?.id,
    checkRunId,
    lockKey,
    lockToken,
    lockHeartbeat,
    cancelCheckRun: async (reason) => {
      try {
        const { appId, privateKey, Octokit: customOctokit } = getGitHubAppCredentials();
        const appClient = new App({
          appId,
          privateKey,
          ...(customOctokit ? { Octokit: customOctokit } : {}),
        });
        const octokitInst = await appClient.getInstallationOctokit(Number(installation.id));
        await postScanCancelledCheckRun(octokitInst as any, {
          owner: repository.owner.login,
          repo: repository.name,
          headSha: pullRequest.head?.sha,
          checkRunId: inFlightScan.checkRunId,
          reason,
          conclusion: "neutral",
          repositoryId: dbRepoId,
          pullRequestId: dbPrId,
          ...(traceId ? { traceId } : {}),
        });
      } catch (err: any) {
        log.error("[Worker] Failed to post cancelled check run during shutdown:", {
          error: err?.message || String(err),
        });
      }
    },
    failCheckRun: async (reason) => {
      try {
        const { appId, privateKey, Octokit: customOctokit } = getGitHubAppCredentials();
        const appClient = new App({
          appId,
          privateKey,
          ...(customOctokit ? { Octokit: customOctokit } : {}),
        });
        const octokitInst = await appClient.getInstallationOctokit(Number(installation.id));
        await postScanErrorCheckRun(octokitInst as any, {
          owner: repository.owner.login,
          repo: repository.name,
          headSha: pullRequest.head?.sha,
          checkRunId: inFlightScan.checkRunId,
          reason,
          repositoryId: dbRepoId,
          pullRequestId: dbPrId,
          ...(traceId ? { traceId } : {}),
        });
      } catch (err: any) {
        log.error("[Worker] Failed to post failed check run during shutdown timeout:", {
          error: err?.message || String(err),
        });
      }
    },
    requeueJob: () => recoverActiveScanJob(job),
  };
  let releaseSlot: (() => Promise<void>) | null = null;
  const scanPipelineStartedAt = Date.now();
  let activeOctokit: any;
  let activeCheckRunId: number | undefined = checkRunId;
  let stageTracker: CheckRunStageTracker | undefined;
  let scanUserId: string | undefined;
  let scanStartedEmitted = false;
  try {
    if (installationId) {
      releaseSlot = await acquireInstallationScanSlot(installationId);
      if (!releaseSlot) {
        await job.moveToDelayed(Date.now() + INSTALLATION_CONCURRENCY_RETRY_DELAY_MS, job.token);
        throw new DelayedError();
      }
    }
    registerInFlightScan(inFlightScan);
    await assertLatestHead();
    if (shouldScanPullRequestManifests(event, action)) {
      // Never throws (it logs and returns), so a manifest problem cannot
      // fail the code scan below. SBOM jobs are keyed by head SHA and file,
      // so a retry of this delivery does not enqueue them twice.
      await handlePullRequestSynchronize(
        {
          ...payload,
          number: pullRequest.number,
          pull_request: pullRequest,
          repository,
          installation,
        },
        deliveryId ?? undefined,
        correlationId,
      );
    }

    log.info(
      `Processing PR #${sanitize(pullRequest.number)} on ${sanitize(repository.full_name)}${isRerun ? " (manual re-run)" : ""}`,
    );

    let dbRepo = await prisma.repository.findUnique({
      where: { githubId: BigInt(repository.id) },
    });

    // FIX: Lazy-link the repository if it was missed during the initial installation,
    // but never allow an external fork PR sender to claim ownership of a base repository (#2597).
    const isForkPr = isForkPullRequest(payload);
    if (!dbRepo && !isForkPr) {
      const senderId = payload.sender?.id?.toString();
      const account = await prisma.account.findFirst({
        where: { provider: "github", providerAccountId: senderId },
      });

      if (account) {
        dbRepo = await prisma.repository.create({
          data: {
            githubId: BigInt(repository.id),
            fullName: repository.full_name,
            owner: repository.owner.login,
            userId: account.userId,
            isActive: true,
          },
        });
        log.info(
          `[Worker] Lazy-linked missing repository ${sanitize(repository.full_name)} to user ${sanitize(account.userId)}`,
        );
      }
    }

    if (dbRepo) {
      dbRepoId = dbRepo.id;
      const identity = repositoryIdentity(repository);
      if (dbRepo.fullName !== identity.fullName || dbRepo.owner !== identity.owner) {
        dbRepo = await prisma.repository.update({
          where: { id: dbRepo.id },
          data: identity,
        });
      }
      if (!dbPrId && pullRequest?.id != null) {
        try {
          const existingPr = await (prisma as any)?.pullRequest?.findUnique?.({
            where: { githubId: BigInt(pullRequest.id) },
            select: { id: true },
          });
          if (existingPr?.id) {
            dbPrId = existingPr.id;
          }
        } catch {
          // Non-fatal lookup; dbPrId will be populated after upsert below
        }
      }
    }

    if (dbRepo && !dbRepo.isActive) {
      log.info(`[Worker] Repository ${sanitize(repository.full_name)} is inactive; skipping scan.`);
      if (deliveryId) {
        await recordWebhookDelivery({
          deliveryId,
          eventType: event || "pull_request",
          action: action ?? null,
          repository: repository.full_name,
          outcome: "ignored",
          reasonCode: WEBHOOK_REASON_CODES.REPO_DISABLED,
          error: "Repository is inactive / disabled",
        });
      }
      return { dbRepoId: dbRepo.id };
    }

    const { appId, privateKey, Octokit: customOctokit } = getGitHubAppCredentials();
    const appClient = new App({
      appId,
      privateKey,
      ...(customOctokit ? { Octokit: customOctokit } : {}),
    });
    const octokit = await appClient.getInstallationOctokit(installation.id);
    activeOctokit = octokit;
    stageTracker =
      typeof createCheckRunStageTracker === "function"
        ? createCheckRunStageTracker(octokit as any, {
            owner: repository.owner.login,
            repo: repository.name,
            headSha: pullRequest.head?.sha,
            checkRunId: activeCheckRunId,
            repositoryId: dbRepoId,
            pullRequestId: dbPrId,
            onCheckRunId: (id) => {
              activeCheckRunId = id;
              inFlightScan.checkRunId = id;
            },
          })
        : undefined;
    octokitRef = octokit;
    await assertLatestHead();

    // Load base-branch gate configuration early to check skipDrafts and skipAuthors (#1982)
    let gateConfig = await loadTrustedGateConfig(octokit as unknown as IgnoreConfigClient, {
      owner: repository.owner.login,
      repo: repository.name,
      prNumber: pullRequest.number,
      baseRef: pullRequest.base?.ref,
    });

    try {
      const instId = String(installation?.id || "default");
      const instRecord =
        (await (prisma as any).installationSettings?.findUnique?.({
          where: { installationId: instId },
        })) ||
        (instId !== "default"
          ? await (prisma as any).installationSettings?.findUnique?.({
              where: { installationId: "default" },
            })
          : null);

      const dbRepoOverrides = dbRepo
        ? {
            skipDrafts: (dbRepo as { skipDrafts?: boolean | null }).skipDrafts ?? null,
            skipLabelEnabled:
              (dbRepo as { skipLabelEnabled?: boolean | null }).skipLabelEnabled ?? null,
            skipLabel: (dbRepo as { skipLabel?: string | null }).skipLabel ?? null,
            commentOnClean: (dbRepo as { commentOnClean?: boolean | null }).commentOnClean ?? null,
          }
        : null;

      if (instRecord) {
        gateConfig = buildEffectiveGateConfig(
          gateConfig,
          {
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
          },
          dbRepoOverrides,
        );
      } else {
        gateConfig = buildEffectiveGateConfig(gateConfig, null, dbRepoOverrides);
      }

      const effectiveOrgPolicy = await resolveRuntimeEffectivePolicyForRepo({
        userId: (dbRepo as { userId?: string | null } | null)?.userId ?? null,
        repositoryId: dbRepo?.id ?? null,
        ownerSlug: repository.owner?.login ?? "default",
        repoConfig: {
          ...gateConfig,
          presets: resolveActivePresetIds(gateConfig),
        },
        repoColumns: {
          skipDrafts: (dbRepo as { skipDrafts?: boolean | null } | null)?.skipDrafts ?? null,
          requestChangesOnCritical:
            (dbRepo as { requestChangesOnCritical?: boolean | null } | null)
              ?.requestChangesOnCritical ?? null,
          commitEmailCheckEnabled:
            (dbRepo as { commitEmailCheckEnabled?: boolean | null } | null)
              ?.commitEmailCheckEnabled ?? null,
          enabledPresets:
            (dbRepo as { enabledPresets?: string[] | null } | null)?.enabledPresets ?? null,
        },
      });
      if (effectiveOrgPolicy) {
        gateConfig = {
          ...gateConfig,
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
      }
    } catch {
      // Safe fallback if installation settings cannot be loaded
    }

    const commentOnClean = resolveCommentOnClean(gateConfig);
    const commitEmailConfig = resolveCommitEmailConfig(
      gateConfig,
      dbRepo as {
        commitEmailCheckEnabled?: boolean | null;
        commitEmailAllowedDomains?: string[] | null;
      } | null,
    );
    const repoIsPrivate = isPrivateRepository(
      repository as { private?: boolean | null; visibility?: string | null },
    );

    const isDraft = pullRequest?.draft === true;
    const authorLogin = pullRequest?.user?.login;
    const isDraftSkipped = isDraft && gateConfig.skipDrafts === true;
    const isSkippedAuthor = isAuthorSkipped(authorLogin, gateConfig.skipAuthors);
    const matchedSkipLabel = findMatchingSkipLabel(pullRequest?.labels, {
      enabled: gateConfig.skipLabelEnabled,
      skipLabels: gateConfig.skipLabels,
      repoSkipLabel: (dbRepo as { skipLabel?: string | null } | null)?.skipLabel ?? null,
    });

    if (isDraftSkipped || isSkippedAuthor || matchedSkipLabel) {
      const skipReason = isDraftSkipped
        ? "Pull request is a draft and skipDrafts is enabled in repository configuration."
        : matchedSkipLabel
          ? `Pull request carries the '${matchedSkipLabel}' label; scan skipped per repository configuration.`
          : `Author @${authorLogin} is excluded from security scanning by skipAuthors in repository configuration.`;
      const reasonCode = isDraftSkipped
        ? WEBHOOK_REASON_CODES.DRAFT_PR
        : matchedSkipLabel
          ? WEBHOOK_REASON_CODES.LABEL_SKIPPED
          : WEBHOOK_REASON_CODES.AUTHOR_SKIPPED;

      log.info(
        `[Worker] PR #${sanitize(pullRequest.number)} on ${sanitize(repository.full_name)} skipped: ${skipReason}`,
      );

      try {
        await assertLatestHead();
        await postScanSkippedCheckRun(octokit as any, {
          owner: repository.owner.login,
          repo: repository.name,
          headSha: pullRequest.head?.sha,
          reason: skipReason,
          checkRunId: inFlightScan.checkRunId,
          repositoryId: dbRepoId,
          pullRequestId: dbPrId,
          ...(traceId ? { traceId } : {}),
        });
      } catch (checkErr) {
        log.warn(`[Worker] Failed to post skipped check run:`, checkErr);
        try {
          assertExecution();
          await upsertSecureFlowComment(octokit, {
            owner: repository.owner.login,
            repo: repository.name,
            issueNumber: pullRequest.number,
            body: `⚪ **SecureFlow — Scan Skipped**\n\n${skipReason}`,
          });
        } catch (commentErr) {
          log.warn(`[Worker] Failed to post skipped comment:`, commentErr);
        }
      }

      if (deliveryId) {
        await recordWebhookDelivery({
          deliveryId,
          eventType: event || "pull_request",
          action: action ?? null,
          repository: repository.full_name,
          outcome: "ignored",
          reasonCode,
          error: skipReason,
        });
      }

      if (typeof (prisma as any)?.auditLog?.create === "function") {
        try {
          const skippedAt = new Date();
          const { actor: skipActor, labelAppliedAt } = await resolveSkipActorInfo(octokit, {
            owner: repository.owner.login,
            repo: repository.name,
            prNumber: pullRequest.number,
            matchedSkipLabel,
            payload,
            pullRequest,
          });
          const auditAction = isDraftSkipped
            ? "PR Scan Skipped (Draft)"
            : matchedSkipLabel
              ? "PR Scan Skipped (Label Bypass)"
              : "PR Scan Skipped (Author)";

          await (prisma as any).auditLog.create({
            data: {
              ...sanitizeAuditLogInput({
                userId: dbRepo?.userId ?? null,
                action: auditAction,
                resource: `${repository.full_name}#${pullRequest.number}`,
                decision: "SKIPPED",
                metadata: {
                  correlationId,
                  deliveryId,
                  reasonCode,
                  reason: skipReason,
                  headSha: pullRequest.head?.sha,
                  actor: skipActor ?? "unknown",
                  skippedAt: skippedAt.toISOString(),
                  ...(matchedSkipLabel
                    ? {
                        label: matchedSkipLabel,
                        labelAppliedBy: skipActor ?? "unknown",
                        ...(labelAppliedAt ? { labelAppliedAt } : {}),
                      }
                    : {}),
                  ...(isDraftSkipped ? { isDraft: true } : {}),
                  ...(isSkippedAuthor && authorLogin ? { prAuthor: authorLogin } : {}),
                },
              }),
              timestamp: skippedAt,
            },
          });
        } catch (auditErr) {
          log.warn("[Worker] Failed to record PR skip in Vault Logs:", auditErr);
        }
      }

      return { dbRepoId: dbRepo?.id };
    }

    if (shouldScanPullRequestManifests(event, action)) {
      // Never throws (it logs and returns), so a manifest problem cannot
      // fail the code scan below. SBOM jobs are keyed by head SHA and file,
      // so a retry of this delivery does not enqueue them twice.
      await handlePullRequestSynchronize(
        {
          ...payload,
          number: pullRequest.number,
          pull_request: pullRequest,
          repository,
          installation,
        },
        deliveryId ?? undefined,
        correlationId,
      );
    }

    const userId = dbRepo?.userId;

    // Check per-installation monthly LLM token budget (#2135).
    const instId = String(installation?.id || "default");
    let deterministicOnlyMode = false;
    let budgetNotice: string | null = null;
    try {
      const budgetStatus = await getInstallationTokenBudgetStatus(instId);
      if (budgetStatus.exhausted && budgetStatus.budget !== null) {
        budgetNotice = formatBudgetExhaustedNotice({
          mode: budgetStatus.exhaustedAction,
          usedTokens: budgetStatus.usedTokens,
          budget: budgetStatus.budget,
          resetsAt: budgetStatus.resetsAt,
        });

        if (budgetStatus.exhaustedAction === "PAUSE_SCANS") {
          log.warn(
            `[Worker] Pausing scan for ${sanitize(repository.full_name)}#${sanitize(pullRequest.number)}: monthly token budget exhausted (${budgetStatus.usedTokens}/${budgetStatus.budget})`,
          );
          try {
            await assertLatestHead();
            await postScanSkippedCheckRun(octokit as any, {
              owner: repository.owner.login,
              repo: repository.name,
              headSha: pullRequest.head?.sha,
              reason: budgetNotice,
              checkRunId: inFlightScan.checkRunId,
              repositoryId: dbRepoId,
              pullRequestId: dbPrId,
              ...(traceId ? { traceId } : {}),
            });
          } catch (checkErr) {
            log.warn(`[Worker] Failed to post paused check run:`, checkErr);
          }

          try {
            assertExecution();
            await upsertSecureFlowComment(octokit, {
              owner: repository.owner.login,
              repo: repository.name,
              issueNumber: pullRequest.number,
              body: `${SECUREFLOW_COMMENT_MARKER}\n### ⏸️ SecureFlow Security Scan Paused\n\n${budgetNotice}`,
            });
          } catch (commentErr) {
            log.warn(`[Worker] Failed to post paused comment:`, commentErr);
          }

          if (deliveryId) {
            await recordWebhookDelivery({
              deliveryId,
              eventType: event || "pull_request",
              action: action ?? null,
              repository: repository.full_name,
              outcome: "ignored",
              reasonCode: WEBHOOK_REASON_CODES.TOKEN_BUDGET_PAUSED,
              error: `Monthly token budget exhausted (${budgetStatus.usedTokens}/${budgetStatus.budget})`,
            });
          }

          return { dbRepoId: dbRepo?.id };
        }

        deterministicOnlyMode = true;
      }
    } catch (budgetErr) {
      log.warn("[Worker] Non-blocking token budget check failure:", {
        error: budgetErr instanceof Error ? budgetErr.message : String(budgetErr),
      });
    }

    // Use Redis-cached policy list to avoid two Prisma queries per scan.
    // Falls back to Prisma transparently when Redis is unavailable.
    let activePolicies: any[] = [];
    if (userId) {
      activePolicies = await getActivePoliciesForUser(userId);
    }

    if (userId) {
      assertExecution();
      await prisma.auditLog.create({
        data: sanitizeAuditLogInput({
          userId: userId,
          action: isRerun ? "Scan Re-run Triggered" : "Scan Triggered",
          resource: `${repository.full_name}#${pullRequest.number}`,
          metadata: {
            correlationId,
            deliveryId,
            action: action,
            head_sha: pullRequest.head?.sha,
            startedBy: isRerun ? "manual re-run" : undefined,
            trigger: isRerun ? "manual_rerun" : "webhook",
            checkRunId: checkRunId ?? undefined,
          },
        }),
      });

      scanUserId = userId;
      scanStartedEmitted = true;
      publishScanStatusEvent(userId, {
        type: "STARTED",
        repositoryId: dbRepo?.id ?? "",
        repositoryFullName: repository.full_name,
        prNumber: pullRequest.number,
        pullRequestId: dbPrId ?? null,
        prTitle: pullRequest.title ?? null,
        status: "SCANNING",
      }).catch(() => {});
    }

    if (stageTracker) {
      await stageTracker.updateStage("fetching_diff", { force: true });
    }

    // Paginated: the endpoint defaults to 30 files per page, so an unpaginated
    // call left every file past the 30th unscanned while still reporting a
    // policy decision as though the whole PR had been reviewed.
    const diffFetchStartedAt = Date.now();
    const pullRequestFilesResult = await withSpan(
      "diff.fetch",
      async (span) => {
        span.setAttribute("secureflow.correlation_id", correlationId);
        span.setAttribute("secureflow.repository_id", repository.full_name);
        span.setAttribute("secureflow.pr_number", pullRequest.number);
        if (pullRequest.head?.sha) span.setAttribute("secureflow.head_sha", pullRequest.head.sha);
        if (pullRequest.base?.ref) span.setAttribute("secureflow.base_ref", pullRequest.base.ref);

        const res = await fetchPullRequestFiles(octokit as any, {
          owner: repository.owner.login,
          repo: repository.name,
          pullNumber: pullRequest.number,
          changedFiles:
            typeof pullRequest.changed_files === "number" ? pullRequest.changed_files : null,
        });

        span.setAttribute("secureflow.changed_files_count", res.files.length);
        return res;
      },
      { parentContext },
    );
    const diffFetchMs = Math.max(0, Date.now() - diffFetchStartedAt);

    const coverageNotice = formatCoverageNotice(pullRequestFilesResult);
    if (coverageNotice) {
      log.warn(
        `[Worker] Partial file coverage on ${sanitize(repository.full_name)}#${sanitize(pullRequest.number)}: analysed ${sanitize(pullRequestFilesResult.fetched)} of ${sanitize(pullRequestFilesResult.totalChanged ?? "unknown")} changed files.`,
      );
    }

    const fileChanges = pullRequestFilesResult.files
      .filter((file: any) => file.patch && file.status !== "removed")
      .map((file: any) => ({
        filename: file.filename,
        patch: file.patch,
      }));

    // #3001: Commit email privacy check (opt-in per repo/config, private repos skipped by default)
    let commitEmailFindings: CommitEmailFinding[] = [];
    let prCommits: PullRequestCommitIdentityInput[] | null = null;
    if (commitEmailConfig.enabled && (!repoIsPrivate || commitEmailConfig.includePrivateRepos)) {
      try {
        prCommits = await fetchPullRequestCommitIdentities(octokit as any, {
          owner: repository.owner.login,
          repo: repository.name,
          pullNumber: pullRequest.number,
        });
        const inspection = inspectCommitEmails(prCommits, {
          enabled: commitEmailConfig.enabled,
          isPrivateRepo: repoIsPrivate,
          includePrivateRepos: commitEmailConfig.includePrivateRepos,
          allowedDomains: commitEmailConfig.allowedDomains,
          severity: commitEmailConfig.severity,
          repositoryId: dbRepo?.id ?? "",
        });
        commitEmailFindings = inspection.findings;
      } catch (commitEmailErr: any) {
        log.warn(
          `[Worker] Failed inspecting commit emails for ${sanitize(repository.full_name)}#${sanitize(pullRequest.number)}:`,
          { error: commitEmailErr?.message },
        );
      }
    }

    // #3002: Scan PR title, PR description body, and commit messages for leaked secrets
    const payloadCommits = extractCommitMessagesFromPayload(payload);
    const apiCommits =
      prCommits !== null
        ? prCommits
            .filter((c) => typeof c.message === "string" && c.message.trim().length > 0)
            .map((c) => ({ sha: c.sha ?? null, message: c.message! }))
        : repository?.owner?.login && repository?.name && typeof pullRequest?.number === "number"
          ? await fetchPullRequestCommitMessages(octokit, {
              owner: repository.owner.login,
              repo: repository.name,
              pullNumber: pullRequest.number,
            })
          : [];
    const prMetadataFindings = scanPullRequestMetadataAndCommits({
      title: typeof pullRequest?.title === "string" ? pullRequest.title : null,
      body: typeof pullRequest?.body === "string" ? pullRequest.body : null,
      commits: [...apiCommits, ...payloadCommits],
      repositoryId: dbRepo?.id ?? String(repository?.id ?? "default-repo"),
    });

    if (
      fileChanges.length === 0 &&
      commitEmailFindings.length === 0 &&
      prMetadataFindings.length === 0
    ) {
      const zeroReason = getZeroScanReason(pullRequestFilesResult.files);
      const combinedNotice = [coverageNotice].filter(Boolean).join("\n\n") || undefined;

      const persistedScanRecord = await withSpan(
        "check_run.update",
        async (span) => {
          span.setAttribute("secureflow.correlation_id", correlationId);
          span.setAttribute("secureflow.repository_id", repository.full_name);
          span.setAttribute("secureflow.pr_number", pullRequest.number);
          if (pullRequest.head?.sha) span.setAttribute("secureflow.head_sha", pullRequest.head.sha);
          if (activeCheckRunId) span.setAttribute("secureflow.check_run_id", activeCheckRunId);
          span.setAttribute("secureflow.decision", "PASS");
          span.setAttribute("secureflow.findings_count", 0);
          span.setAttribute("secureflow.files_scanned", 0);

          assertExecution();
          const checkRunResult = await postScanCheckRun(octokit as any, {
            owner: repository.owner.login,
            repo: repository.name,
            headSha: pullRequest.head?.sha,
            decision: "PASS",
            findingsCount: 0,
            fileCount: 0,
            emptyReason: zeroReason,
            notice: combinedNotice,
            isPartial:
              pullRequestFilesResult.truncated ||
              (pullRequestFilesResult.unscannedFiles?.length ?? 0) > 0,
            unscannedFiles: pullRequestFilesResult.unscannedFiles,
            findings: [],
            checkRunId: activeCheckRunId,
            repositoryId: dbRepoId,
            pullRequestId: dbPrId,
            ...(traceId ? { traceId } : {}),
          });
          const returnedRunId = (checkRunResult as any)?.data?.id ?? (checkRunResult as any)?.id;
          if (returnedRunId && typeof returnedRunId === "number") {
            activeCheckRunId = returnedRunId;
            inFlightScan.checkRunId = returnedRunId;
          }
          return checkRunResult;
        },
        { parentContext },
      );

      const emptyBody = formatZeroScanComment(zeroReason, {
        commitSha: pullRequest.head?.sha,
        coverageNotice: coverageNotice || undefined,
      });

      assertExecution();

      await withSpan(
        "github.comment.write",
        async (commentSpan) => {
          commentSpan.setAttribute("secureflow.correlation_id", correlationId);
          commentSpan.setAttribute("secureflow.repository_id", repository.full_name);
          commentSpan.setAttribute("secureflow.pr_number", pullRequest.number);
          commentSpan.setAttribute("secureflow.comment_kind", "zero_scan");
          await upsertSecureFlowComment(octokit, {
            owner: repository.owner.login,
            repo: repository.name,
            issueNumber: pullRequest.number,
            body: emptyBody,
            onlyIfExists: !commentOnClean,
          });
        },
        { parentContext },
      );

      if (userId) {
        assertExecution();
        await prisma.auditLog.create({
          data: sanitizeAuditLogInput({
            userId: userId,
            action: "Scan Completed (Nothing to scan)",
            resource: `${repository.full_name}#${pullRequest.number}`,
            decision: "PASS",
            metadata: {
              correlationId,
              deliveryId,
              findingsCount: 0,
              analyzedFiles: 0,
              zeroScanReason: zeroReason,
              trigger: isRerun ? "manual_rerun" : "webhook",
            },
          }),
        });
      }

      if (dbRepo) {
        const prFacts = buildPullRequestFacts(pullRequest);
        const dbPr = await prisma.pullRequest.upsert({
          where: { githubId: BigInt(pullRequest.id) },
          update: {
            ...pullRequestUpdateData(prFacts),
            status: normalizePrStatusEnum("PASS"),
          },
          create: {
            githubId: BigInt(pullRequest.id),
            prNumber: pullRequest.number,
            title: prFacts.title,
            state: prFacts.state,
            status: normalizePrStatusEnum("PASS"),
            authorLogin: prFacts.authorLogin,
            authorAvatarUrl: prFacts.authorAvatarUrl,
            repositoryId: dbRepo.id,
          },
        });
        dbPrId = dbPr.id;
        if (
          activeCheckRunId &&
          typeof octokit?.rest?.checks?.update === "function" &&
          typeof buildCheckRunDetailsUrl === "function" &&
          typeof buildScanCheckRunOutput === "function"
        ) {
          const prDetailsUrl = buildCheckRunDetailsUrl({
            pullRequestId: dbPr.id,
            repositoryId: dbRepo.id,
          });
          if (prDetailsUrl) {
            try {
              const builtWithUrl = buildScanCheckRunOutput({
                decision: "PASS",
                findingsCount: 0,
                fileCount: 0,
                emptyReason: zeroReason,
                notice: combinedNotice,
                isPartial:
                  pullRequestFilesResult.truncated ||
                  (pullRequestFilesResult.unscannedFiles?.length ?? 0) > 0,
                unscannedFiles: pullRequestFilesResult.unscannedFiles,
                findings: [],
                detailsUrl: prDetailsUrl,
              });
              await octokit.rest.checks.update({
                owner: repository.owner.login,
                repo: repository.name,
                check_run_id: activeCheckRunId,
                name: SCAN_CHECK_NAME,
                head_sha: pullRequest.head?.sha,
                status: "completed",
                conclusion: builtWithUrl.conclusion,
                details_url: prDetailsUrl,
                output: {
                  title: builtWithUrl.title,
                  summary: builtWithUrl.summary,
                },
              });
            } catch {
              // Non-fatal; Check Run verdict already posted
            }
          }
        }
      }

      if (userId) {
        publishScanStatusEvent(userId, {
          type: "COMPLETED",
          repositoryId: dbRepo?.id ?? "",
          repositoryFullName: repository.full_name,
          prNumber: pullRequest.number,
          pullRequestId: dbPrId ?? null,
          prTitle: pullRequest.title ?? null,
          status: normalizePrStatusEnum("PASS"),
          findingsCount: 0,
        }).catch(() => {});
      }

      return { dbRepoId, dbPrId };
    }

    // Map each changed file to the set of new-file line numbers that are part of
    // the PR diff, so we only anchor inline review comments on commentable lines.
    const commentableLines = new Map<string, Set<number>>();
    for (const file of fileChanges) {
      commentableLines.set(file.filename, getCommentableLines(file.patch));
    }

    const scanTime = new Date().toISOString();
    const pendingBody =
      `${SECUREFLOW_COMMENT_MARKER}\n### ⏳ SecureFlow AI Security Scan\n\n` +
      formatScanMetadata({ commitSha: pullRequest.head?.sha, scanTime }) +
      `Evaluating **${fileChanges.length}** changed files. Please wait while the AI analyzes the code for potential vulnerabilities...` +
      (coverageNotice ? `\n\n${coverageNotice}` : "");

    await assertLatestHead();

    const pendingComment = commentOnClean
      ? await upsertSecureFlowComment(octokit, {
          owner: repository.owner.login,
          repo: repository.name,
          issueNumber: pullRequest.number,
          body: pendingBody,
        })
      : null;

    log.info(`[DEBUG] Passing ${sanitize(activePolicies.length)} active policies to scanEngine.`);
    const scanJobData: ScanJobData = {
      scanJobId: `webhook-${deliveryId || Date.now()}`,
      repositoryId: dbRepo?.id ?? "",
      installationId: installation.id,
      repositoryFullName: repository.full_name,
      prNumber: pullRequest.number,
      headSha: pullRequest.head?.sha,
      fileChanges,
      activePolicies,
      // Ignore rules are loaded by the scan engine from the base branch. They
      // were read here from `pull_request.head.sha`, the author's own commit,
      // which let a pull request switch off the scan of its own files.
      baseRef: pullRequest.base?.ref,
      customIgnores: [],
      customPlaceholders: [],
      userId,
      correlationId,
      deliveryId: deliveryId ?? null,
      skippedFiles: pullRequestFilesResult.unscannedFiles,
    };
    if (stageTracker) {
      await stageTracker.updateStage("analyzing", { filesCount: fileChanges.length, force: true });
    }

    // Scanning only. This function posts its own check run and pull request
    // comment below, writes its own AuditLog row and creates its own
    // ScanResult, so letting the engine do the same would duplicate all four
    // (#747). It also requests the AI explanations itself, below, so the
    // engine must not request them first.
    const scanExecuteStartedAt = Date.now();
    await assertLatestHead();

    const scanResult: ScanJobResult =
      fileChanges.length === 0
        ? {
            scanJobId: scanJobData.scanJobId,
            scannedFiles: 0,
            vulnerabilitiesFound: 0,
            riskScore: 0,
            policyDecision: "PASS",
            verdict: "CLEAN",
            findings: [],
            excludedFiles: [],
            skippedFiles: [],
            yamlConfigErrors: [],
            reusedFromCache: false,
          }
        : await withSpan(
            "scan.execute",
            async (span) => {
              span.setAttribute("secureflow.correlation_id", correlationId);
              span.setAttribute("secureflow.repository_id", repository.full_name);
              span.setAttribute("secureflow.pr_number", pullRequest.number);
              if (pullRequest.head?.sha)
                span.setAttribute("secureflow.head_sha", pullRequest.head.sha);
              span.setAttribute("secureflow.files_scanned", fileChanges.length);

              const res = await processScanJob(scanJobData, undefined, {
                assertExecution,
                report: false,
                persist: false,
                enrich: false,
                deterministicOnly: deterministicOnlyMode,
              } as any);

              span.setAttribute("secureflow.findings_count", res.findings.length);
              span.setAttribute("secureflow.cache_hit", Boolean(res.reusedFromCache));
              return res;
            },
            { parentContext },
          );
    const scanExecuteMs = Math.max(0, Date.now() - scanExecuteStartedAt);
    const findings: any[] = [...scanResult.findings, ...commitEmailFindings, ...prMetadataFindings];

    // Attach a stable content fingerprint to every finding so triage decisions
    // can be keyed off it and survive the latest-wins re-scan. When the repo
    // isn't in our DB there's nothing to triage against, so use an empty id.
    findings.forEach((f: any) => {
      f.fingerprint = computeFingerprint(dbRepo?.id ?? "", f.fileLocation, f.type, f.codeSnippet);
    });

    // Fingerprints the user has dismissed (false positive / ignored) for this
    // repo. These must not BLOCK the PR or inflate the risk score, even though
    // the scanner keeps re-detecting them on each push.
    const suppressedFingerprints = new Set<string>();
    if (dbRepo) {
      const now = new Date();
      await handleExpiredDismissals(dbRepo.id, findings, now, {
        prismaClient: prisma,
        repoFullName: dbRepo.fullName,
        userId,
      });

      const dismissed = await prisma.findingTriage.findMany({
        where: {
          repositoryId: dbRepo.id,
          ...activeSuppressionWhere(now),
        },
        select: { fingerprint: true },
      });
      dismissed.forEach((t: { fingerprint: string }) => suppressedFingerprints.add(t.fingerprint));
    }

    // Findings that still count toward enforcement — everything the user hasn't
    // dismissed. The full `findings` list is still persisted below (with its
    // fingerprint) so the dashboard can show dismissed items and left-join triage.
    const taggedFindings =
      activePolicies.length > 0 ? tagShadowFindings(findings, activePolicies) : findings;
    const nonDismissedFindings = taggedFindings.filter(
      (f: any) => !suppressedFingerprints.has(f.fingerprint),
    );

    // Organization / Installation-wide suppression rules (#1891)
    let activeFindings = nonDismissedFindings;
    let ruleSuppressedFindings: any[] = [];
    try {
      const activeRules = await getActiveSuppressionRules(new Date());
      if (activeRules.length > 0) {
        const suppressionEval = evaluateSuppressionRules(
          nonDismissedFindings,
          activeRules,
          dbRepo?.id ?? String(repository.id),
          new Date(),
        );
        activeFindings = suppressionEval.activeFindings;
        ruleSuppressedFindings = suppressionEval.suppressedFindings;

        if (suppressionEval.ruleMatches.length > 0) {
          await recordSuppressionRuleEvents(
            suppressionEval.ruleMatches.map((m) => ({
              ruleId: m.rule.id,
              repositoryId: dbRepo?.id ?? String(repository.id),
              findingFingerprint: m.finding.fingerprint,
              fileLocation: m.finding.fileLocation,
            })),
          );
        }
      }
    } catch (err: any) {
      assertExecution();
      log.error("[Worker] Failed evaluating suppression rules:", {
        error: err?.message,
      });
    }

    // Enrich and post ONLY the active findings: a finding the user dismissed
    // (FALSE_POSITIVE / IGNORED) must not be re-sent to the AI (wasted Groq
    // spend) nor re-posted as a PR comment on every re-scan.
    // When monthly token budget is exhausted in deterministic-only mode (#2135),
    // skip AI explanation calls and retain masked deterministic descriptions/guidance.
    const llmEnrichStartedAt = Date.now();
    await assertLatestHead();
    const enrichedFindings = deterministicOnlyMode
      ? activeFindings.map((finding: any) => ({
          ...finding,
          explanation: maskFindingText(
            finding.description || "Detected by deterministic security rules.",
          ),
          remediation: maskFindingText(
            finding.remediation ||
              finding.guidance ||
              "Review and remediate according to your security policy.",
          ),
          promptInjectionSuspected: false,
        }))
      : await mapWithConcurrency(
          activeFindings,
          AI_EXPLANATION_CONCURRENCY,
          async (finding: any) => {
            if (isPrMetadataLocation(finding.fileLocation)) {
              return {
                ...finding,
                explanation: maskFindingText(
                  finding.description || "Detected by deterministic secret scanner.",
                ),
                remediation: maskFindingText(
                  finding.remediation ||
                    "Revoke and rotate the exposed credential immediately, and remove it from PR metadata.",
                ),
                promptInjectionSuspected: false,
              };
            }
            await assertLatestHead();
            if (
              finding.ruleId === COMMIT_EMAIL_PRIVACY_RULE_ID &&
              typeof finding.explanation === "string" &&
              typeof finding.remediation === "string"
            ) {
              return {
                ...finding,
                explanation: maskFindingText(finding.explanation),
                remediation: maskFindingText(finding.remediation),
                promptInjectionSuspected: false,
              };
            }
            const aiResponse = await withSpan(
              "llm.request",
              async (span) => {
                span.setAttribute("secureflow.correlation_id", correlationId);
                span.setAttribute("llm.finding_type", finding.type);
                span.setAttribute("llm.severity", finding.severity);
                return await developerReceivesAISecurityExplanations({
                  findingType: finding.type,
                  severity: finding.severity,
                  description: finding.description,
                  fileLocation: finding.fileLocation,
                  codeSnippet: finding.codeSnippet || "",
                });
              },
              { parentContext },
            );
            return {
              ...finding,
              // Redacted before anything else touches them. These two fields are
              // generated after the scanner has finished, so they never passed
              // through maskSecrets — and they go straight into a pull request
              // comment and into Postgres. Remediation text is the worst case:
              // its natural shape is to quote the offending line back at you
              // ("move DB_PASSWORD=… into an environment variable"), and on a
              // public repository that comment is world-readable (#591).
              explanation: maskFindingText(aiResponse.explanation),
              remediation: maskFindingText(aiResponse.remediationSuggestions),
              // Layer 4 (UI surfacing): carry the injection flag through to the PR comment
              // and dashboard so reviewers are warned when the AI narrative may be unreliable.
              promptInjectionSuspected: aiResponse.promptInjectionSuspected,
            };
          },
        );

    // The full list is still persisted (active + dismissed) so the dashboard
    // can show dismissed items via the triage left-join. Dismissed findings
    // are stored as-is (no AI enrichment) — enrichment is reserved for the
    // active findings above.
    const llmMs = scanExecuteMs + Math.max(0, Date.now() - llmEnrichStartedAt);
    const scoredEnriched = scoreAndOrderFindings(enrichedFindings, { changedFiles: fileChanges });
    enrichedFindings.splice(0, enrichedFindings.length, ...scoredEnriched);
    const scoredActive = scoreAndOrderFindings(activeFindings, { changedFiles: fileChanges });

    const suppressedFindings = findings.filter((f: any) =>
      suppressedFingerprints.has(f.fingerprint),
    );
    const findingsToPersist = [
      ...enrichedFindings,
      ...suppressedFindings,
      ...ruleSuppressedFindings,
    ];

    // Base-branch gate configuration was loaded early during PR filtering;
    // apply any valid repository .secureflow.yml minimum blocking severity override.
    gateConfig = applyYamlBlockingSeverity(
      gateConfig,
      (scanResult as { yamlConfig?: Parameters<typeof applyYamlBlockingSeverity>[1] }).yamlConfig,
    );

    const prLabelsForGate = Array.isArray(pullRequest?.labels)
      ? pullRequest.labels
          .map((l: unknown) =>
            typeof l === "string"
              ? l
              : l && typeof l === "object" && typeof (l as { name?: unknown }).name === "string"
                ? (l as { name: string }).name
                : "",
          )
          .filter(Boolean)
      : [];
    const prGateContext = {
      author: typeof pullRequest?.user?.login === "string" ? pullRequest.user.login : "",
      labels: prLabelsForGate,
      branch:
        (typeof pullRequest?.head?.ref === "string" && pullRequest.head.ref) ||
        (typeof pullRequest?.base?.ref === "string" && pullRequest.base.ref) ||
        "",
    };

    let monorepoEvaluations: MonorepoPackageEvaluation[] = [];
    try {
      const baseRefName = pullRequest.base?.ref;
      if (
        baseRefName &&
        fileChanges.length > 0 &&
        typeof (octokit as any)?.rest?.repos?.getContent === "function"
      ) {
        const monoRes = await loadMonorepoPackagesFromBase(
          octokit as unknown as IgnoreConfigClient,
          {
            owner: repository.owner.login,
            repo: repository.name,
            baseRef: baseRefName,
            files: fileChanges,
            repoDefaultConfig: gateConfig,
          },
        );
        if (monoRes.isMonorepo) {
          monorepoEvaluations = evaluateMonorepoPackageGates(monoRes, scoredActive);
        }
      }
    } catch {
      // Non-fatal fallback to repository-wide decision
    }

    const gateEvalDetails =
      monorepoEvaluations.length > 0
        ? null
        : iq.evaluateFindingsWithDetails(scoredActive, gateConfig, prGateContext);
    const decision =
      monorepoEvaluations.length > 0
        ? aggregatePackageDecisions(monorepoEvaluations)
        : gateEvalDetails!.decision;

    if (userId) {
      assertExecution();
      await prisma.auditLog.create({
        data: sanitizeAuditLogInput({
          userId: userId,
          action: scanResult.reusedFromCache
            ? "Policy Evaluation (reused from cache)"
            : "Policy Evaluation",
          resource: `${repository.full_name}#${pullRequest.number}`,
          decision: decision,
          metadata: {
            correlationId,
            deliveryId,
            findingsCount: activeFindings.length,
            suppressedCount: findings.length - activeFindings.length,
            ...buildInlineSuppressionAuditMetadata({
              suppressedFindings: scanner.lastSuppressionResult?.suppressedFindings ?? [],
              rejectedSuppressions: scanner.lastSuppressionResult?.rejectedSuppressions ?? [],
            }),
            reusedFromCache: scanResult.reusedFromCache ?? false,
            cacheHit: scanResult.reusedFromCache ?? false,
            cacheStatus: scanResult.reusedFromCache ? "reused from cache" : "fresh scan",
            deterministicOnly: deterministicOnlyMode,
            aiAnalysisSkipped: deterministicOnlyMode,
            trigger: isRerun ? "manual_rerun" : "webhook",
            modelUsed:
              (scanResult as { modelUsed?: string | null }).modelUsed ??
              scanner.lastModelUsed ??
              null,
          },
        }),
      });
    }

    const gateSummary = formatGateSummaryLine(gateConfig);
    const gateExprErrorNotice = formatGateExpressionErrorsNotice(gateConfig?.expressionErrors);
    const cacheNotice = scanResult.reusedFromCache
      ? "♻️ Cached scan result reused (identical diff and active policy set)."
      : undefined;
    const yamlWarningNotice =
      scanResult.yamlConfigErrors && scanResult.yamlConfigErrors.length > 0
        ? "⚠️ Invalid `.secureflow.yml` configuration on the base branch; fell back to dashboard policies."
        : undefined;
    const combinedNotice =
      [
        gateSummary,
        gateExprErrorNotice,
        cacheNotice,
        yamlWarningNotice,
        budgetNotice,
        coverageNotice,
      ]
        .filter(Boolean)
        .join("\n\n") || undefined;
    const analyzedFilesCount = scanResult.scannedFiles ?? fileChanges.length;
    const zeroReason =
      scanResult.zeroScanReason ||
      (analyzedFilesCount === 0
        ? getZeroScanReason(pullRequestFilesResult.files, scanJobData.customIgnores)
        : undefined);

    const seenSkipped = new Set<string>();
    const workerSkippedFiles: Array<{ filename: string; reason: string }> = [];
    for (const item of [
      ...((pullRequestFilesResult.unscannedFiles as
        Array<{ filename: string; reason: string }> | undefined) || []),
      ...((scanResult.skippedFiles as Array<{ filename: string; reason: string }> | undefined) ||
        []),
      ...((scanner.lastSkippedFiles as Array<{ filename: string; reason: string }> | undefined) ||
        []),
    ]) {
      if (item && item.filename && !seenSkipped.has(item.filename)) {
        seenSkipped.add(item.filename);
        workerSkippedFiles.push(item);
      }
    }
    const isPartialScan =
      Boolean(coverageNotice) ||
      Boolean((scanResult as any).isPartial) ||
      Boolean((scanResult as any).timedOut) ||
      workerSkippedFiles.length > 0;
    const unscannedFilesList = workerSkippedFiles.length > 0 ? workerSkippedFiles : undefined;
    const excludedFilesList = Array.from(
      new Set([
        ...((scanResult as { excludedFiles?: string[] }).excludedFiles ?? []),
        ...(scanner.lastExcludedFiles ?? []),
      ]),
    );

    if (stageTracker) {
      await stageTracker.updateStage("finalizing");
    }

    const postingStartedAt = Date.now();
    await withSpan(
      "check_run.update",
      async (span) => {
        span.setAttribute("secureflow.correlation_id", correlationId);
        span.setAttribute("secureflow.repository_id", repository.full_name);
        span.setAttribute("secureflow.pr_number", pullRequest.number);
        if (pullRequest.head?.sha) span.setAttribute("secureflow.head_sha", pullRequest.head.sha);
        if (activeCheckRunId) span.setAttribute("secureflow.check_run_id", activeCheckRunId);
        span.setAttribute("secureflow.decision", String(decision));
        span.setAttribute("secureflow.findings_count", activeFindings.length);

        await assertLatestHead();

        if (monorepoEvaluations.length > 0) {
          for (let idx = 0; idx < monorepoEvaluations.length; idx++) {
            const pkgEval = monorepoEvaluations[idx]!;
            const pkgNotice = [
              `Monorepo package: \`${pkgEval.packageLabel}\` (config: \`${pkgEval.configPath}\`)`,
              pkgEval.gateSummary,
              combinedNotice,
            ]
              .filter(Boolean)
              .join("\n\n");
            const checkRunResult = await postScanCheckRun(octokit as any, {
              owner: repository.owner.login,
              repo: repository.name,
              headSha: pullRequest.head?.sha,
              checkName: pkgEval.checkRunName,
              decision: pkgEval.decision,
              findingsCount: pkgEval.findings.length,
              fileCount: pkgEval.files.length,
              notice: pkgNotice,
              findings: pkgEval.findings,
              commentableLinesByFile: commentableLines,
              ...(idx === 0 && activeCheckRunId ? { checkRunId: activeCheckRunId } : {}),
              isPartial: isPartialScan,
              unscannedFiles: unscannedFilesList,
              conclusion: isPartialScan ? "neutral" : pkgEval.conclusion,
              repositoryId: dbRepoId,
              pullRequestId: dbPrId,
              ...(traceId ? { traceId } : {}),
            });
            const returnedRunId = (checkRunResult as any)?.data?.id ?? (checkRunResult as any)?.id;
            if (idx === 0 && returnedRunId && typeof returnedRunId === "number") {
              activeCheckRunId = returnedRunId;
              inFlightScan.checkRunId = returnedRunId;
            }
          }
          return null;
        }

        const checkRunResult = await postScanCheckRun(octokit as any, {
          owner: repository.owner.login,
          repo: repository.name,
          headSha: pullRequest.head?.sha,
          decision,
          findingsCount: activeFindings.length,
          fileCount: analyzedFilesCount,
          emptyReason: analyzedFilesCount === 0 ? zeroReason : undefined,
          notice: combinedNotice,
          findings: enrichedFindings,
          commentableLinesByFile: commentableLines,
          checkRunId: activeCheckRunId,
          isPartial: isPartialScan,
          unscannedFiles: unscannedFilesList,
          conclusion: isPartialScan ? "neutral" : undefined,
          repositoryId: dbRepoId,
          pullRequestId: dbPrId,
          ...(gateEvalDetails?.explanation ? { gateExplanation: gateEvalDetails.explanation } : {}),
          ...(traceId ? { traceId } : {}),
        });
        const returnedRunId = (checkRunResult as any)?.data?.id ?? (checkRunResult as any)?.id;
        if (returnedRunId && typeof returnedRunId === "number") {
          activeCheckRunId = returnedRunId;
          inFlightScan.checkRunId = returnedRunId;
        }
        return checkRunResult;
      },
      { parentContext },
    );

    // Publish the same findings to GitHub's Code Scanning UI, so they show
    // up in the PR's "Security" tab without a trip to the dashboard.
    //
    // Deliberately after the check run and deliberately unable to fail the
    // scan: a private repository without Advanced Security answers 403 here,
    // which says nothing about the code that was just scanned. The upload is
    // built from `enrichedFindings` (active findings only) so a finding the
    // user dismissed does not reopen as an alert on the next push.
    //
    // The try/catch covers `buildSarifDocument` as well as the upload:
    // `uploadSarifAnalysis` guards its own request, but the document is
    // built here, and a throw from it would fail a scan job whose check run
    // has already been posted — turning a delivered result into a retry.
    try {
      const sarifOutcome = await withSpan(
        "github.sarif.upload",
        async (sarifSpan) => {
          sarifSpan.setAttribute("secureflow.correlation_id", correlationId);
          sarifSpan.setAttribute("secureflow.repository_id", repository.full_name);
          sarifSpan.setAttribute("secureflow.pr_number", pullRequest.number);
          sarifSpan.setAttribute("secureflow.findings_count", enrichedFindings.length);
          return await uploadSarifAnalysis(octokit as unknown as CodeScanningClient, {
            owner: repository.owner.login,
            repo: repository.name,
            commitSha: pullRequest.head?.sha,
            ref: pullRequestRef(pullRequest.number),
            document: buildSarifDocument(enrichedFindings),
          });
        },
        { parentContext },
      );

      const target = `${sanitize(repository.full_name)}#${sanitize(String(pullRequest.number))}`;

      log.info(
        sarifOutcome.status === "uploaded"
          ? `[Worker] Uploaded SARIF for ${target}`
          : `[Worker] Skipped SARIF upload for ${target}: ${sanitize(sarifOutcome.reason)}`,
      );
    } catch (err) {
      assertExecution();
      log.info(
        `[Worker] SARIF upload errored for ${sanitize(repository.full_name)}: ${sanitize(
          err instanceof Error ? err.message : String(err),
        )}`,
      );
    }

    let prCommentFormat: PrCommentFormat = DEFAULT_PR_COMMENT_FORMAT;
    if (userId && typeof (prisma as any)?.user?.findUnique === "function") {
      try {
        const userPref = await (prisma as any).user.findUnique({
          where: { id: userId },
          select: { prCommentFormat: true },
        });
        prCommentFormat = normalizePrCommentFormat(userPref?.prCommentFormat);
      } catch {
        // Keep safe default ("detailed") if user preference lookup fails
      }
    }

    const longLineNotice = formatLongLineSkipNotice(
      (scanResult as { skippedLongLines?: LongLineSummary }).skippedLongLines ??
        scanner.lastLongLineSummary,
    ).trim();

    if (enrichedFindings.length > 0) {
      // Badge rendering comes from `@/lib/severity`. The previous inline
      // ternary only special-cased CRITICAL and HIGH, so LOW and NONE findings
      // were both labelled "🟡 MEDIUM" in the pull request comment — the report
      // overstated the severity of the least severe findings.

      // Findings with a diff-anchored line become inline review comments; the
      // rest fall back into the summary body so nothing is ever lost.
      // Incorporates GitHub ```suggestion blocks when enabled for the repository (#2005).
      const suggestionsConfig = resolveSuggestionsConfig(gateConfig);
      // Opt-in (SECUREFLOW_AI_PATCH_SUGGESTIONS=true): a few AI patches, capped per run, can
      // replace the remediation-text suggestion. Off by default; failures change nothing (#1709).
      let findingsForInline: typeof enrichedFindings = enrichedFindings;
      const aiPatchConfig = resolveAiPatchSuggestionsConfig();
      if (suggestionsConfig.enabled && aiPatchConfig.enabled) {
        const aiPatches = await attachAiPatchSuggestions(enrichedFindings, {
          config: aiPatchConfig,
          maxSuggestions: suggestionsConfig.maxSuggestions,
          commentableLinesByFile: commentableLines,
          // Loaded lazily so the provider stack is only pulled in when the feature is on.
          generate: async (input) =>
            (await import("@/ai/flows/generate-remediation-patch")).generateRemediationPatchFlow(
              input,
            ),
          beforeCall: assertExecution,
          log: (message) => log.info(`[AI-PATCH] ${sanitize(message)}`),
        });
        findingsForInline = aiPatches.findings as typeof enrichedFindings;
        log.info(
          `[AI-PATCH] ${aiPatches.patchesAttached}/${aiPatches.callsMade} provider calls produced a suggestion`,
        );
      }
      const { inlineComments, summaryFindings } = buildInlineReviewComments(
        findingsForInline,
        commentableLines,
        { suggestionsConfig },
      );

      const scanTime = new Date().toISOString();
      let previouslyNotifiedCriticalFingerprints: Set<string> | undefined;
      if (dbRepo && pullRequest?.id != null) {
        try {
          previouslyNotifiedCriticalFingerprints = await loadPreviouslyNotifiedCriticalFingerprints(
            prisma,
            pullRequest.id,
            enrichedFindings,
          );
        } catch (err) {
          log.warn(
            `[WORKER] Failed to look up prior CRITICAL findings for mention deduplication: ${sanitize(
              err instanceof Error ? err.message : String(err),
            )}`,
          );
        }
      }

      const summaryInput = (findings: ScanReportFinding[], includeCriticalMentions = true) => ({
        findings,
        totalFindings: enrichedFindings.length,
        inlineCount: prCommentFormat === "compact" ? 0 : inlineComments.length,
        commentFormat: prCommentFormat,
        coverageNotice:
          [budgetNotice, coverageNotice, longLineNotice || null].filter(Boolean).join("\n\n") ||
          undefined,
        unscannedFiles: unscannedFilesList,
        excludedFiles: excludedFilesList.length > 0 ? excludedFilesList : undefined,
        suppressedFindings: scanner.lastSuppressionResult?.suppressedFindings,
        rejectedSuppressions: scanner.lastSuppressionResult?.rejectedSuppressions,
        previouslyDismissedCount: suppressedFindings.length,
        ruleSuppressedCount: ruleSuppressedFindings.length,
        commitSha: pullRequest.head?.sha,
        scanTime,
        expiredIgnoreRules: scanResult.expiredIgnoreRules,
        activePresets: scanResult.activePresets,
        defaultSkippedCount: scanResult.defaultSkippedCount,
        ...(includeCriticalMentions
          ? {
              prAuthor: pullRequest?.user?.login,
              allFindings: enrichedFindings,
              previouslyNotifiedCriticalFingerprints,
            }
          : {}),
      });

      // Try to post the anchored findings as an inline review. If that fails
      // (e.g. a line slipped past the guard), fall back to a summary comment
      // that contains every finding so a bad line never breaks the webhook.
      let inlinePosted = false;
      if (inlineComments.length > 0 && prCommentFormat !== "compact") {
        try {
          await assertLatestHead();
          const reviewResult = await withSpan(
            "github.review.write",
            async (reviewSpan) => {
              reviewSpan.setAttribute("secureflow.correlation_id", correlationId);
              reviewSpan.setAttribute("secureflow.repository_id", repository.full_name);
              reviewSpan.setAttribute("secureflow.pr_number", pullRequest.number);
              reviewSpan.setAttribute("secureflow.inline_comments_count", inlineComments.length);
              return await postSuggestedChangesReview(octokit, {
                owner: repository.owner.login,
                repo: repository.name,
                pullNumber: pullRequest.number,
                commitId: pullRequest.head?.sha,
                body: renderScanReportSummary(summaryInput(summaryFindings, false)),
                comments: inlineComments,
              });
            },
            { parentContext },
          );
          inlinePosted = reviewResult.success;
        } catch (err: any) {
          assertExecution();
          log.error(
            `[REVIEW] Failed to post inline review comments, falling back to summary comment: ${sanitize(err.message)}`,
            { error: err?.message },
          );
        }
      }

      await assertLatestHead();

      const yamlConfigErrorNotice =
        scanResult.yamlConfigErrors && scanResult.yamlConfigErrors.length > 0
          ? formatYamlConfigErrorSection(scanResult.yamlConfigErrors)
          : "";
      const renderedReportBody = await renderScanReportWithBaseOwners(
        octokit,
        {
          owner: repository.owner.login,
          repo: repository.name,
          baseRef: pullRequest.base?.sha || pullRequest.base?.ref,
        },
        summaryInput(inlinePosted ? summaryFindings : enrichedFindings),
        inlinePosted ? inlineComments.map((comment) => comment.path) : [],
      );

      await withSpan(
        "github.comment.write",
        async (commentSpan) => {
          commentSpan.setAttribute("secureflow.correlation_id", correlationId);
          commentSpan.setAttribute("secureflow.repository_id", repository.full_name);
          commentSpan.setAttribute("secureflow.pr_number", pullRequest.number);
          commentSpan.setAttribute("secureflow.comment_kind", "findings_report");
          commentSpan.setAttribute("secureflow.findings_count", enrichedFindings.length);
          await upsertSecureFlowComment(octokit, {
            owner: repository.owner.login,
            repo: repository.name,
            issueNumber: pullRequest.number,
            commentId: pendingComment?.data.id,
            body: yamlConfigErrorNotice
              ? `${renderedReportBody}\n\n${yamlConfigErrorNotice}`
              : renderedReportBody,
          });
        },
        { parentContext },
      );

      if (userId) {
        assertExecution();
        await prisma.auditLog.create({
          data: sanitizeAuditLogInput({
            userId: userId,
            action: "PR Comment Posted",
            resource: `${repository.full_name}#${pullRequest.number}`,
            metadata: {
              correlationId,
              deliveryId,
              commentType: "AI Security Report",
              findingsReported: enrichedFindings.length,
              inlineComments: inlinePosted ? inlineComments.length : 0,
            },
          }),
        });
      }
    } else if (analyzedFilesCount === 0) {
      const cleanDismissedNotice =
        suppressedFindings.length > 0
          ? `\n\n🛡️ **${suppressedFindings.length} previously dismissed** finding(s) were suppressed for this repository.`
          : "";

      const cleanRuleNotice =
        ruleSuppressedFindings.length > 0
          ? `\n\n🛡️ **${ruleSuppressedFindings.length}** finding(s) were suppressed by installation suppression rule(s).`
          : "";

      const cleanExpiredNotice =
        scanResult.expiredIgnoreRules && scanResult.expiredIgnoreRules.length > 0
          ? `\n\n### ⚠️ Expired Ignore Rules (${scanResult.expiredIgnoreRules.length})\n\n` +
            scanResult.expiredIgnoreRules
              .map(
                (r) =>
                  `- ⚠️ ignore rule \`${r.pattern}\` expired on ${r.expires}${
                    r.reason ? ` — reason: ${r.reason}` : ""
                  }`,
              )
              .join("\n")
          : "";

      const cleanDefaultNotice =
        scanResult.defaultSkippedCount && scanResult.defaultSkippedCount > 0
          ? `\n\nℹ️ **${scanResult.defaultSkippedCount} file${scanResult.defaultSkippedCount === 1 ? "" : "s"}** skipped by default ignore patterns.`
          : "";

      const unscannedSummary =
        unscannedFilesList && unscannedFilesList.length > 0
          ? renderUnscannedFilesSection(unscannedFilesList).trimEnd()
          : null;
      const excludedSummary =
        excludedFilesList.length > 0
          ? renderExcludedFilesSection(excludedFilesList).trimEnd()
          : null;

      const yamlConfigErrorNotice =
        scanResult.yamlConfigErrors && scanResult.yamlConfigErrors.length > 0
          ? formatYamlConfigErrorSection(scanResult.yamlConfigErrors)
          : "";

      const emptyBody = formatZeroScanComment(zeroReason ?? "no changed files", {
        commitSha: pullRequest.head?.sha,
        cleanDismissedNotice,
        cleanRuleNotice,
        cleanExpiredNotice,
        defaultSkippedNotice:
          scanResult.defaultSkippedCount && scanResult.defaultSkippedCount > 0
            ? `ℹ️ **${scanResult.defaultSkippedCount} file${scanResult.defaultSkippedCount === 1 ? "" : "s"}** skipped by default ignore patterns.`
            : undefined,
        coverageNotice:
          [
            budgetNotice,
            coverageNotice,
            unscannedSummary,
            excludedSummary,
            yamlConfigErrorNotice || null,
          ]
            .filter(Boolean)
            .join("\n\n") || undefined,
      });

      await assertLatestHead();

      await withSpan(
        "github.comment.write",
        async (commentSpan) => {
          commentSpan.setAttribute("secureflow.correlation_id", correlationId);
          commentSpan.setAttribute("secureflow.repository_id", repository.full_name);
          commentSpan.setAttribute("secureflow.pr_number", pullRequest.number);
          commentSpan.setAttribute("secureflow.comment_kind", "zero_analyzed_files");
          await upsertSecureFlowComment(octokit, {
            owner: repository.owner.login,
            repo: repository.name,
            issueNumber: pullRequest.number,
            commentId: pendingComment?.data.id,
            body: emptyBody,
            onlyIfExists: !commentOnClean,
          });
        },
        { parentContext },
      );
    } else {
      const cleanPresetsNotice =
        scanResult.activePresets && scanResult.activePresets.length > 0
          ? `\n\n### 🧩 Active Framework Presets (${scanResult.activePresets.length})\n\n` +
            scanResult.activePresets
              .map((p) => `- **${p.name}** (\`${p.id}\` — ${p.framework})`)
              .join("\n")
          : "";

      const yamlConfigErrorNotice =
        scanResult.yamlConfigErrors && scanResult.yamlConfigErrors.length > 0
          ? formatYamlConfigErrorSection(scanResult.yamlConfigErrors)
          : "";

      const cleanBody = renderCleanScanComment({
        analyzedFilesCount,
        commitSha: pullRequest.head?.sha,
        scanTime,
        commentFormat: prCommentFormat,
        previouslyDismissedCount: suppressedFindings.length,
        ruleSuppressedCount: ruleSuppressedFindings.length,
        suppressedFindings: scanner.lastSuppressionResult?.suppressedFindings,
        rejectedSuppressions: scanner.lastSuppressionResult?.rejectedSuppressions,
        expiredIgnoreRules: scanResult.expiredIgnoreRules,
        defaultSkippedCount: scanResult.defaultSkippedCount,
        unscannedFiles: unscannedFilesList,
        excludedFiles: excludedFilesList.length > 0 ? excludedFilesList : undefined,
        // A clean result on a partial scan must say so — this is exactly the
        // case where silent truncation was most misleading.
        coverageNotice:
          [
            budgetNotice,
            coverageNotice,
            longLineNotice || null,
            yamlConfigErrorNotice || null,
            cleanPresetsNotice ? cleanPresetsNotice.trim() : null,
          ]
            .filter(Boolean)
            .join("\n\n") || undefined,
      });

      await assertLatestHead();

      await withSpan(
        "github.comment.write",
        async (commentSpan) => {
          commentSpan.setAttribute("secureflow.correlation_id", correlationId);
          commentSpan.setAttribute("secureflow.repository_id", repository.full_name);
          commentSpan.setAttribute("secureflow.pr_number", pullRequest.number);
          commentSpan.setAttribute("secureflow.comment_kind", "clean_report");
          await upsertSecureFlowComment(octokit, {
            owner: repository.owner.login,
            repo: repository.name,
            issueNumber: pullRequest.number,
            commentId: pendingComment?.data.id,
            body: cleanBody,
            onlyIfExists: !commentOnClean,
          });
        },
        { parentContext },
      );
    }

    const statusLabelsConfig = resolveStatusLabelsConfig(gateConfig, {
      statusLabelsEnabled:
        (dbRepo as { statusLabelsEnabled?: boolean | null } | null)?.statusLabelsEnabled ?? null,
    });
    const shouldSyncStatusLabels = statusLabelsConfig.enabled && pullRequest.number > 0;

    const prReviewConfig = resolvePullRequestReviewConfig(gateConfig as any, {
      requestChangesOnCritical: (dbRepo as any)?.requestChangesOnCritical,
    });
    const shouldSyncPrReview =
      prReviewConfig.enabled && typeof (octokit as any)?.rest?.pulls?.createReview === "function";

    const reviewEval = shouldSyncPrReview
      ? shouldRequestChangesForScan({
          config: prReviewConfig,
          decision,
          findings: enrichedFindings,
          isOverridden: Boolean((scanResult as { isOverridden?: boolean }).isOverridden),
        })
      : null;

    if (shouldSyncStatusLabels || shouldSyncPrReview) {
      await assertLatestHead();

      if (shouldSyncStatusLabels) {
        await withSpan(
          "github.labels.sync",
          async (labelSpan) => {
            labelSpan.setAttribute("secureflow.correlation_id", correlationId);
            labelSpan.setAttribute("secureflow.repository_id", repository.full_name);
            labelSpan.setAttribute("secureflow.pr_number", pullRequest.number);
            await syncPullRequestStatusLabels({
              client: octokit as any,
              owner: repository.owner.login,
              repo: repository.name,
              prNumber: pullRequest.number,
              decision,
              findingsCount: activeFindings.length,
              isPartial: isPartialScan,
              config: statusLabelsConfig,
            });
          },
          { parentContext },
        );
      }

      if (shouldSyncPrReview && reviewEval) {
        await withSpan(
          "github.review.sync",
          async (reviewSpan) => {
            reviewSpan.setAttribute("secureflow.correlation_id", correlationId);
            reviewSpan.setAttribute("secureflow.repository_id", repository.full_name);
            reviewSpan.setAttribute("secureflow.pr_number", pullRequest.number);
            await syncPullRequestReview({
              client: octokit as any,
              owner: repository.owner.login,
              repo: repository.name,
              prNumber: pullRequest.number,
              isBlocked: reviewEval.shouldBlockReview,
              findingsCount: reviewEval.matchingFindingsCount,
              config: prReviewConfig,
              headSha: pullRequest.head?.sha,
            });
          },
          { parentContext },
        );
      }
    }

    const postingMs = Math.max(0, Date.now() - postingStartedAt);

    if (dbRepo) {
      await assertLatestHead();
      // Authorship is written on both halves. `create` is the obvious one;
      // `update` is what matters more right now, because every row this
      // worker has already written has `authorLogin = NULL`, and
      // `aggregateContributors` scopes all eight of its queries with
      // `{ authorLogin: { not: null } }`. Without the update those rows stay
      // invisible to the leaderboard forever rather than being backfilled by
      // the next push (#702, and the reported symptom in #696).
      //
      // `state` comes from `buildPullRequestFacts`, not from
      // `normalizePrStateEnum(pull_request.state)`: GitHub only ever sets
      // that field to "open" or "closed", so the old call could not produce
      // MERGED for any payload at all.
      const prFacts = buildPullRequestFacts(pullRequest);
      const dbPr = await prisma.pullRequest.upsert({
        where: { githubId: BigInt(pullRequest.id) },
        update: {
          ...pullRequestUpdateData(prFacts),
          status: normalizePrStatusEnum(decision),
        },
        create: {
          githubId: BigInt(pullRequest.id),
          prNumber: pullRequest.number,
          title: prFacts.title,
          state: prFacts.state,
          status: normalizePrStatusEnum(decision),
          authorLogin: prFacts.authorLogin,
          authorAvatarUrl: prFacts.authorAvatarUrl,
          repositoryId: dbRepo.id,
        },
      });

      dbPrId = dbPr.id; // Capture the DB ID for the lock record

      // Risk score ignores dismissed and shadow-mode findings so neither
      // inflates the stored score or the Check Run conclusion.
      const riskScore = totalRiskScore(
        partitionEnforcedAndShadowFindings(activeFindings).enforced as Array<{ severity: unknown }>,
      );

      const persistedScanRecord = await withSpan(
        "db.write",
        async (span) => {
          span.setAttribute("secureflow.correlation_id", correlationId);
          span.setAttribute("secureflow.repository_id", repository.full_name);
          span.setAttribute("secureflow.pr_number", pullRequest.number);
          if (pullRequest.head?.sha) span.setAttribute("secureflow.head_sha", pullRequest.head.sha);
          span.setAttribute("secureflow.findings_persisted", findingsToPersist.length);
          span.setAttribute("secureflow.risk_score", riskScore);
          span.setAttribute("secureflow.policy_decision", normalizePolicyDecisionEnum(decision));

          const stageTimings = {
            diffFetchMs,
            llmMs,
            postingMs,
            totalMs: Math.max(0, Date.now() - scanPipelineStartedAt),
          };
          const scanGateConfig = attachScanCacheMetadata(
            isPartialScan
              ? {
                  ...gateConfig,
                  isPartialScan: true,
                  isPartial: true,
                  skippedFiles: workerSkippedFiles.map((f: any) =>
                    typeof f === "string" ? f : f.filename,
                  ),
                  stageTimings,
                }
              : {
                  ...gateConfig,
                  stageTimings,
                },
            {
              reusedFromCache: Boolean(scanResult.reusedFromCache),
              cacheStats: (scanResult as any).cacheStats,
            },
          );

          assertExecution();
          const scanCompletedAt = new Date();
          const durationMs = computeScanDurationMs(scanStartedAt, scanCompletedAt);
          const usageFields = normalizeTokenUsageFields(scanResult.tokensUsed);
          await assertLatestHead();

          return await prisma.scanResult.create({
            data: {
              pullRequestId: dbPr.id,
              headSha: pullRequest.head?.sha,
              gateConfig: scanGateConfig,
              reusedFromCache: Boolean(scanResult.reusedFromCache),
              ...((scanResult as any).hunkHashes && (scanResult as any).hunkHashes.length > 0
                ? { hunkHashes: (scanResult as any).hunkHashes }
                : {}),
              riskScore,
              policyDecision: normalizePolicyDecisionEnum(decision),
              startedAt: scanStartedAt,
              completedAt: scanCompletedAt,
              durationMs,
              promptTokens: usageFields.promptTokens,
              completionTokens: usageFields.completionTokens,
              totalTokens: usageFields.totalTokens,
              ...(((scanResult as { modelUsed?: string | null }).modelUsed ?? scanner.lastModelUsed)
                ? {
                    modelUsed:
                      (scanResult as { modelUsed?: string | null }).modelUsed ??
                      scanner.lastModelUsed,
                  }
                : {}),
              promptVersion:
                (scanner as { lastPromptVersion?: string }).lastPromptVersion ??
                SCANNER_PROMPT_VERSION,
              findings: {
                create: findingsToPersist.map((f: any) => {
                  const encrypted = encryptFinding({
                    codeSnippet: f.codeSnippet || null,
                    explanation: f.explanation || null,
                  });
                  const { cwe: resolvedCweId, owaspCategory: resolvedOwasp } =
                    resolveFindingCategories({
                      cwe: f.cwe,
                      owaspCategory: f.owaspCategory,
                      policyName: f.policyName,
                      policy: f.policy,
                      ruleId: f.ruleId,
                      type: f.type,
                      explanation: f.explanation,
                      description: f.description,
                      codeSnippet: f.codeSnippet,
                      fileLocation: f.fileLocation,
                      complianceTags: f.complianceTags,
                    });
                  return {
                    type: normalizeFindingTypeEnum(f.type),
                    // `toStoredSeverity`, not `normalizeSeverity`: the latter can return
                    // 'NONE' (for a scanner answer of clean/pass/ok/unknown) and 'NONE' is
                    // not a `FindingSeverity` member, so the insert fails outright (#686).
                    severity: toStoredSeverity(f.severity),
                    fileLocation: f.fileLocation,
                    lineStart: typeof f.lineStart === "number" ? f.lineStart : null,
                    lineEnd: typeof f.lineEnd === "number" ? f.lineEnd : null,
                    codeSnippet: encrypted.codeSnippet || null,
                    explanation: encrypted.explanation || null,
                    remediation: f.remediation || null,
                    promptInjectionSuspected: Boolean(f.promptInjectionSuspected),
                    fingerprint: f.fingerprint || "",
                    cwe: resolvedCweId,
                    owaspCategory: resolvedOwasp,
                    confidence: confidenceSchema.parse(f.confidence ?? DEFAULT_CONFIDENCE),
                    confidenceReason:
                      typeof f.confidenceReason === "string" && f.confidenceReason.trim()
                        ? f.confidenceReason.trim()
                        : null,
                    complianceTags: Array.from(
                      new Set([
                        ...(Array.isArray(f.complianceTags) ? f.complianceTags : []),
                        ...riskContextComplianceTags(f.riskSignals),
                      ]),
                    ),
                    encryptionKeyId: encrypted.encryptionKeyId || null,
                    promptVersion:
                      typeof f.promptVersion === "string" && f.promptVersion.trim()
                        ? f.promptVersion.trim()
                        : ((scanner as { lastPromptVersion?: string }).lastPromptVersion ??
                          SCANNER_PROMPT_VERSION),
                    ...(f.isShadow ? { isShadow: true } : {}),
                    ...(f.shadowPolicyId ? { shadowPolicyId: f.shadowPolicyId } : {}),
                    ...(f.shadowPolicyName ? { shadowPolicyName: f.shadowPolicyName } : {}),
                  };
                }),
              },
            },
          });
        },
        { parentContext },
      );

      const persistedScanRecordId = (persistedScanRecord as { id?: string } | null)?.id;
      if (
        persistedScanRecordId &&
        activeCheckRunId &&
        typeof octokit?.rest?.checks?.update === "function" &&
        typeof buildCheckRunDetailsUrl === "function" &&
        typeof buildScanCheckRunOutput === "function"
      ) {
        const scanDetailsUrl = buildCheckRunDetailsUrl({
          scanResultId: persistedScanRecordId,
          pullRequestId: dbPr.id,
          repositoryId: dbRepo.id,
        });
        if (scanDetailsUrl) {
          try {
            const builtWithScanUrl = buildScanCheckRunOutput({
              decision,
              findingsCount: activeFindings.length,
              fileCount: analyzedFilesCount,
              emptyReason: analyzedFilesCount === 0 ? zeroReason : undefined,
              notice: combinedNotice,
              findings: enrichedFindings,
              commentableLinesByFile: commentableLines,
              isPartial: isPartialScan,
              unscannedFiles: unscannedFilesList,
              conclusion: isPartialScan ? "neutral" : undefined,
              detailsUrl: scanDetailsUrl,
              ...(traceId ? { traceId } : {}),
            });
            await octokit.rest.checks.update({
              owner: repository.owner.login,
              repo: repository.name,
              check_run_id: activeCheckRunId,
              name: SCAN_CHECK_NAME,
              head_sha: pullRequest.head?.sha,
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

      await syncFindingLifecycle({
        repositoryId: (dbRepo?.id || repository.id).toString(),
        pullRequestId: dbPr.id,
        headSha: pullRequest.head?.sha,
        currentFindings: findings,
        userId,
        repoFullName: repository.full_name,
      }).catch((err: any) => {
        log.warn(
          `[WORKER] Failed to sync finding lifecycle: ${sanitize(err?.message || String(err))}`,
        );
      });

      // A resolved secret that is detected again is open again, and any rotation
      // confirmation no longer holds (#2466).
      await reopenReintroducedSecrets({
        repositoryId: (dbRepo?.id || repository.id).toString(),
        currentFindings: findings,
        userId,
        repoFullName: repository.full_name,
      }).catch((err: any) => {
        log.warn(
          `[WORKER] Failed to reopen reintroduced secrets: ${sanitize(err?.message || String(err))}`,
        );
      });

      // Auto-resolve open findings from earlier scans of this PR that are now gone (#1869)
      const autoResolveRes = await autoResolveFixedFindings({
        repositoryId: (dbRepo?.id || repository.id).toString(),
        pullRequestId: dbPr.id,
        headSha: pullRequest.head?.sha,
        currentFindings: findings,
        fileChanges,
        isPartialScan,
        userId,
        repoFullName: repository.full_name,
      }).catch((err: any) => {
        log.warn(
          `[WORKER] Failed to auto-resolve fixed findings: ${sanitize(err?.message || String(err))}`,
        );
        return null;
      });

      if (
        userId &&
        autoResolveRes?.resolvedFingerprints &&
        autoResolveRes.resolvedFingerprints.length > 0
      ) {
        await resolveIncidentAlerts({
          userId,
          repositoryId: (dbRepo?.id || repository.id).toString(),
          repositoryFullName: repository.full_name,
          fingerprints: autoResolveRes.resolvedFingerprints,
          note: "Finding auto-resolved after disappearing in subsequent PR scan.",
        }).catch((err: any) => {
          log.warn(
            `[WORKER] Failed to resolve PagerDuty/Opsgenie alerts: ${sanitize(err?.message || String(err))}`,
          );
        });
      }

      await markSupersededPullRequestFindings({
        db: prisma as any,
        pullRequestId: dbPr.id,
        latestHeadSha: pullRequest.head?.sha,
        excludeScanResultId: (persistedScanRecord as any)?.id,
      }).catch((err: any) => {
        log.warn(
          `[WORKER] Failed to mark superseded PR findings: ${sanitize(err?.message || String(err))}`,
        );
      });

      if (dbRepo?.id) {
        await recalculateRepositoryGradeAfterScan(dbRepo.id);
      }

      // Real-time Slack alert for CRITICAL/HIGH findings (#936). Best-effort
      // and non-throwing, so a Slack outage cannot fail the webhook job or
      // trigger a BullMQ retry of an already-persisted scan. The severity
      // threshold is applied inside the integration.
      if (userId && enrichedFindings.length > 0) {
        try {
          const owner = await prisma.user.findUnique({
            where: { id: userId },
            select: { slackWebhookUrl: true },
          });

          await notifyHighSeverityFindings(owner?.slackWebhookUrl, {
            repositoryFullName: repository.full_name,
            prNumber: pullRequest.number,
            findings: enrichedFindings,
          });

          // Real-time Slack or Discord alert for newly introduced CRITICAL findings
          await dispatchCriticalChatAlert({
            userId,
            repositoryId: repository.id,
            repositoryFullName: repository.full_name,
            pullRequestId: pullRequest.id,
            prNumber: pullRequest.number,
            findings: enrichedFindings,
            currentScanResultId: (persistedScanRecord as any)?.id,
          });

          // Multi-channel chat alerts (Slack, Discord, Teams) matching channel minSeverity (#2357)
          await dispatchScanChatAlerts({
            scanJobId: `webhook-${deliveryId || Date.now()}`,
            deliveryId,
            correlationId,
            userId,
            repositoryFullName: repository.full_name,
            prNumber: pullRequest.number,
            findings: enrichedFindings,
          });

          // On-call incident alerts (PagerDuty Events v2 & Opsgenie) with per-finding dedup (#2841)
          await dispatchIncidentAlerts({
            userId,
            repositoryId: (dbRepo?.id || repository.id).toString(),
            repositoryFullName: repository.full_name,
            prNumber: pullRequest.number,
            findings: enrichedFindings,
          });

          if (decision === "BLOCKED") {
            await notifyBlockedScan({
              scanJobId: `webhook-${deliveryId || Date.now()}`,
              deliveryId,
              correlationId,
              userId,
              repositoryFullName: repository.full_name,
              prNumber: pullRequest.number,
              findings: enrichedFindings,
              decision,
            });
          }
        } catch (err) {
          assertExecution();
          log.error(`[Worker] Slack notification step failed:`, {
            error: err instanceof Error ? err.message : String(err),
          });
        }

        if (!deterministicOnlyMode && !scanResult.reusedFromCache) {
          const tokens = (scanResult as any).tokensUsed;
          if (tokens && tokens.totalTokens > 0) {
            await recordInstallationTokenUsage({
              installationId: instId,
              repositoryId: dbRepo.id,
              pullRequestId: dbPr.id,
              scanResultId: (persistedScanRecord as any)?.id ?? null,
              userId,
              promptTokens: tokens.promptTokens,
              completionTokens: tokens.completionTokens,
              totalTokens: tokens.totalTokens,
              source: "pr-scan",
            }).catch((usageErr) => {
              log.warn("[Worker] Non-blocking token usage recording failed:", {
                error: usageErr instanceof Error ? usageErr.message : String(usageErr),
              });
            });
          }
        }

        // Dispatch generic outbound webhooks (#1866)
        try {
          const commitSha = pullRequest.head?.sha ?? "";
          await dispatchOutboundWebhooksForUser(userId, "scan.completed", () =>
            buildScanCompletedPayload({
              repository: repository.full_name,
              prNumber: pullRequest.number,
              commitSha,
              decision,
              findings: enrichedFindings,
            }),
          );

          if (decision === "BLOCKED") {
            await dispatchOutboundWebhooksForUser(userId, "scan.blocked", () =>
              buildScanBlockedPayload({
                repository: repository.full_name,
                prNumber: pullRequest.number,
                commitSha,
                decision,
                findings: enrichedFindings,
              }),
            );
          }

          for (const finding of enrichedFindings) {
            await dispatchOutboundWebhooksForUser(userId, "finding.created", () =>
              buildFindingCreatedPayload({
                repository: repository.full_name,
                prNumber: pullRequest.number,
                commitSha,
                finding,
              }),
            );
          }
        } catch (whErr) {
          log.error("[Worker] Outbound webhook dispatch failed:", {
            error: whErr instanceof Error ? whErr.message : String(whErr),
          });
        }
      }

      // Real-time voice alert for CRITICAL/HIGH findings (#1307). Best-effort,
      // non-throwing so a Redis failure cannot retry an already-persisted scan.
      if (userId && enrichedFindings.length > 0) {
        const topSeverityFinding =
          enrichedFindings.find((f: any) => f.severity === "CRITICAL") ??
          enrichedFindings.find((f: any) => f.severity === "HIGH");
        if (topSeverityFinding) {
          publishVoiceAlert(userId, {
            repositoryFullName: repository.full_name,
            prNumber: pullRequest.number,
            decision: decision === "BLOCKED" ? "BLOCK" : "REVIEW",
            topSeverity: topSeverityFinding.severity,
            alertId: deliveryId ?? crypto.randomUUID(),
          }).catch((err: unknown) =>
            log.error("[Worker] Voice alert publish failed:", { error: String(err) }),
          );
        }
      }

      if (userId) {
        publishScanStatusEvent(userId, {
          type: "COMPLETED",
          repositoryId: dbRepo.id,
          repositoryFullName: repository.full_name,
          prNumber: pullRequest.number,
          pullRequestId: dbPr.id,
          prTitle: dbPr.title ?? pullRequest.title ?? null,
          status: normalizePrStatusEnum(decision),
          findingsCount: enrichedFindings.length,
        }).catch(() => {});
      }
    }

    if (deliveryId) {
      await recordWebhookDelivery({
        deliveryId,
        eventType: event || "pull_request",
        action: action ?? null,
        repository: repository?.full_name ?? null,
        outcome: "scanned",
        reasonCode: WEBHOOK_REASON_CODES.SCANNED,
      });
    }
  } catch (err: any) {
    if (
      err instanceof DelayedError ||
      err?.name === "ScanLeaseLostError" ||
      err?.name === "ScanInterruptedError"
    ) {
      throw err;
    }
    let activeErr = err;
    try {
      assertExecution();
    } catch (executionErr: any) {
      if (
        executionErr?.name === "SupersededScanError" ||
        executionErr instanceof SupersededScanError
      ) {
        activeErr = executionErr;
      } else {
        throw executionErr;
      }
    }
    if (activeErr?.name === "SupersededScanError" || activeErr instanceof SupersededScanError) {
      log.info(
        `[Worker] Scan for ${sanitize(repository.full_name)}#${sanitize(pullRequest.number)} (${sanitize(expectedHeadSha || "unknown")}) superseded by newer commit or closed PR; skipping publish and persistence.`,
      );
      if (expectedHeadSha && !(activeErr as { archived?: boolean }).archived) {
        await markSupersededPullRequestFindings({
          db: prisma as any,
          pullRequestId: dbPrId,
          staleHeadSha: expectedHeadSha,
        }).catch(() => {});
      }
      if (deliveryId) {
        await recordWebhookDelivery({
          deliveryId,
          eventType: event || "pull_request",
          action: action ?? null,
          repository: repository?.full_name ?? null,
          outcome: "ignored",
          reasonCode: WEBHOOK_REASON_CODES.SUPERSEDED_SCAN,
          error: activeErr?.message || "Scan superseded by newer commit",
        });
      }
      return { dbRepoId, dbPrId, superseded: true };
    }
    if (err instanceof DelayedError || err?.name === "ScanLeaseLostError") throw err;
    if (deliveryId) {
      await recordWebhookDelivery({
        deliveryId,
        eventType: event || "pull_request",
        action: action ?? null,
        repository: repository?.full_name ?? null,
        outcome: "rejected",
        reasonCode: WEBHOOK_REASON_CODES.SCAN_FAILED,
        error: err?.message || "Scan execution failed",
      });
    }

    const attemptsSoFar = (job?.attemptsMade ?? 0) + 1;
    const maxAttempts = job?.opts?.attempts || 3;
    const isFinalAttempt = attemptsSoFar >= maxAttempts || (!job?.opts && !job?.moveToDelayed);

    const isRateLimitedErr =
      typeof isGitHubApiRateLimitError === "function" && isGitHubApiRateLimitError(err);
    const isPaginationErr =
      (typeof isPullRequestFilesPaginationError === "function" &&
        isPullRequestFilesPaginationError(err)) ||
      (err as any)?.name === "PullRequestFilesPaginationError";

    if (activeOctokit && !isRateLimitedErr) {
      if (isFinalAttempt) {
        try {
          if (
            typeof isTimeoutCheckRunError === "function" &&
            isTimeoutCheckRunError(err) &&
            typeof postScanTimeoutCheckRun === "function"
          ) {
            await postScanTimeoutCheckRun(activeOctokit as any, {
              owner: repository.owner.login,
              repo: repository.name,
              headSha: pullRequest.head?.sha,
              reason:
                "The security scan timed out before completion. Push a new commit or click Re-run to try again.",
              checkRunId: activeCheckRunId,
              repositoryId: dbRepoId,
              pullRequestId: dbPrId,
            });
          } else {
            const checkRunReason = isPaginationErr
              ? `Failed to retrieve all pull request files from GitHub (${sanitize(
                  err?.message || "pagination error",
                )}). Re-run the scan once GitHub API requests succeed.`
              : "An internal error interrupted the scan. Re-run it by pushing a new commit or clicking Re-run.";
            await postScanErrorCheckRun(activeOctokit as any, {
              owner: repository.owner.login,
              repo: repository.name,
              headSha: pullRequest.head?.sha,
              reason: checkRunReason,
              checkRunId: activeCheckRunId,
              repositoryId: dbRepoId,
              pullRequestId: dbPrId,
            });
          }
          (err as any).__checkRunConcluded = true;
        } catch (checkErr: any) {
          log.warn("[Worker] Failed to conclude Check Run after scan error:", {
            error: checkErr?.message ?? String(checkErr),
          });
        }

        if (isPaginationErr && typeof upsertSecureFlowComment === "function") {
          try {
            const paginationFailureBody =
              `## ⚠️ SecureFlow Scan Incomplete\n\n` +
              `SecureFlow could not retrieve all changed files from GitHub after retrying failed page requests:\n\n` +
              `- ${sanitize(err?.message || "Failed to paginate pull request files")}\n\n` +
              `No security pass/fail decision could be made reliably. Push a new commit or click **Re-run** on the Check Run to retry.`;
            await upsertSecureFlowComment(activeOctokit, {
              owner: repository.owner.login,
              repo: repository.name,
              issueNumber: pullRequest.number,
              body: paginationFailureBody,
            });
          } catch (commentErr: any) {
            log.warn("[Worker] Failed to post PR comment after pagination error:", {
              error: commentErr?.message ?? String(commentErr),
            });
          }
        }
      } else if (stageTracker && activeCheckRunId !== undefined) {
        await stageTracker.updateStage("analyzing", {
          title: "Scan interrupted — retrying",
          summary: `Attempt ${attemptsSoFar}/${maxAttempts} encountered a transient error. Retrying scan automatically...`,
        });
      }
    }

    if (scanStartedEmitted && scanUserId) {
      publishScanStatusEvent(scanUserId, {
        type: "FAILED",
        repositoryId: dbRepoId ?? "",
        repositoryFullName: repository.full_name,
        prNumber: pullRequest.number,
        pullRequestId: dbPrId ?? null,
        prTitle: pullRequest.title ?? null,
        status: "FAILED",
      }).catch(() => {});
    }
    throw err;
  } finally {
    unregisterInFlightScan(scanTrackingId);
    // Stop renewing before releasing, so a late renewal cannot run after
    // the lock has been handed on.
    lockHeartbeat.stop();
    await releaseLock(lockKey, lockToken);
    await releaseSlot?.();
  }

  return { dbRepoId, dbPrId };
}

export async function executeWebhookJob(job: Job<WebhookJobData>): Promise<void> {
  const { payload: rawPayload, event, deliveryId, scanJobId } = job.data;
  const correlationId = job.data.correlationId || deliveryId || crypto.randomUUID();

  // Extract OpenTelemetry trace context from the queue job payload
  const parentContext = extractTraceContext(job.data.traceContext);
  const activeTraceId = extractTraceIdFromContext(parentContext);
  const log = logger.child({
    correlationId,
    ...(activeTraceId ? { traceId: activeTraceId } : {}),
    deliveryId: deliveryId ?? undefined,
    jobId: job.id,
  });

  // Record queue wait span if the job was queued
  if (job.timestamp) {
    await withSpan(
      "queue.wait",
      async (span) => {
        span.setAttribute("secureflow.correlation_id", correlationId);
        span.setAttribute("secureflow.queue", "github-webhooks");
        if (job.id) span.setAttribute("secureflow.job_id", String(job.id));
        span.setAttribute("secureflow.wait_ms", Math.max(0, Date.now() - job.timestamp));
      },
      { parentContext, startTime: job.timestamp },
    );
  }

  return runWithTraceContext(parentContext, async () => {
    // Event Filtering
    if (
      ![
        "pull_request",
        "push",
        "merge_group",
        "installation",
        "installation_repositories",
        "branch_protection_rule",
        "check_run",
        "check_suite",
        "baseline_scan",
        SCM_PULL_REQUEST_EVENT,
      ].includes(event || "")
    ) {
      log.info(`Event not tracked: ${sanitize(event)}`);
      return;
    }

    // 2. Validate Payload
    const parsed = payloadSchema.safeParse(rawPayload);
    if (!parsed.success) {
      throw new Error(
        `Invalid payload structure: ${truncateForError(JSON.stringify(parsed.error.format()))}`,
      );
    }
    const payload = parsed.data;

    // 3. Check Idempotency FIRST (Do not block in-flight claims with processedAt === null; only completed deliveries skip)
    if (deliveryId) {
      const existingEvent = await prisma.webhookEvent.findUnique({
        where: { deliveryId },
      });

      if (existingEvent && (existingEvent as { processedAt?: Date | null }).processedAt !== null) {
        log.info(`[Worker] Webhook ${sanitize(deliveryId)} already processed. Skipping.`);
        return;
      }
    }

    let claimToken: string | undefined;
    let claimAttempts = 0;
    let leaseHeartbeatTimer: ReturnType<typeof setInterval> | undefined;

    if (scanJobId && typeof (prisma as any)?.scanJob?.updateMany === "function") {
      const claimResult = await claimWebhookScanJob(scanJobId, {
        db: prisma as any,
        allowRerunOfDone: event === "check_run" || event === "check_suite",
      });

      if (!claimResult.claimed) {
        if (claimResult.reason === "retry_deferred") {
          const retryAtMs = claimResult.scanJob?.nextRetryAt
            ? new Date(claimResult.scanJob.nextRetryAt).getTime()
            : Date.now() + 5_000;
          if (typeof job.moveToDelayed === "function") {
            await job.moveToDelayed(retryAtMs, job.token);
          }
          throw new DelayedError();
        }
        log.info(`[Worker] Skipping webhook ScanJob ${sanitize(scanJobId)}: ${claimResult.reason}`);
        return;
      }

      claimToken = claimResult.processingToken;
      claimAttempts = claimResult.scanJob.attempts;
      const leaseTimeoutMs = resolveLeaseTimeoutMs(DEFAULT_SCAN_JOB_LEASE_TIMEOUT_MS);
      const renewEveryMs = Math.max(10_000, Math.floor(leaseTimeoutMs / 3));
      leaseHeartbeatTimer = setInterval(() => {
        void renewWebhookScanJobLease(scanJobId, claimToken!, {
          db: prisma as any,
          leaseTimeoutMs,
        }).catch(() => {});
      }, renewEveryMs);
      leaseHeartbeatTimer.unref?.();
    }

    let executionFailed = false;
    let resolvedDbRepoId: string | undefined;
    let resolvedDbPrId: string | undefined;
    let resolvedVulnerabilitiesFound: number | undefined;

    async function markWebhookEventProcessed(dbRepoId?: string, dbPrId?: string): Promise<void> {
      if (!deliveryId) return;
      const processedAt = new Date();
      if (typeof (prisma.webhookEvent as any).upsert === "function") {
        await (prisma.webhookEvent as any).upsert({
          where: { deliveryId },
          create: {
            deliveryId,
            repositoryId: dbRepoId,
            pullRequestId: dbPrId,
            processedAt,
          },
          update: {
            repositoryId: dbRepoId,
            pullRequestId: dbPrId,
            processedAt,
          },
        });
      } else {
        await prisma.webhookEvent.create({
          data: {
            deliveryId,
            repositoryId: dbRepoId,
            pullRequestId: dbPrId,
            processedAt,
          },
        });
      }
      log.info(`[Worker] Successfully processed and cached webhook ${deliveryId}`);
    }

    try {
      if (event === SCM_PULL_REQUEST_EVENT) {
        const scmResult = await executeScmWebhookJob({
          payload: payload as Record<string, unknown>,
          deliveryId: deliveryId ?? undefined,
          correlationId,
          log,
          db: prisma as any,
          redisClient: redis as any,
          scanPullRequest: (...args) => scanner.scanPullRequest(...args),
        });
        resolvedDbRepoId = scmResult.dbRepoId;
        resolvedVulnerabilitiesFound = scmResult.vulnerabilitiesFound;
        await markWebhookEventProcessed(scmResult.dbRepoId, undefined);
        return;
      }

      // Destructure validated payload properties for processing
      const { action, pull_request, repository, installation } = payload as any;

      // Resolved once here so every installation-flavoured branch reads the same
      // field, including the 'removed' action the old code never handled.
      const repoSelection = selectRepositoryList(event, action, payload as any);

      if (!installation || !installation.id) {
        throw new Error("No GitHub App installation ID found");
      }

      // Extract metadata for the idempotency lock
      let dbRepoId: string | undefined;
      let dbPrId: string | undefined;

      if (repository?.id) {
        const dbRepo = await prisma.repository.findUnique({
          where: { githubId: BigInt(repository.id) },
        });
        if (dbRepo) dbRepoId = dbRepo.id;
      }

      if (pull_request?.id) {
        const dbPr = await prisma.pullRequest.findUnique({
          where: { githubId: BigInt(pull_request.id) },
        });
        if (dbPr) dbPrId = dbPr.id;
      }

      // === EXECUTION PHASE ===
      if (event === "installation" && action === "created") {
        const senderId = payload.sender?.id?.toString();
        const account = await prisma.account.findFirst({
          where: { provider: "github", providerAccountId: senderId },
        });

        if (!account) {
          log.info(
            `Webhook received installation for unknown user ${sanitize(senderId)}. Awaiting Setup URL redirect linking.`,
          );
          return; // Safe to return early here; user hasn't set up yet so we shouldn't lock the webhook.
        }

        // GitHub omits `repositories` from some selected-repository install flows.
        // The old code called .map() on it unconditionally and threw a TypeError,
        // burning three retries before landing a valid delivery in the DLQ.
        if (repoSelection.repositories.length === 0) {
          log.info("[Worker] Installation delivery carried no repositories; nothing to link.");
        } else {
          await prisma.$transaction([
            ...repoSelection.repositories.map((repo) =>
              prisma.repository.upsert({
                where: { githubId: BigInt(repo.id) },
                update: { isActive: true, ...repositoryIdentity(repo) },
                create: {
                  githubId: BigInt(repo.id),
                  ...repositoryIdentity(repo),
                  userId: account.userId,
                },
              }),
            ),
            prisma.auditLog.create({
              data: sanitizeAuditLogInput({
                userId: account.userId,
                action: "Repository Added",
                resource: repoSelection.repositories.map((r) => r.full_name).join(", "),
                metadata: {
                  correlationId,
                  deliveryId,
                  count: repoSelection.repositories.length,
                  event: "installation",
                },
              }),
            }),
          ]);
          log.info(
            `Successfully installed app and populated ${repoSelection.repositories.length} repositories.`,
          );
          await queueBaselineScansForRepositories({
            repositories: repoSelection.repositories as InstallRepositoryRef[],
            installationId: installation.id,
            correlationId,
            deliveryId,
            log,
          });
        }
      } else if (
        (event === "installation_repositories" && (action === "added" || action === "removed")) ||
        (event === "installation" &&
          (action === "deleted" || action === "suspend" || action === "unsuspend"))
      ) {
        const senderId = payload.sender?.id?.toString();
        const account = await prisma.account.findFirst({
          where: { provider: "github", providerAccountId: senderId },
        });

        if (!account) {
          log.info(
            `[Worker] installation_repositories for unknown user ${sanitize(senderId)}; skipping.`,
          );
        } else if (repoSelection.repositories.length === 0) {
          log.info(
            `[Worker] installation_repositories '${sanitize(action)}' carried no repositories; nothing to do.`,
          );
        } else if (repoSelection.intent === "remove") {
          // 'removed' deliveries were previously routed into the 'added' branch's
          // shape and threw on the missing `repositories_added` field. Repositories
          // are deactivated rather than deleted so their scan history survives.
          await prisma.$transaction([
            prisma.repository.updateMany({
              where: { githubId: { in: repoSelection.repositories.map((r) => BigInt(r.id)) } },
              data: { isActive: false },
            }),
            prisma.auditLog.create({
              data: sanitizeAuditLogInput({
                userId: account.userId,
                action: "Repository Removed",
                resource: repoSelection.repositories.map((r) => r.full_name).join(", "),
                metadata: {
                  correlationId,
                  deliveryId,
                  count: repoSelection.repositories.length,
                  event,
                },
              }),
            }),
          ]);
          if (event === "installation_repositories" && action === "added") {
            await queueBaselineScansForRepositories({
              repositories: repoSelection.repositories as InstallRepositoryRef[],
              installationId: installation.id,
              correlationId,
              deliveryId,
              log,
            });
          }
        } else {
          await prisma.$transaction([
            ...repoSelection.repositories.map((repo) =>
              prisma.repository.upsert({
                where: { githubId: BigInt(repo.id) },
                update: { isActive: true, ...repositoryIdentity(repo) },
                create: {
                  githubId: BigInt(repo.id),
                  ...repositoryIdentity(repo),
                  userId: account.userId,
                },
              }),
            ),
            prisma.auditLog.create({
              data: sanitizeAuditLogInput({
                userId: account.userId,
                action: "Repository Added",
                resource: repoSelection.repositories.map((r) => r.full_name).join(", "),
                metadata: {
                  correlationId,
                  deliveryId,
                  count: repoSelection.repositories.length,
                  event,
                },
              }),
            }),
          ]);
          if (event === "installation_repositories" && action === "added") {
            await queueBaselineScansForRepositories({
              repositories: repoSelection.repositories as InstallRepositoryRef[],
              installationId: installation.id,
              correlationId,
              deliveryId,
              log,
            });
          }
        }
      } else if (event === "pull_request") {
        const actionKind = classifyPullRequestAction(action);

        // The facts about the pull request itself, as opposed to the findings. Both
        // branches below write them, because both branches learn something worth
        // storing — the metadata branch exists precisely so a merge is not thrown
        // away just because there is no new code to scan (#702).
        const prFacts = buildPullRequestFacts(pull_request);

        if (actionKind === "ignore") {
          log.info(`Action not tracked: ${sanitize(action)}`);
          if (deliveryId) {
            await recordWebhookDelivery({
              deliveryId,
              eventType: event || "pull_request",
              action: action ?? null,
              repository: repository?.full_name ?? null,
              outcome: "ignored",
              reasonCode: WEBHOOK_REASON_CODES.UNTRACKED_ACTION,
            });
          }
        } else if (actionKind === "metadata") {
          if (deliveryId) {
            await recordWebhookDelivery({
              deliveryId,
              eventType: event || "pull_request",
              action: action ?? null,
              repository: repository?.full_name ?? null,
              outcome: "ignored",
              reasonCode: WEBHOOK_REASON_CODES.METADATA_ONLY,
            });
          }
          // No new head commit, so no scan: re-running the pipeline here would cost
          // a Groq call and post a second review on a pull request that is already
          // closed. But `closed` is the only delivery that can tell us a pull
          // request was *merged*, and the old filter dropped it — which is why
          // every stored row was `state: OPEN` forever and the leaderboard's
          // extraction count was structurally zero.
          //
          // `updateMany` rather than `upsert`: if we never scanned this pull
          // request there is no row, and inventing one would give it the default
          // `status: REVIEW_REQUIRED` and drag down its author's pass rate on the
          // strength of a policy evaluation that never ran.
          if (action === "closed") {
            const closedResult = await handlePullRequestClosedEvent({
              pullRequest: pull_request,
              repository,
              sender: payload.sender,
              deliveryId: deliveryId ?? undefined,
              correlationId,
              db: prisma as any,
              redis: redis as any,
              log,
            });

            log.info(
              closedResult.prUpdatedCount > 0
                ? `[Worker] Recorded '${sanitize(action)}' for PR #${sanitize(pull_request?.number)} as ${sanitize(closedResult.prState)} (archived ${closedResult.archivedScansCount} scan(s), openCritical=${closedResult.openCriticalCount}).`
                : `[Worker] '${sanitize(action)}' for PR #${sanitize(pull_request?.number)} refers to a pull request we never scanned; archived state=${sanitize(closedResult.prState)}.`,
            );
          } else if (pull_request?.id) {
            const { count } = await prisma.pullRequest.updateMany({
              where: { githubId: BigInt(pull_request.id) },
              data: pullRequestUpdateData(prFacts),
            });

            log.info(
              count > 0
                ? `[Worker] Recorded '${sanitize(action)}' for PR #${sanitize(pull_request.number)} as ${sanitize(prFacts.state)}.`
                : `[Worker] '${sanitize(action)}' for PR #${sanitize(pull_request.number)} refers to a pull request we never scanned; nothing to update.`,
            );
          }

          // Edited PR title/description triggers a rescan of that text (#3002)
          if (
            action === "edited" &&
            pull_request?.state !== "closed" &&
            !isMergedPayload(pull_request)
          ) {
            const payloadCommits = extractCommitMessagesFromPayload(payload);
            const editedFindings = scanPullRequestMetadataAndCommits({
              title: typeof pull_request?.title === "string" ? pull_request.title : null,
              body: typeof pull_request?.body === "string" ? pull_request.body : null,
              commits: payloadCommits,
            });

            let hasPriorMetadataFinding = false;
            if (
              editedFindings.length === 0 &&
              pull_request?.id &&
              typeof (prisma as any)?.pullRequest?.findFirst === "function"
            ) {
              try {
                const existingPr = await (prisma as any).pullRequest.findFirst({
                  where: { githubId: BigInt(pull_request.id) },
                  select: {
                    scans: {
                      orderBy: { createdAt: "desc" },
                      take: 1,
                      select: {
                        findings: { select: { fileLocation: true } },
                      },
                    },
                  },
                });
                const latestFindings = existingPr?.scans?.[0]?.findings ?? [];
                hasPriorMetadataFinding = latestFindings.some((f: { fileLocation?: string }) =>
                  isPrMetadataLocation(f.fileLocation),
                );
              } catch {
                hasPriorMetadataFinding = false;
              }
            }

            if (editedFindings.length > 0 || hasPriorMetadataFinding) {
              assertPullRequestContext(payload as any);
              const resultIds = await runPullRequestScan({
                job,
                payload,
                pullRequest: pull_request,
                repository,
                installation,
                event,
                action,
                deliveryId: deliveryId ?? undefined,
                correlationId,
                log,
                isRerun: true,
                checkRunId: job.data?.checkRunId,
                parentContext,
              });
              if (resultIds.dbRepoId) dbRepoId = resultIds.dbRepoId;
              if (resultIds.dbPrId) dbPrId = resultIds.dbPrId;
            }
          }
        } else {
          assertPullRequestContext(payload as any);
          if (action === "reopened") {
            await clearArchivedPullRequest(repository?.full_name, pull_request?.number, {
              redis: redis as any,
            });
          }
          const resultIds = await runPullRequestScan({
            job,
            payload,
            pullRequest: pull_request,
            repository,
            installation,
            event,
            action,
            deliveryId: deliveryId ?? undefined,
            correlationId,
            log,
            isRerun: false,
            checkRunId: job.data?.checkRunId,
            parentContext,
          });
          if (resultIds.dbRepoId) dbRepoId = resultIds.dbRepoId;
          if (resultIds.dbPrId) dbPrId = resultIds.dbPrId;
        }
      } else if (event === "check_run" || event === "check_suite") {
        const isRequestedAction = event === "check_run" && action === "requested_action";
        if (action !== "rerequested" && !isRequestedAction) {
          log.info(`Action not tracked for ${sanitize(event)}: ${sanitize(action)}`);
          if (deliveryId) {
            await recordWebhookDelivery({
              deliveryId,
              eventType: event,
              action: action ?? null,
              repository: repository?.full_name ?? null,
              outcome: "ignored",
              reasonCode: WEBHOOK_REASON_CODES.UNTRACKED_ACTION,
            });
          }
          return;
        }

        let appId: string | undefined;
        try {
          appId = getGitHubAppCredentials().appId;
        } catch {
          appId = process.env.GITHUB_APP_ID;
        }

        if (event === "check_run" && !isSecureFlowCheckRun(payload.check_run, appId)) {
          log.info("Check run not created by SecureFlow ignored");
          if (deliveryId) {
            await recordWebhookDelivery({
              deliveryId,
              eventType: "check_run",
              action: action ?? "rerequested",
              repository: repository?.full_name ?? null,
              outcome: "ignored",
              reasonCode: WEBHOOK_REASON_CODES.FOREIGN_CHECK,
              error: "Check run not created by SecureFlow ignored",
            });
          }
          return;
        }
        if (event === "check_suite" && !isSecureFlowCheckSuite(payload.check_suite, appId)) {
          log.info("Check suite not created by SecureFlow ignored");
          if (deliveryId) {
            await recordWebhookDelivery({
              deliveryId,
              eventType: "check_suite",
              action: action ?? "rerequested",
              repository: repository?.full_name ?? null,
              outcome: "ignored",
              reasonCode: WEBHOOK_REASON_CODES.FOREIGN_CHECK,
              error: "Check suite not created by SecureFlow ignored",
            });
          }
          return;
        }

        if (isRequestedAction) {
          const {
            appId: credAppId,
            privateKey,
            Octokit: customOctokit,
          } = getGitHubAppCredentials();
          const appClient = new App({
            appId: credAppId,
            privateKey,
            ...(customOctokit ? { Octokit: customOctokit } : {}),
          });
          const octokit = await appClient.getInstallationOctokit(Number(installation.id));
          const actionResult = await handleCheckRunRequestedAction({
            payload,
            octokit,
            prismaClient: prisma as any,
            deliveryId: deliveryId ?? undefined,
            correlationId,
            log,
          });
          if (actionResult.dbRepoId) dbRepoId = actionResult.dbRepoId;
          if (actionResult.dbPrId) dbPrId = actionResult.dbPrId;
        } else {
          const attachedPrs =
            (event === "check_run"
              ? payload.check_run?.pull_requests
              : payload.check_suite?.pull_requests) ?? [];

          if (!Array.isArray(attachedPrs) || attachedPrs.length === 0) {
            log.info(
              `[Worker] ${sanitize(event)} rerequested has no attached pull requests to scan; skipping.`,
            );
            return;
          }

          const checkRunId =
            event === "check_run" && payload.check_run?.id
              ? Number(payload.check_run.id)
              : undefined;

          for (const pr of attachedPrs) {
            const prAny = pr as Record<string, any>;
            const prNumber = typeof prAny.number === "number" ? prAny.number : Number(prAny.number);
            if (!Number.isFinite(prNumber)) continue;

            const headSha =
              prAny.head?.sha ??
              (event === "check_run" ? payload.check_run?.head_sha : payload.check_suite?.head_sha);
            if (!headSha) {
              log.warn(
                `[Worker] Missing headSha for PR #${prNumber} on ${sanitize(repository?.full_name)}`,
              );
              continue;
            }

            let prId = prAny.id;
            let isClosedOrMergedPr = prAny.state === "closed" || isMergedPayload(prAny);
            if (dbRepoId && typeof prisma?.pullRequest?.findFirst === "function") {
              const existingPr = await prisma.pullRequest.findFirst({
                where: { repositoryId: dbRepoId, prNumber },
              });
              if (existingPr) {
                if (!prId) prId = existingPr.githubId;
                if (existingPr.state === "CLOSED" || existingPr.state === "MERGED") {
                  isClosedOrMergedPr = true;
                }
              }
            }
            if (
              isClosedOrMergedPr ||
              (await isPullRequestArchived({
                repositoryFullName: repository?.full_name,
                prNumber,
                githubId: prId,
                db: prisma as any,
                redis: redis as any,
              }))
            ) {
              log.info(
                `[Worker] Skipping ${sanitize(event)} rerequested for closed/merged PR #${prNumber} on ${sanitize(repository?.full_name)}.`,
              );
              continue;
            }
            if (!prId) {
              prId = prNumber;
            }

            const normalizedPr = {
              ...prAny,
              id: prId,
              number: prNumber,
              head: {
                sha: headSha,
                ref: prAny.head?.ref,
              },
              base: {
                ref: prAny.base?.ref,
                sha: prAny.base?.sha,
              },
            };

            const resultIds = await runPullRequestScan({
              job,
              payload: { ...payload, pull_request: normalizedPr },
              pullRequest: normalizedPr,
              repository,
              installation,
              event,
              action,
              deliveryId: deliveryId ?? undefined,
              correlationId,
              log,
              isRerun: true,
              checkRunId,
              parentContext,
            });

            if (resultIds.dbRepoId) dbRepoId = resultIds.dbRepoId;
            if (resultIds.dbPrId) dbPrId = resultIds.dbPrId;
          }
        }
      } else if (event === "merge_group") {
        if (action !== "checks_requested") {
          log.info(`Action not tracked for merge_group: ${sanitize(action)}`);
          return;
        }

        const mergeGroup = payload.merge_group;
        if (!mergeGroup?.head_sha) {
          log.warn("[Worker] Incomplete merge_group payload: missing head_sha");
          return;
        }

        const headSha = mergeGroup.head_sha;
        const baseSha = mergeGroup.base_sha;
        const baseRef = mergeGroup.base_ref?.replace(/^refs\/heads\//, "") || "main";

        const repoFullName = repository?.full_name || "unknown";
        const repoOwner =
          repository?.owner?.login ||
          (repository?.full_name ? repository.full_name.split("/")[0] : "");
        const repoName =
          repository?.name || (repository?.full_name ? repository.full_name.split("/")[1] : "");

        const lockKey = `merge-group-scan:${repoFullName}:${headSha}`;
        const lockToken = await acquireLock(lockKey, PR_SCAN_LOCK_TTL_MS);
        if (!lockToken) {
          log.warn(
            `[Worker] merge_group ${headSha} on ${repoFullName} is currently locked by a concurrent scan. Delaying job...`,
          );
          await job.moveToDelayed(Date.now() + PR_SCAN_LOCK_RETRY_DELAY_MS, job.token);
          throw new DelayedError();
        }

        const lockHeartbeat = startLockHeartbeat(
          lockKey,
          lockToken,
          PR_SCAN_LOCK_TTL_MS,
          PR_SCAN_LOCK_RENEW_MS,
        );

        try {
          let dbRepo = repository?.id
            ? await prisma.repository.findUnique({
                where: { githubId: BigInt(repository.id) },
              })
            : null;

          if (!dbRepo && repository?.id) {
            const senderId = payload.sender?.id?.toString();
            const account = await prisma.account.findFirst({
              where: { provider: "github", providerAccountId: senderId },
            });

            if (account) {
              dbRepo = await prisma.repository.create({
                data: {
                  githubId: BigInt(repository.id),
                  fullName: repository.full_name,
                  owner: repoOwner,
                  userId: account.userId,
                  isActive: true,
                },
              });
              log.info(
                `[Worker] Lazy-linked missing repository ${sanitize(repository.full_name)} to user ${sanitize(account.userId)}`,
              );
            }
          }

          if (dbRepo) {
            dbRepoId = dbRepo.id;
          }

          const userId = dbRepo?.userId;

          const { appId, privateKey, Octokit: customOctokit } = getGitHubAppCredentials();
          const appClient = new App({
            appId,
            privateKey,
            ...(customOctokit ? { Octokit: customOctokit } : {}),
          });
          const octokit = await appClient.getInstallationOctokit(Number(installation.id));

          const prNumber = extractPrNumberFromMergeGroup(mergeGroup);

          // Base-branch gate configuration
          const gateConfig = await loadTrustedGateConfig(octokit as unknown as IgnoreConfigClient, {
            owner: repoOwner,
            repo: repoName,
            prNumber: prNumber ?? 0,
            baseRef,
          });

          // 1. Fetch merge group combined diff files
          let mergeGroupFiles: { filename: string; patch: string }[] = [];
          if (baseSha && headSha) {
            try {
              mergeGroupFiles = await fetchMergeGroupFiles(octokit as any, {
                owner: repoOwner,
                repo: repoName,
                baseSha,
                headSha,
              });
            } catch (err) {
              log.warn(
                `[Worker] Failed to compareCommits for merge_group ${baseSha}...${headSha}: ${err instanceof Error ? err.message : String(err)}`,
              );
            }
          }

          // 2. Check if merged diff content matches PR scan
          let isDiffUnchanged = false;
          let reusedScan: {
            decision: string;
            findingsCount: number;
            findings: any[];
          } | null = null;

          if (prNumber) {
            try {
              const prFilesResult = await fetchPullRequestFiles(octokit as any, {
                owner: repoOwner,
                repo: repoName,
                pullNumber: prNumber,
              });
              const prFiles = prFilesResult.files
                .filter((f: any) => f.patch && f.status !== "removed")
                .map((f: any) => ({ filename: f.filename, patch: f.patch }));

              if (isMergeGroupDiffUnchanged(mergeGroupFiles, prFiles)) {
                isDiffUnchanged = true;
                if (dbRepo) {
                  const dbPr = await prisma.pullRequest.findFirst({
                    where: { repositoryId: dbRepo.id, prNumber },
                    include: {
                      scans: {
                        orderBy: { createdAt: "desc" },
                        take: 1,
                        include: { findings: true },
                      },
                    },
                  });

                  if (dbPr?.scans[0]) {
                    dbPrId = dbPr.id;
                    const lastScan = dbPr.scans[0];
                    const mappedDecision =
                      lastScan.policyDecision === "PASS"
                        ? "PASS"
                        : lastScan.policyDecision === "BLOCK"
                          ? "BLOCKED"
                          : "REVIEW REQUIRED";

                    reusedScan = {
                      decision: mappedDecision,
                      findingsCount: lastScan.findings.length,
                      findings: lastScan.findings,
                    };
                  }
                }
              }
            } catch (err) {
              log.warn(
                `[Worker] Failed checking PR #${prNumber} files for diff comparison: ${err instanceof Error ? err.message : String(err)}`,
              );
            }
          }

          let decision: string;
          let findingsCount: number;
          let findingsToReport: any[] = [];
          let appliedPolicyScopes:
            | Array<{
                paths: string[];
                enable?: string[];
                disable?: string[];
                matchedFiles: string[];
                fileCount: number;
              }>
            | undefined;

          if (isDiffUnchanged && reusedScan) {
            log.info(
              `[Worker] Merge group diff unchanged for PR #${prNumber}; reusing PR scan decision: ${reusedScan.decision}`,
            );
            decision = reusedScan.decision;
            findingsCount = reusedScan.findingsCount;
            findingsToReport = reusedScan.findings;
          } else {
            log.info(
              `[Worker] Scanning combined diff for merge group ${headSha} (${mergeGroupFiles.length} changed files)`,
            );

            let activePolicies: any[] = [];
            if (userId) {
              activePolicies = await getActivePoliciesForUser(userId);
            }

            const scanJobData: ScanJobData = {
              scanJobId: `merge-group-${deliveryId || Date.now()}`,
              repositoryId: dbRepo?.id ?? "",
              installationId: installation.id,
              repositoryFullName: repository.full_name,
              prNumber: prNumber ?? 0,
              headSha,
              fileChanges: mergeGroupFiles,
              activePolicies,
              baseRef,
              customIgnores: [],
              customPlaceholders: [],
              userId,
              correlationId,
              deliveryId: deliveryId ?? null,
            };

            const scanResult = await processScanJob(scanJobData, undefined, {
              report: false,
              persist: false,
              enrich: false,
            });

            const suppressedFingerprints = new Set<string>();
            if (dbRepo) {
              const now = new Date();
              await handleExpiredDismissals(dbRepo.id, scanResult.findings, now, {
                prismaClient: prisma,
                repoFullName: dbRepo.fullName,
                userId,
              });

              const dismissed = await prisma.findingTriage.findMany({
                where: {
                  repositoryId: dbRepo.id,
                  ...activeSuppressionWhere(now),
                },
                select: { fingerprint: true },
              });
              dismissed.forEach((t: { fingerprint: string }) =>
                suppressedFingerprints.add(t.fingerprint),
              );
            }

            const activeFindings = scanResult.findings.filter(
              (f: any) => !suppressedFingerprints.has(f.fingerprint),
            );

            decision = iq.evaluateFindings(activeFindings, gateConfig);
            findingsCount = activeFindings.length;
            findingsToReport = activeFindings;
            appliedPolicyScopes = scanResult.appliedPolicyScopes?.map((s) => ({
              paths: s.scope.paths,
              enable: s.scope.enable,
              disable: s.scope.disable,
              matchedFiles: s.matchedFiles,
              fileCount: s.matchedFiles.length,
            }));
          }

          const gateSummary = formatGateSummaryLine(gateConfig);
          const scopesNotice =
            appliedPolicyScopes && appliedPolicyScopes.length > 0
              ? formatAppliedScopesSection(
                  appliedPolicyScopes.map((s) => ({
                    scope: { paths: s.paths, enable: s.enable, disable: s.disable },
                    matchedFiles: s.matchedFiles,
                  })),
                )
              : undefined;
          const notice =
            [
              isDiffUnchanged && prNumber
                ? `Reused scan result from PR #${prNumber} (merge diff unchanged).`
                : "Evaluated combined merge group diff.",
              gateSummary,
              scopesNotice,
            ]
              .filter(Boolean)
              .join("\n\n") || undefined;

          const mergeGroupCommentableLines = new Map<string, Set<number>>();
          for (const file of mergeGroupFiles) {
            mergeGroupCommentableLines.set(file.filename, getCommentableLines(file.patch));
          }

          await postScanCheckRun(octokit as any, {
            owner: repoOwner,
            repo: repoName,
            headSha,
            decision,
            findingsCount,
            fileCount: mergeGroupFiles.length,
            notice,
            findings: findingsToReport,
            commentableLinesByFile: mergeGroupCommentableLines,
            checkRunId: job.data?.checkRunId,
            repositoryId: dbRepo?.id,
          });

          if (userId) {
            await prisma.auditLog.create({
              data: sanitizeAuditLogInput({
                userId,
                action: isDiffUnchanged
                  ? "Merge Group Evaluation (reused from PR)"
                  : "Merge Group Evaluation",
                resource: `${repository.full_name}#${headSha.slice(0, 7)}`,
                decision,
                metadata: {
                  correlationId,
                  deliveryId,
                  head_sha: headSha,
                  base_sha: baseSha,
                  prNumber,
                  reusedFromPr: isDiffUnchanged,
                },
              }),
            });
          }
        } finally {
          lockHeartbeat.stop();
          await releaseLock(lockKey, lockToken);
        }
      } else if (event === "push") {
        const pushCtx = parsePushEventContext(payload as any);
        const repoFullName = pushCtx.repositoryFullName || repository?.full_name || "unknown";
        const commitKey = pushCtx.afterSha || deliveryId || String(Date.now());
        const lockKey = `post-merge-scan:${repoFullName}:${commitKey}`;
        const lockToken = await acquireLock(lockKey, PR_SCAN_LOCK_TTL_MS);
        if (!lockToken) {
          log.warn(
            `[Worker] post-merge push ${sanitize(commitKey)} on ${sanitize(repoFullName)} is currently locked by a concurrent scan. Delaying job...`,
          );
          await job.moveToDelayed(Date.now() + PR_SCAN_LOCK_RETRY_DELAY_MS, job.token);
          throw new DelayedError();
        }

        const lockHeartbeat = startLockHeartbeat(
          lockKey,
          lockToken,
          PR_SCAN_LOCK_TTL_MS,
          PR_SCAN_LOCK_RENEW_MS,
        );

        try {
          const { appId, privateKey, Octokit: customOctokit } = getGitHubAppCredentials();
          const appClient = new App({
            appId,
            privateKey,
            ...(customOctokit ? { Octokit: customOctokit } : {}),
          });
          const octokit = await appClient.getInstallationOctokit(Number(installation.id));

          const postMergeResult = await executePostMergePushScan({
            payload: payload as any,
            octokit: octokit as unknown as PostMergeOctokitClient,
            installationId: installation.id,
            deliveryId,
            correlationId,
          });

          if (postMergeResult.dbRepoId) dbRepoId = postMergeResult.dbRepoId;
          if (postMergeResult.dbPrId) dbPrId = postMergeResult.dbPrId;
        } finally {
          lockHeartbeat.stop();
          await releaseLock(lockKey, lockToken);
        }
      } else if (event === "baseline_scan") {
        await executeBaselineWebhookEvent({
          payload: payload as any,
          installationId: installation.id,
        });
      } else if (event === "issue_comment") {
        const parsedRescan = parseIssueCommentRescanPayload(payload);
        const parsedExplain = parsedRescan ? null : parseIssueCommentExplainPayload(payload);
        if (!parsedRescan && !parsedExplain) {
          log.info(
            "[Worker] issue_comment ignored (not a PR /secureflow rescan or explain command)",
          );
          return;
        }

        const commandInstallationId = parsedRescan?.installationId ?? parsedExplain!.installationId;
        const { appId, privateKey, Octokit: customOctokit } = getGitHubAppCredentials();
        const appClient = new App({
          appId,
          privateKey,
          ...(customOctokit ? { Octokit: customOctokit } : {}),
        });
        const octokit = await appClient.getInstallationOctokit(Number(commandInstallationId));

        if (parsedRescan) {
          const rescanResult = await handleIssueCommentRescan({
            payload,
            deliveryId: deliveryId ?? undefined,
            correlationId,
            log,
            octokit,
            prismaClient: prisma,
            triggerScan: (fullPr) =>
              runPullRequestScan({
                job,
                payload: { ...payload, pull_request: fullPr },
                pullRequest: fullPr,
                repository,
                installation,
                event,
                action,
                deliveryId: deliveryId ?? undefined,
                correlationId,
                log,
                isRerun: true,
                parentContext,
              }),
          });

          if (rescanResult.dbRepoId) dbRepoId = rescanResult.dbRepoId;
          if (rescanResult.dbPrId) dbPrId = rescanResult.dbPrId;
        } else if (parsedExplain) {
          const explainResult = await handleIssueCommentExplain({
            payload,
            deliveryId: deliveryId ?? undefined,
            correlationId,
            log,
            octokit,
            prismaClient: prisma,
          });
          if (explainResult.dbRepoId) dbRepoId = explainResult.dbRepoId;
        }
      }

      resolvedDbRepoId = dbRepoId;
      resolvedDbPrId = dbPrId;

      // 4. LOCK: Mark the webhook as processed now that everything succeeded
      await markWebhookEventProcessed(dbRepoId, dbPrId);
    } catch (err) {
      executionFailed = true;
      if (scanJobId && claimToken && typeof (prisma as any)?.scanJob?.updateMany === "function") {
        if (err instanceof DelayedError) {
          await (prisma as any).scanJob.updateMany({
            where: {
              id: scanJobId,
              status: "RUNNING",
              processingToken: claimToken,
            },
            data: {
              status: "PENDING",
              processingToken: null,
              leaseExpiresAt: null,
              attempts: Math.max(0, claimAttempts - 1),
            },
          });
        } else {
          await failWebhookScanJob(scanJobId, err, claimToken, { db: prisma as any });
        }
      }
      if (deliveryId && !(err instanceof DelayedError)) {
        await releaseWebhookDelivery(deliveryId, { db: prisma as any });
      }
      throw err;
    } finally {
      if (leaseHeartbeatTimer) {
        clearInterval(leaseHeartbeatTimer);
      }
      if (
        !executionFailed &&
        scanJobId &&
        claimToken &&
        typeof (prisma as any)?.scanJob?.updateMany === "function"
      ) {
        await completeWebhookScanJob(scanJobId, claimToken, {
          db: prisma as any,
          repositoryId: resolvedDbRepoId ?? null,
          pullRequestId: resolvedDbPrId ?? null,
          ...(typeof resolvedVulnerabilitiesFound === "number"
            ? { vulnerabilitiesFound: resolvedVulnerabilitiesFound }
            : {}),
        });
      }
    }
  });
}

export async function processPendingWebhookScanJob(scanJobId: string): Promise<boolean> {
  const scanJob = await (prisma as any).scanJob?.findUnique?.({ where: { id: scanJobId } });
  if (!scanJob || !scanJob.payload) {
    return false;
  }
  const stored = scanJob.payload as {
    event?: string | null;
    deliveryId?: string | null;
    correlationId?: string | null;
    payload?: Record<string, unknown>;
  };
  await processWebhookJobData(
    {
      scanJobId: scanJob.id,
      event: stored.event ?? undefined,
      deliveryId: stored.deliveryId ?? scanJob.deliveryId ?? undefined,
      correlationId: stored.correlationId ?? scanJob.correlationId ?? undefined,
      payload: stored.payload,
    },
    `scanjob-${scanJob.id}`,
  );
  return true;
}

export async function processWebhookJobData(
  data: WebhookJobData,
  jobId = `inline-${Date.now()}`,
): Promise<void> {
  const job = {
    id: jobId,
    data,
    timestamp: Date.now(),
    moveToDelayed: async () => {},
    token: undefined,
  } as unknown as Job<WebhookJobData>;
  await executeWebhookJob(job);
}

/**
 * Fail-closed: when a pull_request scan fails permanently, post a failing
 * "SecureFlow Scan" check so the PR cannot merge as if it had been scanned.
 *
 * Never throws: a failure here must not disturb DLQ routing. The reason is a
 * fixed string on purpose, because the check output is visible on the PR and
 * an internal error message (DB host, stack detail) must not end up there.
 */
export async function postScanFailureCheck(
  data: WebhookJobData | undefined,
  correlationId?: string,
  err?: unknown,
): Promise<void> {
  const effectiveCorrelationId = correlationId || data?.correlationId;
  const log = effectiveCorrelationId
    ? logger.child({ correlationId: effectiveCorrelationId })
    : logger;

  try {
    if (
      !data ||
      (data.event !== "pull_request" &&
        data.event !== "merge_group" &&
        data.event !== "check_run" &&
        data.event !== "check_suite")
    ) {
      return;
    }

    const payload = data.payload as any;

    if (data.event === "pull_request") {
      // Only deliveries that actually trigger a scan; "closed" etc. never posted a check.
      const actionKind = classifyPullRequestAction(payload?.action);
      if (actionKind === "ignore" || actionKind === "metadata") return;
      if (
        payload?.pull_request?.state === "closed" ||
        isMergedPayload(payload?.pull_request) ||
        (payload?.action !== "reopened" &&
          (await isPullRequestArchived({
            repositoryFullName: payload?.repository?.full_name,
            prNumber: payload?.pull_request?.number,
            githubId: payload?.pull_request?.id,
            db: prisma as any,
            redis: redis as any,
          })))
      ) {
        return;
      }
    } else if (data.event === "check_run" || data.event === "check_suite") {
      if (payload?.action !== "rerequested") return;
    } else if (data.event === "merge_group") {
      if (payload?.action !== "checks_requested") return;
    }

    const installationId = payload?.installation?.id;
    if (!installationId) return;

    let ownerLogin: string | undefined;
    let repoName: string | undefined;
    let headSha: string | undefined;
    let checkRunId: number | undefined = data.checkRunId;

    if (data.event === "pull_request") {
      const ctx = assertPullRequestContext(payload);
      ownerLogin = ctx.ownerLogin;
      repoName = ctx.repoName;
      headSha = ctx.headSha;
    } else if (data.event === "merge_group") {
      headSha = payload?.merge_group?.head_sha;
      const repo = payload?.repository;
      ownerLogin =
        typeof repo?.owner?.login === "string" && repo.owner.login !== ""
          ? repo.owner.login
          : typeof repo?.full_name === "string"
            ? repo.full_name.split("/")[0]
            : undefined;
      repoName =
        typeof repo?.name === "string" && repo.name !== ""
          ? repo.name
          : typeof repo?.full_name === "string"
            ? repo.full_name.split("/")[1]
            : undefined;
    } else {
      const repository = payload.repository;
      repoName =
        typeof repository?.name === "string" && repository.name !== ""
          ? repository.name
          : typeof repository?.full_name === "string"
            ? repository.full_name.split("/")[1]
            : undefined;
      ownerLogin =
        typeof repository?.owner?.login === "string" && repository.owner.login !== ""
          ? repository.owner.login
          : typeof repository?.full_name === "string"
            ? repository.full_name.split("/")[0]
            : undefined;

      const attachedPr = (
        data.event === "check_run"
          ? payload.check_run?.pull_requests
          : payload.check_suite?.pull_requests
      )?.[0];
      headSha =
        attachedPr?.head?.sha ??
        (data.event === "check_run" ? payload.check_run?.head_sha : payload.check_suite?.head_sha);

      if (data.event === "check_run" && payload.check_run?.id) {
        checkRunId = Number(payload.check_run.id);
      }
    }

    if (!ownerLogin || !repoName || !headSha) return;

    const { appId, privateKey, Octokit: customOctokit } = getGitHubAppCredentials();
    const appClient = new App({
      appId,
      privateKey,
      ...(customOctokit ? { Octokit: customOctokit } : {}),
    });
    const octokit = await appClient.getInstallationOctokit(Number(installationId));

    if (
      typeof isTimeoutCheckRunError === "function" &&
      isTimeoutCheckRunError(err) &&
      typeof postScanTimeoutCheckRun === "function"
    ) {
      await postScanTimeoutCheckRun(octokit as any, {
        owner: ownerLogin,
        repo: repoName,
        headSha,
        reason:
          "The security scan timed out before completion. Re-run it by pushing a new commit or clicking Re-run.",
        checkRunId,
      });
    } else {
      await postScanErrorCheckRun(octokit as any, {
        owner: ownerLogin,
        repo: repoName,
        headSha,
        reason:
          "An internal error interrupted the scan. Re-run it by pushing a new commit or clicking Re-run.",
        checkRunId,
      });
    }
  } catch (checkErr: any) {
    log.error("[QUEUE] Could not post fail-closed check run:", {
      error: checkErr?.message ?? String(checkErr),
    });
  }
}

export interface PublishScanSarifOptions {
  octokit: CodeScanningClient;
  repository: { full_name: string; name: string; owner: { login: string } };
  pullRequest: { number: number; head: { sha: string } };
  findings: readonly CodeScanningFinding[];
  dbRepo:
    | { id: string; codeScanningEnabled?: boolean | null; codeScanningWarning?: string | null }
    | null
    | undefined;
  log?: { info: (msg: string) => void; error?: (msg: string) => void };
}

/**
 * Opt-in per repository (#1865): Uploads findings to GitHub's native Code Scanning UI.
 * Deliberately after the check run and deliberately unable to fail the scan.
 * When the GitHub App lacks permissions (403/404), records a dashboard warning on the repository.
 */
export async function publishScanSarifAnalysis({
  octokit,
  repository,
  pullRequest,
  findings,
  dbRepo,
  log,
}: PublishScanSarifOptions): Promise<
  | { status: "uploaded" }
  | { status: "skipped"; reason: string }
  | { status: "error"; error: string }
> {
  const target = `${sanitize(repository.full_name)}#${sanitize(String(pullRequest.number))}`;
  if (!dbRepo?.codeScanningEnabled) {
    log?.info(`[Worker] Skipped SARIF upload for ${target}: code scanning publishing is disabled.`);
    return { status: "skipped", reason: "code-scanning-disabled" };
  }

  try {
    const sarifOutcome = await uploadSarifAnalysis(octokit, {
      owner: repository.owner.login,
      repo: repository.name,
      commitSha: pullRequest.head.sha,
      ref: pullRequestRef(pullRequest.number),
      document: buildSarifDocument(findings),
    });

    if (sarifOutcome.status === "uploaded") {
      log?.info(`[Worker] Uploaded SARIF for ${target}`);
      if (dbRepo.codeScanningWarning) {
        await prisma.repository.update({
          where: { id: dbRepo.id },
          data: { codeScanningWarning: null },
        });
      }
      return { status: "uploaded" };
    }

    log?.info(`[Worker] Skipped SARIF upload for ${target}: ${sanitize(sarifOutcome.reason)}`);
    if (sarifOutcome.reason === "code-scanning-unavailable") {
      const warningMsg =
        "GitHub App lacks security_events: write permission (Code scanning alerts: Read & Write) or Advanced Security is disabled on this repository.";
      await prisma.repository.update({
        where: { id: dbRepo.id },
        data: { codeScanningWarning: warningMsg },
      });
    }
    return { status: "skipped", reason: sarifOutcome.reason };
  } catch (err) {
    const errorMsg = err instanceof Error ? err.message : String(err);
    log?.info(
      `[Worker] SARIF upload errored for ${sanitize(repository.full_name)}: ${sanitize(errorMsg)}`,
    );
    return { status: "error", error: errorMsg };
  }
}
