/**
 * Post-merge default-branch push scanning (#2167).
 *
 * When a repository opts in via `.secureflow.json` (`postMergeScan: true` or
 * `postMerge: { enabled: true }`) or `POST_MERGE_SCAN_ENABLED=true`, pushes to
 * the repository's default branch are inspected to catch vulnerabilities,
 * leaked secrets, or misconfigurations introduced by merges, squashes, or
 * force-pushes after PR checks passed.
 *
 * Key guarantees:
 *  - Pushes to non-default branches, tags, and branch deletions are skipped.
 *  - Identical diffs already scanned on the associated pull request or scan cache
 *    are skipped so normal clean merges do not double-scan or double-alert.
 *  - Findings are tagged `POST_MERGE` (`ScanResult.scanType = "POST_MERGE"`),
 *    persisted under a synthetic repository default-branch container, and routed
 *    to configured alert channels — never posting comments on closed PRs.
 */

import prisma from "@/lib/prisma";
import { iq } from "@/lib/armor/iq";
import { computeFingerprint } from "@/lib/armor/fingerprint";
import type { ProcessScanJobOptions } from "@/lib/scanner/scanEngine";
import { scanResultCreateData, type EnrichedScanFinding } from "@/lib/scanner/scan-persistence";
import { SCANNER_PROMPT_VERSION } from "@/lib/scanner/detection-limits";
import {
  loadBaseGateConfig,
  resolvePostMergeScanEnabled,
  type GateConfig,
} from "@/lib/scanner/gate-config";
import type { IgnoreConfigClient } from "@/lib/scanner/ignore-config";
import { normalizeDiff } from "@/lib/scanner/scan-cache";
import {
  extractPrNumberFromMergeGroup,
  isMergeGroupDiffUnchanged,
  type MergeGroupFile,
} from "@/lib/github/merge-group";
import { fetchPullRequestFiles } from "@/lib/github/pull-request-files";
import { activeSuppressionWhere, handleExpiredDismissals } from "@/lib/triage/expiry-server";
import { evaluateSuppressionRules } from "@/lib/suppression-rules/matcher";
import {
  getActiveSuppressionRules,
  recordSuppressionRuleEvents,
} from "@/lib/suppression-rules/service";
import { getActivePoliciesForUser } from "@/lib/policies/policy-cache";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import { recordWebhookDelivery, WEBHOOK_REASON_CODES } from "@/lib/webhooks/delivery-recorder";
import { notifyHighSeverityFindings } from "@/lib/integrations/slack";
import { notifyBlockedScan } from "@/lib/integrations/notification-dispatcher";
import { dispatchCriticalChatAlert } from "@/lib/integrations/chat-webhook";
import { publishVoiceAlert } from "@/lib/voice-alert-events";
import {
  dispatchOutboundWebhooksForUser,
  buildScanCompletedPayload,
  buildScanBlockedPayload,
  buildFindingCreatedPayload,
} from "@/lib/webhooks/outbound-dispatcher";
import { logger, sanitizeLogValue } from "@/lib/logger";
import type { ScanJobData } from "@/lib/queue/scanQueue";

export const POST_MERGE_TAG = "POST_MERGE";
export const POST_MERGE_SCAN_TYPE = "POST_MERGE";
/** Synthetic PR number on `PullRequest` to store post-merge scans without colliding with real PRs (>=1) or BASELINE (0). */
export const POST_MERGE_PR_NUMBER = -1;
export const ZERO_SHA = "0000000000000000000000000000000000000000";

export interface PushCommitInfo {
  id?: string | null;
  message?: string | null;
  [key: string]: unknown;
}

export interface PushWebhookPayload {
  ref?: string | null;
  before?: string | null;
  after?: string | null;
  deleted?: boolean;
  forced?: boolean;
  commits?: PushCommitInfo[];
  head_commit?: PushCommitInfo | null;
  repository?: {
    id?: number | string;
    name?: string;
    full_name?: string;
    default_branch?: string | null;
    owner?: { login?: string | null } | null;
    [key: string]: unknown;
  };
  installation?: { id?: number | string };
  sender?: { id?: number | string; login?: string };
  [key: string]: unknown;
}

export interface ParsedPushContext {
  isDefaultBranch: boolean;
  reason?: "deleted" | "non_branch_ref" | "non_default_branch" | "missing_after_sha";
  branch: string;
  defaultBranch: string;
  beforeSha: string | null;
  afterSha: string | null;
  owner: string;
  repo: string;
  repositoryFullName: string;
}

/**
 * Validates and extracts branch/SHA context from a GitHub `push` payload.
 */
export function parsePushEventContext(payload: PushWebhookPayload): ParsedPushContext {
  const repositoryFullName =
    typeof payload.repository?.full_name === "string" ? payload.repository.full_name : "";
  const [splitOwner = "", splitRepo = ""] = repositoryFullName.split("/");
  const owner =
    typeof payload.repository?.owner?.login === "string" && payload.repository.owner.login
      ? payload.repository.owner.login
      : splitOwner;
  const repo =
    typeof payload.repository?.name === "string" && payload.repository.name
      ? payload.repository.name
      : splitRepo;

  const defaultBranch =
    typeof payload.repository?.default_branch === "string" &&
    payload.repository.default_branch.trim()
      ? payload.repository.default_branch.trim()
      : "main";

  const beforeSha =
    typeof payload.before === "string" && payload.before.trim() ? payload.before.trim() : null;
  const afterSha =
    typeof payload.after === "string" && payload.after.trim() ? payload.after.trim() : null;
  const ref = typeof payload.ref === "string" ? payload.ref.trim() : "";

  if (payload.deleted === true || afterSha === ZERO_SHA) {
    return {
      isDefaultBranch: false,
      reason: "deleted",
      branch: ref.replace(/^refs\/heads\//, ""),
      defaultBranch,
      beforeSha,
      afterSha,
      owner,
      repo,
      repositoryFullName,
    };
  }

  if (!afterSha) {
    return {
      isDefaultBranch: false,
      reason: "missing_after_sha",
      branch: ref.replace(/^refs\/heads\//, ""),
      defaultBranch,
      beforeSha,
      afterSha,
      owner,
      repo,
      repositoryFullName,
    };
  }

  if (ref && !ref.startsWith("refs/heads/")) {
    return {
      isDefaultBranch: false,
      reason: "non_branch_ref",
      branch: ref,
      defaultBranch,
      beforeSha,
      afterSha,
      owner,
      repo,
      repositoryFullName,
    };
  }

  const branch = ref ? ref.slice("refs/heads/".length) : defaultBranch;
  if (ref && branch !== defaultBranch) {
    return {
      isDefaultBranch: false,
      reason: "non_default_branch",
      branch,
      defaultBranch,
      beforeSha,
      afterSha,
      owner,
      repo,
      repositoryFullName,
    };
  }

  return {
    isDefaultBranch: true,
    branch: defaultBranch,
    defaultBranch,
    beforeSha,
    afterSha,
    owner,
    repo,
    repositoryFullName,
  };
}

export interface PostMergeOctokitClient {
  rest: {
    repos: {
      getContent?: IgnoreConfigClient["rest"]["repos"]["getContent"];
      compareCommits: (params: {
        owner: string;
        repo: string;
        base: string;
        head: string;
      }) => Promise<{
        data: {
          files?: Array<{
            filename: string;
            status?: string;
            patch?: string;
          }>;
        };
      }>;
      getCommit?: (params: { owner: string; repo: string; ref: string }) => Promise<{
        data: {
          files?: Array<{
            filename: string;
            status?: string;
            patch?: string;
          }>;
        };
      }>;
      listPullRequestsAssociatedWithCommit?: (params: {
        owner: string;
        repo: string;
        commit_sha: string;
      }) => Promise<{
        data: Array<{ number: number; state?: string; merged_at?: string | null }>;
      }>;
    };
    pulls?: {
      listFiles?: (params: {
        owner: string;
        repo: string;
        pull_number: number;
        per_page?: number;
        page?: number;
      }) => Promise<{
        data: Array<{ filename: string; status?: string; patch?: string }>;
      }>;
      get?: IgnoreConfigClient["rest"]["pulls"]["get"];
    };
  };
}

/**
 * Fetches changed files with patches for a push on the default branch.
 * Uses `compareCommits(before...after)` when a non-zero `beforeSha` exists,
 * falling back to `getCommit(afterSha)` for initial branch pushes.
 */
export async function fetchPushDiffFiles(
  octokit: PostMergeOctokitClient,
  options: {
    owner: string;
    repo: string;
    beforeSha: string | null;
    afterSha: string;
  },
): Promise<MergeGroupFile[]> {
  const { owner, repo, beforeSha, afterSha } = options;

  let rawFiles: Array<{ filename: string; status?: string; patch?: string }> = [];

  if (beforeSha && beforeSha !== ZERO_SHA) {
    const response = await octokit.rest.repos.compareCommits({
      owner,
      repo,
      base: beforeSha,
      head: afterSha,
    });
    rawFiles = response.data?.files ?? [];
  } else if (typeof octokit.rest.repos.getCommit === "function") {
    const response = await octokit.rest.repos.getCommit({
      owner,
      repo,
      ref: afterSha,
    });
    rawFiles = response.data?.files ?? [];
  }

  return rawFiles
    .filter((f) => Boolean(f.patch) && f.status !== "removed")
    .map((f) => ({
      filename: f.filename,
      patch: f.patch || "",
      status: f.status,
    }));
}

/**
 * Collects candidate PR numbers referenced in the pushed commits or linked via GitHub's commit API.
 */
export async function collectAssociatedPrNumbers(
  octokit: PostMergeOctokitClient,
  options: {
    owner: string;
    repo: string;
    afterSha: string;
    commits?: PushCommitInfo[];
    headCommit?: PushCommitInfo | null;
  },
): Promise<number[]> {
  const candidates = new Set<number>();

  const messagesToCheck: PushCommitInfo[] = [];
  if (options.headCommit) messagesToCheck.push(options.headCommit);
  if (Array.isArray(options.commits)) {
    messagesToCheck.push(...options.commits);
  }

  for (const commit of messagesToCheck) {
    const extracted = extractPrNumberFromMergeGroup({
      head_commit: { message: commit?.message ?? null },
    });
    if (extracted !== null) {
      candidates.add(extracted);
    }
  }

  if (typeof octokit.rest.repos.listPullRequestsAssociatedWithCommit === "function") {
    try {
      const assoc = await octokit.rest.repos.listPullRequestsAssociatedWithCommit({
        owner: options.owner,
        repo: options.repo,
        commit_sha: options.afterSha,
      });
      for (const pr of assoc.data ?? []) {
        if (typeof pr?.number === "number" && pr.number > 0) {
          candidates.add(pr.number);
        }
      }
    } catch {
      // Non-fatal: commit message extraction and StoredScanInput comparison still apply.
    }
  }

  return Array.from(candidates);
}

export interface DuplicateDiffCheckResult {
  matched: boolean;
  reason?: "pr_diff_identical" | "head_sha_already_scanned" | "stored_scan_input_identical";
  matchedPrNumber?: number;
}

/**
 * Checks whether the pushed commit diff is identical to a diff already scanned as part of a PR.
 */
export async function wasDiffAlreadyScannedInPr(params: {
  octokit: PostMergeOctokitClient;
  db: any;
  repositoryId?: string;
  owner: string;
  repo: string;
  afterSha: string;
  pushFiles: MergeGroupFile[];
  commits?: PushCommitInfo[];
  headCommit?: PushCommitInfo | null;
}): Promise<DuplicateDiffCheckResult> {
  const { octokit, db, repositoryId, owner, repo, afterSha, pushFiles, commits, headCommit } =
    params;

  if (!repositoryId || pushFiles.length === 0) {
    return { matched: false };
  }

  // 1. Direct commit SHA match against an existing non-post-merge PR ScanResult
  if (typeof db.scanResult?.findFirst === "function") {
    const existingCommitScan = await db.scanResult.findFirst({
      where: {
        headSha: afterSha,
        scanType: { notIn: [POST_MERGE_SCAN_TYPE, "BASELINE"] },
        pullRequest: { repositoryId },
      },
      include: { pullRequest: { select: { prNumber: true } } },
    });
    if (existingCommitScan) {
      return {
        matched: true,
        reason: "head_sha_already_scanned",
        matchedPrNumber: existingCommitScan.pullRequest?.prNumber,
      };
    }
  }

  // 2. Compare against associated PR(s) found from commit messages or GitHub API
  const prNumbers = await collectAssociatedPrNumbers(octokit, {
    owner,
    repo,
    afterSha,
    commits,
    headCommit,
  });

  for (const prNumber of prNumbers) {
    if (typeof db.pullRequest?.findFirst !== "function") continue;

    const dbPr = await db.pullRequest.findFirst({
      where: { repositoryId, prNumber },
      include: {
        scans: {
          orderBy: { createdAt: "desc" },
          take: 5,
        },
      },
    });

    const hasPrScan = Array.isArray(dbPr?.scans)
      ? dbPr.scans.some(
          (s: { scanType?: string | null }) =>
            s.scanType !== POST_MERGE_SCAN_TYPE && s.scanType !== "BASELINE",
        )
      : false;

    if (!dbPr || !hasPrScan) continue;

    let prFiles: Array<{ filename: string; patch: string }> = [];

    if (typeof octokit.rest.pulls?.listFiles === "function") {
      try {
        const rawPrFiles =
          typeof (octokit as { paginate?: { iterator?: unknown } }).paginate?.iterator ===
          "function"
            ? (
                await fetchPullRequestFiles(octokit as any, {
                  owner,
                  repo,
                  pullNumber: prNumber,
                })
              ).files
            : ((
                await octokit.rest.pulls.listFiles({
                  owner,
                  repo,
                  pull_number: prNumber,
                  per_page: 100,
                })
              ).data ?? []);
        prFiles = rawPrFiles
          .filter((f) => Boolean(f.patch) && f.status !== "removed")
          .map((f) => ({ filename: f.filename, patch: f.patch || "" }));
      } catch {
        // Fall through to storedScanInput fallback
      }
    }

    if (prFiles.length === 0 && typeof db.storedScanInput?.findFirst === "function") {
      const stored = await db.storedScanInput.findFirst({
        where: { repositoryId, pullRequestId: dbPr.id },
        orderBy: { createdAt: "desc" },
      });
      if (stored?.filesJson) {
        try {
          const parsedFiles = JSON.parse(stored.filesJson);
          if (Array.isArray(parsedFiles)) {
            prFiles = parsedFiles
              .filter((f: any) => typeof f?.filename === "string" && typeof f?.patch === "string")
              .map((f: any) => ({ filename: f.filename, patch: f.patch }));
          }
        } catch {
          // Ignore malformed JSON
        }
      }
    }

    if (prFiles.length > 0 && isMergeGroupDiffUnchanged(pushFiles, prFiles)) {
      return {
        matched: true,
        reason: "pr_diff_identical",
        matchedPrNumber: prNumber,
      };
    }
  }

  // 3. Fallback: compare normalized diff against recent StoredScanInput snapshots for this repository
  if (typeof db.storedScanInput?.findMany === "function") {
    const pushDiffNorm = normalizeDiff(pushFiles);
    const recentInputs = await db.storedScanInput.findMany({
      where: {
        repositoryId,
        pullRequest: {
          scans: {
            some: {
              scanType: { notIn: [POST_MERGE_SCAN_TYPE, "BASELINE"] },
            },
          },
        },
      },
      orderBy: { createdAt: "desc" },
      take: 20,
      include: { pullRequest: { select: { prNumber: true } } },
    });

    if (Array.isArray(recentInputs)) {
      for (const entry of recentInputs) {
        if (!entry?.filesJson) continue;
        try {
          const parsedFiles = JSON.parse(entry.filesJson);
          if (!Array.isArray(parsedFiles) || parsedFiles.length === 0) continue;
          const normalizedStored = normalizeDiff(parsedFiles);
          if (normalizedStored === pushDiffNorm) {
            return {
              matched: true,
              reason: "stored_scan_input_identical",
              matchedPrNumber: entry.pullRequest?.prNumber,
            };
          }
        } catch {
          // Ignore malformed JSON
        }
      }
    }
  }

  return { matched: false };
}

export interface PostMergeExecutionDeps {
  db?: any;
  runScan?: (jobData: ScanJobData, options?: ProcessScanJobOptions) => Promise<any>;
  loadGateConfig?: (
    client: IgnoreConfigClient,
    args: { owner: string; repo: string; prNumber: number; baseRef: string },
  ) => Promise<GateConfig>;
  getPolicies?: (userId: string) => Promise<any[]>;
  recordDelivery?: typeof recordWebhookDelivery;
  notifySlack?: typeof notifyHighSeverityFindings;
  dispatchChatAlert?: typeof dispatchCriticalChatAlert;
  notifyBlocked?: typeof notifyBlockedScan;
  dispatchOutbound?: typeof dispatchOutboundWebhooksForUser;
  emitVoiceAlert?: typeof publishVoiceAlert;
  env?: Record<string, string | undefined>;
}

export interface PostMergeExecutionResult {
  status: "scanned" | "disabled" | "skipped_duplicate" | "no_changes" | "ignored";
  reason?: string;
  matchedPrNumber?: number;
  scanResultId?: string;
  decision?: string;
  findingsCount?: number;
  taggedFindings?: EnrichedScanFinding[];
  dbRepoId?: string;
  dbPrId?: string;
}

/**
 * Executes a post-merge default-branch push scan end to end.
 * Never posts PR comments on closed pull requests; persists findings tagged `POST_MERGE`
 * and notifies configured channels when findings exist.
 */
export async function executePostMergePushScan(params: {
  payload: PushWebhookPayload;
  octokit: PostMergeOctokitClient;
  installationId: number | string;
  deliveryId?: string | null;
  correlationId?: string;
  deps?: PostMergeExecutionDeps;
}): Promise<PostMergeExecutionResult> {
  const { payload, octokit, installationId, deliveryId, correlationId, deps = {} } = params;
  const db = deps.db ?? prisma;
  const runScan =
    deps.runScan ??
    (async (jobData: ScanJobData, opts?: ProcessScanJobOptions) => {
      const { processScanJob } = await import("@/lib/scanner/scanEngine");
      return processScanJob(jobData, undefined, opts);
    });
  const loadGateConfig = deps.loadGateConfig ?? loadBaseGateConfig;
  const getPolicies = deps.getPolicies ?? getActivePoliciesForUser;
  const recordDeliveryFn = deps.recordDelivery ?? recordWebhookDelivery;
  const notifySlackFn = deps.notifySlack ?? notifyHighSeverityFindings;
  const dispatchChatAlertFn = deps.dispatchChatAlert ?? dispatchCriticalChatAlert;
  const notifyBlockedFn = deps.notifyBlocked ?? notifyBlockedScan;
  const dispatchOutboundFn = deps.dispatchOutbound ?? dispatchOutboundWebhooksForUser;
  const emitVoiceAlertFn = deps.emitVoiceAlert ?? publishVoiceAlert;
  const envSource = deps.env ?? process.env;

  const ctx = parsePushEventContext(payload);
  if (!ctx.isDefaultBranch || !ctx.afterSha) {
    if (deliveryId) {
      await recordDeliveryFn({
        deliveryId,
        eventType: "push",
        repository: ctx.repositoryFullName || null,
        outcome: "ignored",
        reasonCode:
          ctx.reason === "deleted"
            ? WEBHOOK_REASON_CODES.BRANCH_DELETED
            : WEBHOOK_REASON_CODES.NON_DEFAULT_BRANCH,
      }).catch(() => {});
    }
    return { status: "ignored", reason: ctx.reason };
  }

  // Look up repository in DB (optional for test doubles without githubId)
  let dbRepo: any = null;
  const repoGithubId = payload.repository?.id;
  if (repoGithubId !== undefined && typeof db.repository?.findUnique === "function") {
    dbRepo = await db.repository.findUnique({
      where: { githubId: BigInt(repoGithubId) },
    });
  }

  if (dbRepo && dbRepo.isActive === false) {
    if (deliveryId) {
      await recordDeliveryFn({
        deliveryId,
        eventType: "push",
        repository: ctx.repositoryFullName || null,
        outcome: "ignored",
        reasonCode: WEBHOOK_REASON_CODES.REPO_DISABLED,
      }).catch(() => {});
    }
    return { status: "ignored", reason: "repo_disabled", dbRepoId: dbRepo.id };
  }

  // 1. Load repository configuration from the default branch and verify opt-in
  const gateConfig = await loadGateConfig(octokit as unknown as IgnoreConfigClient, {
    owner: ctx.owner,
    repo: ctx.repo,
    prNumber: 0,
    baseRef: ctx.defaultBranch,
  });

  if (!resolvePostMergeScanEnabled(gateConfig, envSource)) {
    logger.info(
      `[PostMerge] Post-merge scanning is not enabled for ${sanitizeLogValue(ctx.repositoryFullName)}; skipping push to ${sanitizeLogValue(ctx.defaultBranch)}.`,
    );
    if (deliveryId) {
      await recordDeliveryFn({
        deliveryId,
        eventType: "push",
        repository: ctx.repositoryFullName || null,
        outcome: "ignored",
        reasonCode: WEBHOOK_REASON_CODES.POST_MERGE_DISABLED,
      }).catch(() => {});
    }
    return { status: "disabled", reason: "opt_in_disabled", dbRepoId: dbRepo?.id };
  }

  // 2. Fetch diff of the pushed commit range
  const pushFiles = await fetchPushDiffFiles(octokit, {
    owner: ctx.owner,
    repo: ctx.repo,
    beforeSha: ctx.beforeSha,
    afterSha: ctx.afterSha,
  });

  if (pushFiles.length === 0) {
    if (deliveryId) {
      await recordDeliveryFn({
        deliveryId,
        eventType: "push",
        repository: ctx.repositoryFullName || null,
        outcome: "ignored",
        reasonCode: WEBHOOK_REASON_CODES.NO_DIFF_CHANGES,
      }).catch(() => {});
    }
    return { status: "no_changes", reason: "no_diff_changes", dbRepoId: dbRepo?.id };
  }

  // 3. Skip commits whose diff was already scanned cleanly as part of a PR
  const dupCheck = await wasDiffAlreadyScannedInPr({
    octokit,
    db,
    repositoryId: dbRepo?.id,
    owner: ctx.owner,
    repo: ctx.repo,
    afterSha: ctx.afterSha,
    pushFiles,
    commits: payload.commits,
    headCommit: payload.head_commit,
  });

  if (dupCheck.matched) {
    logger.info(
      `[PostMerge] Skipping ${sanitizeLogValue(ctx.repositoryFullName)}@${ctx.afterSha.slice(0, 7)}: diff identical to scanned PR #${dupCheck.matchedPrNumber ?? "unknown"} (${dupCheck.reason}).`,
    );
    if (dbRepo?.userId && typeof db.auditLog?.create === "function") {
      await db.auditLog
        .create({
          data: sanitizeAuditLogInput({
            userId: dbRepo.userId,
            action: "POST_MERGE_SCAN_SKIPPED",
            resource: `${ctx.repositoryFullName}#${ctx.afterSha.slice(0, 7)}`,
            decision: "SKIPPED",
            metadata: {
              correlationId,
              deliveryId,
              afterSha: ctx.afterSha,
              beforeSha: ctx.beforeSha,
              defaultBranch: ctx.defaultBranch,
              reason: dupCheck.reason,
              matchedPrNumber: dupCheck.matchedPrNumber ?? null,
            },
          }),
        })
        .catch(() => {});
    }
    if (deliveryId) {
      await recordDeliveryFn({
        deliveryId,
        eventType: "push",
        repository: ctx.repositoryFullName || null,
        outcome: "ignored",
        reasonCode: WEBHOOK_REASON_CODES.DIFF_ALREADY_SCANNED,
      }).catch(() => {});
    }
    return {
      status: "skipped_duplicate",
      reason: dupCheck.reason,
      matchedPrNumber: dupCheck.matchedPrNumber,
      dbRepoId: dbRepo?.id,
    };
  }

  // 4. Execute scan without posting PR comments (`report: false`, `persist: false`)
  const userId: string | undefined = dbRepo?.userId;
  const activePolicies = userId ? await getPolicies(userId).catch(() => []) : [];

  const scanJobData: ScanJobData = {
    scanJobId: `post-merge-${deliveryId || Date.now()}`,
    repositoryId: dbRepo?.id ?? "",
    installationId,
    repositoryFullName: ctx.repositoryFullName,
    prNumber: POST_MERGE_PR_NUMBER,
    headSha: ctx.afterSha,
    fileChanges: pushFiles,
    activePolicies,
    baseRef: ctx.defaultBranch,
    customIgnores: [],
    customPlaceholders: [],
    userId,
    correlationId,
    deliveryId: deliveryId ?? null,
  };

  const scanOutput = await runScan(scanJobData, {
    report: false,
    persist: false,
    enrich: true,
  });

  const rawFindings: EnrichedScanFinding[] = Array.isArray(scanOutput?.findings)
    ? scanOutput.findings
    : [];

  // 5. Evaluate dismissals and installation suppression rules
  const now = new Date();
  const suppressedFingerprints = new Set<string>();
  if (dbRepo?.id && typeof db.findingTriage?.findMany === "function") {
    await handleExpiredDismissals(dbRepo.id, rawFindings, now, {
      prismaClient: db,
      repoFullName: ctx.repositoryFullName,
      userId,
    }).catch(() => {});

    const dismissed = await db.findingTriage.findMany({
      where: {
        repositoryId: dbRepo.id,
        ...activeSuppressionWhere(now),
      },
      select: { fingerprint: true },
    });
    if (Array.isArray(dismissed)) {
      dismissed.forEach((t: { fingerprint: string }) => suppressedFingerprints.add(t.fingerprint));
    }
  }

  const normalizedFindings: EnrichedScanFinding[] = rawFindings.map((finding) => {
    const fingerprint =
      finding.fingerprint ||
      computeFingerprint(
        dbRepo?.id ?? ctx.repositoryFullName,
        finding.fileLocation,
        finding.type,
        finding.codeSnippet,
      );
    return {
      ...finding,
      fingerprint,
      tag: POST_MERGE_TAG,
      complianceTags: [POST_MERGE_TAG, ...(finding.matchedSignatures ?? [])],
    };
  });

  const nonDismissed = normalizedFindings.filter(
    (f) => !f.fingerprint || !suppressedFingerprints.has(f.fingerprint),
  );

  let activeFindings = nonDismissed;
  try {
    const activeRules = await getActiveSuppressionRules(now);
    if (activeRules.length > 0) {
      const suppressionEval = evaluateSuppressionRules(nonDismissed, activeRules, dbRepo?.id, now);
      activeFindings = suppressionEval.activeFindings.map((f) => ({
        ...f,
        tag: POST_MERGE_TAG,
      }));
      if (suppressionEval.ruleMatches.length > 0) {
        await recordSuppressionRuleEvents(
          suppressionEval.ruleMatches.map((m) => ({
            ruleId: m.rule.id,
            repositoryId: dbRepo?.id,
            findingFingerprint: m.finding.fingerprint,
            fileLocation: m.finding.fileLocation,
          })),
        );
      }
    }
  } catch {
    // Keep nonDismissed active findings if suppression lookup fails
  }

  const decision = iq.evaluateFindings(activeFindings, gateConfig);

  // 6. Persist ScanResult + POST_MERGE Findings under synthetic default-branch PR record
  let persistedScanId: string | undefined;
  let dbPrId: string | undefined;

  if (
    dbRepo &&
    typeof db.pullRequest?.upsert === "function" &&
    typeof db.scanResult?.create === "function"
  ) {
    const syntheticGithubId = -(BigInt(dbRepo.githubId) * BigInt(1_000_000) + BigInt(1));
    const postMergePr = await db.pullRequest.upsert({
      where: {
        repositoryId_prNumber: {
          repositoryId: dbRepo.id,
          prNumber: POST_MERGE_PR_NUMBER,
        },
      },
      update: {
        title: `Post-Merge Default Branch (${ctx.defaultBranch})`,
        state: "MERGED",
        authorLogin: payload.sender?.login || "secureflow[bot]",
      },
      create: {
        githubId: syntheticGithubId,
        prNumber: POST_MERGE_PR_NUMBER,
        title: `Post-Merge Default Branch (${ctx.defaultBranch})`,
        state: "MERGED",
        status:
          decision === "BLOCKED" ? "BLOCKED" : decision === "PASS" ? "PASSED" : "REVIEW_REQUIRED",
        authorLogin: payload.sender?.login || "secureflow[bot]",
        repositoryId: dbRepo.id,
      },
    });
    dbPrId = postMergePr.id;

    const createData = scanResultCreateData({
      pullRequestId: postMergePr.id,
      headSha: ctx.afterSha,
      gateConfig: gateConfig as object,
      decision,
      scoredFindings: activeFindings,
      findingsToPersist: normalizedFindings,
      scanType: POST_MERGE_SCAN_TYPE,
      promptVersion: SCANNER_PROMPT_VERSION,
    });

    // Ensure tag: "POST_MERGE" is preserved explicitly on every created Finding row
    const createdScan = await db.scanResult.create({
      data: {
        ...createData,
        findings: {
          create: createData.findings.create.map((f) => ({
            ...f,
            tag: POST_MERGE_TAG,
            complianceTags: [POST_MERGE_TAG],
          })),
        },
      },
    });
    persistedScanId = createdScan?.id;
  }

  // 7. Notify configured channels when post-merge findings exist (no PR comments!)
  if (userId && activeFindings.length > 0) {
    try {
      const ownerRow =
        typeof db.user?.findUnique === "function"
          ? await db.user.findUnique({
              where: { id: userId },
              select: { slackWebhookUrl: true },
            })
          : null;

      await notifySlackFn(ownerRow?.slackWebhookUrl, {
        repositoryFullName: ctx.repositoryFullName,
        prNumber: POST_MERGE_PR_NUMBER,
        findings: activeFindings,
      });

      await dispatchChatAlertFn({
        userId,
        repositoryId: dbRepo?.id,
        repositoryFullName: ctx.repositoryFullName,
        pullRequestId: dbPrId,
        prNumber: POST_MERGE_PR_NUMBER,
        findings: activeFindings,
        currentScanResultId: persistedScanId,
      });

      if (decision === "BLOCKED") {
        await notifyBlockedFn({
          scanJobId: scanJobData.scanJobId,
          deliveryId: deliveryId ?? undefined,
          correlationId,
          userId,
          repositoryFullName: ctx.repositoryFullName,
          prNumber: POST_MERGE_PR_NUMBER,
          findings: activeFindings,
          decision,
        });
      }
    } catch (err) {
      logger.error("[PostMerge] Failed sending chat/Slack notifications:", {
        error: err instanceof Error ? err.message : String(err),
      });
    }

    try {
      await dispatchOutboundFn(userId, "scan.completed", () =>
        buildScanCompletedPayload({
          repository: ctx.repositoryFullName,
          prNumber: POST_MERGE_PR_NUMBER,
          commitSha: ctx.afterSha!,
          decision,
          findings: activeFindings,
        }),
      );

      if (decision === "BLOCKED") {
        await dispatchOutboundFn(userId, "scan.blocked", () =>
          buildScanBlockedPayload({
            repository: ctx.repositoryFullName,
            prNumber: POST_MERGE_PR_NUMBER,
            commitSha: ctx.afterSha!,
            decision,
            findings: activeFindings,
          }),
        );
      }

      for (const finding of activeFindings) {
        await dispatchOutboundFn(userId, "finding.created", () =>
          buildFindingCreatedPayload({
            repository: ctx.repositoryFullName,
            prNumber: POST_MERGE_PR_NUMBER,
            commitSha: ctx.afterSha!,
            finding,
          }),
        );
      }
    } catch (whErr) {
      logger.error("[PostMerge] Failed dispatching outbound webhooks:", {
        error: whErr instanceof Error ? whErr.message : String(whErr),
      });
    }

    const topFinding =
      activeFindings.find((f) => f.severity === "CRITICAL") ??
      activeFindings.find((f) => f.severity === "HIGH");
    if (topFinding) {
      await Promise.resolve(
        emitVoiceAlertFn(userId, {
          repositoryFullName: ctx.repositoryFullName,
          prNumber: POST_MERGE_PR_NUMBER,
          decision: decision === "BLOCKED" ? "BLOCK" : "REVIEW",
          topSeverity: topFinding.severity as "CRITICAL" | "HIGH",
          alertId: deliveryId ?? crypto.randomUUID(),
        }),
      ).catch(() => {});
    }
  }

  // 8. Record audit trail and delivery outcome
  if (userId && typeof db.auditLog?.create === "function") {
    await db.auditLog
      .create({
        data: sanitizeAuditLogInput({
          userId,
          action: "POST_MERGE_SCAN",
          resource: `${ctx.repositoryFullName}#${ctx.afterSha.slice(0, 7)}`,
          decision,
          metadata: {
            correlationId,
            deliveryId,
            tag: POST_MERGE_TAG,
            defaultBranch: ctx.defaultBranch,
            beforeSha: ctx.beforeSha,
            afterSha: ctx.afterSha,
            findingsCount: activeFindings.length,
            scanResultId: persistedScanId ?? null,
          },
        }),
      })
      .catch(() => {});
  }

  if (deliveryId) {
    await recordDeliveryFn({
      deliveryId,
      eventType: "push",
      repository: ctx.repositoryFullName || null,
      outcome: "scanned",
      reasonCode: WEBHOOK_REASON_CODES.SCANNED,
    }).catch(() => {});
  }

  return {
    status: "scanned",
    scanResultId: persistedScanId,
    decision,
    findingsCount: activeFindings.length,
    taggedFindings: normalizedFindings,
    dbRepoId: dbRepo?.id,
    dbPrId,
  };
}
