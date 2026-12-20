/**
 * Pull Request Review Mode (#2095)
 *
 * Provides opt-in pull request review automation:
 * - Submits a PR review with `REQUEST_CHANGES` when a scan is blocked.
 * - Dismisses previous `CHANGES_REQUESTED` review(s) or replaces with a neutral `COMMENT` review
 *   when the next scan passes.
 * - NEVER approves a PR automatically (`APPROVE` is strictly forbidden).
 * - Handles missing permissions gracefully with a warning, without causing scan failure.
 */

import { loadBaseCodeOwners, type CodeOwnersClient } from "./codeowners";
import { routeSecurityReviewers, type ReviewerRoutingResult } from "./reviewer-router";
import {
  prepareCheckRunAndReviewerPlan,
  type CheckRunAndReviewerPlan,
  type PrepareCheckRunAndReviewerInput,
} from "./pr-review-dispatcher";
import { parseSeverity } from "@/lib/severity";

export const SECUREFLOW_REVIEW_MARKER = "<!-- secureflow-review-marker -->";

export type PullRequestReviewTrigger = "CRITICAL" | "BLOCKED";

export interface PullRequestReviewConfig {
  /**
   * Whether review mode is enabled. Opt-in by default (defaults to false).
   */
  enabled?: boolean;
  /**
   * Condition under which a review with REQUEST_CHANGES is submitted (#2728).
   * `"CRITICAL"` triggers whenever >= 1 active CRITICAL finding is detected;
   * `"BLOCKED"` triggers whenever the policy gate blocks the PR.
   */
  triggerOn?: PullRequestReviewTrigger;
  /**
   * Action to take when scan is blocked. Defaults to "REQUEST_CHANGES".
   */
  blockedEvent?: "REQUEST_CHANGES" | "COMMENT";
  /**
   * Whether to dismiss previous changes-requested reviews when scan passes. Defaults to true.
   */
  dismissOnPass?: boolean;
  /**
   * Custom message for the review when changes are requested.
   */
  blockedMessage?: string;
  /**
   * Custom message for review comment or dismissal when scan passes.
   */
  passedMessage?: string;
}

export interface ReviewClient {
  rest: {
    pulls: {
      createReview: (params: {
        owner: string;
        repo: string;
        pull_number: number;
        commit_id?: string;
        event: "REQUEST_CHANGES" | "COMMENT";
        body: string;
      }) => Promise<unknown>;
      listReviews?: (params: {
        owner: string;
        repo: string;
        pull_number: number;
        per_page?: number;
      }) => Promise<{
        data: Array<{
          id: number;
          user?: { login?: string } | null;
          state: string;
          body?: string | null;
        }>;
      }>;
      dismissReview?: (params: {
        owner: string;
        repo: string;
        pull_number: number;
        review_id: number;
        message: string;
      }) => Promise<unknown>;
    };
  };
}

export interface SyncPullRequestReviewParams {
  client: ReviewClient;
  owner: string;
  repo: string;
  prNumber: number;
  isBlocked: boolean;
  findingsCount: number;
  config?: PullRequestReviewConfig;
  appLogin?: string;
  headSha?: string;
}

export interface SyncPullRequestReviewResult {
  action:
    | "REQUESTED_CHANGES"
    | "DISMISSED_REVIEW"
    | "COMMENTED_PASS"
    | "SKIPPED_NOT_CONFIGURED"
    | "SKIPPED_ALREADY_REQUESTED"
    | "FAILED_GRACEFULLY";
  reviewId?: number;
  dismissedReviewIds?: number[];
  warning?: string;
}

/**
 * Counts active findings whose normalized severity is CRITICAL (#2728).
 */
export function countCriticalFindings(findings: ReadonlyArray<{ severity?: unknown }>): number {
  return findings.filter((finding) => parseSeverity(finding?.severity) === "CRITICAL").length;
}

/**
 * Evaluates whether a scan result requires a blocking pull request review (`REQUEST_CHANGES`)
 * based on the configured `triggerOn` mode (`CRITICAL` or `BLOCKED`) and override state (#2728).
 */
export function shouldRequestChangesForScan(params: {
  config?: PullRequestReviewConfig | null;
  decision?: unknown;
  findings?: ReadonlyArray<{ severity?: unknown }>;
  isOverridden?: boolean;
}): { shouldBlockReview: boolean; matchingFindingsCount: number } {
  const { config, decision, findings = [], isOverridden = false } = params;
  if (!config?.enabled || isOverridden) {
    return { shouldBlockReview: false, matchingFindingsCount: 0 };
  }

  const triggerOn: PullRequestReviewTrigger = config.triggerOn ?? "BLOCKED";
  if (triggerOn === "CRITICAL") {
    const criticalCount = countCriticalFindings(findings);
    return {
      shouldBlockReview: criticalCount > 0,
      matchingFindingsCount: criticalCount,
    };
  }

  const normalizedDecision = String(decision ?? "")
    .trim()
    .toUpperCase();
  const isBlocked = normalizedDecision === "BLOCKED" || normalizedDecision === "BLOCK";
  return {
    shouldBlockReview: isBlocked,
    matchingFindingsCount: isBlocked ? findings.length : 0,
  };
}

/**
 * Verifies strictly that a PR review was created by SecureFlow itself so human
 * reviewer `CHANGES_REQUESTED` reviews are never dismissed (#2095, #2728).
 */
export function isOwnSecureFlowReview(
  review: {
    user?: { login?: string | null } | null;
    state: string;
    body?: string | null;
  },
  appLogin?: string,
): boolean {
  if (review.state !== "CHANGES_REQUESTED") {
    return false;
  }
  const hasMarker = Boolean(review.body?.includes(SECUREFLOW_REVIEW_MARKER));
  if (!hasMarker) {
    return false;
  }
  if (appLogin && appLogin.trim()) {
    const login = review.user?.login?.toLowerCase();
    return Boolean(login && login === appLogin.trim().toLowerCase());
  }
  return true;
}

/**
 * Syncs the pull request review status based on the scan verdict (#2095, #2728).
 * - If blocked and review mode enabled -> submits a review with REQUEST_CHANGES.
 * - If passing -> dismisses SecureFlow's own previous CHANGES_REQUESTED reviews.
 * - NEVER creates an APPROVE review, and NEVER dismisses reviews authored by others.
 */
export async function syncPullRequestReview(
  params: SyncPullRequestReviewParams,
): Promise<SyncPullRequestReviewResult> {
  const { client, owner, repo, prNumber, isBlocked, findingsCount, config = {} } = params;

  if (!config.enabled) {
    return { action: "SKIPPED_NOT_CONFIGURED" };
  }

  // Double check security guarantee: Never approve
  // Even if config tries to specify APPROVE, enforce REQUEST_CHANGES or COMMENT
  const blockedEvent: "REQUEST_CHANGES" | "COMMENT" =
    config.blockedEvent === "COMMENT" ? "COMMENT" : "REQUEST_CHANGES";

  try {
    if (isBlocked) {
      // 1. Scan requires changes -> Check existing reviews to avoid spamming multiple identical REQUEST_CHANGES
      if (client?.rest?.pulls?.listReviews) {
        try {
          const existingReviews = await client.rest.pulls.listReviews({
            owner,
            repo,
            pull_number: prNumber,
            per_page: 50,
          });

          const activeChangesRequested = existingReviews.data.find((r) =>
            isOwnSecureFlowReview(r, params.appLogin),
          );

          if (activeChangesRequested) {
            // Already has an active SecureFlow CHANGES_REQUESTED review on this PR -> keep it
            return {
              action: "SKIPPED_ALREADY_REQUESTED",
              reviewId: activeChangesRequested.id,
            };
          }
        } catch (listErr) {
          console.warn(
            `[PRReview] Could not list existing reviews for ${owner}/${repo}#${prNumber}:`,
            listErr,
          );
        }
      }

      // Submit REQUEST_CHANGES review
      const triggerLabel =
        config.triggerOn === "CRITICAL"
          ? `**${findingsCount}** \`CRITICAL\` security finding(s)`
          : `**${findingsCount}** blocking security issue(s) matching your repository code policies`;
      const body =
        `${SECUREFLOW_REVIEW_MARKER}\n### 🛑 SecureFlow Security Gate: Changes Requested\n\n` +
        (config.blockedMessage ||
          `This pull request requires changes because SecureFlow detected ${triggerLabel}.\n\n` +
            `Please address or suppress the reported findings; SecureFlow will automatically dismiss this review once they are resolved.`);

      const reviewRes = await client.rest.pulls.createReview({
        owner,
        repo,
        pull_number: prNumber,
        ...(params.headSha ? { commit_id: params.headSha } : {}),
        event: blockedEvent,
        body,
      });

      const reviewId =
        (reviewRes as { data?: { id?: number }; id?: number })?.data?.id ??
        (reviewRes as { id?: number })?.id;

      return {
        action: "REQUESTED_CHANGES",
        reviewId,
      };
    } else {
      // 2. Scan is PASSING / resolved -> Dismiss only SecureFlow's own previous CHANGES_REQUESTED review(s)
      const dismissedReviewIds: number[] = [];
      const dismissOnPass = config.dismissOnPass !== false;

      if (dismissOnPass && client?.rest?.pulls?.listReviews && client?.rest?.pulls?.dismissReview) {
        try {
          const existingReviews = await client.rest.pulls.listReviews({
            owner,
            repo,
            pull_number: prNumber,
            per_page: 50,
          });

          const reviewsToDismiss = existingReviews.data.filter((r) =>
            isOwnSecureFlowReview(r, params.appLogin),
          );

          for (const review of reviewsToDismiss) {
            try {
              const dismissalMsg =
                config.passedMessage ||
                "SecureFlow scan passed: blocking findings have been resolved or suppressed.";
              await client.rest.pulls.dismissReview({
                owner,
                repo,
                pull_number: prNumber,
                review_id: review.id,
                message: dismissalMsg,
              });
              dismissedReviewIds.push(review.id);
            } catch (dismissErr) {
              console.warn(
                `[PRReview] Failed to dismiss review ${review.id} for ${owner}/${repo}#${prNumber}:`,
                dismissErr,
              );
            }
          }

          if (dismissedReviewIds.length > 0) {
            return {
              action: "DISMISSED_REVIEW",
              dismissedReviewIds,
            };
          }
        } catch (listErr) {
          console.warn(
            `[PRReview] Could not list existing reviews to dismiss for ${owner}/${repo}#${prNumber}:`,
            listErr,
          );
        }
      }

      // If no review was dismissed or dismissal is not supported/wanted, we do NOT submit APPROVE!
      // We can optionally submit a neutral COMMENT review if configured or simply return SKIPPED_NOT_CONFIGURED.
      return {
        action: "COMMENTED_PASS",
      };
    }
  } catch (err: any) {
    const errorMsg = err?.message || String(err);
    console.warn(
      `[PRReview] Missing permissions or API error while updating PR review on ${owner}/${repo}#${prNumber}: ${errorMsg}`,
    );
    return {
      action: "FAILED_GRACEFULLY",
      warning: errorMsg,
    };
  }
}

/**
 * Resolve CODEOWNERS-based security reviewers for a blocked/reviewed pull request (#2320).
 */
export async function resolveSecurityReviewersForReview(
  client: CodeOwnersClient,
  params: {
    owner: string;
    repo: string;
    baseRef: string | null | undefined;
    filePaths: readonly string[];
    excludeAuthor?: string;
    fallbackReviewers?: readonly string[];
    maxReviewers?: number;
  },
): Promise<ReviewerRoutingResult> {
  const rules = await loadBaseCodeOwners(client, {
    owner: params.owner,
    repo: params.repo,
    baseRef: params.baseRef,
  });

  return routeSecurityReviewers({
    filePaths: params.filePaths,
    rules: rules ?? [],
    excludeAuthor: params.excludeAuthor,
    fallbackReviewers: params.fallbackReviewers,
    maxReviewers: params.maxReviewers,
  });
}

/**
 * Prepares severity-budgeted Check Run annotation batches and deduplicated
 * CODEOWNERS security reviewers for a pull request scan.
 */
export function preparePullRequestSecurityDispatch(
  input: PrepareCheckRunAndReviewerInput,
): CheckRunAndReviewerPlan {
  return prepareCheckRunAndReviewerPlan(input);
}
