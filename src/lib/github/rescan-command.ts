import * as redisModule from "@/lib/redis";
import type { RateLimitResult } from "@/lib/redis";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import { recordWebhookDelivery, WEBHOOK_REASON_CODES } from "@/lib/webhooks/delivery-recorder";

export const RESCAN_COMMAND = "/secureflow rescan";
export const DEFAULT_RESCAN_RATE_LIMIT = 3;
export const DEFAULT_RESCAN_RATE_WINDOW_SECONDS = 300;

const AUTHORIZED_COLLABORATOR_PERMISSIONS = new Set(["admin", "maintain", "write"]);
const RESCAN_COMMAND_LINE_RE = /^\s*\/secureflow\s+rescan(?:\s|$)/im;

export interface ParsedIssueCommentRescan {
  repositoryFullName: string;
  owner: string;
  repo: string;
  prNumber: number;
  commentId: number | null;
  commenterLogin: string;
  commenterType: string | null;
  installationId: number | string;
}

export interface CollaboratorPermissionOctokit {
  rest: {
    repos: {
      getCollaboratorPermissionLevel: (params: {
        owner: string;
        repo: string;
        username: string;
      }) => Promise<{ data?: { permission?: string | null; role_name?: string | null } }>;
    };
    pulls: {
      get: (params: {
        owner: string;
        repo: string;
        pull_number: number;
      }) => Promise<{ data: Record<string, any> }>;
    };
  };
}

/**
 * Returns true if the comment body invokes `/secureflow rescan` on its own line.
 */
export function isRescanCommandBody(body: unknown): boolean {
  if (typeof body !== "string" || body.trim() === "") return false;
  return RESCAN_COMMAND_LINE_RE.test(body);
}

/**
 * Extracts normalized PR rescan command fields from a GitHub `issue_comment` payload.
 * Returns null if the event is not a newly created PR comment invoking `/secureflow rescan`.
 */
export function parseIssueCommentRescanPayload(payload: unknown): ParsedIssueCommentRescan | null {
  if (!payload || typeof payload !== "object") return null;
  const p = payload as Record<string, any>;

  if (p.action !== "created") return null;

  const issue = p.issue;
  // GitHub `issue_comment` events fire for both issues and PRs; only PRs carry `issue.pull_request`.
  if (!issue || typeof issue !== "object" || !issue.pull_request) {
    return null;
  }

  const rawPrNumber = issue.number;
  const prNumber =
    typeof rawPrNumber === "number" && Number.isFinite(rawPrNumber)
      ? Math.trunc(rawPrNumber)
      : typeof rawPrNumber === "string" && /^\d+$/.test(rawPrNumber.trim())
        ? parseInt(rawPrNumber.trim(), 10)
        : NaN;
  if (!Number.isFinite(prNumber) || prNumber <= 0) return null;

  const comment = p.comment;
  if (!comment || typeof comment !== "object") return null;
  if (!isRescanCommandBody(comment.body)) return null;

  const commenterLogin = typeof comment.user?.login === "string" ? comment.user.login.trim() : "";
  if (!commenterLogin) return null;

  const commenterType = typeof comment.user?.type === "string" ? comment.user.type.trim() : null;

  const repo = p.repository;
  if (!repo || typeof repo !== "object") return null;

  const fullName = typeof repo.full_name === "string" ? repo.full_name.trim() : "";
  const owner =
    (typeof repo.owner?.login === "string" && repo.owner.login.trim()) ||
    (fullName.includes("/") ? fullName.split("/")[0] : "");
  const repoName =
    (typeof repo.name === "string" && repo.name.trim()) ||
    (fullName.includes("/") ? fullName.split("/")[1] : "");
  const repositoryFullName = fullName || (owner && repoName ? `${owner}/${repoName}` : "");

  if (!owner || !repoName || !repositoryFullName) return null;

  const installationId = p.installation?.id;
  if (installationId === undefined || installationId === null || installationId === "") {
    return null;
  }

  const rawCommentId = comment.id;
  const commentId =
    typeof rawCommentId === "number" && Number.isFinite(rawCommentId) ? rawCommentId : null;

  return {
    repositoryFullName,
    owner,
    repo: repoName,
    prNumber,
    commentId,
    commenterLogin,
    commenterType,
    installationId,
  };
}

/**
 * Verifies whether `username` holds write (or higher: maintain / admin) collaborator
 * access on `owner/repo`. Fails closed on missing permissions or API errors.
 */
export async function hasWriteCollaboratorAccess(
  octokit: Pick<CollaboratorPermissionOctokit, "rest"> | any,
  params: { owner: string; repo: string; username: string; userType?: string | null },
): Promise<{ authorized: boolean; permission: string }> {
  const username = params.username?.trim();
  if (!username) {
    return { authorized: false, permission: "none" };
  }
  if (params.userType === "Bot" || username.toLowerCase().endsWith("[bot]")) {
    return { authorized: false, permission: "bot" };
  }

  const getPerm = octokit?.rest?.repos?.getCollaboratorPermissionLevel;
  if (typeof getPerm !== "function") {
    return { authorized: false, permission: "none" };
  }

  try {
    const res = await getPerm({
      owner: params.owner,
      repo: params.repo,
      username,
    });
    const permission =
      typeof res?.data?.permission === "string" ? res.data.permission.trim().toLowerCase() : "";
    const roleName =
      typeof res?.data?.role_name === "string" ? res.data.role_name.trim().toLowerCase() : "";

    const authorized =
      AUTHORIZED_COLLABORATOR_PERMISSIONS.has(permission) ||
      AUTHORIZED_COLLABORATOR_PERMISSIONS.has(roleName);

    return {
      authorized,
      permission: permission || roleName || "none",
    };
  } catch {
    return { authorized: false, permission: "none" };
  }
}

const inMemoryRescanBuckets = new Map<string, { count: number; resetAt: number }>();

export function resetPrRescanMemoryRateLimit(): void {
  inMemoryRescanBuckets.clear();
}

function checkInMemoryPrRescanRateLimit(
  key: string,
  limit: number,
  windowSeconds: number,
): RateLimitResult {
  const now = Date.now();
  const windowMs = windowSeconds * 1000;
  const current = inMemoryRescanBuckets.get(key);

  if (!current || now >= current.resetAt) {
    const resetAt = now + windowMs;
    inMemoryRescanBuckets.set(key, { count: 1, resetAt });
    return {
      allowed: 1 <= limit,
      limit,
      remaining: Math.max(0, limit - 1),
      resetAt,
      degraded: false,
    };
  }

  current.count += 1;
  return {
    allowed: current.count <= limit,
    limit,
    remaining: Math.max(0, limit - current.count),
    resetAt: current.resetAt,
    degraded: false,
  };
}

export interface CheckRerunTarget {
  repositoryFullName: string | null;
  prNumber: number | null;
  headSha: string | null;
}

/**
 * Extracts repository, PR number, and head SHA from `check_run` or `check_suite` `rerequested` payloads (#2726).
 */
export function extractCheckRerunTarget(
  event: string | null | undefined,
  payload: unknown,
): CheckRerunTarget {
  if (
    (event !== "check_run" && event !== "check_suite") ||
    !payload ||
    typeof payload !== "object"
  ) {
    return { repositoryFullName: null, prNumber: null, headSha: null };
  }
  const p = payload as Record<string, any>;
  const repoFullName =
    typeof p.repository?.full_name === "string" && p.repository.full_name.trim()
      ? p.repository.full_name.trim()
      : null;
  const entity = event === "check_run" ? p.check_run : p.check_suite;
  const firstPr = Array.isArray(entity?.pull_requests) ? entity.pull_requests[0] : null;
  const rawPrNumber = firstPr?.number;
  const prNumber =
    typeof rawPrNumber === "number" && Number.isFinite(rawPrNumber)
      ? Math.trunc(rawPrNumber)
      : typeof rawPrNumber === "string" && /^\d+$/.test(rawPrNumber.trim())
        ? parseInt(rawPrNumber.trim(), 10)
        : null;
  const headSha =
    typeof firstPr?.head?.sha === "string" && firstPr.head.sha.trim()
      ? firstPr.head.sha.trim()
      : typeof entity?.head_sha === "string" && entity.head_sha.trim()
        ? entity.head_sha.trim()
        : null;

  return {
    repositoryFullName: repoFullName,
    prNumber: prNumber && prNumber > 0 ? prNumber : null,
    headSha,
  };
}

export function buildPrRescanRateLimitKey(repositoryFullName: string, prNumber: number): string {
  return `pr-rescan:${repositoryFullName.trim().toLowerCase()}#${Math.trunc(prNumber)}`;
}

/**
 * Enforces a per-PR rate limit on rescan triggers (`/secureflow rescan`, `check_run` / `check_suite` rerequested).
 */
export async function checkPrRescanRateLimit(
  repositoryFullName: string,
  prNumber: number,
  options?: {
    limit?: number;
    windowSeconds?: number;
    rateLimiter?: (key: string, limit: number, windowSeconds: number) => Promise<RateLimitResult>;
  },
): Promise<RateLimitResult> {
  const limit =
    options?.limit ??
    (Number(process.env.RESCAN_RATE_LIMIT) > 0
      ? Number(process.env.RESCAN_RATE_LIMIT)
      : DEFAULT_RESCAN_RATE_LIMIT);
  const windowSeconds =
    options?.windowSeconds ??
    (Number(process.env.RESCAN_RATE_WINDOW_SECONDS) > 0
      ? Number(process.env.RESCAN_RATE_WINDOW_SECONDS)
      : DEFAULT_RESCAN_RATE_WINDOW_SECONDS);

  const key = buildPrRescanRateLimitKey(repositoryFullName, prNumber);
  if (options?.rateLimiter) {
    return options.rateLimiter(key, limit, windowSeconds);
  }

  let checkFn:
    | ((
        key: string,
        limit: number,
        windowSeconds: number,
        opts?: { fallbackStrategy?: "fail-open" | "fail-closed"; timeoutMs?: number },
      ) => Promise<RateLimitResult>)
    | undefined;
  try {
    const candidate = (redisModule as Record<string, unknown>).checkRateLimitDetailed;
    if (typeof candidate === "function") {
      checkFn = candidate as typeof checkFn;
    }
  } catch {
    checkFn = undefined;
  }

  if (!checkFn) {
    return checkInMemoryPrRescanRateLimit(key, limit, windowSeconds);
  }

  return checkFn(key, limit, windowSeconds, {
    fallbackStrategy: "fail-closed",
    timeoutMs: 1000,
  });
}

export interface HandleIssueCommentRescanResult {
  status: "triggered" | "ignored" | "unauthorized" | "rate_limited";
  reason?: string;
  permission?: string;
  dbRepoId?: string;
  dbPrId?: string;
}

/**
 * Handles a GitHub `issue_comment` event for `/secureflow rescan`:
 *  1. Validates it's a newly created PR comment invoking `/secureflow rescan`.
 *  2. Verifies repository collaborator write access (`write`, `maintain`, or `admin`).
 *  3. Enforces per-PR rate limiting.
 *  4. Fetches the latest PR state and triggers `runPullRequestScan` with `isRerun: true`,
 *     which updates the existing sticky SecureFlow PR comment in place.
 */
export async function handleIssueCommentRescan(params: {
  payload: Record<string, any>;
  deliveryId?: string;
  correlationId: string;
  log: {
    info: (...args: any[]) => void;
    warn: (...args: any[]) => void;
    error?: (...args: any[]) => void;
  };
  octokit: CollaboratorPermissionOctokit | any;
  prismaClient: any;
  triggerScan: (
    pullRequest: Record<string, any>,
  ) => Promise<{ dbRepoId?: string; dbPrId?: string }>;
  rateLimitOptions?: {
    limit?: number;
    windowSeconds?: number;
    rateLimiter?: (key: string, limit: number, windowSeconds: number) => Promise<RateLimitResult>;
  };
}): Promise<HandleIssueCommentRescanResult> {
  const parsed = parseIssueCommentRescanPayload(params.payload);
  if (!parsed) {
    return { status: "ignored", reason: "Not a PR /secureflow rescan command" };
  }

  const dbRepo =
    typeof params.prismaClient?.repository?.findUnique === "function"
      ? await params.prismaClient.repository.findUnique({
          where: { fullName: parsed.repositoryFullName },
          select: { id: true, userId: true, isActive: true },
        })
      : null;

  if (dbRepo && !dbRepo.isActive) {
    if (params.deliveryId) {
      await recordWebhookDelivery({
        deliveryId: params.deliveryId,
        eventType: "issue_comment",
        action: params.payload?.action ?? "created",
        repository: parsed.repositoryFullName,
        outcome: "ignored",
        reasonCode: WEBHOOK_REASON_CODES.REPO_DISABLED,
        error: "Repository is inactive / disabled",
      });
    }
    return { status: "ignored", reason: "Repository is inactive", dbRepoId: dbRepo.id };
  }

  const { authorized, permission } = await hasWriteCollaboratorAccess(params.octokit, {
    owner: parsed.owner,
    repo: parsed.repo,
    username: parsed.commenterLogin,
    userType: parsed.commenterType,
  });

  if (!authorized) {
    params.log.warn(
      `[Rescan] Unauthorized /secureflow rescan attempt by @${parsed.commenterLogin} (permission: ${permission}) on ${parsed.repositoryFullName}#${parsed.prNumber}`,
    );

    if (typeof params.prismaClient?.auditLog?.create === "function") {
      try {
        await params.prismaClient.auditLog.create({
          data: sanitizeAuditLogInput({
            userId: dbRepo?.userId ?? null,
            action: "PR Rescan Denied (Unauthorized)",
            resource: `${parsed.repositoryFullName}#${parsed.prNumber}`,
            decision: "DENIED",
            metadata: {
              correlationId: params.correlationId,
              deliveryId: params.deliveryId,
              commenter: parsed.commenterLogin,
              permission,
              commentId: parsed.commentId,
            },
          }),
        });
      } catch {
        // Non-blocking audit log failure
      }
    }

    if (params.deliveryId) {
      await recordWebhookDelivery({
        deliveryId: params.deliveryId,
        eventType: "issue_comment",
        action: params.payload?.action ?? "created",
        repository: parsed.repositoryFullName,
        outcome: "rejected",
        reasonCode: "UNAUTHORIZED_COMMENT_COMMAND",
        error: `User @${parsed.commenterLogin} lacks write collaborator access (${permission})`,
      });
    }

    return {
      status: "unauthorized",
      reason: `User @${parsed.commenterLogin} does not have collaborator write access (${permission})`,
      permission,
      dbRepoId: dbRepo?.id,
    };
  }

  const rateDecision = await checkPrRescanRateLimit(
    parsed.repositoryFullName,
    parsed.prNumber,
    params.rateLimitOptions,
  );

  if (!rateDecision.allowed) {
    params.log.warn(
      `[Rescan] Rate limit exceeded for ${parsed.repositoryFullName}#${parsed.prNumber} requested by @${parsed.commenterLogin}`,
    );

    if (typeof params.prismaClient?.auditLog?.create === "function") {
      try {
        await params.prismaClient.auditLog.create({
          data: sanitizeAuditLogInput({
            userId: dbRepo?.userId ?? null,
            action: "PR Rescan Rate Limited",
            resource: `${parsed.repositoryFullName}#${parsed.prNumber}`,
            decision: "RATE_LIMITED",
            metadata: {
              correlationId: params.correlationId,
              deliveryId: params.deliveryId,
              commenter: parsed.commenterLogin,
              limit: rateDecision.limit,
              resetAt: new Date(rateDecision.resetAt).toISOString(),
            },
          }),
        });
      } catch {
        // Non-blocking audit log failure
      }
    }

    if (params.deliveryId) {
      await recordWebhookDelivery({
        deliveryId: params.deliveryId,
        eventType: "issue_comment",
        action: params.payload?.action ?? "created",
        repository: parsed.repositoryFullName,
        outcome: "rejected",
        reasonCode: WEBHOOK_REASON_CODES.RATE_LIMITED,
        error: `Per-PR rescan rate limit exceeded for #${parsed.prNumber}`,
      });
    }

    return {
      status: "rate_limited",
      reason: `Per-PR rescan rate limit (${rateDecision.limit}) exceeded`,
      permission,
      dbRepoId: dbRepo?.id,
    };
  }

  const prResponse = await params.octokit.rest.pulls.get({
    owner: parsed.owner,
    repo: parsed.repo,
    pull_number: parsed.prNumber,
  });

  const fullPr = prResponse?.data;
  if (!fullPr?.head?.sha) {
    return {
      status: "ignored",
      reason: "Unable to resolve pull request head SHA",
      dbRepoId: dbRepo?.id,
    };
  }

  const scanIds = await params.triggerScan(fullPr);
  return {
    status: "triggered",
    permission,
    dbRepoId: scanIds.dbRepoId ?? dbRepo?.id,
    dbPrId: scanIds.dbPrId,
  };
}
