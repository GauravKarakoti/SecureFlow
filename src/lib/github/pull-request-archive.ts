import {
  buildPullRequestFacts,
  pullRequestUpdateData,
  type PullRequestPayloadLike,
  type PullRequestState,
} from "@/lib/github/pull-request-facts";
import { writeChainedAuditLog } from "@/lib/audit/audit-chain";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import { invalidateCachedUserFilters } from "@/lib/audit/user-filter-cache";

export const MERGED_WITH_CRITICAL_ACTION = "MERGED_WITH_CRITICAL_FINDINGS" as const;
export const MERGED_WITH_CRITICAL_DECISION = "CRITICAL_OPEN" as const;

const ARCHIVED_PR_KEY_PREFIX = "pr:archived:";
const DEFAULT_ARCHIVED_PR_TTL_SECONDS = 7 * 86_400;

const archivedPullRequests = new Map<string, "CLOSED" | "MERGED">();

export interface ArchivedRedisClient {
  get?: (key: string) => Promise<string | null>;
  set?: (...args: unknown[]) => Promise<unknown>;
  del?: (...args: string[]) => Promise<unknown>;
}

export interface PullRequestClosedPayloadLike extends PullRequestPayloadLike {
  id?: number | string | null;
  merge_commit_sha?: unknown;
  merged_by?: { login?: unknown } | null;
  head?: { sha?: unknown } | null;
}

export interface OpenCriticalFindingSummary {
  id: string;
  title: string;
  fileLocation: string;
  lineStart: number | null;
  severity: string;
}

export interface PullRequestClosedResult {
  prState: PullRequestState;
  prUpdatedCount: number;
  archivedScansCount: number;
  auditLogCreated: boolean;
  openCriticalCount: number;
  commitSha: string | null;
}

function normalizePullRequestHeadKey(repositoryFullName: string, prNumber: number): string | null {
  const repo =
    typeof repositoryFullName === "string" ? repositoryFullName.trim().toLowerCase() : "";
  if (!repo || typeof prNumber !== "number" || !Number.isFinite(prNumber) || prNumber <= 0) {
    return null;
  }
  return `${repo}#${Math.trunc(prNumber)}`;
}

function optionalTrimmedString(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed === "" ? null : trimmed;
}

export function isPullRequestArchivedSync(
  repositoryFullName: string | null | undefined,
  prNumber: number | null | undefined,
): boolean {
  if (!repositoryFullName || typeof prNumber !== "number") return false;
  const key = normalizePullRequestHeadKey(repositoryFullName, prNumber);
  if (!key) return false;
  return archivedPullRequests.has(key);
}

export async function markPullRequestArchived(
  repositoryFullName: string | null | undefined,
  prNumber: number | null | undefined,
  state: "CLOSED" | "MERGED",
  options: { redis?: ArchivedRedisClient | null; ttlSeconds?: number } = {},
): Promise<void> {
  if (!repositoryFullName || typeof prNumber !== "number") return;
  const key = normalizePullRequestHeadKey(repositoryFullName, prNumber);
  if (!key) return;

  archivedPullRequests.set(key, state);
  if (typeof options.redis?.set === "function") {
    const ttl = options.ttlSeconds ?? DEFAULT_ARCHIVED_PR_TTL_SECONDS;
    try {
      await options.redis.set(`${ARCHIVED_PR_KEY_PREFIX}${key}`, state, "EX", ttl);
    } catch {
      // In-memory state and DB archivedAt remain authoritative.
    }
  }
}

export async function clearArchivedPullRequest(
  repositoryFullName: string | null | undefined,
  prNumber: number | null | undefined,
  options: { redis?: ArchivedRedisClient | null } = {},
): Promise<void> {
  if (!repositoryFullName || typeof prNumber !== "number") return;
  const key = normalizePullRequestHeadKey(repositoryFullName, prNumber);
  if (!key) return;

  archivedPullRequests.delete(key);
  if (typeof options.redis?.del === "function") {
    try {
      await options.redis.del(`${ARCHIVED_PR_KEY_PREFIX}${key}`);
    } catch {
      // Ignore Redis errors during reopen cleanup.
    }
  }
}

export function clearAllArchivedPullRequestsForTest(): void {
  archivedPullRequests.clear();
}

export async function isPullRequestArchived(params: {
  repositoryFullName?: string | null;
  prNumber?: number | null;
  githubId?: number | string | bigint | null;
  db?: any;
  redis?: ArchivedRedisClient | null;
}): Promise<boolean> {
  const { repositoryFullName, prNumber, githubId, db, redis } = params;

  if (repositoryFullName && typeof prNumber === "number") {
    const key = normalizePullRequestHeadKey(repositoryFullName, prNumber);
    if (key) {
      if (archivedPullRequests.has(key)) return true;

      if (typeof redis?.get === "function") {
        try {
          const remoteState = await redis.get(`${ARCHIVED_PR_KEY_PREFIX}${key}`);
          if (remoteState === "CLOSED" || remoteState === "MERGED") {
            archivedPullRequests.set(key, remoteState);
            return true;
          }
        } catch {
          // Fall back to DB check below.
        }
      }
    }
  }

  if (
    githubId !== undefined &&
    githubId !== null &&
    typeof db?.pullRequest?.findUnique === "function"
  ) {
    try {
      const pr = await db.pullRequest.findUnique({
        where: { githubId: BigInt(githubId) },
        select: { state: true },
      });
      if (pr && (pr.state === "CLOSED" || pr.state === "MERGED")) {
        if (repositoryFullName && typeof prNumber === "number") {
          const key = normalizePullRequestHeadKey(repositoryFullName, prNumber);
          if (key) archivedPullRequests.set(key, pr.state);
        }
        return true;
      }
    } catch {
      // Ignore transient DB lookup errors on preflight check.
    }
  }

  return false;
}

export function extractOpenCriticalFindings(
  findings:
    | ReadonlyArray<{
        id?: string;
        title?: string | null;
        severity?: string | null;
        fileLocation?: string | null;
        lineStart?: number | null;
        fingerprint?: string | null;
        suppressionStatus?: string | null;
      }>
    | null
    | undefined,
  dismissedFingerprints?: ReadonlySet<string>,
): OpenCriticalFindingSummary[] {
  if (!Array.isArray(findings) || findings.length === 0) return [];

  const open: OpenCriticalFindingSummary[] = [];
  for (const f of findings) {
    if (!f || String(f.severity ?? "").toUpperCase() !== "CRITICAL") continue;
    if (f.suppressionStatus) continue;
    if (f.fingerprint && dismissedFingerprints?.has(f.fingerprint)) continue;

    open.push({
      id: typeof f.id === "string" ? f.id : "",
      title: optionalTrimmedString(f.title) ?? "Critical security finding",
      fileLocation: optionalTrimmedString(f.fileLocation) ?? "unknown",
      lineStart: typeof f.lineStart === "number" ? f.lineStart : null,
      severity: "CRITICAL",
    });
  }
  return open;
}

/**
 * Handles `pull_request` `closed` events (#2605):
 * 1. Updates `PullRequest` state (`CLOSED` or `MERGED`) and records runtime archive fence.
 * 2. Marks all unarchived `ScanResult` rows for the PR as archived (`archivedAt`).
 * 3. When merged with open `CRITICAL` findings on the latest scan, records a
 *    tamper-evident `AuditLog` entry (`MERGED_WITH_CRITICAL_FINDINGS`) including commit SHA.
 */
export async function handlePullRequestClosedEvent(params: {
  pullRequest: PullRequestClosedPayloadLike | null | undefined;
  repository?: { full_name?: string | null } | null;
  sender?: Record<string, unknown> | null;
  deliveryId?: string | null;
  correlationId?: string | null;
  db: any;
  redis?: ArchivedRedisClient | null;
  now?: Date;
  log?: { info?: (msg: string) => void; warn?: (msg: string, meta?: any) => void };
}): Promise<PullRequestClosedResult> {
  const { pullRequest, repository, sender, deliveryId, correlationId, db, redis, log } = params;
  const now = params.now ?? new Date();

  const prFacts = buildPullRequestFacts(pullRequest);
  const prState: "CLOSED" | "MERGED" = prFacts.state === "MERGED" ? "MERGED" : "CLOSED";
  const prNumber = typeof pullRequest?.number === "number" ? pullRequest.number : undefined;
  const repoFullName = optionalTrimmedString(repository?.full_name);

  if (repoFullName && typeof prNumber === "number") {
    await markPullRequestArchived(repoFullName, prNumber, prState, { redis });
  }

  let prUpdatedCount = 0;
  let archivedScansCount = 0;
  let auditLogCreated = false;
  let openCriticalCount = 0;
  let commitSha: string | null =
    optionalTrimmedString(pullRequest?.merge_commit_sha) ??
    optionalTrimmedString(pullRequest?.head?.sha);

  if (!pullRequest?.id || !db?.pullRequest) {
    return {
      prState,
      prUpdatedCount,
      archivedScansCount,
      auditLogCreated,
      openCriticalCount,
      commitSha,
    };
  }

  const githubId = BigInt(pullRequest.id);

  if (typeof db.pullRequest.updateMany === "function") {
    const updateRes = await db.pullRequest.updateMany({
      where: { githubId },
      data: pullRequestUpdateData(prFacts),
    });
    prUpdatedCount = updateRes?.count ?? 0;
  }

  let storedPr: any = null;
  if (typeof db.pullRequest.findUnique === "function") {
    storedPr = await db.pullRequest.findUnique({
      where: { githubId },
      select: {
        id: true,
        prNumber: true,
        title: true,
        repository: {
          select: {
            id: true,
            fullName: true,
            userId: true,
          },
        },
        scans: {
          orderBy: { createdAt: "desc" },
          take: 1,
          select: {
            id: true,
            headSha: true,
            archivedAt: true,
            findings: {
              select: {
                id: true,
                title: true,
                severity: true,
                fileLocation: true,
                lineStart: true,
                fingerprint: true,
                suppressionStatus: true,
              },
            },
          },
        },
      },
    });
  }

  if (typeof db.scanResult?.updateMany === "function") {
    const archiveRes = await db.scanResult.updateMany({
      where: storedPr?.id
        ? { pullRequestId: storedPr.id, archivedAt: null }
        : { pullRequest: { githubId }, archivedAt: null },
      data: { archivedAt: now },
    });
    archivedScansCount = archiveRes?.count ?? 0;
  }

  if (prState === "MERGED" && storedPr) {
    const latestScan = Array.isArray(storedPr.scans) ? storedPr.scans[0] : undefined;
    const ownerUserId: string | null = storedPr.repository?.userId ?? null;

    let dismissedFingerprints: Set<string> | undefined;
    if (ownerUserId && typeof db.findingTriage?.findMany === "function") {
      try {
        const triages = await db.findingTriage.findMany({
          where: {
            userId: ownerUserId,
            status: { in: ["FALSE_POSITIVE", "IGNORED"] },
            OR: [{ expiresAt: null }, { expiresAt: { gt: now } }],
          },
          select: { findingFingerprint: true },
        });
        if (Array.isArray(triages) && triages.length > 0) {
          dismissedFingerprints = new Set(
            triages
              .map((t: { findingFingerprint?: unknown }) => t?.findingFingerprint)
              .filter((fp): fp is string => typeof fp === "string" && fp.length > 0),
          );
        }
      } catch {
        // Proceed using Finding.suppressionStatus when FindingTriage lookup is unavailable.
      }
    }

    const openCriticalFindings = extractOpenCriticalFindings(
      latestScan?.findings,
      dismissedFingerprints,
    );
    openCriticalCount = openCriticalFindings.length;

    const mergeCommitSha = optionalTrimmedString(pullRequest.merge_commit_sha);
    const headSha =
      optionalTrimmedString(pullRequest.head?.sha) ?? optionalTrimmedString(latestScan?.headSha);
    commitSha = mergeCommitSha ?? headSha;

    if (openCriticalFindings.length > 0 && db.auditLog) {
      const effectiveRepoName =
        optionalTrimmedString(storedPr.repository?.fullName) ?? repoFullName ?? "unknown/repo";
      const effectivePrNumber = storedPr.prNumber ?? prNumber ?? 0;
      const auditData = {
        ...sanitizeAuditLogInput({
          userId: ownerUserId,
          action: MERGED_WITH_CRITICAL_ACTION,
          resource: `${effectiveRepoName}#${effectivePrNumber}`,
          decision: MERGED_WITH_CRITICAL_DECISION,
          metadata: {
            correlationId: correlationId ?? null,
            deliveryId: deliveryId ?? null,
            pullRequestId: storedPr.id,
            prNumber: effectivePrNumber,
            prTitle: storedPr.title ?? prFacts.title,
            repositoryId: storedPr.repository?.id ?? null,
            repositoryFullName: effectiveRepoName,
            scanResultId: latestScan?.id ?? null,
            commitSha,
            mergeCommitSha,
            headSha,
            mergedAt: optionalTrimmedString(pullRequest.merged_at) ?? now.toISOString(),
            mergedBy:
              optionalTrimmedString(pullRequest.merged_by?.login) ??
              optionalTrimmedString(sender?.login) ??
              prFacts.authorLogin,
            criticalCount: openCriticalFindings.length,
            findings: openCriticalFindings.slice(0, 20),
          },
        }),
        timestamp: now,
      };

      if (typeof db.$transaction === "function" && typeof db.auditLog.findFirst === "function") {
        await writeChainedAuditLog(db, auditData);
        auditLogCreated = true;
      } else if (typeof db.auditLog.create === "function") {
        await db.auditLog.create({ data: auditData });
        auditLogCreated = true;
      }

      if (ownerUserId) {
        invalidateCachedUserFilters(ownerUserId);
      }

      log?.warn?.(
        `[Worker] PR #${effectivePrNumber} on ${effectiveRepoName} merged with ${openCriticalFindings.length} open CRITICAL finding(s) (commit=${commitSha ?? "unknown"})`,
      );
    }
  }

  return {
    prState,
    prUpdatedCount,
    archivedScansCount,
    auditLogCreated,
    openCriticalCount,
    commitSha,
  };
}
