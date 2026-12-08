export const SUPERSEDED_SUPPRESSION_STATUS = "SUPERSEDED" as const;

const DEFAULT_LATEST_HEAD_TTL_SECONDS = 86_400;
const LATEST_HEAD_KEY_PREFIX = "pr:latest-head:";

const latestPullRequestHeads = new Map<string, string>();

type PullRequestCoordinates = { owner: string; repo: string; pull_number: number };
type PullRequestHead = { data?: { state?: string; head?: { sha?: string } } } | null | undefined;

export interface LatestHeadRedisClient {
  get?: (key: string) => Promise<string | null>;
  set?: (...args: any[]) => Promise<unknown>;
}

export interface LatestHeadScanJobDb {
  scanJob?: {
    findFirst?: (args: any) => Promise<{ headSha?: string | null } | null>;
  };
}

export interface SupersedePullRequestFindingsDb {
  scanResult?: {
    findMany?: (args: any) => Promise<Array<{ id: string; headSha?: string | null }>>;
  };
  finding?: {
    updateMany?: (args: any) => Promise<{ count: number }>;
  };
}

export class SupersededScanError extends Error {
  readonly expectedSha?: string;
  readonly latestSha?: string;
  readonly archived?: boolean;

  constructor(
    message = "Scan superseded by a changed or closed pull request",
    details?: { expectedSha?: string; latestSha?: string; archived?: boolean },
  ) {
    super(message);
    this.name = "SupersededScanError";
    this.expectedSha = details?.expectedSha;
    this.latestSha = details?.latestSha;
    this.archived = details?.archived;
  }
}

export function normalizePullRequestHeadKey(
  repositoryFullName: string,
  prNumber: number,
): string | null {
  const repo =
    typeof repositoryFullName === "string" ? repositoryFullName.trim().toLowerCase() : "";
  if (!repo || typeof prNumber !== "number" || !Number.isFinite(prNumber) || prNumber <= 0) {
    return null;
  }
  return `${repo}#${Math.trunc(prNumber)}`;
}

export function getLatestPullRequestHeadSync(
  repositoryFullName: string,
  prNumber: number,
): string | null {
  const key = normalizePullRequestHeadKey(repositoryFullName, prNumber);
  if (!key) return null;
  return latestPullRequestHeads.get(key) ?? null;
}

export async function recordLatestPullRequestHead(
  repositoryFullName: string,
  prNumber: number,
  headSha: string,
  options: {
    redis?: LatestHeadRedisClient | null;
    ttlSeconds?: number;
    overwrite?: boolean;
  } = {},
): Promise<void> {
  const key = normalizePullRequestHeadKey(repositoryFullName, prNumber);
  const sha = typeof headSha === "string" ? headSha.trim() : "";
  if (!key || !sha) return;

  if (options.overwrite !== false || !latestPullRequestHeads.has(key)) {
    latestPullRequestHeads.set(key, sha);
  }

  if (typeof options.redis?.set === "function") {
    const ttl = options.ttlSeconds ?? DEFAULT_LATEST_HEAD_TTL_SECONDS;
    try {
      await options.redis.set(`${LATEST_HEAD_KEY_PREFIX}${key}`, sha, "EX", ttl);
    } catch {
      // Best-effort cross-worker sync; in-memory tracking remains active.
    }
  }
}

export async function getLatestPullRequestHead(
  repositoryFullName: string,
  prNumber: number,
  options: { redis?: LatestHeadRedisClient | null } = {},
): Promise<string | null> {
  const key = normalizePullRequestHeadKey(repositoryFullName, prNumber);
  if (!key) return null;

  if (typeof options.redis?.get === "function") {
    try {
      const remoteSha = await options.redis.get(`${LATEST_HEAD_KEY_PREFIX}${key}`);
      if (typeof remoteSha === "string" && remoteSha.trim()) {
        const normalized = remoteSha.trim();
        latestPullRequestHeads.set(key, normalized);
        return normalized;
      }
    } catch {
      // Fall back to in-memory registry when Redis is unavailable.
    }
  }

  return latestPullRequestHeads.get(key) ?? null;
}

export function clearTrackedPullRequestHeads(repositoryFullName?: string, prNumber?: number): void {
  if (repositoryFullName !== undefined && prNumber !== undefined) {
    const key = normalizePullRequestHeadKey(repositoryFullName, prNumber);
    if (key) latestPullRequestHeads.delete(key);
    return;
  }
  latestPullRequestHeads.clear();
}

export async function assertCurrentPullRequestHead(
  fetchPullRequest: (coordinates: PullRequestCoordinates) => Promise<PullRequestHead>,
  coordinates: PullRequestCoordinates,
  expectedSha: string,
): Promise<void> {
  const response = await fetchPullRequest(coordinates);
  const data = response?.data;
  if (!data) return;
  if (data.state !== "open" || data.head?.sha !== expectedSha) {
    throw new SupersededScanError(undefined, {
      expectedSha,
      latestSha: data.head?.sha,
    });
  }
}

export async function assertLatestPullRequestHead(params: {
  repositoryFullName: string;
  prNumber: number;
  expectedSha: string;
  fetchPullRequest?: (coordinates: PullRequestCoordinates) => Promise<PullRequestHead>;
  redis?: LatestHeadRedisClient | null;
  db?: LatestHeadScanJobDb | null;
}): Promise<void> {
  const { repositoryFullName, prNumber, expectedSha, fetchPullRequest, redis, db } = params;
  if (!expectedSha || !repositoryFullName || !prNumber) return;

  const trackedSha = await getLatestPullRequestHead(repositoryFullName, prNumber, { redis });
  if (trackedSha && trackedSha !== expectedSha) {
    throw new SupersededScanError(
      `Scan for commit ${expectedSha} superseded by newer commit ${trackedSha}`,
      { expectedSha, latestSha: trackedSha },
    );
  }

  if (typeof db?.scanJob?.findFirst === "function") {
    try {
      const latestJob = await db.scanJob.findFirst({
        where: {
          repositoryFullName,
          prNumber: Math.trunc(prNumber),
          headSha: { not: null },
        },
        orderBy: [{ createdAt: "desc" }],
        select: { headSha: true },
      });
      if (latestJob?.headSha && latestJob.headSha !== expectedSha) {
        await recordLatestPullRequestHead(repositoryFullName, prNumber, latestJob.headSha, {
          redis,
        });
        throw new SupersededScanError(
          `Scan for commit ${expectedSha} superseded by newer queued commit ${latestJob.headSha}`,
          { expectedSha, latestSha: latestJob.headSha },
        );
      }
    } catch (err) {
      if (err instanceof SupersededScanError) throw err;
    }
  }

  if (typeof fetchPullRequest === "function") {
    const slashIndex = repositoryFullName.indexOf("/");
    if (slashIndex > 0 && slashIndex < repositoryFullName.length - 1) {
      const owner = repositoryFullName.slice(0, slashIndex);
      const repo = repositoryFullName.slice(slashIndex + 1);
      await assertCurrentPullRequestHead(
        fetchPullRequest,
        { owner, repo, pull_number: Math.trunc(prNumber) },
        expectedSha,
      );
    }
  }
}

const PRESERVED_SUPPRESSION_STATUSES = [
  "SUPPRESSED_BY_RULE",
  "SUPPRESSED_BY_PRAGMA",
  SUPERSEDED_SUPPRESSION_STATUS,
];

/**
 * Mark findings produced by older commits/scans on the same PR as SUPERSEDED
 * so stale scan outputs do not remain active in dashboards or API responses.
 */
export async function markSupersededPullRequestFindings(params: {
  db?: SupersedePullRequestFindingsDb | null;
  pullRequestId?: string | null;
  staleHeadSha?: string | null;
  latestHeadSha?: string | null;
  excludeScanResultId?: string | null;
}): Promise<{ updatedCount: number }> {
  const { db, pullRequestId, staleHeadSha, latestHeadSha, excludeScanResultId } = params;
  if (!db?.finding?.updateMany) {
    return { updatedCount: 0 };
  }
  if (!pullRequestId && !staleHeadSha) {
    return { updatedCount: 0 };
  }

  const scanWhere: Record<string, unknown> = {};
  if (pullRequestId) {
    scanWhere.pullRequestId = pullRequestId;
  }
  if (excludeScanResultId) {
    scanWhere.id = { not: excludeScanResultId };
  }
  if (staleHeadSha) {
    scanWhere.headSha = staleHeadSha;
  } else if (latestHeadSha) {
    scanWhere.OR = [{ headSha: { not: latestHeadSha } }, { headSha: null }];
  }

  const suppressionFilter = {
    OR: [
      { suppressionStatus: null },
      { suppressionStatus: { notIn: PRESERVED_SUPPRESSION_STATUSES } },
    ],
  };

  if (typeof db.scanResult?.findMany === "function") {
    const staleScans = await db.scanResult.findMany({
      where: scanWhere,
      select: { id: true, headSha: true },
    });
    if (!Array.isArray(staleScans) || staleScans.length === 0) {
      return { updatedCount: 0 };
    }
    const staleScanIds = staleScans.map((s) => s.id).filter(Boolean);
    if (staleScanIds.length === 0) {
      return { updatedCount: 0 };
    }
    const res = await db.finding.updateMany({
      where: {
        scanResultId: { in: staleScanIds },
        ...suppressionFilter,
      },
      data: { suppressionStatus: SUPERSEDED_SUPPRESSION_STATUS },
    });
    return { updatedCount: res?.count ?? 0 };
  }

  const res = await db.finding.updateMany({
    where: {
      scanResult: scanWhere,
      ...suppressionFilter,
    },
    data: { suppressionStatus: SUPERSEDED_SUPPRESSION_STATUS },
  });
  return { updatedCount: res?.count ?? 0 };
}
