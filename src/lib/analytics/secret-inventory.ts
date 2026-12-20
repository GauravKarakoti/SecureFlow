/**
 * Secret Inventory & Leak Analytics (#3006)
 *
 * Aggregates secret findings by canonical secret type and provider across
 * repositories and time windows:
 *  - Per-type and per-provider counts (open, resolved/dismissed, total)
 *  - Period-over-period trend direction and delta % vs prior equal window
 *  - Most affected repositories ranked per secret type
 *  - Daily leak volume timeline across the selected date range
 *  - Value-free CSV export rows matching exact on-screen inventory numbers
 *
 * Security guarantee: raw secrets, masked snippets, and explanation prose
 * are NEVER emitted in the response payload or CSV exports.
 */

import prisma from "@/lib/prisma";
import { ANALYTICS_RANGES } from "./range";
import { resolveRuleAnalyticsDateBounds } from "./rule-dismissal";
import {
  SECRET_TYPE_CATALOG,
  classifySecretFinding,
  isSecretFindingRecord,
} from "./secret-catalog";

export {
  SECRET_TYPE_CATALOG,
  SECRET_TYPE_MAP,
  classifySecretFinding,
  getSecretTypeDefinition,
  isSecretFindingRecord,
  isValidSecretType,
  type SecretTypeDefinition,
} from "./secret-catalog";

export interface RawSecretFindingRow {
  id: string;
  type: string;
  severity: string;
  fileLocation: string;
  lineStart?: number | null;
  fingerprint: string;
  cwe?: string | null;
  tag?: string | null;
  complianceTags?: readonly string[] | null;
  explanation?: string | null;
  createdAt: Date | string;
  repositoryId: string;
  repositoryFullName: string;
  pullRequestNumber?: number | null;
}

export interface RawSecretTriageRow {
  repositoryId: string;
  fingerprint: string;
  status: string;
}

export interface AffectedRepositoryCount {
  repositoryId: string;
  repositoryFullName: string;
  count: number;
}

export type SecretTrendDirection = "up" | "down" | "flat";

export interface SecretInventoryEntry {
  secretType: string;
  label: string;
  provider: string;
  totalCount: number;
  openCount: number;
  resolvedCount: number;
  previousCount: number;
  delta: number;
  trendPercent: number;
  trendDirection: SecretTrendDirection;
  repositoryCount: number;
  topRepositories: AffectedRepositoryCount[];
}

export interface SecretProviderSummary {
  provider: string;
  totalCount: number;
  openCount: number;
  previousCount: number;
  delta: number;
  trendPercent: number;
  trendDirection: SecretTrendDirection;
  secretTypeCount: number;
  repositoryCount: number;
}

export interface SecretInventoryTimelinePoint {
  date: string;
  count: number;
}

/**
 * Value-free finding metadata returned for drill-down inspection when a user
 * clicks a secret type. Intentionally omits `codeSnippet`, `explanation`, and
 * any literal values.
 */
export interface SecretFindingSummary {
  id: string;
  secretType: string;
  secretLabel: string;
  provider: string;
  severity: string;
  repositoryId: string;
  repositoryFullName: string;
  fileLocation: string;
  lineStart: number | null;
  pullRequestNumber: number | null;
  status: string;
  createdAt: string;
}

export interface SecretRepositoryOption {
  id: string;
  fullName: string;
}

export interface SecretInventoryAnalyticsResponse {
  inventory: SecretInventoryEntry[];
  providers: SecretProviderSummary[];
  timeline: SecretInventoryTimelinePoint[];
  findings: SecretFindingSummary[];
  repositories: SecretRepositoryOption[];
  summary: {
    totalFindings: number;
    openFindings: number;
    resolvedFindings: number;
    previousTotalFindings: number;
    delta: number;
    trendPercent: number;
    trendDirection: SecretTrendDirection;
    detectedSecretTypes: number;
    trackedSecretTypes: number;
    affectedRepositories: number;
    topProvider: string | null;
    topSecretType: string | null;
  };
  filter: {
    repositoryId: string;
    provider: string;
    secretType: string | null;
    days: number | null;
    startDate: string;
    endDate: string;
    previousStartDate: string;
    previousEndDate: string;
  };
}

function isResolvedOrDismissedStatus(status: string | null | undefined): boolean {
  if (!status) return false;
  const upper = status.trim().toUpperCase();
  return (
    upper === "RESOLVED" ||
    upper === "FIXED" ||
    upper === "FALSE_POSITIVE" ||
    upper === "IGNORED" ||
    upper === "DISMISSED" ||
    upper === "ACCEPTED_RISK" ||
    upper === "WONT_FIX"
  );
}

export function computeTrendMetrics(
  currentCount: number,
  previousCount: number,
): {
  delta: number;
  trendPercent: number;
  trendDirection: SecretTrendDirection;
} {
  const delta = currentCount - previousCount;
  const trendDirection: SecretTrendDirection = delta > 0 ? "up" : delta < 0 ? "down" : "flat";
  const trendPercent =
    previousCount === 0
      ? currentCount > 0
        ? 100
        : 0
      : Math.round(((currentCount - previousCount) / previousCount) * 1000) / 10;
  return { delta, trendPercent, trendDirection };
}

export function resolvePreviousDateWindow(
  startDate: Date,
  endDate: Date,
): { previousStartDate: Date; previousEndDate: Date } {
  const durationMs = Math.max(1, endDate.getTime() - startDate.getTime() + 1);
  const previousEndDate = new Date(startDate.getTime() - 1);
  const previousStartDate = new Date(previousEndDate.getTime() - durationMs + 1);
  return { previousStartDate, previousEndDate };
}

function toUtcDayKey(value: Date | string): string {
  const dt = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(dt.getTime())) return "unknown";
  return dt.toISOString().slice(0, 10);
}

/**
 * Pure aggregation computing per-secret-type and per-provider counts,
 * period-over-period trends, affected repositories, daily timeline, and
 * value-free finding drill-down records.
 */
export function aggregateSecretInventory(params: {
  currentFindings: readonly RawSecretFindingRow[];
  previousFindings: readonly RawSecretFindingRow[];
  triageRows?: readonly RawSecretTriageRow[];
  repositories?: readonly SecretRepositoryOption[];
  filter?: {
    repositoryId?: string;
    provider?: string;
    secretType?: string | null;
    days?: number | null;
    startDate?: Date;
    endDate?: Date;
    previousStartDate?: Date;
    previousEndDate?: Date;
  };
}): SecretInventoryAnalyticsResponse {
  const triageByKey = new Map<string, string>();
  for (const row of params.triageRows ?? []) {
    triageByKey.set(`${row.repositoryId}:${row.fingerprint}`, row.status);
  }

  interface MutableTypeBucket {
    secretType: string;
    label: string;
    provider: string;
    totalCount: number;
    openCount: number;
    resolvedCount: number;
    previousCount: number;
    repoCounts: Map<string, AffectedRepositoryCount>;
  }

  const typeBuckets = new Map<string, MutableTypeBucket>();
  for (const def of SECRET_TYPE_CATALOG) {
    typeBuckets.set(def.id, {
      secretType: def.id,
      label: def.label,
      provider: def.provider,
      totalCount: 0,
      openCount: 0,
      resolvedCount: 0,
      previousCount: 0,
      repoCounts: new Map(),
    });
  }

  const findingSummaries: SecretFindingSummary[] = [];
  let previousTotalFindings = 0;

  for (const row of params.previousFindings) {
    if (!isSecretFindingRecord(row)) continue;
    const def = classifySecretFinding(row);
    const bucket = typeBuckets.get(def.id);
    if (bucket) {
      bucket.previousCount += 1;
    }
    previousTotalFindings += 1;
  }

  for (const row of params.currentFindings) {
    if (!isSecretFindingRecord(row)) continue;
    const def = classifySecretFinding(row);
    const bucket = typeBuckets.get(def.id)!;

    const triageStatus =
      row.fingerprint && triageByKey.has(`${row.repositoryId}:${row.fingerprint}`)
        ? triageByKey.get(`${row.repositoryId}:${row.fingerprint}`)!
        : "OPEN";
    const resolved = isResolvedOrDismissedStatus(triageStatus);

    bucket.totalCount += 1;
    if (resolved) {
      bucket.resolvedCount += 1;
    } else {
      bucket.openCount += 1;
    }

    const existingRepo = bucket.repoCounts.get(row.repositoryId);
    if (existingRepo) {
      existingRepo.count += 1;
    } else {
      bucket.repoCounts.set(row.repositoryId, {
        repositoryId: row.repositoryId,
        repositoryFullName: row.repositoryFullName,
        count: 1,
      });
    }

    const createdAtIso =
      row.createdAt instanceof Date
        ? row.createdAt.toISOString()
        : new Date(row.createdAt).toISOString();

    findingSummaries.push({
      id: row.id,
      secretType: def.id,
      secretLabel: def.label,
      provider: def.provider,
      severity: row.severity,
      repositoryId: row.repositoryId,
      repositoryFullName: row.repositoryFullName,
      fileLocation: row.fileLocation,
      lineStart: row.lineStart ?? null,
      pullRequestNumber: row.pullRequestNumber ?? null,
      status: triageStatus,
      createdAt: createdAtIso,
    });
  }

  const allInventory: SecretInventoryEntry[] = [...typeBuckets.values()]
    .map((bucket) => {
      const { delta, trendPercent, trendDirection } = computeTrendMetrics(
        bucket.totalCount,
        bucket.previousCount,
      );
      const topRepositories = [...bucket.repoCounts.values()]
        .sort((a, b) => {
          if (b.count !== a.count) return b.count - a.count;
          return a.repositoryFullName.localeCompare(b.repositoryFullName);
        })
        .slice(0, 5);

      return {
        secretType: bucket.secretType,
        label: bucket.label,
        provider: bucket.provider,
        totalCount: bucket.totalCount,
        openCount: bucket.openCount,
        resolvedCount: bucket.resolvedCount,
        previousCount: bucket.previousCount,
        delta,
        trendPercent,
        trendDirection,
        repositoryCount: bucket.repoCounts.size,
        topRepositories,
      };
    })
    .sort((a, b) => {
      if (b.totalCount !== a.totalCount) return b.totalCount - a.totalCount;
      if (b.previousCount !== a.previousCount) return b.previousCount - a.previousCount;
      return a.label.localeCompare(b.label);
    });

  // Aggregate per-provider summaries across all entries (or filtered provider if set)
  const providerBuckets = new Map<
    string,
    {
      provider: string;
      totalCount: number;
      openCount: number;
      previousCount: number;
      secretTypeCount: number;
      repos: Set<string>;
    }
  >();

  for (const entry of allInventory) {
    let pBucket = providerBuckets.get(entry.provider);
    if (!pBucket) {
      pBucket = {
        provider: entry.provider,
        totalCount: 0,
        openCount: 0,
        previousCount: 0,
        secretTypeCount: 0,
        repos: new Set(),
      };
      providerBuckets.set(entry.provider, pBucket);
    }
    pBucket.totalCount += entry.totalCount;
    pBucket.openCount += entry.openCount;
    pBucket.previousCount += entry.previousCount;
    if (entry.totalCount > 0) {
      pBucket.secretTypeCount += 1;
    }
    for (const repo of entry.topRepositories) {
      pBucket.repos.add(repo.repositoryId);
    }
  }

  const providers: SecretProviderSummary[] = [...providerBuckets.values()]
    .filter((p) => p.totalCount > 0 || p.previousCount > 0)
    .map((p) => {
      const { delta, trendPercent, trendDirection } = computeTrendMetrics(
        p.totalCount,
        p.previousCount,
      );
      return {
        provider: p.provider,
        totalCount: p.totalCount,
        openCount: p.openCount,
        previousCount: p.previousCount,
        delta,
        trendPercent,
        trendDirection,
        secretTypeCount: p.secretTypeCount,
        repositoryCount: p.repos.size,
      };
    })
    .sort((a, b) => {
      if (b.totalCount !== a.totalCount) return b.totalCount - a.totalCount;
      return a.provider.localeCompare(b.provider);
    });

  const requestedProvider = params.filter?.provider?.trim() || "all";
  const requestedSecretType = params.filter?.secretType?.trim() || null;

  const inventory =
    requestedProvider !== "all"
      ? allInventory.filter(
          (item) => item.provider.toLowerCase() === requestedProvider.toLowerCase(),
        )
      : allInventory;

  const filteredFindings = findingSummaries
    .filter((f) => {
      if (
        requestedProvider !== "all" &&
        f.provider.toLowerCase() !== requestedProvider.toLowerCase()
      ) {
        return false;
      }
      if (requestedSecretType && f.secretType !== requestedSecretType) {
        return false;
      }
      return true;
    })
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt));

  const dailyCounts = new Map<string, number>();
  const affectedReposFiltered = new Set<string>();
  for (const item of filteredFindings) {
    const dayKey = toUtcDayKey(item.createdAt);
    dailyCounts.set(dayKey, (dailyCounts.get(dayKey) ?? 0) + 1);
    affectedReposFiltered.add(item.repositoryId);
  }

  const timeline: SecretInventoryTimelinePoint[] = [...dailyCounts.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([date, count]) => ({ date, count }));

  const totalFindings = inventory.reduce((sum, item) => sum + item.totalCount, 0);
  const openFindings = inventory.reduce((sum, item) => sum + item.openCount, 0);
  const resolvedFindings = inventory.reduce((sum, item) => sum + item.resolvedCount, 0);
  const scopedPrevious =
    requestedProvider !== "all"
      ? inventory.reduce((sum, item) => sum + item.previousCount, 0)
      : previousTotalFindings;

  const summaryTrend = computeTrendMetrics(totalFindings, scopedPrevious);
  const detectedSecretTypes = inventory.filter((item) => item.totalCount > 0).length;
  const topEntry = inventory.find((item) => item.totalCount > 0) ?? null;
  const topProv = providers.find((p) => p.totalCount > 0) ?? null;

  const now = new Date();
  const startDate = params.filter?.startDate ?? now;
  const endDate = params.filter?.endDate ?? now;
  const prevWindow =
    params.filter?.previousStartDate && params.filter?.previousEndDate
      ? {
          previousStartDate: params.filter.previousStartDate,
          previousEndDate: params.filter.previousEndDate,
        }
      : resolvePreviousDateWindow(startDate, endDate);

  return {
    inventory,
    providers,
    timeline,
    findings: filteredFindings,
    repositories: [...(params.repositories ?? [])],
    summary: {
      totalFindings,
      openFindings,
      resolvedFindings,
      previousTotalFindings: scopedPrevious,
      delta: summaryTrend.delta,
      trendPercent: summaryTrend.trendPercent,
      trendDirection: summaryTrend.trendDirection,
      detectedSecretTypes,
      trackedSecretTypes: inventory.length,
      affectedRepositories: affectedReposFiltered.size,
      topProvider: topProv?.provider ?? null,
      topSecretType: topEntry?.label ?? null,
    },
    filter: {
      repositoryId: params.filter?.repositoryId ?? "all",
      provider: requestedProvider,
      secretType: requestedSecretType,
      days: params.filter?.days ?? null,
      startDate: startDate.toISOString(),
      endDate: endDate.toISOString(),
      previousStartDate: prevWindow.previousStartDate.toISOString(),
      previousEndDate: prevWindow.previousEndDate.toISOString(),
    },
  };
}

/**
 * Converts visible Secret Inventory rows into value-free CSV objects whose
 * columns and numbers match the on-screen inventory table identically.
 */
export function buildSecretInventoryCsvRows(
  entries: readonly SecretInventoryEntry[],
): Array<Record<string, unknown>> {
  return entries.map((entry) => ({
    "Secret Type ID": entry.secretType,
    "Secret Type": entry.label,
    Provider: entry.provider,
    "Total Count": entry.totalCount,
    "Open Count": entry.openCount,
    "Resolved Or Dismissed Count": entry.resolvedCount,
    "Previous Period Count": entry.previousCount,
    Change: entry.delta,
    "Trend Direction": entry.trendDirection,
    "Trend (%)": entry.trendPercent,
    "Repositories Affected": entry.repositoryCount,
    "Top Affected Repositories": entry.topRepositories
      .map((repo) => `${repo.repositoryFullName} (${repo.count})`)
      .join("; "),
  }));
}

/**
 * Fetches Secret Inventory analytics strictly scoped to repositories owned by `userId`.
 * Never selects `codeSnippet` or exposes secret literal values.
 */
export async function fetchSecretInventoryAnalytics(
  userId: string,
  options: {
    repositoryId?: string | null;
    provider?: string | null;
    secretType?: string | null;
    days?: number | null;
    from?: string | null;
    to?: string | null;
    now?: Date;
  } = {},
): Promise<SecretInventoryAnalyticsResponse> {
  const bounds = resolveRuleAnalyticsDateBounds(options);
  const { previousStartDate, previousEndDate } = resolvePreviousDateWindow(
    bounds.startDate,
    bounds.endDate,
  );

  const rawRepoId = options.repositoryId?.trim();
  const requestedRepoId = rawRepoId && rawRepoId !== "all" ? rawRepoId : undefined;
  const provider = options.provider?.trim() || "all";
  const secretType = options.secretType?.trim() || null;

  const ownedRepos = await prisma.repository.findMany({
    where: { userId },
    orderBy: { fullName: "asc" },
    select: { id: true, fullName: true },
  });

  const scopedRepoId =
    requestedRepoId && ownedRepos.some((r: { id: string }) => r.id === requestedRepoId)
      ? requestedRepoId
      : requestedRepoId
        ? null
        : undefined;

  if (scopedRepoId === null) {
    return aggregateSecretInventory({
      currentFindings: [],
      previousFindings: [],
      triageRows: [],
      repositories: ownedRepos,
      filter: {
        repositoryId: requestedRepoId!,
        provider,
        secretType,
        days: bounds.days,
        startDate: bounds.startDate,
        endDate: bounds.endDate,
        previousStartDate,
        previousEndDate,
      },
    });
  }

  const repoFilter = scopedRepoId ? { id: scopedRepoId, userId } : { userId };
  const triageRepoWhere = scopedRepoId
    ? { repositoryId: scopedRepoId, repository: { userId } }
    : { repository: { userId } };

  const findingSelect = {
    id: true,
    type: true,
    severity: true,
    fileLocation: true,
    lineStart: true,
    fingerprint: true,
    cwe: true,
    tag: true,
    complianceTags: true,
    explanation: true,
    createdAt: true,
    scanResult: {
      select: {
        pullRequest: {
          select: {
            number: true,
            repositoryId: true,
            repository: {
              select: {
                fullName: true,
              },
            },
          },
        },
      },
    },
  } as const;

  const [currentRows, previousRows, triageRows] = await Promise.all([
    prisma.finding.findMany({
      where: {
        type: "SECRET",
        createdAt: { gte: bounds.startDate, lte: bounds.endDate },
        scanResult: {
          pullRequest: {
            repository: repoFilter,
          },
        },
      },
      select: findingSelect,
    }),
    prisma.finding.findMany({
      where: {
        type: "SECRET",
        createdAt: { gte: previousStartDate, lte: previousEndDate },
        scanResult: {
          pullRequest: {
            repository: repoFilter,
          },
        },
      },
      select: findingSelect,
    }),
    prisma.findingTriage.findMany({
      where: triageRepoWhere,
      select: {
        repositoryId: true,
        fingerprint: true,
        status: true,
      },
    }),
  ]);

  const mapRow = (row: any): RawSecretFindingRow => ({
    id: row.id,
    type: String(row.type),
    severity: String(row.severity),
    fileLocation: row.fileLocation,
    lineStart: row.lineStart ?? null,
    fingerprint: row.fingerprint ?? "",
    cwe: row.cwe ?? null,
    tag: row.tag ?? null,
    complianceTags: row.complianceTags ?? [],
    explanation: row.explanation ?? null,
    createdAt: row.createdAt,
    repositoryId: row.scanResult?.pullRequest?.repositoryId ?? "",
    repositoryFullName: row.scanResult?.pullRequest?.repository?.fullName ?? "unknown",
    pullRequestNumber: row.scanResult?.pullRequest?.number ?? null,
  });

  return aggregateSecretInventory({
    currentFindings: currentRows.map(mapRow),
    previousFindings: previousRows.map(mapRow),
    triageRows,
    repositories: ownedRepos,
    filter: {
      repositoryId: scopedRepoId ?? "all",
      provider,
      secretType,
      days:
        bounds.days && ANALYTICS_RANGES.includes(bounds.days as (typeof ANALYTICS_RANGES)[number])
          ? bounds.days
          : null,
      startDate: bounds.startDate,
      endDate: bounds.endDate,
      previousStartDate,
      previousEndDate,
    },
  });
}
