/**
 * Scan History & Trend Analytics (#analytics)
 *
 * Pure query-builders and data transformers for the Analytics dashboard.
 * Every function takes its inputs as arguments and returns plain objects,
 * so the arithmetic and grouping logic is unit-testable without a database.
 *
 * The server component in `src/app/dashboard/analytics/page.tsx` calls into
 * these helpers after fetching raw Prisma rows, and the client component
 * renders the resulting shapes directly.
 */

import prisma from "@/lib/prisma";
import { isFindingOverdue, AGE_TARGETS } from "@/lib/findings/age";
import { fetchDirectoryHotspots, type RepoHotspotGroup } from "./hotspots";
import { aggregateScanTelemetry } from "@/lib/scans/telemetry";

// ─── Types ───────────────────────────────────────────────────────────────────

/** One day's aggregated metrics for the trend chart. */
export interface DailyScanMetric {
  /** Display label, e.g. "Aug 15" */
  date: string;
  /** Number of scans that completed this day */
  scans: number;
  /** Number of findings produced by those scans */
  findings: number;
  /** Number of critical-severity findings */
  criticalFindings: number;
  /** Average risk score (0–100) across scans this day */
  avgRiskScore: number;
}

/** Per-repository breakdown row for the comparison table. */
export interface RepoScanSummary {
  repositoryId: string;
  repositoryName: string;
  totalScans: number;
  totalFindings: number;
  criticalFindings: number;
  highFindings: number;
  mediumFindings: number;
  lowFindings: number;
  averageRiskScore: number;
  lastScanAt: string | null;
  passRate: number;
}

/** Severity bucket counts for a given time window. */
export interface SeverityTrendPoint {
  date: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

/** Top finding type by count. */
export interface TopFindingType {
  type: string;
  count: number;
  percentage: number;
}

/** Scan velocity — scans per time unit. */
export interface ScanVelocity {
  period: string;
  count: number;
}

/** Complete analytics payload sent to the client component. */
export interface AnalyticsPayload {
  /** Daily trend data for the area chart */
  dailyMetrics: DailyScanMetric[];
  /** Severity breakdown over time for the stacked chart */
  severityTrend: SeverityTrendPoint[];
  /** Per-repository comparison table data */
  repoSummaries: RepoScanSummary[];
  /** Top 10 finding types ranked by frequency */
  topFindingTypes: TopFindingType[];
  /** Scan velocity data (scans per day for last 30 days) */
  scanVelocity: ScanVelocity[];
  /** Directory hotspots grouped by repository (#2018) */
  hotspots?: RepoHotspotGroup[];
  /** Aggregate summary stats */
  summary: {
    totalScans: number;
    totalFindings: number;
    totalPRs: number;
    overallPassRate: number;
    avgRiskScore: number;
    trendDirection: "up" | "down" | "flat";
    /** Count of open findings that have exceeded their target resolution age. */
    overdueFindings: number;
    /** Average time to resolve findings, formatted (e.g. "4.2h" or "1.5d") (#1869). */
    avgResolutionTime: string | null;
    /** Total number of resolved findings. */
    resolvedFindings: number;
    /** Aggregated scan duration & LLM token usage across scans in the window (#2544). */
    avgScanDurationMs?: number | null;
    totalPromptTokens?: number | null;
    totalCompletionTokens?: number | null;
    totalTokensUsed?: number | null;
    scansWithDuration?: number;
    scansWithTokenUsage?: number;
  };
}

// ─── Constants ───────────────────────────────────────────────────────────────

const DEFAULT_DAYS = 30;
const MAX_REPOS = 20;
const MAX_FINDING_TYPES = 10;

// ─── Pure Helpers (testable without DB) ──────────────────────────────────────

const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * Generate an array of date strings for the last `days` days.
 *
 * Returns ISO date strings (YYYY-MM-DD) ordered oldest-first so the chart
 * renders chronologically. The dashboard's area chart expects contiguous
 * entries even for days with zero activity, which is why this fills gaps.
 *
 * Days are UTC days, the same days rows are bucketed into (by the UTC date of
 * `createdAt`). Building them from local midnight instead shifted the whole
 * range back a day on any server east of UTC, so the range ended "yesterday"
 * and today's scans were dropped.
 */
export function generateDateRange(days: number = DEFAULT_DAYS): string[] {
  const dates: string[] = [];
  const fixedIso = process.env.SECUREFLOW_FIXED_CLOCK_ISO;
  const parsedFixed = fixedIso ? Date.parse(fixedIso) : Number.NaN;
  const now = !Number.isNaN(parsedFixed) ? new Date(parsedFixed) : new Date();
  const todayUtc = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());

  for (let i = days - 1; i >= 0; i--) {
    dates.push(new Date(todayUtc - i * DAY_MS).toISOString().split("T")[0]);
  }

  return dates;
}

/** The first and last instant of a date range, as UTC day boundaries. */
export function utcRangeBounds(dates: string[]): { startDate: Date; endDate: Date } {
  return {
    startDate: new Date(dates[0] + "T00:00:00.000Z"),
    endDate: new Date(dates[dates.length - 1] + "T23:59:59.999Z"),
  };
}

/** UTC midnight `days` days before today. */
function utcDaysAgo(days: number): Date {
  const now = new Date();
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - days));
}

/**
 * Format a date string into a short display label.
 *
 * "2026-08-15" → "Aug 15"
 */
export function formatDateLabel(isoDate: string): string {
  const d = new Date(isoDate + "T00:00:00Z");
  return d.toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "UTC" });
}

/**
 * Build a lookup map from ISO date → index in the date range array.
 */
export function buildDateIndex(dates: string[]): Map<string, number> {
  const map = new Map<string, number>();
  dates.forEach((d, i) => map.set(d, i));
  return map;
}

/**
 * Count scans per UTC day over the last `days` days, oldest first, labelled the
 * way every analytics chart is labelled.
 *
 * For the overview dashboard's 7-day chart, which used to bucket by the
 * server's local day (`setHours(0, 0, 0, 0)` and `toLocaleDateString` with no
 * time zone) while the analytics page buckets by UTC day. On any server not
 * running in UTC the two charts put the same scan on different days, and the
 * dashboard's window started at local midnight rather than UTC midnight.
 */
export function bucketScansByUtcDay(
  createdAt: readonly Date[],
  days: number,
): Array<{ name: string; scans: number }> {
  const dateRange = generateDateRange(days);
  const dateIndex = buildDateIndex(dateRange);
  const counts = dateRange.map((isoDate) => ({ name: formatDateLabel(isoDate), scans: 0 }));

  for (const date of createdAt) {
    const idx = dateIndex.get(date.toISOString().split("T")[0]);
    if (idx !== undefined) counts[idx].scans += 1;
  }

  return counts;
}

/**
 * Compute the trend direction from two halves of a numeric series.
 *
 * Splits the series in half, averages each half, and returns:
 *  - "up"   if the second half is ≥10% higher
 *  - "down" if the second half is ≥10% lower
 *  - "flat" otherwise
 */
export function computeTrendDirection(
  recentValues: number[],
  threshold: number = 0.1,
): "up" | "down" | "flat" {
  if (recentValues.length < 2) return "flat";

  const mid = Math.floor(recentValues.length / 2);
  const firstHalf = recentValues.slice(0, mid);
  const secondHalf = recentValues.slice(mid);

  const avgFirst = firstHalf.reduce((a, b) => a + b, 0) / (firstHalf.length || 1);
  const avgSecond = secondHalf.reduce((a, b) => a + b, 0) / (secondHalf.length || 1);

  if (avgFirst === 0 && avgSecond === 0) return "flat";

  const change = avgFirst === 0 ? (avgSecond > 0 ? 1 : 0) : (avgSecond - avgFirst) / avgFirst;

  if (change >= threshold) return "up";
  if (change <= -threshold) return "down";
  return "flat";
}

/**
 * Compute pass rate as a percentage (0–100).
 */
export function computePassRate(passedScans: number, totalScans: number): number {
  if (totalScans === 0) return 0;
  return Math.round((passedScans / totalScans) * 100);
}

/**
 * Round a number to `precision` decimal places.
 */
export function roundTo(value: number, precision: number = 1): number {
  const factor = Math.pow(10, precision);
  return Math.round(value * factor) / factor;
}

// ─── Database Queries ─────────────────────────────────────────────────────────

/**
 * Fetch daily scan metrics for the last N days.
 *
 * Groups scan results by date and aggregates counts, finding totals, and
 * average risk scores. Days with zero scans still appear with zeroed metrics
 * so the chart renders a continuous line.
 */
export async function fetchDailyScanMetrics(
  userId: string,
  days: number = DEFAULT_DAYS,
): Promise<DailyScanMetric[]> {
  const dateRange = generateDateRange(days);
  const dateIndex = buildDateIndex(dateRange);

  if (dateRange.length === 0) return [];

  const { startDate, endDate } = utcRangeBounds(dateRange);

  // Fetch all scan results in the range with their finding counts
  const scanResults = await prisma.scanResult.findMany({
    where: {
      createdAt: {
        gte: startDate,
        lte: endDate,
      },
      pullRequest: {
        repository: {
          userId,
        },
      },
    },
    include: {
      findings: {
        select: {
          severity: true,
        },
      },
    },
    orderBy: { createdAt: "asc" },
  });

  // Initialize buckets for each day
  const metrics: DailyScanMetric[] = dateRange.map((isoDate) => ({
    date: formatDateLabel(isoDate),
    scans: 0,
    findings: 0,
    criticalFindings: 0,
    avgRiskScore: 0,
  }));

  // Aggregate into daily buckets
  const riskScoresByDay = new Map<number, number[]>();

  for (const result of scanResults) {
    const isoDate = result.createdAt.toISOString().split("T")[0];
    const idx = dateIndex.get(isoDate);
    if (idx === undefined) continue;

    metrics[idx].scans += 1;
    metrics[idx].findings += result.findings.length;

    for (const finding of result.findings) {
      if (finding.severity === "CRITICAL") {
        metrics[idx].criticalFindings += 1;
      }
    }

    if (!riskScoresByDay.has(idx)) {
      riskScoresByDay.set(idx, []);
    }
    riskScoresByDay.get(idx)!.push(result.riskScore);
  }

  // Compute average risk scores per day
  for (const [idx, scores] of riskScoresByDay) {
    const sum = scores.reduce((a, b) => a + b, 0);
    metrics[idx].avgRiskScore = roundTo(sum / scores.length);
  }

  return metrics;
}

/**
 * Fetch severity distribution over time for the stacked bar chart.
 *
 * Returns one point per day with counts per severity level, optionally scoped
 * to a single owned repository and excluding suppressed finding fingerprints.
 */
export async function fetchSeverityTrend(
  userId: string,
  days: number = DEFAULT_DAYS,
  repositoryId?: string,
  excludedFingerprints?: readonly string[],
  repositoryIds?: readonly string[],
): Promise<SeverityTrendPoint[]> {
  const dateRange = generateDateRange(days);
  const dateIndex = buildDateIndex(dateRange);

  if (dateRange.length === 0) return [];

  if (repositoryIds && repositoryIds.length === 0) {
    return dateRange.map((isoDate) => ({
      date: formatDateLabel(isoDate),
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
    }));
  }

  const { startDate, endDate } = utcRangeBounds(dateRange);
  const normalizedRepoId = repositoryId && repositoryId !== "all" ? repositoryId.trim() : "";

  const findings = await prisma.finding.findMany({
    where: {
      createdAt: {
        gte: startDate,
        lte: endDate,
      },
      ...(excludedFingerprints && excludedFingerprints.length > 0
        ? { fingerprint: { notIn: [...excludedFingerprints] } }
        : {}),
      scanResult: {
        pullRequest: {
          ...(normalizedRepoId
            ? { repositoryId: normalizedRepoId }
            : repositoryIds && repositoryIds.length > 0
              ? { repositoryId: { in: [...repositoryIds] } }
              : {}),
          repository: {
            userId,
          },
        },
      },
    },
    select: {
      severity: true,
      createdAt: true,
    },
    orderBy: { createdAt: "asc" },
  });

  const trend: SeverityTrendPoint[] = dateRange.map((isoDate) => ({
    date: formatDateLabel(isoDate),
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  }));

  for (const finding of findings) {
    const isoDate = finding.createdAt.toISOString().split("T")[0];
    const idx = dateIndex.get(isoDate);
    if (idx === undefined) continue;

    switch (finding.severity) {
      case "CRITICAL":
        trend[idx].critical += 1;
        break;
      case "HIGH":
        trend[idx].high += 1;
        break;
      case "MEDIUM":
        trend[idx].medium += 1;
        break;
      case "LOW":
      case "INFO":
        trend[idx].low += 1;
        break;
    }
  }

  return trend;
}

/**
 * Fetch per-repository scan summaries for the comparison table.
 *
 * Joins repositories with their scan results and findings to produce a
 * ranked table of scan activity per repo.
 */
export async function fetchRepoSummaries(userId: string): Promise<RepoScanSummary[]> {
  const repos = await prisma.repository.findMany({
    where: {
      userId,
      isActive: true,
    },
    include: {
      pullRequests: {
        include: {
          scans: {
            include: {
              findings: {
                select: {
                  severity: true,
                },
              },
            },
          },
        },
      },
    },
    orderBy: {
      pullRequests: {
        _count: "desc",
      },
    },
    take: MAX_REPOS,
  });

  const summaries: RepoScanSummary[] = repos.map((repo: any) => {
    let totalScans = 0;
    let totalFindings = 0;
    let criticalFindings = 0;
    let highFindings = 0;
    let mediumFindings = 0;
    let lowFindings = 0;
    let riskScoreSum = 0;
    let riskScoreCount = 0;
    let passedScans = 0;
    let lastScanAt: Date | null = null;

    for (const pr of repo.pullRequests) {
      for (const scan of pr.scans) {
        totalScans += 1;
        riskScoreSum += scan.riskScore;
        riskScoreCount += 1;

        if (scan.policyDecision === "PASS") {
          passedScans += 1;
        }

        const scanDate = scan.createdAt;
        if (!lastScanAt || scanDate > lastScanAt) {
          lastScanAt = scanDate;
        }

        for (const finding of scan.findings) {
          totalFindings += 1;
          switch (finding.severity) {
            case "CRITICAL":
              criticalFindings += 1;
              break;
            case "HIGH":
              highFindings += 1;
              break;
            case "MEDIUM":
              mediumFindings += 1;
              break;
            case "LOW":
            case "INFO":
              lowFindings += 1;
              break;
          }
        }
      }
    }

    return {
      repositoryId: repo.id,
      repositoryName: repo.fullName,
      totalScans,
      totalFindings,
      criticalFindings,
      highFindings,
      mediumFindings,
      lowFindings,
      averageRiskScore: riskScoreCount > 0 ? roundTo(riskScoreSum / riskScoreCount) : 0,
      lastScanAt: lastScanAt?.toISOString() ?? null,
      passRate: computePassRate(passedScans, totalScans),
    };
  });

  // Sort by total findings descending
  summaries.sort((a, b) => b.totalFindings - a.totalFindings);

  return summaries;
}

/**
 * Fetch top finding types ranked by frequency.
 */
export async function fetchTopFindingTypes(
  userId: string,
  days: number = DEFAULT_DAYS,
): Promise<TopFindingType[]> {
  const startDate = utcDaysAgo(days);

  const findings = await prisma.finding.groupBy({
    by: ["type"],
    where: {
      createdAt: { gte: startDate },
      scanResult: {
        pullRequest: {
          repository: {
            userId,
          },
        },
      },
    },
    _count: {
      type: true,
    },
    orderBy: {
      _count: {
        type: "desc",
      },
    },
    take: MAX_FINDING_TYPES,
  });

  const totalTypeFindings = findings.reduce((sum: number, f: any) => sum + f._count.type, 0);

  return findings.map((f: any) => ({
    type: f.type,
    count: f._count.type,
    percentage: totalTypeFindings > 0 ? roundTo((f._count.type / totalTypeFindings) * 100) : 0,
  }));
}

/**
 * Fetch scan velocity — number of scans per day for the last 30 days.
 */
export async function fetchScanVelocity(
  userId: string,
  days: number = DEFAULT_DAYS,
): Promise<ScanVelocity[]> {
  const dateRange = generateDateRange(days);
  const dateIndex = buildDateIndex(dateRange);

  if (dateRange.length === 0) return [];

  const { startDate, endDate } = utcRangeBounds(dateRange);

  const scans = await prisma.scanResult.findMany({
    where: {
      createdAt: { gte: startDate, lte: endDate },
      pullRequest: {
        repository: { userId },
      },
    },
    select: { createdAt: true },
  });

  const counts: ScanVelocity[] = dateRange.map((isoDate) => ({
    period: formatDateLabel(isoDate),
    count: 0,
  }));

  for (const scan of scans) {
    const isoDate = scan.createdAt.toISOString().split("T")[0];
    const idx = dateIndex.get(isoDate);
    if (idx !== undefined) {
      counts[idx].count += 1;
    }
  }

  return counts;
}

/**
 * Fetch aggregate summary statistics.
 */
export async function fetchAnalyticsSummary(userId: string, days: number = DEFAULT_DAYS) {
  const [totalScans, totalFindings, totalPRs, passCount, riskAgg] = await Promise.all([
    prisma.scanResult.count({
      where: {
        pullRequest: { repository: { userId } },
      },
    }),
    prisma.finding.count({
      where: {
        scanResult: {
          pullRequest: { repository: { userId } },
        },
      },
    }),
    prisma.pullRequest.count({
      where: {
        repository: { userId },
      },
    }),
    prisma.scanResult.count({
      where: {
        policyDecision: "PASS",
        pullRequest: { repository: { userId } },
      },
    }),
    prisma.scanResult.aggregate({
      where: {
        pullRequest: { repository: { userId } },
      },
      _avg: { riskScore: true },
    }),
  ]);

  // Compute trend direction from recent scan finding counts
  // Over the same window as the charts, so the trend badge describes what is
  // drawn below it rather than a fixed 30 days whatever range is selected.
  const recentMetrics = await fetchDailyScanMetrics(userId, days);
  const findingCounts = recentMetrics.map((m) => m.findings);
  const trendDirection = computeTrendDirection(findingCounts);

  const overdueFindings = await fetchOverdueCount(userId);

  return {
    totalScans,
    totalFindings,
    totalPRs,
    overallPassRate: computePassRate(passCount, totalScans),
    avgRiskScore: roundTo(riskAgg._avg.riskScore ?? 0),
    trendDirection,
    overdueFindings,
  };
}

/**
 * Count open findings that have exceeded their target resolution age.
 *
 * Dismissed findings are excluded. This fetches only the minimal columns
 * needed (severity, createdAt) for all non-dismissed findings and applies
 * the same age logic as the Findings table's "Overdue" badge.
 */
export async function fetchOverdueCount(userId: string): Promise<number> {
  // Pull all triage records for this user to identify dismissed fingerprints.
  // We cannot join FindingTriage from Finding directly in Prisma without raw
  // SQL, so we fetch the dismissed fingerprints separately and exclude them.
  const dismissedTriages = await prisma.findingTriage.findMany({
    where: {
      repository: { userId },
      status: "DISMISSED",
    },
    select: { fingerprint: true, repositoryId: true },
  });

  const dismissedKeys = new Set(
    dismissedTriages.map(
      (t: { fingerprint: string; repositoryId: string }) => `${t.repositoryId}:${t.fingerprint}`,
    ),
  );

  // Fetch all findings for this user (minimal columns).
  const findings = await prisma.finding.findMany({
    where: {
      scanResult: {
        pullRequest: {
          repository: { userId },
        },
      },
    },
    select: {
      severity: true,
      createdAt: true,
      fingerprint: true,
      scanResult: {
        select: {
          pullRequest: {
            select: {
              repositoryId: true,
            },
          },
        },
      },
    },
  });

  let count = 0;
  for (const f of findings) {
    const repositoryId = f.scanResult.pullRequest.repositoryId;
    const key = `${repositoryId}:${f.fingerprint}`;
    const triageStatus = dismissedKeys.has(key) ? "DISMISSED" : "OPEN";
    if (isFindingOverdue(f.severity, f.createdAt, triageStatus, AGE_TARGETS)) {
      count += 1;
    }
  }

  return count;
}

/**
 * Format average resolution duration in a human-readable form.
 */
export function formatResolutionTime(avgHours: number | null): string | null {
  if (avgHours === null || !Number.isFinite(avgHours) || avgHours <= 0) return null;
  if (avgHours < 1) {
    const mins = Math.max(1, Math.round(avgHours * 60));
    return `${mins}m`;
  }
  if (avgHours < 24) {
    return `${avgHours.toFixed(1)}h`;
  }
  const days = avgHours / 24;
  return `${days.toFixed(1)}d`;
}

/**
 * Compute resolution metrics (average resolution time and resolved count) across user's repositories (#1869).
 */
export async function fetchResolutionMetrics(userId: string): Promise<{
  avgResolutionTime: string | null;
  resolvedFindings: number;
}> {
  const resolvedRows = await prisma.findingTriage.findMany({
    where: {
      repository: { userId },
      status: "RESOLVED",
      resolvedAt: { not: null },
    },
    select: {
      createdAt: true,
      resolvedAt: true,
    },
  });

  if (!resolvedRows || resolvedRows.length === 0) {
    return { avgResolutionTime: null, resolvedFindings: 0 };
  }

  let totalHours = 0;
  let count = 0;

  for (const row of resolvedRows) {
    if (row.resolvedAt) {
      const diffMs = row.resolvedAt.getTime() - row.createdAt.getTime();
      const hours = Math.max(0, diffMs / (1000 * 60 * 60));
      totalHours += hours;
      count += 1;
    }
  }

  const avgHours = count > 0 ? totalHours / count : null;
  return {
    avgResolutionTime: formatResolutionTime(avgHours),
    resolvedFindings: count,
  };
}

/**
 * Aggregate per-scan duration and LLM token usage across user's scans in the window (#2544).
 * Missing telemetry stays `null` so the UI displays `"Unknown"`, never `0`.
 */
export async function fetchScanTelemetrySummary(userId: string, days: number = DEFAULT_DAYS) {
  const dates = generateDateRange(days);
  if (dates.length === 0) {
    return aggregateScanTelemetry([]);
  }
  const { startDate, endDate } = utcRangeBounds(dates);

  const rows = await prisma.scanResult.findMany({
    where: {
      createdAt: { gte: startDate, lte: endDate },
      pullRequest: {
        repository: { userId },
      },
    },
    select: {
      startedAt: true,
      completedAt: true,
      durationMs: true,
      promptTokens: true,
      completionTokens: true,
      totalTokens: true,
    },
  });

  return aggregateScanTelemetry(Array.isArray(rows) ? rows : []);
}

/**
 * Compose the full analytics payload in a single call.
 *
 * This is the entry point called by the server component. It runs all
 * queries in parallel where possible and assembles the final shape.
 */
export async function getAnalyticsPayload(
  userId: string,
  days: number = DEFAULT_DAYS,
): Promise<AnalyticsPayload> {
  const [
    dailyMetrics,
    severityTrend,
    repoSummaries,
    topFindingTypes,
    scanVelocity,
    summary,
    overdueFindings,
    resolutionMetrics,
    telemetrySummary,
    hotspots,
  ] = await Promise.all([
    fetchDailyScanMetrics(userId, days),
    fetchSeverityTrend(userId, days),
    fetchRepoSummaries(userId),
    fetchTopFindingTypes(userId, days),
    fetchScanVelocity(userId, days),
    fetchAnalyticsSummary(userId, days),
    fetchOverdueCount(userId),
    fetchResolutionMetrics(userId),
    fetchScanTelemetrySummary(userId, days),
    fetchDirectoryHotspots(userId),
  ]);

  return {
    dailyMetrics,
    severityTrend,
    repoSummaries,
    topFindingTypes,
    scanVelocity,
    hotspots,
    summary: {
      ...summary,
      overdueFindings,
      avgResolutionTime: resolutionMetrics.avgResolutionTime,
      resolvedFindings: resolutionMetrics.resolvedFindings,
      avgScanDurationMs: telemetrySummary.avgDurationMs,
      totalPromptTokens: telemetrySummary.totalPromptTokens,
      totalCompletionTokens: telemetrySummary.totalCompletionTokens,
      totalTokensUsed: telemetrySummary.totalTokens,
      scansWithDuration: telemetrySummary.scansWithDuration,
      scansWithTokenUsage: telemetrySummary.scansWithTokenUsage,
    },
  };
}
