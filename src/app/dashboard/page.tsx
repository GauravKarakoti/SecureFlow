import prisma from "@/lib/prisma";
import { countDistinctFindings } from "@/lib/dashboard/finding-counts";
import DashboardClient from "./dashboard-client";
import { getSessionWithGitHubToken } from "@/lib/github/user-access-token";
import { redirect } from "next/navigation";
import { getSuppressedFingerprints } from "@/lib/triage/queries";
import { syncUserRepositories } from "@/lib/github/sync-user-repos";
import { getOnboardingStatus } from "@/lib/actions/onboarding";
import {
  bucketScansByUtcDay,
  fetchSeverityTrend,
  generateDateRange,
  utcRangeBounds,
} from "@/lib/analytics/scan-history";
import { DEFAULT_ANALYTICS_RANGE } from "@/lib/analytics/range";
import { serializePullRequestDto } from "@/lib/serialization/bigint";
import { listRepositoryGroupsWithStats } from "@/lib/repositories/groups";
import { getInstallationTokenBudgetStatus } from "@/lib/limits/token-budget";

export const dynamic = "force-dynamic";

interface OverviewPageProps {
  searchParams?: Promise<Record<string, string | string[] | undefined>>;
}

export default async function OverviewPage({ searchParams }: OverviewPageProps = {}) {
  const { session, githubAccessToken } = await getSessionWithGitHubToken();

  if (!session?.user?.id) {
    redirect("/api/auth/signin");
  }

  const userId = session.user.id;

  // 0. Auto-sync repositories for returning users or check GitHub App status (#634)
  let repoCount = await prisma.repository.count({
    where: { userId, isActive: true },
  });

  let needsGitHubAppInstall = false;

  if (repoCount === 0) {
    try {
      const syncResult = await syncUserRepositories(
        userId,
        (session.user as any).githubLogin,
        githubAccessToken,
      );
      if (syncResult.synced > 0) {
        repoCount = syncResult.synced;
      } else if (!syncResult.hasInstallation) {
        needsGitHubAppInstall = true;
      }
    } catch (e) {
      console.warn("[Dashboard] Automatic repo sync on login encountered an error:", e);
    }
  }

  const resolvedSearchParams = searchParams ? await searchParams : {};
  const rawGroupParam = resolvedSearchParams.group;
  const requestedGroupId = typeof rawGroupParam === "string" ? rawGroupParam.trim() : "";

  const groupsPayload = await listRepositoryGroupsWithStats(userId).catch(() => ({
    groups: [],
    availableRepositories: [],
  }));
  const activeGroup = requestedGroupId
    ? (groupsPayload.groups.find((group) => group.id === requestedGroupId) ?? null)
    : null;
  const activeGroupRepoIds = activeGroup ? activeGroup.repositoryIds : null;
  const activeGroupRepoFullNames = activeGroup
    ? new Set(activeGroup.members.map((member) => member.fullName))
    : null;
  const scopedRepoWhere =
    activeGroupRepoIds !== null ? { userId, id: { in: activeGroupRepoIds } } : { userId };

  // Dismissed (FALSE_POSITIVE / IGNORED) findings must not count toward the
  // finding tiles or the severity distribution. Exclude them by fingerprint.
  //
  // `getSuppressedFingerprints`, not `getUserTriage`: this page only ever read
  // the dismissed set, and the full lookup loaded every triage row the user
  // owns — including the free-text notes nothing here renders (#689).
  const { fingerprints: suppressedFingerprints } = await getSuppressedFingerprints(userId);
  // Counted once per finding rather than once per scan: every push to a PR
  // stores a fresh copy of its findings, so counting rows made one secret in a
  // PR pushed five times read as five. Dismissed findings are still excluded.
  // See src/lib/dashboard/finding-counts.ts.
  const countFindings = (where: Record<string, unknown>) =>
    countDistinctFindings(
      prisma,
      { scanResult: { pullRequest: { repository: scopedRepoWhere } }, ...where },
      suppressedFingerprints,
    );

  // 1. Fetch High-level Stats (Filtered by user's repositories or active group)
  const totalScans = await prisma.scanResult.count({
    where: { pullRequest: { repository: scopedRepoWhere } },
  });

  const blockedPRs = await prisma.pullRequest.count({
    where: { status: "BLOCKED", repository: scopedRepoWhere },
  });

  const approvedPRs = await prisma.pullRequest.count({
    where: { status: "PASS", repository: scopedRepoWhere },
  });

  // `Finding.type` and `Finding.severity` are Prisma enums (#633), so the
  // literals below are the column's own members and an exact match is the only
  // thing that is valid here — `findingCategoryFilter` / `severityFilter` build
  // the same filters and were imported here without ever being called (#686).
  const secretsDetected = await countFindings({ type: "SECRET" });

  // 2. Fetch Recent Pull Requests
  const recentPRsRaw = await prisma.pullRequest.findMany({
    where: { repository: scopedRepoWhere },
    take: 5,
    orderBy: { createdAt: "desc" },
    include: { repository: true },
  });
  const recentPRs = recentPRsRaw.map((pr: any) => serializePullRequestDto(pr));

  // 3. Fetch Severity Distribution (dismissed findings excluded)
  const [critical, high, medium, low] = await Promise.all([
    countFindings({ severity: "CRITICAL" }),
    countFindings({ severity: "HIGH" }),
    countFindings({ severity: "MEDIUM" }),
    countFindings({ severity: "LOW" }),
  ]);

  // 4. Generate real Chart Data (Last 7 days of scans)
  // UTC days, the same buckets and labels as the analytics page.
  const { startDate: sevenDaysAgo } = utcRangeBounds(generateDateRange(7));

  const recentScans = await prisma.scanResult.findMany({
    where: {
      createdAt: { gte: sevenDaysAgo },
      pullRequest: { repository: scopedRepoWhere },
    },
    select: { createdAt: true },
  });

  // Group scans by date
  const chartData = bucketScansByUtcDay(
    recentScans.map((scan: { createdAt: Date }) => scan.createdAt),
    7,
  );

  // 5. Fetch 30-day findings trend per severity + repository filter options (#2503)
  // 6. Fetch PRs merged with open CRITICAL findings for the dashboard report/filter (#2605)
  const [repositories, severityTrend, rawMergedCriticalLogs] = await Promise.all([
    prisma.repository.findMany({
      where: { ...scopedRepoWhere, isActive: true },
      select: { id: true, fullName: true },
      orderBy: { fullName: "asc" },
    }),
    fetchSeverityTrend(
      userId,
      DEFAULT_ANALYTICS_RANGE,
      undefined,
      suppressedFingerprints,
      activeGroupRepoIds ?? undefined,
    ),
    typeof prisma.auditLog?.findMany === "function"
      ? prisma.auditLog.findMany({
          where: { userId, action: "MERGED_WITH_CRITICAL_FINDINGS" },
          orderBy: [{ timestamp: "desc" }, { id: "desc" }],
          take: 10,
          select: {
            id: true,
            resource: true,
            timestamp: true,
            metadata: true,
          },
        })
      : Promise.resolve([]),
  ]);

  const allMergedCriticalReports = (rawMergedCriticalLogs ?? []).map((entry: any) => {
    const meta = (entry.metadata as Record<string, unknown>) || {};
    return {
      id: String(entry.id),
      pullRequestId: typeof meta.pullRequestId === "string" ? meta.pullRequestId : null,
      prNumber: typeof meta.prNumber === "number" ? meta.prNumber : null,
      prTitle: typeof meta.prTitle === "string" ? meta.prTitle : String(entry.resource || "PR"),
      repositoryFullName:
        typeof meta.repositoryFullName === "string"
          ? meta.repositoryFullName
          : String(entry.resource || "").split("#")[0] || "unknown/repo",
      commitSha: typeof meta.commitSha === "string" ? meta.commitSha : null,
      criticalCount: typeof meta.criticalCount === "number" ? meta.criticalCount : 1,
      mergedAt:
        typeof meta.mergedAt === "string"
          ? meta.mergedAt
          : entry.timestamp instanceof Date
            ? entry.timestamp.toISOString()
            : String(entry.timestamp),
    };
  });
  const mergedCriticalReports = activeGroupRepoFullNames
    ? allMergedCriticalReports.filter((report: { repositoryFullName: string }) =>
        activeGroupRepoFullNames.has(report.repositoryFullName),
      )
    : allMergedCriticalReports;

  const mergedCriticalByPrId = new Map<string, (typeof mergedCriticalReports)[number]>(
    mergedCriticalReports
      .filter((r: (typeof mergedCriticalReports)[number]) => Boolean(r.pullRequestId))
      .map((r: (typeof mergedCriticalReports)[number]) => [r.pullRequestId!, r]),
  );
  const annotatedPRs = recentPRs.map((pr: any) => {
    const criticalReport = mergedCriticalByPrId.get(pr.id);
    return criticalReport
      ? {
          ...pr,
          mergedWithCritical: true,
          criticalCount: criticalReport.criticalCount,
          commitSha: criticalReport.commitSha,
        }
      : pr;
  });

  const stats = { totalScans, blockedPRs, approvedPRs, secretsDetected };
  const distribution = { critical, high, medium, low };

  const [onboardingStatus, tokenBudgetStatus] = await Promise.all([
    getOnboardingStatus(userId, needsGitHubAppInstall, repoCount, totalScans),
    getInstallationTokenBudgetStatus("default").catch(() => null),
  ]);

  return (
    <DashboardClient
      stats={stats}
      prs={annotatedPRs}
      mergedCriticalReports={mergedCriticalReports}
      distribution={distribution}
      chartData={chartData}
      severityTrend={severityTrend}
      repositories={repositories}
      groups={groupsPayload.groups}
      selectedGroupId={activeGroup?.id ?? null}
      repoCount={activeGroupRepoIds !== null ? activeGroupRepoIds.length : repoCount}
      needsGitHubAppInstall={needsGitHubAppInstall}
      githubAppUrl={process.env.GITHUB_APP_URL || "/setup"}
      onboardingStatus={onboardingStatus}
      tokenBudgetStatus={tokenBudgetStatus}
    />
  );
}
