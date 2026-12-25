"use client";

import React, { useCallback, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import CountUp from "react-countup";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  ShieldAlert,
  GitPullRequest,
  CheckCircle,
  AlertTriangle,
  AlertOctagon,
  AlertCircle,
  Info,
  XCircle,
  CheckCircle2,
  Clock,
  Zap,
  RefreshCw,
  GitBranch,
  ArrowRight,
  ShieldCheck,
  FolderGit2,
  TrendingUp,
  TrendingDown,
} from "lucide-react";
import { AreaChart, Area, ResponsiveContainer } from "recharts";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import Link from "next/link";
import { triggerRepositorySync } from "@/lib/actions/sync-repositories";
import { TimeAgo } from "@/components/time-ago";
import OnboardingChecklist from "@/components/dashboard/onboarding-checklist";
import type { OnboardingStatus } from "@/lib/actions/onboarding";
import type { InstallationTokenBudgetStatus } from "@/lib/limits/token-budget";
import { calculateHeistRiskScore, calculateVaultIntegrity } from "@/lib/reports/shareable-report";
import { useTranslations } from "@/components/i18n-provider";
import { useScanStatusStream } from "@/hooks/use-scan-status-stream";
import type { ScanStatusEvent } from "@/lib/scan-status-events";
import type { RepositoryGroupSummary } from "@/lib/repositories/groups";
import SeverityTrendChart, {
  type TrendRepositoryOption,
} from "@/components/dashboard/severity-trend-chart";
import type { SeverityTrendPoint } from "@/lib/analytics/scan-history";

export interface MergedCriticalReportItem {
  id: string;
  pullRequestId: string | null;
  prNumber: number | null;
  prTitle: string;
  repositoryFullName: string;
  commitSha: string | null;
  criticalCount: number;
  mergedAt: string;
}

interface DashboardClientProps {
  stats: { totalScans: number; blockedPRs: number; approvedPRs: number; secretsDetected: number };
  prs: any[];
  mergedCriticalReports?: MergedCriticalReportItem[];
  chartData: any[];
  distribution: { critical: number; high: number; medium: number; low: number };
  severityTrend?: SeverityTrendPoint[];
  repositories?: TrendRepositoryOption[];
  groups?: RepositoryGroupSummary[];
  selectedGroupId?: string | null;
  repoCount?: number;
  needsGitHubAppInstall?: boolean;
  githubAppUrl?: string;
  onboardingStatus?: OnboardingStatus;
  tokenBudgetStatus?: InstallationTokenBudgetStatus | null;
}

export default function DashboardClient({
  stats,
  prs,
  mergedCriticalReports = [],
  chartData,
  distribution,
  severityTrend = [],
  repositories = [],
  groups = [],
  selectedGroupId = null,
  repoCount = 0,
  needsGitHubAppInstall = false,
  githubAppUrl = "/setup",
  onboardingStatus,
  tokenBudgetStatus = null,
}: DashboardClientProps) {
  const [isSyncing, setIsSyncing] = useState(false);
  const [syncStatus, setSyncStatus] = useState<string | null>(null);
  const [prFilter, setPrFilter] = useState<"all" | "merged_critical">("all");
  const [sseState, setSseState] = useState<{
    basePrs: unknown[];
    overrides: Record<string, { status: string; title?: string }>;
    added: any[];
  }>({ basePrs: prs, overrides: {}, added: [] });
  const router = useRouter();
  const t = useTranslations("dashboard");

  const livePrs = useMemo(() => {
    const activeOverrides = sseState.basePrs === prs ? sseState.overrides : {};
    const activeAdded = sseState.basePrs === prs ? sseState.added : [];
    const merged = prs.map((pr) => {
      const patch =
        (pr.id ? activeOverrides[pr.id] : undefined) ??
        activeOverrides[`${pr.repository?.fullName}#${pr.prNumber}`];
      return patch
        ? { ...pr, status: patch.status, ...(patch.title ? { title: patch.title } : {}) }
        : pr;
    });
    const extra = activeAdded.filter(
      (addedPr) =>
        !prs.some(
          (pr) =>
            pr.id === addedPr.id ||
            (pr.repository?.fullName === addedPr.repository?.fullName &&
              pr.prNumber === addedPr.prNumber),
        ),
    );
    return [...extra, ...merged];
  }, [prs, sseState]);

  const handleScanStatusEvent = useCallback(
    (event: ScanStatusEvent) => {
      const repoPrKey = `${event.repositoryFullName}#${event.prNumber}`;
      setSseState((prev) => {
        const overrides = prev.basePrs === prs ? { ...prev.overrides } : {};
        const added = prev.basePrs === prs ? [...prev.added] : [];

        const patch = {
          status: event.status,
          ...(event.prTitle ? { title: event.prTitle } : {}),
        };
        if (event.pullRequestId) {
          overrides[event.pullRequestId] = patch;
        }
        overrides[repoPrKey] = patch;

        const existsInPrs = prs.some(
          (pr) =>
            (event.pullRequestId && pr.id === event.pullRequestId) ||
            (pr.repository?.fullName === event.repositoryFullName &&
              pr.prNumber === event.prNumber),
        );

        if (!existsInPrs && event.pullRequestId) {
          const existingAddedIdx = added.findIndex(
            (pr) =>
              pr.id === event.pullRequestId ||
              (pr.repository?.fullName === event.repositoryFullName &&
                pr.prNumber === event.prNumber),
          );
          const syntheticPr = {
            id: event.pullRequestId,
            prNumber: event.prNumber,
            title: event.prTitle || `Pull Request #${event.prNumber}`,
            status: event.status,
            createdAt: event.timestamp,
            repository: { fullName: event.repositoryFullName },
          };
          if (existingAddedIdx !== -1) {
            added[existingAddedIdx] = { ...added[existingAddedIdx], ...syntheticPr };
          } else {
            added.unshift(syntheticPr);
          }
        }

        return {
          basePrs: prs,
          overrides,
          added: added.slice(0, 10),
        };
      });

      if (event.type === "COMPLETED" || event.type === "FAILED") {
        router.refresh();
      }
    },
    [prs, router],
  );

  const { connectionState, manualRefresh } = useScanStatusStream({
    onEvent: handleScanStatusEvent,
  });

  const handleSync = async () => {
    setIsSyncing(true);
    setSyncStatus(null);
    try {
      const res = await triggerRepositorySync();
      const skippedNote =
        res.skipped && res.skipped > 0
          ? ` ${res.skipped} already tracked by another user${
              res.skippedRepositories?.length
                ? ` (${res.skippedRepositories.slice(0, 3).join(", ")}${
                    res.skippedRepositories.length > 3 ? ", …" : ""
                  })`
                : ""
            }.`
          : "";
      const failedNote = res.failed && res.failed > 0 ? ` ${res.failed} could not be saved.` : "";

      if (res.synced > 0) {
        setSyncStatus(
          `Successfully synchronized ${res.synced} repositories.${skippedNote}${failedNote}`,
        );
      } else if (!res.hasInstallation) {
        setSyncStatus(t("syncNoInstall"));
      } else if (skippedNote || failedNote) {
        setSyncStatus(`No new repositories.${skippedNote}${failedNote}`);
      } else {
        setSyncStatus(t("syncUpToDate"));
      }
    } catch (e: any) {
      setSyncStatus(t("syncFailed"));
    } finally {
      setIsSyncing(false);
    }
  };

  const totalFindings =
    distribution.critical + distribution.high + distribution.medium + distribution.low;
  const heistRisk = calculateHeistRiskScore(distribution);
  const totalPRs = stats.approvedPRs + stats.blockedPRs;
  const vaultIntegrity = calculateVaultIntegrity(
    totalPRs > 0 ? { passRate: (stats.approvedPRs / totalPRs) * 100 } : distribution,
  );

  return (
    <div className="space-y-10 animate-in fade-in slide-in-from-bottom-2 duration-500">
      {/* Onboarding "Get Started" Checklist (#1787) */}
      {onboardingStatus ? (
        <OnboardingChecklist
          status={onboardingStatus}
          githubAppUrl={githubAppUrl}
          onSyncRepositories={handleSync}
          isSyncing={isSyncing}
        />
      ) : needsGitHubAppInstall ? (
        <div className="p-6 rounded-2xl bg-gradient-to-r from-primary/20 via-primary/10 to-transparent border border-primary/30 glass-card relative overflow-hidden">
          <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-6">
            <div className="space-y-2">
              <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-primary/20 text-primary text-xs font-bold font-mono tracking-wider uppercase">
                <GitBranch className="w-3.5 h-3.5" aria-hidden="true" /> {t("actionRequired")}
              </div>
              <h2 className="text-xl font-headline font-bold">{t("installAppTitle")}</h2>
              <p className="text-sm text-muted-foreground max-w-2xl">{t("installAppDesc")}</p>
            </div>
            <div className="flex items-center gap-3">
              <Link href={githubAppUrl}>
                <Button className="bg-primary text-primary-foreground hover:bg-primary/90 glow-primary font-bold uppercase rounded-sm cursor-pointer h-11 px-6">
                  {t("installAppButton")}
                  <ArrowRight className="w-4 h-4 ms-2 rtl:rotate-180" aria-hidden="true" />
                </Button>
              </Link>
            </div>
          </div>
        </div>
      ) : null}

      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4">
        <div>
          <span className="text-sm font-medium uppercase tracking-widest text-primary">
            {t("eyebrow")}
          </span>

          <h1 className="mt-1 font-headline text-4xl font-extrabold tracking-tight">
            {t("title")}
          </h1>

          <p className="mt-2 max-w-xl text-muted-foreground">{t("subtitle")}</p>

          <div className="mt-4 flex flex-wrap items-center gap-4">
            <div className="flex items-center gap-2">
              <div className="h-2 w-2 rounded-full bg-green-400 animate-pulse" />
              <span className="text-xs font-medium text-muted-foreground">
                {t("monitoringActive")}
              </span>
            </div>
            {repoCount > 0 && (
              <span className="text-xs font-mono text-primary font-semibold">
                {t("protectedRepos", { count: repoCount })}
              </span>
            )}
          </div>
        </div>

        <div className="flex items-center gap-3 w-full md:w-auto">
          <Button
            variant="outline"
            size="sm"
            onClick={handleSync}
            disabled={isSyncing}
            data-testid="sync-repositories-button"
            className="border-white/10 hover:border-primary/40 bg-white/5 cursor-pointer font-mono text-xs min-h-[44px] px-4 w-full sm:w-auto"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 me-2 ${isSyncing ? "animate-spin text-primary" : ""}`}
              aria-hidden="true"
            />
            {isSyncing ? t("syncingRepos") : t("syncRepos")}
          </Button>
        </div>
      </div>

      {syncStatus && (
        <div className="p-3 rounded-lg bg-primary/10 border border-primary/30 text-xs font-mono text-primary flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 flex-shrink-0" aria-hidden="true" />
          {syncStatus}
        </div>
      )}

      {/* Repository Group Filter (#3005) */}
      {groups.length > 0 &&
        (() => {
          const activeGroup = selectedGroupId
            ? (groups.find((group) => group.id === selectedGroupId) ?? null)
            : null;
          return (
            <div
              data-testid="dashboard-group-filter"
              className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 rounded-xl border border-foreground/10 bg-card/50 px-4 py-3"
            >
              <div className="flex flex-wrap items-center gap-3">
                <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-muted-foreground">
                  <FolderGit2 className="w-4 h-4 text-primary" aria-hidden="true" />
                  <span>Repository Group</span>
                </div>
                <select
                  aria-label="Filter dashboard by repository group"
                  data-testid="dashboard-group-select"
                  value={selectedGroupId ?? ""}
                  onChange={(event) => {
                    const nextGroupId = event.target.value;
                    router.push(
                      nextGroupId
                        ? `/dashboard?group=${encodeURIComponent(nextGroupId)}`
                        : "/dashboard",
                    );
                  }}
                  className="h-9 rounded-lg border border-foreground/15 bg-background px-3 text-xs font-medium text-foreground focus:outline-none focus:ring-2 focus:ring-primary/40"
                >
                  <option value="">All Repositories ({groups.length} groups)</option>
                  {groups.map((group) => (
                    <option key={group.id} value={group.id}>
                      {group.name} ({group.repositoryCount} repos · {group.openFindings} open)
                    </option>
                  ))}
                </select>
                {activeGroup && (
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    data-testid="dashboard-group-clear"
                    onClick={() => router.push("/dashboard")}
                    className="h-8 px-2.5 text-xs font-mono text-muted-foreground hover:text-foreground"
                  >
                    Clear filter
                  </Button>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-2.5 text-xs">
                {activeGroup ? (
                  <>
                    <Badge
                      variant="outline"
                      data-testid="dashboard-group-open-badge"
                      className="font-mono border-primary/30 text-primary bg-primary/10"
                    >
                      {activeGroup.openFindings} open findings
                    </Badge>
                    {activeGroup.severityCounts.critical > 0 && (
                      <Badge
                        variant="outline"
                        className="font-mono border-red-500/30 text-red-400 bg-red-500/10"
                      >
                        {activeGroup.severityCounts.critical} CRITICAL
                      </Badge>
                    )}
                    {activeGroup.severityCounts.high > 0 && (
                      <Badge
                        variant="outline"
                        className="font-mono border-orange-500/30 text-orange-400 bg-orange-500/10"
                      >
                        {activeGroup.severityCounts.high} HIGH
                      </Badge>
                    )}
                    <Badge
                      variant="outline"
                      data-testid="dashboard-group-trend-badge"
                      className={`font-mono ${
                        activeGroup.trendDirection === "up"
                          ? "border-red-500/30 text-red-400 bg-red-500/10"
                          : activeGroup.trendDirection === "down"
                            ? "border-emerald-500/30 text-emerald-400 bg-emerald-500/10"
                            : "border-foreground/15 text-muted-foreground"
                      }`}
                    >
                      {activeGroup.trendDirection === "up" ? (
                        <TrendingUp className="w-3 h-3 me-1" aria-hidden="true" />
                      ) : activeGroup.trendDirection === "down" ? (
                        <TrendingDown className="w-3 h-3 me-1" aria-hidden="true" />
                      ) : null}
                      30d trend:{" "}
                      {activeGroup.trendDelta > 0
                        ? `+${activeGroup.trendDelta}`
                        : activeGroup.trendDelta}
                      {activeGroup.trendPercent !== null
                        ? ` (${activeGroup.trendPercent > 0 ? `+${activeGroup.trendPercent}` : activeGroup.trendPercent}%)`
                        : ""}
                    </Badge>
                    <Link
                      href={`/dashboard/findings?group=${encodeURIComponent(activeGroup.id)}`}
                      data-testid="dashboard-group-findings-link"
                      className="font-mono text-primary hover:underline inline-flex items-center gap-1"
                    >
                      View findings
                      <ArrowRight className="w-3 h-3" aria-hidden="true" />
                    </Link>
                  </>
                ) : (
                  <Link
                    href="/dashboard/repositories#groups"
                    className="font-mono text-muted-foreground hover:text-primary transition-colors inline-flex items-center gap-1"
                  >
                    Manage repository groups
                    <ArrowRight className="w-3 h-3" aria-hidden="true" />
                  </Link>
                )}
              </div>
            </div>
          );
        })()}

      {/* Stats Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
        <StatCard
          title={t("stats.totalScans")}
          value={stats.totalScans}
          icon={<Zap className="w-5 h-5 text-primary" aria-hidden="true" />}
        />
        <StatCard
          title={t("stats.blockedPrs")}
          value={stats.blockedPRs}
          icon={
            <AlertTriangle className="w-5 h-5 text-red-600 dark:text-red-400" aria-hidden="true" />
          }
        />
        <StatCard
          title={t("stats.approvedPrs")}
          value={stats.approvedPRs}
          icon={
            <CheckCircle
              className="w-5 h-5 text-emerald-700 dark:text-green-400"
              aria-hidden="true"
            />
          }
        />
        <StatCard
          title={t("stats.secretsDetected")}
          value={stats.secretsDetected}
          icon={
            <ShieldAlert
              className="w-5 h-5 text-orange-600 dark:text-orange-400"
              aria-hidden="true"
            />
          }
        />
      </div>

      {/* Monthly LLM Token Consumption & Threshold Alerts (#3203) */}
      {tokenBudgetStatus && (
        <Card className="glass-card" data-testid="dashboard-token-budget-card">
          <CardContent className="p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs font-mono uppercase tracking-wider text-muted-foreground font-semibold">
                  Monthly LLM Token Consumption ({tokenBudgetStatus.monthKey})
                </span>
                <Badge
                  variant="outline"
                  className={
                    tokenBudgetStatus.exhausted
                      ? "border-red-500/40 bg-red-500/10 text-red-500 text-[11px] font-mono"
                      : tokenBudgetStatus.warningThresholdReached
                        ? "border-amber-500/40 bg-amber-500/10 text-amber-500 text-[11px] font-mono"
                        : "border-emerald-500/30 bg-emerald-500/10 text-emerald-500 text-[11px] font-mono"
                  }
                  data-testid="dashboard-token-budget-badge"
                >
                  {tokenBudgetStatus.budget === null
                    ? "Unlimited"
                    : tokenBudgetStatus.exhausted
                      ? "Exhausted (100%)"
                      : tokenBudgetStatus.warningThresholdReached
                        ? `Warning (${tokenBudgetStatus.percentUsed}%)`
                        : `Healthy (${tokenBudgetStatus.percentUsed}%)`}
                </Badge>
              </div>
              <span
                className="text-xs font-mono font-semibold"
                data-testid="dashboard-token-budget-usage"
              >
                {tokenBudgetStatus.budget !== null
                  ? `${tokenBudgetStatus.usedTokens.toLocaleString("en-US")} / ${tokenBudgetStatus.budget.toLocaleString("en-US")} tokens`
                  : `${tokenBudgetStatus.usedTokens.toLocaleString("en-US")} tokens consumed`}
              </span>
            </div>

            {tokenBudgetStatus.budget !== null && (
              <Progress
                value={Math.min(100, tokenBudgetStatus.percentUsed)}
                aria-label="Dashboard monthly LLM token consumption"
                data-testid="dashboard-token-budget-progress"
              />
            )}

            {tokenBudgetStatus.exhausted && tokenBudgetStatus.budget !== null ? (
              <div
                className="rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-xs text-red-600 dark:text-red-300 flex flex-wrap items-center justify-between gap-2"
                data-testid="dashboard-token-budget-exhausted"
              >
                <span>
                  100% monthly token budget exhausted.{" "}
                  {tokenBudgetStatus.exhaustedAction === "PAUSE_SCANS"
                    ? "Automated scans are paused until the monthly reset."
                    : "Scans are running deterministic rules only (AI analysis skipped) until the monthly reset."}
                </span>
                <Link href="/dashboard/audit" className="font-mono underline shrink-0">
                  View Vault Logs →
                </Link>
              </div>
            ) : tokenBudgetStatus.warningThresholdReached && tokenBudgetStatus.budget !== null ? (
              <div
                className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-700 dark:text-amber-300 flex flex-wrap items-center justify-between gap-2"
                data-testid="dashboard-token-budget-warning"
              >
                <span>
                  Warning: Monthly LLM token usage reached {tokenBudgetStatus.percentUsed}% (
                  {tokenBudgetStatus.warningThresholdPercent ?? 80}% alert threshold).
                </span>
                <Link href="/dashboard/audit" className="font-mono underline shrink-0">
                  View Vault Logs →
                </Link>
              </div>
            ) : null}
          </CardContent>
        </Card>
      )}

      {/* Themed Mission Defense & Vault Status Metrics (#1711) */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="p-5 rounded-xl bg-gradient-to-r from-[#5A29E4]/15 via-[#5A29E4]/5 to-transparent border border-[#5A29E4]/30 glass-card relative overflow-hidden flex flex-col justify-between min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <span className="text-xs font-bold font-mono tracking-wider uppercase text-violet-800 dark:text-violet-400 flex items-center gap-2">
              <ShieldAlert
                className="w-4 h-4 shrink-0 text-[#5A29E4] dark:text-violet-400"
                aria-hidden="true"
              />{" "}
              {t("professorRiskTitle")}
            </span>
            <Badge className="bg-[#5A29E4]/20 text-violet-900 dark:text-violet-300 border-[#5A29E4]/40 font-mono text-[11px] shrink-0">
              {heistRisk.level}
            </Badge>
          </div>
          <div className="flex flex-wrap items-baseline justify-between gap-2 mt-1">
            <div className="flex items-baseline gap-2">
              <span className="text-4xl font-headline font-extrabold text-foreground tracking-tight">
                {heistRisk.score}
              </span>
              <span className="text-sm font-mono text-muted-foreground">
                {t("riskIndexSuffix")}
              </span>
            </div>
            <span className="text-xs font-mono text-muted-foreground">{heistRisk.badge}</span>
          </div>
        </div>

        <div className="p-5 rounded-xl bg-gradient-to-r from-[#0A5C3E]/20 via-[#0A5C3E]/5 to-transparent border border-[#0A5C3E]/40 glass-card relative overflow-hidden flex flex-col justify-between min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <span className="text-xs font-bold font-mono tracking-wider uppercase text-emerald-800 dark:text-emerald-400 flex items-center gap-2">
              <ShieldCheck
                className="w-4 h-4 shrink-0 text-[#0A5C3E] dark:text-emerald-400"
                aria-hidden="true"
              />{" "}
              {t("vaultIntegrityTitle")}
            </span>
            <Badge className="bg-[#0A5C3E] text-emerald-50 border-emerald-500/40 font-mono text-[11px] shrink-0">
              {vaultIntegrity.status}
            </Badge>
          </div>
          <div className="flex flex-wrap items-baseline justify-between gap-2 mt-1">
            <div className="flex items-baseline gap-2">
              <span className="text-4xl font-headline font-extrabold text-foreground tracking-tight">
                {vaultIntegrity.percentage}%
              </span>
              <span className="text-sm font-mono text-muted-foreground">
                {t("perimeterFortification")}
              </span>
            </div>
            <Link
              href="/api/findings/export?format=html"
              target="_blank"
              rel="noopener noreferrer"
              className="text-xs font-mono text-primary hover:underline inline-flex items-center gap-1 min-h-[44px]"
            >
              {t("shareableReport")}
            </Link>
          </div>
        </div>
      </div>

      {/* Charts Section */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 lg:gap-8">
        <Card className="lg:col-span-2 glass-card">
          <CardHeader className="flex flex-row items-center justify-between">
            <CardTitle className="text-sm font-bold">{t("scanActivityTitle")}</CardTitle>

            <Badge variant="outline" className="border-primary/20 bg-primary/5 text-primary">
              {t("last30Days")}
            </Badge>
          </CardHeader>

          <CardContent className="h-[300px]">
            {chartData.length === 0 ? (
              <div className="flex h-full flex-col items-center justify-center rounded-xl border border-dashed border-foreground/10 text-center">
                <Zap className="mb-4 h-12 w-12 text-primary opacity-60" aria-hidden="true" />

                <h3 className="text-lg font-semibold">{t("noScanActivityTitle")}</h3>

                <p className="mt-2 max-w-sm text-sm text-muted-foreground">
                  {t("noScanActivityDesc")}
                </p>
              </div>
            ) : (
              <div
                role="region"
                aria-label="Daily scan activity chart over the last 30 days"
                tabIndex={0}
                className="h-full focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 rounded-lg"
              >
                <span className="sr-only">
                  Daily scan activity chart displaying scans over the last 30 days. Total scans:{" "}
                  {stats.totalScans}.
                </span>
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={chartData} accessibilityLayer>
                    <defs>
                      <linearGradient id="colorScans" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="hsl(var(--primary))" stopOpacity={0.4} />
                        <stop offset="95%" stopColor="hsl(var(--primary))" stopOpacity={0} />
                      </linearGradient>
                    </defs>

                    <Area
                      type="monotone"
                      dataKey="scans"
                      stroke="hsl(var(--primary))"
                      strokeWidth={2}
                      fill="url(#colorScans)"
                    />
                  </AreaChart>
                </ResponsiveContainer>
                <table className="sr-only">
                  <caption>Daily scan activity over the last 30 days</caption>
                  <thead>
                    <tr>
                      <th scope="col">Date</th>
                      <th scope="col">Scans</th>
                    </tr>
                  </thead>
                  <tbody>
                    {chartData.map((point, index) => (
                      <tr key={point.date ?? index}>
                        <td>{point.date}</td>
                        <td>{point.scans}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </CardContent>
        </Card>

        {/* Dynamic Severity Distribution */}
        <Card className="glass-card">
          <CardHeader>
            <CardTitle className="text-sm font-bold">{t("severityDistributionTitle")}</CardTitle>
          </CardHeader>
          <CardContent>
            {totalFindings === 0 ? (
              <div className="flex flex-col items-center justify-center py-10 text-center">
                <ShieldAlert
                  className="mb-4 h-12 w-12 text-muted-foreground opacity-50"
                  aria-hidden="true"
                />

                <h3 className="text-lg font-semibold">{t("noFindingsTitle")}</h3>

                <p className="mt-2 max-w-xs text-sm text-muted-foreground">{t("noFindingsDesc")}</p>
              </div>
            ) : (
              <div className="flex flex-col gap-6">
                <DistributionRow
                  label="Critical"
                  count={distribution.critical}
                  total={totalFindings}
                  color="bg-red-500"
                />

                <DistributionRow
                  label="High"
                  count={distribution.high}
                  total={totalFindings}
                  color="bg-orange-500"
                />

                <DistributionRow
                  label="Medium"
                  count={distribution.medium}
                  total={totalFindings}
                  color="bg-yellow-500"
                />

                <DistributionRow
                  label="Low"
                  count={distribution.low}
                  total={totalFindings}
                  color="bg-blue-500"
                />
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Findings Severity Trend with Repository Filter (#2503) */}
      <SeverityTrendChart
        key={selectedGroupId ?? "all"}
        initialData={severityTrend}
        repositories={repositories}
      />

      {/* Recent PRs Table */}
      <Card className="glass-card">
        <CardHeader className="pb-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div className="flex flex-wrap items-center gap-3">
            <CardTitle className="text-lg font-bold">{t("recentActivityTitle")}</CardTitle>
            <div className="inline-flex items-center rounded-lg border border-foreground/10 p-0.5 bg-foreground/[0.02]">
              <Button
                type="button"
                variant={prFilter === "all" ? "secondary" : "ghost"}
                size="sm"
                onClick={() => setPrFilter("all")}
                data-testid="dashboard-pr-filter-all"
                className="h-7 px-2.5 text-xs"
              >
                All PRs
              </Button>
              <Button
                type="button"
                variant={prFilter === "merged_critical" ? "destructive" : "ghost"}
                size="sm"
                onClick={() => setPrFilter("merged_critical")}
                data-testid="dashboard-pr-filter-merged-critical"
                className="h-7 px-2.5 text-xs gap-1"
              >
                <ShieldAlert className="w-3 h-3" aria-hidden="true" />
                Merged w/ Critical
                {mergedCriticalReports.length > 0 && (
                  <span className="ms-0.5 rounded-full bg-red-500/20 px-1.5 text-[10px] font-mono">
                    {mergedCriticalReports.length}
                  </span>
                )}
              </Button>
            </div>
          </div>
          <div className="flex items-center gap-2" data-testid="scan-stream-status">
            {connectionState === "connected" && (
              <span className="inline-flex items-center gap-1.5 text-xs font-mono text-emerald-700 dark:text-emerald-400">
                <span
                  className="h-2 w-2 rounded-full bg-emerald-500 animate-pulse"
                  aria-hidden="true"
                />
                Live
              </span>
            )}
            {connectionState === "reconnecting" && (
              <span className="text-xs font-mono text-amber-700 dark:text-amber-300">
                Reconnecting…
              </span>
            )}
            {connectionState === "manual_fallback" && (
              <Button
                variant="outline"
                size="sm"
                onClick={() => manualRefresh(() => router.refresh())}
                data-testid="scan-stream-manual-refresh"
                className="text-xs font-mono h-8 px-3"
              >
                <RefreshCw className="w-3 h-3 me-1.5" aria-hidden="true" />
                Refresh scans
              </Button>
            )}
          </div>
        </CardHeader>
        <CardContent>
          <div className="space-y-4">
            {prFilter === "merged_critical" ? (
              mergedCriticalReports.length === 0 ? (
                <div
                  data-testid="merged-critical-empty"
                  className="flex flex-col items-center justify-center rounded-xl border border-dashed border-foreground/10 py-10 text-center"
                >
                  <ShieldCheck
                    className="mb-3 h-10 w-10 text-emerald-500 opacity-70"
                    aria-hidden="true"
                  />
                  <h3 className="text-sm font-semibold">
                    No PRs merged with open CRITICAL findings
                  </h3>
                  <p className="mt-1 max-w-sm text-xs text-muted-foreground">
                    Merged pull requests with unresolved CRITICAL findings will appear here and in
                    Vault Logs with their merge commit SHA.
                  </p>
                </div>
              ) : (
                <div className="space-y-3" data-testid="merged-critical-report-list">
                  <div className="flex items-center justify-between text-xs text-muted-foreground">
                    <span>
                      Pull requests merged while open CRITICAL findings remained unresolved.
                    </span>
                    <Link
                      href="/dashboard/audit?mergedCritical=1"
                      className="text-primary hover:underline font-medium"
                    >
                      View in Vault Logs →
                    </Link>
                  </div>
                  {mergedCriticalReports.map((report) => (
                    <div
                      key={report.id}
                      data-testid={`merged-critical-row-${report.id}`}
                      className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 rounded-xl border border-red-500/30 bg-red-500/[0.04] p-4"
                    >
                      <div className="flex items-start sm:items-center gap-3 min-w-0">
                        <ShieldAlert
                          className="h-5 w-5 shrink-0 text-red-500 mt-0.5 sm:mt-0"
                          aria-hidden="true"
                        />
                        <div className="min-w-0">
                          <div className="mb-1 flex flex-wrap items-center gap-2 text-sm font-bold">
                            {report.pullRequestId ? (
                              <Link
                                href={`/dashboard/pull-requests/${report.pullRequestId}`}
                                className="truncate hover:text-primary transition-colors"
                              >
                                {report.prTitle}
                              </Link>
                            ) : (
                              <span className="truncate">{report.prTitle}</span>
                            )}
                            {report.prNumber !== null && (
                              <Badge variant="secondary" className="shrink-0 py-0 text-[10px]">
                                #{report.prNumber}
                              </Badge>
                            )}
                            <Badge variant="destructive" className="shrink-0 py-0 text-[10px]">
                              {report.criticalCount} CRITICAL open
                            </Badge>
                          </div>
                          <div className="flex flex-wrap items-center gap-2 text-[10px] text-muted-foreground font-mono">
                            <span className="text-primary">{report.repositoryFullName}</span>
                            {report.commitSha && (
                              <span title={report.commitSha}>
                                commit {report.commitSha.slice(0, 7)}
                              </span>
                            )}
                            <TimeAgo date={report.mergedAt} />
                          </div>
                        </div>
                      </div>
                      <Link
                        href={
                          report.pullRequestId
                            ? `/dashboard/pull-requests/${report.pullRequestId}`
                            : "/dashboard/audit?mergedCritical=1"
                        }
                        className="text-xs font-medium text-primary hover:underline shrink-0"
                      >
                        Inspect report →
                      </Link>
                    </div>
                  ))}
                </div>
              )
            ) : livePrs.length === 0 ? (
              <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-foreground/10 py-14 text-center">
                <GitPullRequest
                  className="mb-4 h-12 w-12 text-muted-foreground opacity-50"
                  aria-hidden="true"
                />

                <h3 className="text-lg font-semibold">{t("noRecentPrs")}</h3>

                <p className="mt-2 max-w-sm text-sm text-muted-foreground">
                  Connect a repository and run a scan to view pull requests, security findings, and
                  policy results here.
                </p>
              </div>
            ) : (
              livePrs.map((pr) => (
                <div
                  key={pr.id}
                  className="group flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 rounded-xl border border-foreground/10 bg-foreground/[0.03] p-4 transition-all duration-300 hover:-translate-y-1 hover:border-primary/40 hover:bg-foreground/[0.06] hover:shadow-lg"
                >
                  <div className="flex items-start sm:items-center gap-3">
                    <GitPullRequest
                      className="mt-0.5 h-5 w-5 shrink-0 text-muted-foreground sm:mt-0"
                      aria-hidden="true"
                    />

                    <div className="min-w-0">
                      <div className="mb-1 flex flex-wrap items-center gap-2 text-sm font-bold">
                        <Link
                          href={`/dashboard/pull-requests/${pr.id}`}
                          className="truncate hover:text-primary transition-colors"
                        >
                          {pr.title}
                        </Link>

                        <Badge variant="secondary" className="shrink-0 py-0 text-[10px]">
                          #{pr.prNumber}
                        </Badge>
                      </div>

                      <div className="flex flex-wrap items-center gap-2 text-[10px] text-muted-foreground">
                        <TimeAgo date={pr.createdAt} />

                        <span
                          dir="ltr"
                          className="max-w-[180px] truncate text-primary sm:max-w-none"
                        >
                          {pr.repository.fullName}
                        </span>
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center justify-between sm:justify-end gap-3 ps-8 sm:ps-0">
                    <span
                      role="status"
                      aria-label={`PR status: ${pr.status}`}
                      className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-semibold ${
                        pr.status === "BLOCKED"
                          ? "bg-red-500/10 text-red-700 dark:bg-red-500/20 dark:text-red-300"
                          : pr.status === "PASS"
                            ? "bg-emerald-500/10 text-emerald-800 dark:bg-emerald-500/20 dark:text-emerald-300"
                            : "bg-amber-500/10 text-amber-800 dark:bg-amber-500/20 dark:text-amber-300"
                      }`}
                    >
                      {pr.status === "BLOCKED" && (
                        <XCircle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                      )}
                      {pr.status === "PASS" && (
                        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                      )}
                      {pr.status !== "BLOCKED" && pr.status !== "PASS" && (
                        <Clock className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                      )}
                      <span>{pr.status}</span>
                    </span>

                    <Link
                      href={`/dashboard/pull-requests/${pr.id}`}
                      className="text-xs font-medium text-primary hover:underline shrink-0 inline-flex items-center min-h-[44px]"
                    >
                      Compare scans →
                    </Link>
                  </div>
                </div>
              ))
            )}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

function StatCard({ title, value, icon }: { title: string; value: number; icon: React.ReactNode }) {
  return (
    <Card
      className="
glass-card
group
overflow-hidden
border
border-foreground/10
transition-all
duration-300
hover:-translate-y-1
hover:border-primary/40
hover:shadow-[0_0_35px_rgba(139,92,246,0.15)]
"
    >
      <CardContent className="relative p-6">
        <div className="absolute start-0 top-0 h-1 w-full bg-gradient-to-r from-primary via-violet-400 to-primary opacity-0 transition-opacity duration-300 group-hover:opacity-100" />
        <div className="flex items-center justify-between mb-5">
          <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
            {title}
          </p>
          <div className="rounded-xl bg-primary/10 p-3 shadow-lg shadow-primary/10 transition-all duration-300 group-hover:scale-110 group-hover:bg-primary/20">
            {icon}
          </div>
        </div>

        <h3 className="text-5xl font-bold font-headline tracking-tight">
          <CountUp end={value} duration={1.2} />
        </h3>
      </CardContent>
    </Card>
  );
}

function DistributionRow({
  label,
  count,
  total,
  color,
}: {
  label: string;
  count: number;
  total: number;
  color: string;
}) {
  const percentage = total > 0 ? Math.max(2, Math.round((count / total) * 100)) : 0;
  const normalized = label.toUpperCase();

  const Icon =
    normalized === "CRITICAL"
      ? AlertOctagon
      : normalized === "HIGH"
        ? AlertTriangle
        : normalized === "MEDIUM"
          ? AlertCircle
          : Info;

  const iconColor =
    normalized === "CRITICAL"
      ? "text-red-600 dark:text-red-400"
      : normalized === "HIGH"
        ? "text-orange-600 dark:text-orange-400"
        : normalized === "MEDIUM"
          ? "text-amber-600 dark:text-amber-400"
          : "text-blue-600 dark:text-blue-400";

  return (
    <div
      className="flex items-center justify-between"
      role="progressbar"
      aria-valuenow={count}
      aria-valuemin={0}
      aria-valuemax={total}
      aria-label={`${label} severity distribution: ${count} of ${total} findings (${percentage}%)`}
    >
      <div className="flex items-center gap-2">
        <Icon className={`w-3.5 h-3.5 shrink-0 ${iconColor}`} aria-hidden="true" />
        <span className="text-xs text-foreground font-medium">{label}</span>
      </div>
      <div className="flex items-center gap-2">
        <div
          className="h-1.5 w-24 sm:w-32 bg-foreground/10 rounded-full overflow-hidden"
          aria-hidden="true"
        >
          <div className={`h-full ${color}`} style={{ width: `${percentage}%` }} />
        </div>
        <span className="text-xs font-bold w-6 font-mono text-right">{count}</span>
      </div>
    </div>
  );
}
