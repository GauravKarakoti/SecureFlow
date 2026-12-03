"use client";

import React, { useState } from "react";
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
} from "lucide-react";
import { AreaChart, Area, ResponsiveContainer } from "recharts";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import Link from "next/link";
import { triggerRepositorySync } from "@/lib/actions/sync-repositories";
import { TimeAgo } from "@/components/time-ago";
import OnboardingChecklist from "@/components/dashboard/onboarding-checklist";
import type { OnboardingStatus } from "@/lib/actions/onboarding";
import { calculateHeistRiskScore, calculateVaultIntegrity } from "@/lib/reports/shareable-report";

interface DashboardClientProps {
  stats: { totalScans: number; blockedPRs: number; approvedPRs: number; secretsDetected: number };
  prs: any[];
  chartData: any[];
  distribution: { critical: number; high: number; medium: number; low: number };
  repoCount?: number;
  needsGitHubAppInstall?: boolean;
  githubAppUrl?: string;
  onboardingStatus?: OnboardingStatus;
}

export default function DashboardClient({
  stats,
  prs,
  chartData,
  distribution,
  repoCount = 0,
  needsGitHubAppInstall = false,
  githubAppUrl = "/setup",
  onboardingStatus,
}: DashboardClientProps) {
  const [isSyncing, setIsSyncing] = useState(false);
  const [syncStatus, setSyncStatus] = useState<string | null>(null);

  const handleSync = async () => {
    setIsSyncing(true);
    setSyncStatus(null);
    try {
      const res = await triggerRepositorySync();
      // Repositories the installation exposes but another SecureFlow user
      // already owns are now skipped rather than taken from them (#657), so
      // the count needs saying out loud — otherwise a repository the user can
      // see on GitHub is simply missing here with no explanation.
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
        setSyncStatus("No GitHub App installation found. Please install the GitHub App first.");
      } else if (skippedNote || failedNote) {
        setSyncStatus(`No new repositories.${skippedNote}${failedNote}`);
      } else {
        setSyncStatus("Repositories are up to date.");
      }
    } catch (e: any) {
      setSyncStatus("Sync failed. Please check GitHub App permissions.");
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
                <GitBranch className="w-3.5 h-3.5" /> Action Required // Connect Repositories
              </div>
              <h2 className="text-xl font-headline font-bold">
                Install SecureFlow GitHub Application
              </h2>
              <p className="text-sm text-muted-foreground max-w-2xl">
                To begin automated vulnerability defense and real-time pull request auditing,
                install the SecureFlow GitHub App on your organization or repositories.
              </p>
            </div>
            <div className="flex items-center gap-3">
              <Link href={githubAppUrl}>
                <Button className="bg-primary text-primary-foreground hover:bg-primary/90 glow-primary font-bold uppercase rounded-sm cursor-pointer h-11 px-6">
                  Install GitHub App
                  <ArrowRight className="w-4 h-4 ml-2" />
                </Button>
              </Link>
            </div>
          </div>
        </div>
      ) : null}

      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4">
        <div>
          <span className="text-sm font-medium uppercase tracking-widest text-primary">
            Dashboard
          </span>

          <h1 className="mt-1 font-headline text-4xl font-extrabold tracking-tight">
            Risk Overview
          </h1>

          <p className="mt-2 max-w-xl text-muted-foreground">
            Monitor repository security, scan activity, and pull request health from one place.
          </p>

          <div className="mt-4 flex flex-wrap items-center gap-4">
            <div className="flex items-center gap-2">
              <div className="h-2 w-2 rounded-full bg-green-400 animate-pulse" />
              <span className="text-xs font-medium text-muted-foreground">
                SecureFlow monitoring active
              </span>
            </div>
            {repoCount > 0 && (
              <span className="text-xs font-mono text-primary font-semibold">
                • {repoCount} Protected Repositories
              </span>
            )}
          </div>
        </div>

        <div className="flex items-center gap-3">
          <Button
            variant="outline"
            size="sm"
            onClick={handleSync}
            disabled={isSyncing}
            className="border-white/10 hover:border-primary/40 bg-white/5 cursor-pointer font-mono text-xs"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 mr-2 ${isSyncing ? "animate-spin text-primary" : ""}`}
            />
            {isSyncing ? "Syncing Repositories..." : "Sync Repositories"}
          </Button>
        </div>
      </div>

      {syncStatus && (
        <div className="p-3 rounded-lg bg-primary/10 border border-primary/30 text-xs font-mono text-primary flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 flex-shrink-0" />
          {syncStatus}
        </div>
      )}

      {/* Stats Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
        <StatCard
          title="Total Scans"
          value={stats.totalScans}
          icon={<Zap className="w-5 h-5 text-primary" aria-hidden="true" />}
        />
        <StatCard
          title="Blocked PRs"
          value={stats.blockedPRs}
          icon={
            <AlertTriangle className="w-5 h-5 text-red-600 dark:text-red-400" aria-hidden="true" />
          }
        />
        <StatCard
          title="Approved PRs"
          value={stats.approvedPRs}
          icon={
            <CheckCircle
              className="w-5 h-5 text-emerald-700 dark:text-green-400"
              aria-hidden="true"
            />
          }
        />
        <StatCard
          title="Secrets Detected"
          value={stats.secretsDetected}
          icon={
            <ShieldAlert
              className="w-5 h-5 text-orange-600 dark:text-orange-400"
              aria-hidden="true"
            />
          }
        />
      </div>

      {/* Themed Mission Defense & Vault Status Metrics (#1711) */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="p-5 rounded-xl bg-gradient-to-r from-[#5A29E4]/15 via-[#5A29E4]/5 to-transparent border border-[#5A29E4]/30 glass-card relative overflow-hidden flex flex-col justify-between">
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs font-bold font-mono tracking-wider uppercase text-violet-800 dark:text-violet-400 flex items-center gap-2">
              <ShieldAlert
                className="w-4 h-4 text-[#5A29E4] dark:text-violet-400"
                aria-hidden="true"
              />{" "}
              The Professor // Heist Risk Score
            </span>
            <Badge className="bg-[#5A29E4]/20 text-violet-900 dark:text-violet-300 border-[#5A29E4]/40 font-mono text-[11px]">
              {heistRisk.level}
            </Badge>
          </div>
          <div className="flex items-baseline justify-between mt-1">
            <div className="flex items-baseline gap-2">
              <span className="text-4xl font-headline font-extrabold text-foreground tracking-tight">
                {heistRisk.score}
              </span>
              <span className="text-sm font-mono text-muted-foreground">/ 100 Risk Index</span>
            </div>
            <span className="text-xs font-mono text-muted-foreground">{heistRisk.badge}</span>
          </div>
        </div>

        <div className="p-5 rounded-xl bg-gradient-to-r from-[#0A5C3E]/20 via-[#0A5C3E]/5 to-transparent border border-[#0A5C3E]/40 glass-card relative overflow-hidden flex flex-col justify-between">
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs font-bold font-mono tracking-wider uppercase text-emerald-800 dark:text-emerald-400 flex items-center gap-2">
              <ShieldCheck
                className="w-4 h-4 text-[#0A5C3E] dark:text-emerald-400"
                aria-hidden="true"
              />{" "}
              Vault Integrity Status
            </span>
            <Badge className="bg-[#0A5C3E] text-emerald-50 border-emerald-500/40 font-mono text-[11px]">
              {vaultIntegrity.status}
            </Badge>
          </div>
          <div className="flex items-baseline justify-between mt-1">
            <div className="flex items-baseline gap-2">
              <span className="text-4xl font-headline font-extrabold text-foreground tracking-tight">
                {vaultIntegrity.percentage}%
              </span>
              <span className="text-sm font-mono text-muted-foreground">
                Perimeter Fortification
              </span>
            </div>
            <Link
              href="/api/findings/export?format=html"
              target="_blank"
              rel="noopener noreferrer"
              className="text-xs font-mono text-primary hover:underline flex items-center gap-1"
            >
              Shareable Report &rarr;
            </Link>
          </div>
        </div>
      </div>

      {/* Charts Section */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 lg:gap-8">
        <Card className="lg:col-span-2 glass-card">
          <CardHeader className="flex flex-row items-center justify-between">
            <CardTitle className="text-sm font-bold">Scan Activity</CardTitle>

            <Badge variant="outline" className="border-primary/20 bg-primary/5 text-primary">
              Last 30 Days
            </Badge>
          </CardHeader>

          <CardContent className="h-[300px]">
            {chartData.length === 0 ? (
              <div className="flex h-full flex-col items-center justify-center rounded-xl border border-dashed border-foreground/10 text-center">
                <Zap className="mb-4 h-12 w-12 text-primary opacity-60" />

                <h3 className="text-lg font-semibold">No Scan Activity</h3>

                <p className="mt-2 max-w-sm text-sm text-muted-foreground">
                  Run your first repository scan to start visualizing scan activity over time.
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
            <CardTitle className="text-sm font-bold">Severity Distribution</CardTitle>
          </CardHeader>
          <CardContent>
            {totalFindings === 0 ? (
              <div className="flex flex-col items-center justify-center py-10 text-center">
                <ShieldAlert className="mb-4 h-12 w-12 text-muted-foreground opacity-50" />

                <h3 className="text-lg font-semibold">No Security Findings</h3>

                <p className="mt-2 max-w-xs text-sm text-muted-foreground">
                  Severity metrics will appear after your first successful scan.
                </p>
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

      {/* Recent PRs Table */}
      <Card className="glass-card">
        <CardHeader className="pb-4">
          <CardTitle className="text-lg font-bold">Recent Pull Requests</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="space-y-4">
            {prs.length === 0 ? (
              <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-foreground/10 py-14 text-center">
                <GitPullRequest className="mb-4 h-12 w-12 text-muted-foreground opacity-50" />

                <h3 className="text-lg font-semibold">No Pull Requests Yet</h3>

                <p className="mt-2 max-w-sm text-sm text-muted-foreground">
                  Connect a repository and run a scan to view pull requests, security findings, and
                  policy results here.
                </p>
              </div>
            ) : (
              prs.map((pr) => (
                <div
                  key={pr.id}
                  className="group flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 rounded-xl border border-foreground/10 bg-foreground/[0.03] p-4 transition-all duration-300 hover:-translate-y-1 hover:border-primary/40 hover:bg-foreground/[0.06] hover:shadow-lg"
                >
                  <div className="flex items-start sm:items-center gap-3">
                    <GitPullRequest className="mt-0.5 h-5 w-5 shrink-0 text-muted-foreground sm:mt-0" />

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

                        <span className="max-w-[180px] truncate text-primary sm:max-w-none">
                          {pr.repository.fullName}
                        </span>
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center gap-3 pl-8 sm:pl-0">
                    <span
                      role="status"
                      aria-label={`PR status: ${pr.status}`}
                      className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-semibold ${
                        pr.status === "BLOCKED"
                          ? "bg-red-500/10 text-red-700 dark:bg-red-500/20 dark:text-red-300"
                          : pr.status === "PASS"
                            ? "bg-emerald-500/10 text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300"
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
                      className="text-xs font-medium text-primary hover:underline shrink-0 hidden sm:inline"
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
        <div className="absolute left-0 top-0 h-1 w-full bg-gradient-to-r from-primary via-violet-400 to-primary opacity-0 transition-opacity duration-300 group-hover:opacity-100" />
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
          className="h-1.5 w-32 bg-foreground/10 rounded-full overflow-hidden"
          aria-hidden="true"
        >
          <div className={`h-full ${color}`} style={{ width: `${percentage}%` }} />
        </div>
        <span className="text-xs font-bold w-6 font-mono text-right">{count}</span>
      </div>
    </div>
  );
}
