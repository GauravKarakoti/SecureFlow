"use client";

import React from "react";
import Link from "next/link";
import {
  ArrowLeft,
  FolderGit2,
  ExternalLink,
  Clock,
  Ban,
  ShieldCheck,
  CheckCircle2,
  ShieldAlert,
  Activity,
  GitPullRequest,
  GitCommit,
  FileWarning,
} from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { SeverityBadge } from "@/components/ui/severity-badge";
import { SecurityGradeBadge } from "@/components/repositories/security-grade-badge";
import { RepositoryHealthScoreCard } from "@/components/repositories/health-score-card";
import { EffectivePolicyPanel } from "@/components/repositories/effective-policy-panel";
import { TrendSparkline } from "@/components/repositories/trend-sparkline";
import { TimeAgo } from "@/components/time-ago";
import { SECURITY_GRADE_FORMULA_DOCS } from "@/lib/repositories/security-grade";
import { formatScanDuration } from "@/lib/scans/telemetry";
import type { RepositoryDetailData } from "@/lib/repositories/types";

interface RepositoryDetailClientProps {
  overview: RepositoryDetailData;
}

const SEVERITY_ROWS = [
  {
    key: "critical" as const,
    label: "CRITICAL",
    barClass: "bg-rose-500",
    textClass: "text-rose-400",
  },
  {
    key: "high" as const,
    label: "HIGH",
    barClass: "bg-orange-500",
    textClass: "text-orange-400",
  },
  {
    key: "medium" as const,
    label: "MEDIUM",
    barClass: "bg-yellow-500",
    textClass: "text-yellow-400",
  },
  {
    key: "low" as const,
    label: "LOW",
    barClass: "bg-blue-500",
    textClass: "text-blue-400",
  },
  {
    key: "info" as const,
    label: "INFO",
    barClass: "bg-zinc-500",
    textClass: "text-zinc-400",
  },
];

function policyDecisionBadgeClass(decision: string): string {
  if (decision === "PASS") {
    return "border-emerald-500/30 text-emerald-400 bg-emerald-500/10";
  }
  if (decision === "BLOCK") {
    return "border-red-500/30 text-red-400 bg-red-500/10";
  }
  return "border-amber-500/30 text-amber-400 bg-amber-500/10";
}

export default function RepositoryDetailClient({ overview }: RepositoryDetailClientProps) {
  const { repository, recentScans, openVsFixed, triggeredPolicies, totalScans } = overview;
  const grade = repository.securityGrade ?? (repository.hasScans ? "A" : "N/A");
  const breakdown = repository.gradeBreakdown;
  const hasAnyScans = repository.hasScans || totalScans > 0;
  const openPlusFixed = openVsFixed.open + openVsFixed.fixed;
  const fixedBarPct = openPlusFixed > 0 ? Math.round((openVsFixed.fixed / openPlusFixed) * 100) : 0;

  return (
    <div className="space-y-6">
      {/* Header & Navigation */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="space-y-1">
          <Link
            href="/dashboard/repositories"
            className="inline-flex items-center gap-1.5 text-xs font-mono text-muted-foreground hover:text-primary transition-colors"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            Back to Repositories
          </Link>
          <div className="flex flex-wrap items-center gap-3 pt-1">
            <h1 className="text-2xl font-bold font-mono flex items-center gap-2">
              <FolderGit2 className="w-6 h-6 text-primary shrink-0" />
              <span>{repository.fullName}</span>
            </h1>
            <SecurityGradeBadge grade={grade} breakdown={breakdown} size="lg" />
          </div>
          <p className="text-xs font-mono text-muted-foreground">
            {hasAnyScans && repository.lastScanAt ? (
              <>
                Last scanned <TimeAgo date={repository.lastScanAt} /> · {totalScans} total scan
                {totalScans === 1 ? "" : "s"}
              </>
            ) : (
              "Never scanned — open a pull request or run a scan to populate repository statistics."
            )}
          </p>
        </div>

        <Link href={`/dashboard/findings?repo=${repository.id}`}>
          <Button className="font-mono text-xs gap-1.5">
            View Open Findings
            <ExternalLink className="w-3.5 h-3.5" />
          </Button>
        </Link>
      </div>

      {/* Summary Metric Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <Card className="bg-card/60 border-white/5">
          <CardHeader className="pb-2">
            <CardDescription className="text-xs font-mono uppercase tracking-wider">
              Security Grade
            </CardDescription>
            <CardTitle className="pt-1">
              <SecurityGradeBadge grade={grade} breakdown={breakdown} size="sm" />
            </CardTitle>
          </CardHeader>
        </Card>

        <Card className="bg-card/60 border-white/5">
          <CardHeader className="pb-2">
            <CardDescription className="text-xs font-mono uppercase tracking-wider flex items-center justify-between">
              Open Findings
              <ShieldCheck className="w-4 h-4 text-primary" />
            </CardDescription>
            <CardTitle className="text-2xl font-bold font-mono">
              {hasAnyScans ? repository.openFindings.total : "—"}
            </CardTitle>
          </CardHeader>
        </Card>

        <Card className="bg-card/60 border-white/5">
          <CardHeader className="pb-2">
            <CardDescription className="text-xs font-mono uppercase tracking-wider flex items-center justify-between">
              Fixed Findings
              <CheckCircle2 className="w-4 h-4 text-emerald-400" />
            </CardDescription>
            <CardTitle className="text-2xl font-bold font-mono flex items-baseline gap-2">
              <span>{hasAnyScans ? openVsFixed.fixed : "—"}</span>
              {hasAnyScans && openPlusFixed > 0 && (
                <span className="text-xs font-normal text-emerald-400">
                  ({openVsFixed.fixRate}% fixed)
                </span>
              )}
            </CardTitle>
          </CardHeader>
        </Card>

        <Card className="bg-card/60 border-white/5">
          <CardHeader className="pb-2">
            <CardDescription className="text-xs font-mono uppercase tracking-wider flex items-center justify-between">
              Blocked PRs (30d)
              <Ban className="w-4 h-4 text-amber-400" />
            </CardDescription>
            <CardTitle className="text-2xl font-bold font-mono flex items-baseline justify-between gap-2">
              <span>{repository.blockedPrsLast30Days}</span>
              <span className="text-xs font-normal text-zinc-400 flex items-center gap-1">
                <Clock className="w-3.5 h-3.5" />
                MTTR {repository.medianResolveTimeFormatted}
              </span>
            </CardTitle>
          </CardHeader>
        </Card>
      </div>

      {/* Open vs Fixed & Findings by Severity */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Open vs Fixed Counts */}
        <Card className="bg-card/60 border-white/5" data-testid="open-vs-fixed-card">
          <CardHeader>
            <CardTitle className="text-sm font-mono uppercase tracking-wider flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400" />
              Open vs. Fixed Findings
            </CardTitle>
            <CardDescription className="text-xs font-mono">
              Deduplicated findings awaiting remediation compared against resolved findings.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4 font-mono text-xs">
            {!hasAnyScans ? (
              <div
                className="rounded-lg border border-dashed border-white/10 p-5 text-center text-muted-foreground"
                data-testid="open-vs-fixed-empty"
              >
                No scans yet — open and fixed finding counts will appear after the first scan
                completes.
              </div>
            ) : (
              <>
                <div className="grid grid-cols-3 gap-3">
                  <div className="p-3 rounded-lg border border-white/5 bg-zinc-950/50">
                    <div className="text-zinc-400 text-[11px] uppercase">Open</div>
                    <div
                      className="text-xl font-bold text-amber-400 mt-1"
                      data-testid="open-count-value"
                    >
                      {openVsFixed.open}
                    </div>
                  </div>
                  <div className="p-3 rounded-lg border border-white/5 bg-zinc-950/50">
                    <div className="text-zinc-400 text-[11px] uppercase">Fixed</div>
                    <div
                      className="text-xl font-bold text-emerald-400 mt-1"
                      data-testid="fixed-count-value"
                    >
                      {openVsFixed.fixed}
                    </div>
                  </div>
                  <div className="p-3 rounded-lg border border-white/5 bg-zinc-950/50">
                    <div className="text-zinc-400 text-[11px] uppercase">Fix Rate</div>
                    <div className="text-xl font-bold text-foreground mt-1">
                      {openPlusFixed > 0 ? `${openVsFixed.fixRate}%` : "—"}
                    </div>
                  </div>
                </div>

                <div className="space-y-1.5">
                  <div className="flex justify-between text-[11px] text-zinc-400">
                    <span>Resolution Progress</span>
                    <span>
                      {openVsFixed.fixed} fixed / {openPlusFixed} active total
                      {openVsFixed.dismissed > 0 ? ` · ${openVsFixed.dismissed} dismissed` : ""}
                    </span>
                  </div>
                  <div className="h-2.5 w-full rounded-full bg-zinc-800 overflow-hidden flex">
                    {openPlusFixed > 0 ? (
                      <>
                        <div
                          className="h-full bg-emerald-500 transition-all"
                          style={{ width: `${fixedBarPct}%` }}
                          aria-label={`Fixed ${fixedBarPct}%`}
                        />
                        <div
                          className="h-full bg-amber-500/80 transition-all"
                          style={{ width: `${100 - fixedBarPct}%` }}
                          aria-label={`Open ${100 - fixedBarPct}%`}
                        />
                      </>
                    ) : (
                      <div className="h-full w-full bg-emerald-500/30" />
                    )}
                  </div>
                </div>
              </>
            )}
          </CardContent>
        </Card>

        {/* Findings by Severity */}
        <Card className="bg-card/60 border-white/5" data-testid="findings-by-severity-card">
          <CardHeader>
            <CardTitle className="text-sm font-mono uppercase tracking-wider flex items-center gap-2">
              <FileWarning className="w-4 h-4 text-primary" />
              Findings by Severity
            </CardTitle>
            <CardDescription className="text-xs font-mono">
              Open findings grouped by severity level across this repository.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 font-mono text-xs">
            {!hasAnyScans ? (
              <div
                className="rounded-lg border border-dashed border-white/10 p-5 text-center text-muted-foreground"
                data-testid="severity-empty"
              >
                No findings recorded yet. Run a scan to see open findings broken down by severity.
              </div>
            ) : (
              <div className="space-y-2.5">
                {SEVERITY_ROWS.map((row) => {
                  const count = repository.openFindings[row.key];
                  const pct =
                    repository.openFindings.total > 0
                      ? Math.round((count / repository.openFindings.total) * 100)
                      : 0;
                  return (
                    <Link
                      key={row.key}
                      href={`/dashboard/findings?repo=${repository.id}&severity=${row.label}`}
                      className="block group"
                    >
                      <div className="flex items-center justify-between mb-1">
                        <span className={`font-semibold ${row.textClass} group-hover:underline`}>
                          {row.label}
                        </span>
                        <span className="text-zinc-300">
                          {count}{" "}
                          <span className="text-zinc-500 text-[11px]">
                            ({repository.openFindings.total > 0 ? `${pct}%` : "0%"})
                          </span>
                        </span>
                      </div>
                      <div className="h-1.5 w-full rounded-full bg-zinc-800 overflow-hidden">
                        <div
                          className={`h-full ${row.barClass} transition-all`}
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </Link>
                  );
                })}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Health Score Breakdown & Remediation Priorities */}
      <RepositoryHealthScoreCard
        repositoryId={repository.id}
        input={{
          hasScans: repository.hasScans,
          openFindings: repository.openFindings,
          blockedPrsLast30Days: repository.blockedPrsLast30Days,
          medianResolveTimeMs: repository.medianResolveTimeMs,
        }}
      />

      {/* Recent Scans & Most Triggered Policies */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Recent Scans */}
        <Card className="bg-card/60 border-white/5 lg:col-span-2" data-testid="recent-scans-card">
          <CardHeader className="flex flex-row items-center justify-between gap-2">
            <div>
              <CardTitle className="text-sm font-mono uppercase tracking-wider flex items-center gap-2">
                <Activity className="w-4 h-4 text-primary" />
                Recent Scans
              </CardTitle>
              <CardDescription className="text-xs font-mono">
                {hasAnyScans
                  ? `Showing the latest ${recentScans.length} of ${totalScans} scan${totalScans === 1 ? "" : "s"}.`
                  : "Latest pull request and baseline scans for this repository."}
              </CardDescription>
            </div>
          </CardHeader>
          <CardContent className="font-mono text-xs">
            {recentScans.length === 0 ? (
              <div
                className="rounded-lg border border-dashed border-white/10 p-6 text-center text-muted-foreground"
                data-testid="recent-scans-empty"
              >
                No scans have run on this repository yet. Open a pull request or run a manual scan
                to populate scan history.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-white/5 text-[11px] uppercase text-zinc-400">
                      <th className="py-2 pr-3 font-medium">Pull Request</th>
                      <th className="py-2 px-3 font-medium">Decision</th>
                      <th className="py-2 px-3 font-medium">Findings</th>
                      <th className="py-2 px-3 font-medium">Risk</th>
                      <th className="py-2 pl-3 font-medium text-right">Scan</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/5">
                    {recentScans.map((scan) => (
                      <tr key={scan.id} className="hover:bg-white/[0.02] transition-colors">
                        <td className="py-2.5 pr-3">
                          <Link
                            href={`/dashboard/pull-requests/${scan.pullRequestId}`}
                            className="inline-flex items-center gap-1.5 text-foreground hover:text-primary font-semibold"
                          >
                            <GitPullRequest className="w-3.5 h-3.5 text-zinc-400 shrink-0" />
                            <span>
                              #{scan.prNumber} · {scan.prTitle}
                            </span>
                          </Link>
                          <div className="text-[10px] text-zinc-500 flex items-center gap-2 pl-5 mt-0.5">
                            <span className="inline-flex items-center gap-1">
                              <GitCommit className="w-3 h-3" />
                              {scan.headSha ? scan.headSha.slice(0, 7) : "unknown"}
                            </span>
                            <TimeAgo date={scan.createdAt} />
                            {scan.durationMs !== null && (
                              <span>{formatScanDuration(scan.durationMs)}</span>
                            )}
                          </div>
                        </td>
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          <Badge
                            variant="outline"
                            className={policyDecisionBadgeClass(scan.policyDecision)}
                          >
                            {scan.policyDecision || "REVIEW"}
                          </Badge>
                        </td>
                        <td className="py-2.5 px-3 whitespace-nowrap text-zinc-200">
                          {scan.findingsCount}
                        </td>
                        <td className="py-2.5 px-3 whitespace-nowrap text-zinc-300">
                          {scan.riskScore}
                        </td>
                        <td className="py-2.5 pl-3 text-right whitespace-nowrap">
                          <Link href={`/dashboard/scans/${scan.id}`}>
                            <Button
                              variant="ghost"
                              size="sm"
                              className="h-7 px-2 text-xs text-primary hover:bg-primary/10"
                            >
                              Details
                            </Button>
                          </Link>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </CardContent>
        </Card>

        {/* Most Triggered Policies */}
        <Card className="bg-card/60 border-white/5" data-testid="most-triggered-policies-card">
          <CardHeader className="flex flex-row items-center justify-between gap-2">
            <div>
              <CardTitle className="text-sm font-mono uppercase tracking-wider flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-amber-400" />
                Most Triggered Policies
              </CardTitle>
              <CardDescription className="text-xs font-mono">
                Security policies matched most often in this repository.
              </CardDescription>
            </div>
            <Link
              href="/dashboard/policies"
              className="text-[11px] font-mono text-primary hover:underline shrink-0"
            >
              Manage
            </Link>
          </CardHeader>
          <CardContent className="font-mono text-xs space-y-2.5">
            {!hasAnyScans ? (
              <div
                className="rounded-lg border border-dashed border-white/10 p-5 text-center text-muted-foreground"
                data-testid="policies-empty"
              >
                No policy triggers recorded yet. Run a scan to identify the most frequently matched
                policies.
              </div>
            ) : triggeredPolicies.length === 0 ? (
              <div
                className="rounded-lg border border-dashed border-white/10 p-5 text-center text-muted-foreground"
                data-testid="policies-empty"
              >
                No policies triggered across findings in this repository.
              </div>
            ) : (
              triggeredPolicies.map((policy) => (
                <div
                  key={policy.id}
                  className="p-2.5 rounded-lg border border-white/5 bg-zinc-950/50 space-y-1.5"
                >
                  <div className="flex items-start justify-between gap-2">
                    <span className="font-semibold text-foreground leading-snug">
                      {policy.name}
                    </span>
                    <SeverityBadge severity={policy.severity} />
                  </div>
                  <div className="flex items-center justify-between text-[11px] text-zinc-400">
                    <span>
                      {policy.triggerCount} trigger{policy.triggerCount === 1 ? "" : "s"}
                    </span>
                    <span>
                      {policy.openCount} open · {policy.fixedCount} fixed
                    </span>
                  </div>
                </div>
              ))
            )}
          </CardContent>
        </Card>
      </div>

      {/* Effective Policy Configuration (#3277) */}
      {overview.effectivePolicy && (
        <EffectivePolicyPanel
          repositoryId={repository.id}
          initialPolicy={overview.effectivePolicy}
        />
      )}

      {/* Grade Breakdown & Trend */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Card className="bg-card/60 border-white/5">
          <CardHeader>
            <CardTitle className="text-sm font-mono uppercase tracking-wider">
              Security Grade Breakdown
            </CardTitle>
            <CardDescription className="text-xs font-mono">
              {SECURITY_GRADE_FORMULA_DOCS.summary}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4 font-mono text-xs">
            {!repository.hasScans || !breakdown || breakdown.score === null ? (
              <p className="text-muted-foreground">
                No scans have been recorded for this repository yet. Grade is N/A until the first
                scan completes.
              </p>
            ) : (
              <>
                <div className="flex justify-between border-b border-white/5 pb-2">
                  <span className="text-muted-foreground">Score Calculation</span>
                  <span>
                    {breakdown.baseScore} - {breakdown.totalDeductions} ={" "}
                    <strong>{breakdown.score} / 100</strong> (Grade {breakdown.grade})
                  </span>
                </div>

                <div className="grid grid-cols-2 gap-2">
                  <div className="p-2 rounded border border-white/5 bg-zinc-950/50">
                    <div className="text-zinc-400">Critical (-25 base)</div>
                    <div className="font-bold mt-0.5">
                      {breakdown.bySeverity.critical.count} open (-
                      {breakdown.bySeverity.critical.penalty} pts)
                    </div>
                  </div>
                  <div className="p-2 rounded border border-white/5 bg-zinc-950/50">
                    <div className="text-zinc-400">High (-10 base)</div>
                    <div className="font-bold mt-0.5">
                      {breakdown.bySeverity.high.count} open (-{breakdown.bySeverity.high.penalty}{" "}
                      pts)
                    </div>
                  </div>
                  <div className="p-2 rounded border border-white/5 bg-zinc-950/50">
                    <div className="text-zinc-400">Medium (-4 base)</div>
                    <div className="font-bold mt-0.5">
                      {breakdown.bySeverity.medium.count} open (-
                      {breakdown.bySeverity.medium.penalty} pts)
                    </div>
                  </div>
                  <div className="p-2 rounded border border-white/5 bg-zinc-950/50">
                    <div className="text-zinc-400">Low (-1 base)</div>
                    <div className="font-bold mt-0.5">
                      {breakdown.bySeverity.low.count} open (-{breakdown.bySeverity.low.penalty}{" "}
                      pts)
                    </div>
                  </div>
                </div>
              </>
            )}
          </CardContent>
        </Card>

        <Card className="bg-card/60 border-white/5">
          <CardHeader>
            <CardTitle className="text-sm font-mono uppercase tracking-wider">
              8-Week Security Trend
            </CardTitle>
            <CardDescription className="text-xs font-mono">
              Weekly security posture progression over the last 8 weeks.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-center py-6">
            <TrendSparkline data={repository.trend} width={280} height={64} />
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
