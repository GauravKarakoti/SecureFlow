"use client";

import React from "react";
import Link from "next/link";
import { ArrowLeft, FolderGit2, ExternalLink, Clock, Ban, ShieldCheck } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { SecurityGradeBadge } from "@/components/repositories/security-grade-badge";
import { TrendSparkline } from "@/components/repositories/trend-sparkline";
import { SECURITY_GRADE_FORMULA_DOCS } from "@/lib/repositories/security-grade";
import type { RepositoryHealthItem } from "@/lib/repositories/types";

interface RepositoryDetailClientProps {
  repository: RepositoryHealthItem;
}

export default function RepositoryDetailClient({ repository }: RepositoryDetailClientProps) {
  const grade = repository.securityGrade ?? (repository.hasScans ? "A" : "N/A");
  const breakdown = repository.gradeBreakdown;

  return (
    <div className="space-y-6">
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
            {repository.hasScans && repository.lastScanAt
              ? `Last scanned ${new Date(repository.lastScanAt).toLocaleString()}`
              : "Never scanned — run a scan to compute a security grade."}
          </p>
        </div>

        <Link href={`/dashboard/findings?repo=${repository.id}`}>
          <Button className="font-mono text-xs gap-1.5">
            View Open Findings
            <ExternalLink className="w-3.5 h-3.5" />
          </Button>
        </Link>
      </div>

      {/* Summary Cards */}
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
              {repository.hasScans ? repository.openFindings.total : "—"}
            </CardTitle>
          </CardHeader>
        </Card>

        <Card className="bg-card/60 border-white/5">
          <CardHeader className="pb-2">
            <CardDescription className="text-xs font-mono uppercase tracking-wider flex items-center justify-between">
              Blocked PRs (30d)
              <Ban className="w-4 h-4 text-amber-400" />
            </CardDescription>
            <CardTitle className="text-2xl font-bold font-mono">
              {repository.blockedPrsLast30Days}
            </CardTitle>
          </CardHeader>
        </Card>

        <Card className="bg-card/60 border-white/5">
          <CardHeader className="pb-2">
            <CardDescription className="text-xs font-mono uppercase tracking-wider flex items-center justify-between">
              Median Resolve Time
              <Clock className="w-4 h-4 text-zinc-400" />
            </CardDescription>
            <CardTitle className="text-2xl font-bold font-mono">
              {repository.medianResolveTimeFormatted}
            </CardTitle>
          </CardHeader>
        </Card>
      </div>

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
