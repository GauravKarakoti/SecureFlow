"use client";

import React, { useState, useCallback } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ANALYTICS_RANGES } from "@/lib/analytics/range";
import {
  LOW_CONFIDENCE_THRESHOLD,
  type PromptVersionDismissalMetric,
  type RuleDismissalAnalyticsResponse,
  type RuleDismissalMetric,
} from "@/lib/analytics/rule-dismissal.shared";
import { AlertTriangle, CheckCircle2, Filter, ShieldAlert, SlidersHorizontal } from "lucide-react";

interface RuleDismissalTableProps {
  initialData?: RuleDismissalAnalyticsResponse | null;
  defaultDays?: number;
}

export function RuleDismissalTable({ initialData, defaultDays = 30 }: RuleDismissalTableProps) {
  const [data, setData] = useState<RuleDismissalAnalyticsResponse | null>(initialData ?? null);
  const [repositoryId, setRepositoryId] = useState<string>(
    initialData?.filter?.repositoryId ?? "all",
  );
  const [days, setDays] = useState<number | null>(initialData?.filter?.days ?? defaultDays);
  const [fromDate, setFromDate] = useState<string>("");
  const [toDate, setToDate] = useState<string>("");
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const loadFiltered = useCallback(
    async (next: { repositoryId: string; days: number | null; from: string; to: string }) => {
      setLoading(true);
      setError(null);
      try {
        const params = new URLSearchParams();
        if (next.repositoryId && next.repositoryId !== "all") {
          params.set("repositoryId", next.repositoryId);
        }
        if (next.from || next.to) {
          if (next.from) params.set("from", next.from);
          if (next.to) params.set("to", next.to);
        } else if (next.days !== null) {
          params.set("days", String(next.days));
        }

        const res = await fetch(`/api/analytics/rules?${params.toString()}`);
        const json = await res.json().catch(() => null);
        if (!res.ok) {
          throw new Error(json?.error || `Failed to load rule dismissal metrics (${res.status})`);
        }
        setData(json as RuleDismissalAnalyticsResponse);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load rule metrics");
      } finally {
        setLoading(false);
      }
    },
    [],
  );

  const handleRepoChange = (nextRepoId: string) => {
    setRepositoryId(nextRepoId);
    void loadFiltered({ repositoryId: nextRepoId, days, from: fromDate, to: toDate });
  };

  const handleDaysPreset = (nextDays: number) => {
    setDays(nextDays);
    setFromDate("");
    setToDate("");
    void loadFiltered({ repositoryId, days: nextDays, from: "", to: "" });
  };

  const handleCustomDateApply = (e: React.FormEvent) => {
    e.preventDefault();
    setDays(null);
    void loadFiltered({ repositoryId, days: null, from: fromDate, to: toDate });
  };

  const rules: RuleDismissalMetric[] = data?.rules ?? [];
  const promptVersions: PromptVersionDismissalMetric[] = data?.promptVersions ?? [];
  const repositories = data?.repositories ?? [];
  const minThreshold = data?.summary?.minFindingsForConfidence ?? LOW_CONFIDENCE_THRESHOLD;

  return (
    <Card
      data-testid="rule-dismissal-section"
      className="bg-background/60 backdrop-blur-xl border-white/10"
    >
      <CardHeader className="space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <CardTitle className="font-headline text-xl flex items-center gap-2">
              <SlidersHorizontal className="w-5 h-5 text-primary" />
              Rule Dismissal Rates
            </CardTitle>
            <p className="text-xs text-muted-foreground mt-1">
              Rules ranked highest-to-lowest by false-positive dismissal rate so maintainers can
              tune noisy deterministic and AI rules. Rules with fewer than {minThreshold} findings
              are marked as low confidence.
            </p>
          </div>

          {data && (
            <div className="flex flex-wrap items-center gap-3 font-mono text-xs">
              <Badge variant="outline" className="border-white/10 bg-white/5 px-2.5 py-1">
                {data.summary.totalRules} rule{data.summary.totalRules === 1 ? "" : "s"}
              </Badge>
              <Badge variant="outline" className="border-white/10 bg-white/5 px-2.5 py-1">
                {data.summary.overallDismissalRate}% overall FP rate
              </Badge>
            </div>
          )}
        </div>

        {/* Repository & Date Filters */}
        <div className="flex flex-wrap items-end gap-3 pt-2 border-t border-white/5">
          <div className="flex flex-col gap-1">
            <label
              htmlFor="rule-repo-filter"
              className="text-[11px] font-medium text-muted-foreground flex items-center gap-1"
            >
              <Filter className="w-3 h-3" />
              Repository
            </label>
            <select
              id="rule-repo-filter"
              aria-label="Filter by repository"
              value={repositoryId}
              onChange={(e) => handleRepoChange(e.target.value)}
              disabled={loading}
              className="h-9 rounded-md border border-white/10 bg-white/5 px-3 text-xs font-mono text-foreground focus:outline-none focus:ring-2 focus:ring-ring"
            >
              <option value="all">All my repositories</option>
              {repositories.map((repo) => (
                <option key={repo.id} value={repo.id}>
                  {repo.fullName}
                </option>
              ))}
            </select>
          </div>

          <div className="flex flex-col gap-1">
            <span className="text-[11px] font-medium text-muted-foreground">Window</span>
            <div className="inline-flex rounded-md border border-white/10 bg-white/5 p-0.5">
              {ANALYTICS_RANGES.map((preset) => {
                const active = !fromDate && !toDate && days === preset;
                return (
                  <button
                    key={preset}
                    type="button"
                    onClick={() => handleDaysPreset(preset)}
                    disabled={loading}
                    className={`px-2.5 py-1.5 rounded text-xs font-mono transition-colors ${
                      active
                        ? "bg-primary text-primary-foreground font-semibold"
                        : "text-muted-foreground hover:text-foreground"
                    }`}
                  >
                    {preset}d
                  </button>
                );
              })}
            </div>
          </div>

          <form onSubmit={handleCustomDateApply} className="flex flex-wrap items-end gap-2">
            <div className="flex flex-col gap-1">
              <label
                htmlFor="rule-date-from"
                className="text-[11px] font-medium text-muted-foreground"
              >
                From
              </label>
              <input
                id="rule-date-from"
                type="date"
                aria-label="Start date"
                value={fromDate}
                onChange={(e) => setFromDate(e.target.value)}
                className="h-9 rounded-md border border-white/10 bg-white/5 px-2.5 text-xs font-mono text-foreground"
              />
            </div>
            <div className="flex flex-col gap-1">
              <label
                htmlFor="rule-date-to"
                className="text-[11px] font-medium text-muted-foreground"
              >
                To
              </label>
              <input
                id="rule-date-to"
                type="date"
                aria-label="End date"
                value={toDate}
                onChange={(e) => setToDate(e.target.value)}
                className="h-9 rounded-md border border-white/10 bg-white/5 px-2.5 text-xs font-mono text-foreground"
              />
            </div>
            <Button
              type="submit"
              variant="outline"
              size="sm"
              disabled={loading || (!fromDate && !toDate)}
              className="h-9 border-white/10 bg-white/5 font-mono text-xs"
            >
              Apply Dates
            </Button>
          </form>
        </div>
      </CardHeader>

      <CardContent>
        {error && (
          <div
            role="alert"
            className="mb-4 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-300"
          >
            {error}
          </div>
        )}

        {rules.length === 0 ? (
          <div className="py-12 text-center text-muted-foreground">
            <CheckCircle2 className="w-8 h-8 mx-auto mb-2 text-emerald-400/70" />
            <p className="text-sm font-medium text-foreground">
              No findings recorded for the selected filters
            </p>
            <p className="text-xs mt-1">
              Try widening the date range or selecting all repositories.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-white/5">
            <table
              data-testid="rule-dismissal-table"
              className="w-full text-sm min-w-[680px]"
              aria-label="Rule dismissal rates"
            >
              <thead className="border-b border-white/10 bg-background/90">
                <tr>
                  <th
                    scope="col"
                    className="text-left py-3 px-4 text-xs font-semibold uppercase tracking-wider text-muted-foreground"
                  >
                    Rule ID
                  </th>
                  <th
                    scope="col"
                    className="text-right py-3 px-4 text-xs font-semibold uppercase tracking-wider text-muted-foreground"
                  >
                    Total
                  </th>
                  <th
                    scope="col"
                    className="text-right py-3 px-4 text-xs font-semibold uppercase tracking-wider text-muted-foreground"
                  >
                    Dismissed (FP)
                  </th>
                  <th
                    scope="col"
                    className="text-right py-3 px-4 text-xs font-semibold uppercase tracking-wider text-muted-foreground"
                  >
                    Confirmed / Fixed
                  </th>
                  <th
                    scope="col"
                    className="text-right py-3 px-4 text-xs font-semibold uppercase tracking-wider text-muted-foreground"
                  >
                    Dismissal Rate
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/5">
                {rules.map((rule) => (
                  <tr key={rule.ruleId} className="hover:bg-white/[0.02] transition-colors">
                    <td className="py-3 px-4">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono font-semibold text-foreground">
                          {rule.ruleId}
                        </span>
                        <Badge
                          variant="outline"
                          className="text-[10px] font-mono uppercase border-white/10 bg-white/5"
                        >
                          {rule.source === "deterministic" ? "Deterministic" : "AI"}
                        </Badge>
                        {rule.lowConfidence && (
                          <Badge
                            data-testid={`low-confidence-${rule.ruleId}`}
                            variant="outline"
                            title={`Fewer than ${minThreshold} findings; treat dismissal rate cautiously.`}
                            className="text-[10px] font-mono border-amber-500/40 bg-amber-500/10 text-amber-300 flex items-center gap-1"
                          >
                            <AlertTriangle className="w-3 h-3" />
                            Low confidence (&lt;{minThreshold})
                          </Badge>
                        )}
                      </div>
                    </td>
                    <td className="py-3 px-4 text-right font-mono">{rule.totalCount}</td>
                    <td className="py-3 px-4 text-right font-mono text-orange-300">
                      {rule.dismissedFalsePositiveCount}
                    </td>
                    <td className="py-3 px-4 text-right font-mono text-emerald-300">
                      {rule.confirmedOrFixedCount}
                    </td>
                    <td className="py-3 px-4 text-right font-mono">
                      <div className="inline-flex items-center gap-2">
                        {rule.dismissalRate >= 50 && !rule.lowConfidence && (
                          <ShieldAlert className="w-3.5 h-3.5 text-red-400" />
                        )}
                        <span
                          className={`font-bold ${
                            rule.dismissalRate >= 50
                              ? "text-red-400"
                              : rule.dismissalRate >= 25
                                ? "text-amber-300"
                                : "text-emerald-400"
                          }`}
                        >
                          {rule.dismissalRate.toFixed(1)}%
                        </span>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {promptVersions.length > 0 && (
          <div className="mt-6 space-y-2">
            <div>
              <h3 className="text-sm font-semibold text-foreground">Prompt Version Performance</h3>
              <p className="text-xs text-muted-foreground">
                False-positive dismissal and confirmed/fixed rates grouped by scanner prompt
                version. Scans recorded before prompt tracking appear as{" "}
                <span className="font-mono">unknown</span>.
              </p>
            </div>
            <div className="overflow-x-auto rounded-lg border border-white/5">
              <table
                data-testid="prompt-version-dismissal-table"
                className="w-full text-sm min-w-[680px]"
                aria-label="Prompt version dismissal and confirmation rates"
              >
                <thead className="border-b border-white/10 bg-background/90">
                  <tr>
                    <th
                      scope="col"
                      className="text-left py-3 px-4 text-xs font-semibold uppercase tracking-wider text-muted-foreground"
                    >
                      Prompt Version
                    </th>
                    <th
                      scope="col"
                      className="text-right py-3 px-4 text-xs font-semibold uppercase tracking-wider text-muted-foreground"
                    >
                      Total
                    </th>
                    <th
                      scope="col"
                      className="text-right py-3 px-4 text-xs font-semibold uppercase tracking-wider text-muted-foreground"
                    >
                      Dismissed (FP)
                    </th>
                    <th
                      scope="col"
                      className="text-right py-3 px-4 text-xs font-semibold uppercase tracking-wider text-muted-foreground"
                    >
                      Confirmed / Fixed
                    </th>
                    <th
                      scope="col"
                      className="text-right py-3 px-4 text-xs font-semibold uppercase tracking-wider text-muted-foreground"
                    >
                      Dismissal Rate
                    </th>
                    <th
                      scope="col"
                      className="text-right py-3 px-4 text-xs font-semibold uppercase tracking-wider text-muted-foreground"
                    >
                      Confirmation Rate
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/5">
                  {promptVersions.map((pv) => (
                    <tr key={pv.promptVersion} className="hover:bg-white/[0.02] transition-colors">
                      <td className="py-3 px-4">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono font-semibold text-foreground">
                            {pv.promptVersion}
                          </span>
                          {pv.promptVersion === "unknown" && (
                            <Badge
                              variant="outline"
                              className="text-[10px] font-mono uppercase border-white/10 bg-white/5 text-muted-foreground"
                            >
                              Legacy
                            </Badge>
                          )}
                          {pv.lowConfidence && (
                            <Badge
                              data-testid={`low-confidence-prompt-${pv.promptVersion}`}
                              variant="outline"
                              title={`Fewer than ${minThreshold} findings; treat rates cautiously.`}
                              className="text-[10px] font-mono border-amber-500/40 bg-amber-500/10 text-amber-300 flex items-center gap-1"
                            >
                              <AlertTriangle className="w-3 h-3" />
                              Low confidence (&lt;{minThreshold})
                            </Badge>
                          )}
                        </div>
                      </td>
                      <td className="py-3 px-4 text-right font-mono">{pv.totalCount}</td>
                      <td className="py-3 px-4 text-right font-mono text-orange-300">
                        {pv.dismissedFalsePositiveCount}
                      </td>
                      <td className="py-3 px-4 text-right font-mono text-emerald-300">
                        {pv.confirmedOrFixedCount}
                      </td>
                      <td className="py-3 px-4 text-right font-mono">
                        <span
                          className={`font-bold ${
                            pv.dismissalRate >= 50
                              ? "text-red-400"
                              : pv.dismissalRate >= 25
                                ? "text-amber-300"
                                : "text-emerald-400"
                          }`}
                        >
                          {pv.dismissalRate.toFixed(1)}%
                        </span>
                      </td>
                      <td className="py-3 px-4 text-right font-mono text-emerald-300 font-semibold">
                        {pv.confirmationRate.toFixed(1)}%
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
