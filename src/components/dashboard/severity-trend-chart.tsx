"use client";

import React, { useMemo, useRef, useState } from "react";
import { BarChart3 } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  ANALYTICS_RANGES,
  DEFAULT_ANALYTICS_RANGE,
  type AnalyticsRange,
} from "@/lib/analytics/range";
import type { SeverityTrendPoint } from "@/lib/analytics/scan-history";

export interface TrendRepositoryOption {
  id: string;
  fullName: string;
}

export interface SeverityTrendChartProps {
  initialData?: SeverityTrendPoint[];
  repositories?: TrendRepositoryOption[];
  initialRange?: AnalyticsRange;
  initialRepositoryId?: string;
}

const SEVERITY_SERIES = [
  { key: "critical", label: "Critical", color: "#ef4444" },
  { key: "high", label: "High", color: "#f97316" },
  { key: "medium", label: "Medium", color: "#eab308" },
  { key: "low", label: "Low", color: "#3b82f6" },
] as const;

export default function SeverityTrendChart({
  initialData = [],
  repositories = [],
  initialRange = DEFAULT_ANALYTICS_RANGE,
  initialRepositoryId = "all",
}: SeverityTrendChartProps) {
  const [trendData, setTrendData] = useState<SeverityTrendPoint[]>(initialData);
  const [rangeDays, setRangeDays] = useState<AnalyticsRange>(initialRange);
  const [selectedRepoId, setSelectedRepoId] = useState<string>(initialRepositoryId || "all");
  const [isLoading, setIsLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const requestIdRef = useRef(0);

  const fetchUpdatedTrend = async (nextRange: AnalyticsRange, nextRepoId: string) => {
    const requestId = ++requestIdRef.current;
    setRangeDays(nextRange);
    setSelectedRepoId(nextRepoId);
    setIsLoading(true);
    setErrorMessage(null);

    try {
      const params = new URLSearchParams({ range: String(nextRange) });
      if (nextRepoId && nextRepoId !== "all") {
        params.set("repositoryId", nextRepoId);
      }

      const response = await fetch(`/api/dashboard/severity-trend?${params.toString()}`, {
        method: "GET",
        cache: "no-cache",
      });

      if (!response.ok) {
        throw new Error(`Request failed with status ${response.status}`);
      }

      const payload = (await response.json()) as { severityTrend?: SeverityTrendPoint[] };
      if (requestId === requestIdRef.current && Array.isArray(payload.severityTrend)) {
        setTrendData(payload.severityTrend);
      }
    } catch {
      if (requestId === requestIdRef.current) {
        setErrorMessage("Unable to refresh findings trend right now.");
      }
    } finally {
      if (requestId === requestIdRef.current) {
        setIsLoading(false);
      }
    }
  };

  const totals = useMemo(() => {
    return trendData.reduce(
      (acc, point) => {
        acc.critical += point.critical;
        acc.high += point.high;
        acc.medium += point.medium;
        acc.low += point.low;
        return acc;
      },
      { critical: 0, high: 0, medium: 0, low: 0 },
    );
  }, [trendData]);

  const grandTotal = totals.critical + totals.high + totals.medium + totals.low;
  const hasData = trendData.length > 0 && grandTotal > 0;
  const selectedRepoName = useMemo(
    () => repositories.find((r) => r.id === selectedRepoId)?.fullName ?? null,
    [repositories, selectedRepoId],
  );

  const regionLabel = `Findings per severity over the last ${rangeDays} days${
    selectedRepoName ? ` for ${selectedRepoName}` : ""
  }`;

  return (
    <Card className="glass-card" data-testid="severity-trend-card">
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <CardTitle className="text-sm font-bold">Findings Trend by Severity</CardTitle>
          <p className="mt-1 text-xs text-muted-foreground">
            Daily findings per severity over the last {rangeDays} days
            {selectedRepoName ? ` • ${selectedRepoName}` : ""}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Filter findings trend by repository"
            value={selectedRepoId}
            onChange={(e) => void fetchUpdatedTrend(rangeDays, e.target.value)}
            className="h-8 rounded-md border border-border bg-background px-2.5 text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <option value="all">All Repositories</option>
            {repositories.map((repo) => (
              <option key={repo.id} value={repo.id}>
                {repo.fullName}
              </option>
            ))}
          </select>

          <div
            role="group"
            aria-label="Findings trend time range"
            className="inline-flex items-center rounded-md border border-border bg-background/60 p-0.5"
          >
            {ANALYTICS_RANGES.map((range) => {
              const active = rangeDays === range;
              return (
                <button
                  key={range}
                  type="button"
                  aria-pressed={active}
                  onClick={() => void fetchUpdatedTrend(range, selectedRepoId)}
                  className={`rounded px-2.5 py-1 text-xs font-mono transition-colors cursor-pointer ${
                    active
                      ? "bg-primary text-primary-foreground font-semibold"
                      : "text-muted-foreground hover:text-foreground"
                  }`}
                >
                  {range}d
                </button>
              );
            })}
          </div>
        </div>
      </CardHeader>

      <CardContent className="h-[320px]" aria-busy={isLoading}>
        {errorMessage && (
          <p role="alert" className="mb-2 text-xs text-destructive">
            {errorMessage}
          </p>
        )}

        {!hasData ? (
          <div className="flex h-full flex-col items-center justify-center rounded-xl border border-dashed border-foreground/10 text-center px-4">
            <BarChart3
              className="mb-4 h-12 w-12 text-muted-foreground opacity-50"
              aria-hidden="true"
            />
            <h3 className="text-lg font-semibold">No Findings Trend Data</h3>
            <p className="mt-2 max-w-sm text-sm text-muted-foreground">
              {selectedRepoName
                ? `No security findings were recorded for ${selectedRepoName} in the last ${rangeDays} days.`
                : `No security findings were recorded in the last ${rangeDays} days.`}
            </p>
          </div>
        ) : (
          <div
            role="region"
            aria-label={regionLabel}
            tabIndex={0}
            className={`h-full rounded-lg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 transition-opacity ${
              isLoading ? "opacity-60" : "opacity-100"
            }`}
          >
            <p className="sr-only">
              Stacked bar chart of daily security findings over the last {rangeDays} days
              {selectedRepoName
                ? ` for repository ${selectedRepoName}`
                : " across all repositories"}
              . Total findings: {grandTotal} (Critical: {totals.critical}, High: {totals.high},
              Medium: {totals.medium}, Low: {totals.low}).
            </p>

            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={trendData} accessibilityLayer>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" />
                <XAxis
                  dataKey="date"
                  tick={{ fill: "hsl(var(--muted-foreground))", fontSize: 10 }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  allowDecimals={false}
                  tick={{ fill: "hsl(var(--muted-foreground))", fontSize: 10 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "rgba(0,0,0,0.85)",
                    border: "1px solid rgba(255,255,255,0.1)",
                    borderRadius: "8px",
                    fontSize: "12px",
                  }}
                />
                <Legend />
                {SEVERITY_SERIES.map((series) => (
                  <Bar
                    key={series.key}
                    dataKey={series.key}
                    name={series.label}
                    stackId="severity"
                    fill={series.color}
                  />
                ))}
              </BarChart>
            </ResponsiveContainer>

            <table className="sr-only">
              <caption>
                Daily findings per severity over the last {rangeDays} days
                {selectedRepoName ? ` for ${selectedRepoName}` : ""}
              </caption>
              <thead>
                <tr>
                  <th scope="col">Date</th>
                  <th scope="col">Critical</th>
                  <th scope="col">High</th>
                  <th scope="col">Medium</th>
                  <th scope="col">Low</th>
                  <th scope="col">Total</th>
                </tr>
              </thead>
              <tbody>
                {trendData.map((row) => (
                  <tr key={row.date}>
                    <td>{row.date}</td>
                    <td>{row.critical}</td>
                    <td>{row.high}</td>
                    <td>{row.medium}</td>
                    <td>{row.low}</td>
                    <td>{row.critical + row.high + row.medium + row.low}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
