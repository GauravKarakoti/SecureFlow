"use client";

import React, { useCallback, useMemo, useState } from "react";
import Link from "next/link";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ANALYTICS_RANGES } from "@/lib/analytics/range";
import {
  buildSecretInventoryCsvRows,
  type SecretInventoryAnalyticsResponse,
  type SecretInventoryEntry,
  type SecretTrendDirection,
} from "@/lib/analytics/secret-inventory.shared";
import { downloadCSV } from "@/lib/utils/exportCsv";
import {
  ArrowDownRight,
  ArrowRight,
  ArrowUpRight,
  Download,
  Filter,
  KeyRound,
  Minus,
  ShieldAlert,
  X,
} from "lucide-react";

interface SecretInventoryPanelProps {
  initialData?: SecretInventoryAnalyticsResponse | null;
  defaultDays?: number;
}

function TrendBadge({
  direction,
  percent,
  delta,
}: {
  direction: SecretTrendDirection;
  percent: number;
  delta: number;
}) {
  if (direction === "up") {
    return (
      <span
        className="inline-flex items-center gap-1 rounded-full bg-red-500/10 border border-red-500/20 px-2 py-0.5 text-[11px] font-mono text-red-600 dark:text-red-400"
        data-testid="trend-badge-up"
      >
        <ArrowUpRight className="w-3 h-3" aria-hidden="true" />
        <span>
          +{delta} (+{percent}%)
        </span>
      </span>
    );
  }
  if (direction === "down") {
    return (
      <span
        className="inline-flex items-center gap-1 rounded-full bg-emerald-500/10 border border-emerald-500/20 px-2 py-0.5 text-[11px] font-mono text-emerald-700 dark:text-emerald-300"
        data-testid="trend-badge-down"
      >
        <ArrowDownRight className="w-3 h-3" aria-hidden="true" />
        <span>
          {delta} ({percent}%)
        </span>
      </span>
    );
  }
  return (
    <span
      className="inline-flex items-center gap-1 rounded-full bg-white/5 border border-white/10 px-2 py-0.5 text-[11px] font-mono text-muted-foreground"
      data-testid="trend-badge-flat"
    >
      <Minus className="w-3 h-3" aria-hidden="true" />
      <span>0 (0%)</span>
    </span>
  );
}

export function SecretInventoryPanel({ initialData, defaultDays = 30 }: SecretInventoryPanelProps) {
  const [data, setData] = useState<SecretInventoryAnalyticsResponse | null>(initialData ?? null);
  const [repositoryId, setRepositoryId] = useState<string>(
    initialData?.filter?.repositoryId ?? "all",
  );
  const [provider, setProvider] = useState<string>(initialData?.filter?.provider ?? "all");
  const [selectedSecretType, setSelectedSecretType] = useState<string | null>(
    initialData?.filter?.secretType ?? null,
  );
  const [days, setDays] = useState<number | null>(initialData?.filter?.days ?? defaultDays);
  const [fromDate, setFromDate] = useState<string>("");
  const [toDate, setToDate] = useState<string>("");
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const loadFiltered = useCallback(
    async (next: {
      repositoryId: string;
      provider: string;
      days: number | null;
      from: string;
      to: string;
    }) => {
      setLoading(true);
      setError(null);
      try {
        const params = new URLSearchParams();
        if (next.repositoryId && next.repositoryId !== "all") {
          params.set("repositoryId", next.repositoryId);
        }
        if (next.provider && next.provider !== "all") {
          params.set("provider", next.provider);
        }
        if (next.from || next.to) {
          if (next.from) params.set("from", next.from);
          if (next.to) params.set("to", next.to);
        } else if (next.days !== null) {
          params.set("days", String(next.days));
        }

        const res = await fetch(`/api/analytics/secrets?${params.toString()}`);
        const json = await res.json().catch(() => null);
        if (!res.ok || !json) {
          throw new Error(json?.error || `Failed to load secret inventory (${res.status})`);
        }
        setData(json as SecretInventoryAnalyticsResponse);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load secret inventory");
      } finally {
        setLoading(false);
      }
    },
    [],
  );

  const handleRepoChange = (nextRepoId: string) => {
    setRepositoryId(nextRepoId);
    void loadFiltered({ repositoryId: nextRepoId, provider, days, from: fromDate, to: toDate });
  };

  const handleProviderChange = (nextProvider: string) => {
    setProvider(nextProvider);
    setSelectedSecretType(null);
    void loadFiltered({ repositoryId, provider: nextProvider, days, from: fromDate, to: toDate });
  };

  const handleDaysPreset = (nextDays: number) => {
    setDays(nextDays);
    setFromDate("");
    setToDate("");
    void loadFiltered({ repositoryId, provider, days: nextDays, from: "", to: "" });
  };

  const handleCustomDateApply = (e: React.FormEvent) => {
    e.preventDefault();
    setDays(null);
    void loadFiltered({ repositoryId, provider, days: null, from: fromDate, to: toDate });
  };

  const inventory: SecretInventoryEntry[] = useMemo(() => data?.inventory ?? [], [data]);
  const providers = useMemo(() => data?.providers ?? [], [data]);
  const repositories = useMemo(() => data?.repositories ?? [], [data]);
  const allFindings = useMemo(() => data?.findings ?? [], [data]);

  const filteredFindings = useMemo(() => {
    if (!selectedSecretType) return allFindings;
    return allFindings.filter((f) => f.secretType === selectedSecretType);
  }, [allFindings, selectedSecretType]);

  const selectedEntry = useMemo(
    () => inventory.find((item) => item.secretType === selectedSecretType) ?? null,
    [inventory, selectedSecretType],
  );

  const handleToggleSecretType = (secretType: string) => {
    setSelectedSecretType((prev) => (prev === secretType ? null : secretType));
  };

  const handleExportCsv = () => {
    const rowsToExport = selectedEntry ? [selectedEntry] : inventory;
    const csvRows = buildSecretInventoryCsvRows(rowsToExport);
    downloadCSV(csvRows, "secret-inventory-analytics.csv");
  };

  const buildFindingsLink = (secretType?: string | null) => {
    const params = new URLSearchParams();
    params.set("type", "SECRET");
    if (secretType) params.set("secretType", secretType);
    if (repositoryId && repositoryId !== "all") params.set("repo", repositoryId);
    return `/dashboard/findings?${params.toString()}`;
  };

  return (
    <Card
      data-testid="secret-inventory-section"
      className="bg-background/60 backdrop-blur-xl border-white/10"
    >
      <CardHeader className="space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <CardTitle className="font-headline text-xl flex items-center gap-2">
              <KeyRound className="w-5 h-5 text-primary" />
              Secret Inventory &amp; Credential Leak Trends
            </CardTitle>
            <p className="text-xs text-muted-foreground mt-1">
              Aggregate breakdown by credential type and provider across repositories and time. Only
              types, providers, locations, and counts are displayed — secret values are never
              exposed.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {data && (
              <>
                <Badge
                  variant="outline"
                  className="border-white/10 bg-white/5 px-2.5 py-1 font-mono text-xs"
                >
                  {data.summary.totalFindings} leaked secret
                  {data.summary.totalFindings === 1 ? "" : "s"}
                </Badge>
                <Badge
                  variant="outline"
                  className="border-white/10 bg-white/5 px-2.5 py-1 font-mono text-xs"
                >
                  {data.summary.detectedSecretTypes} / {data.summary.trackedSecretTypes} types
                  active
                </Badge>
                <Badge
                  variant="outline"
                  className="border-white/10 bg-white/5 px-2.5 py-1 font-mono text-xs"
                >
                  {data.summary.affectedRepositories} repo
                  {data.summary.affectedRepositories === 1 ? "" : "s"} affected
                </Badge>
              </>
            )}

            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={handleExportCsv}
              disabled={!inventory.length}
              data-testid="export-secret-inventory-csv"
              className="font-mono text-xs"
            >
              <Download className="w-3.5 h-3.5 mr-1.5" aria-hidden="true" />
              Export CSV
            </Button>
          </div>
        </div>

        {/* Repository, Provider & Date Filters */}
        <div className="flex flex-wrap items-end gap-3 pt-2 border-t border-white/5">
          <div className="flex flex-col gap-1">
            <label
              htmlFor="secret-repo-filter"
              className="text-[11px] font-medium text-muted-foreground flex items-center gap-1"
            >
              <Filter className="w-3 h-3" aria-hidden="true" />
              Repository
            </label>
            <select
              id="secret-repo-filter"
              aria-label="Filter secrets by repository"
              value={repositoryId}
              onChange={(e) => handleRepoChange(e.target.value)}
              className="h-9 rounded-md border border-white/10 bg-background/80 px-2.5 text-xs font-mono"
            >
              <option value="all">All Repositories</option>
              {repositories.map((repo) => (
                <option key={repo.id} value={repo.id}>
                  {repo.fullName}
                </option>
              ))}
            </select>
          </div>

          <div className="flex flex-col gap-1">
            <label
              htmlFor="secret-provider-filter"
              className="text-[11px] font-medium text-muted-foreground"
            >
              Provider
            </label>
            <select
              id="secret-provider-filter"
              aria-label="Filter secrets by provider"
              value={provider}
              onChange={(e) => handleProviderChange(e.target.value)}
              className="h-9 rounded-md border border-white/10 bg-background/80 px-2.5 text-xs font-mono"
            >
              <option value="all">All Providers</option>
              {providers.map((p) => (
                <option key={p.provider} value={p.provider}>
                  {p.provider} ({p.totalCount})
                </option>
              ))}
            </select>
          </div>

          <div className="flex items-center gap-1.5">
            {ANALYTICS_RANGES.map((preset) => (
              <Button
                key={preset}
                type="button"
                size="sm"
                variant={days === preset ? "default" : "outline"}
                onClick={() => handleDaysPreset(preset)}
                className="h-9 font-mono text-xs"
              >
                {preset}d
              </Button>
            ))}
          </div>

          <form onSubmit={handleCustomDateApply} className="flex flex-wrap items-end gap-2">
            <div className="flex flex-col gap-1">
              <label htmlFor="secret-date-from" className="text-[11px] text-muted-foreground">
                From
              </label>
              <input
                id="secret-date-from"
                type="date"
                aria-label="Secret analytics start date"
                value={fromDate}
                onChange={(e) => setFromDate(e.target.value)}
                className="h-9 rounded-md border border-white/10 bg-background/80 px-2 text-xs font-mono"
              />
            </div>
            <div className="flex flex-col gap-1">
              <label htmlFor="secret-date-to" className="text-[11px] text-muted-foreground">
                To
              </label>
              <input
                id="secret-date-to"
                type="date"
                aria-label="Secret analytics end date"
                value={toDate}
                onChange={(e) => setToDate(e.target.value)}
                className="h-9 rounded-md border border-white/10 bg-background/80 px-2 text-xs font-mono"
              />
            </div>
            <Button type="submit" size="sm" variant="secondary" className="h-9 text-xs">
              Apply Dates
            </Button>
          </form>
        </div>

        {error && (
          <p className="text-xs text-red-400" role="alert">
            {error}
          </p>
        )}
      </CardHeader>

      <CardContent className="space-y-6">
        {/* Top Providers Summary */}
        {providers.length > 0 && (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            {providers.slice(0, 4).map((prov) => (
              <button
                key={prov.provider}
                type="button"
                onClick={() =>
                  handleProviderChange(provider === prov.provider ? "all" : prov.provider)
                }
                data-testid={`provider-card-${prov.provider}`}
                className={`text-left rounded-lg border p-3 transition-colors ${
                  provider === prov.provider
                    ? "border-primary bg-primary/10"
                    : "border-white/10 bg-white/[0.02] hover:border-white/25"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold">{prov.provider}</span>
                  <TrendBadge
                    direction={prov.trendDirection}
                    percent={prov.trendPercent}
                    delta={prov.delta}
                  />
                </div>
                <div className="mt-2 flex items-baseline justify-between font-mono">
                  <span className="text-2xl font-bold">{prov.totalCount}</span>
                  <span className="text-[11px] text-muted-foreground">
                    {prov.repositoryCount} repo{prov.repositoryCount === 1 ? "" : "s"}
                  </span>
                </div>
              </button>
            ))}
          </div>
        )}

        {/* Secret Type Inventory Table */}
        <div className="overflow-x-auto rounded-lg border border-white/10">
          <table className="w-full text-sm" data-testid="secret-inventory-table">
            <thead>
              <tr className="border-b border-white/10 bg-white/[0.03] text-left text-xs uppercase tracking-wider text-muted-foreground">
                <th className="py-2.5 px-3">Secret Type</th>
                <th className="py-2.5 px-3">Provider</th>
                <th className="py-2.5 px-3 text-right">Count</th>
                <th className="py-2.5 px-3 text-right">Open / Resolved</th>
                <th className="py-2.5 px-3">Trend vs Previous</th>
                <th className="py-2.5 px-3">Most Affected Repositories</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/5">
              {inventory.map((entry) => {
                const isSelected = selectedSecretType === entry.secretType;
                return (
                  <tr
                    key={entry.secretType}
                    data-testid={`secret-type-row-${entry.secretType}`}
                    data-selected={isSelected ? "true" : "false"}
                    className={`transition-colors ${
                      isSelected ? "bg-primary/10" : "hover:bg-white/[0.02]"
                    }`}
                  >
                    <td className="py-2.5 px-3">
                      <button
                        type="button"
                        onClick={() => handleToggleSecretType(entry.secretType)}
                        aria-pressed={isSelected}
                        data-testid={`filter-secret-type-${entry.secretType}`}
                        className="text-left group focus:outline-none"
                      >
                        <div className="font-medium text-foreground group-hover:text-primary transition-colors flex items-center gap-1.5">
                          <span>{entry.label}</span>
                          {isSelected && (
                            <Badge variant="default" className="text-[10px] px-1.5 py-0">
                              Filtered
                            </Badge>
                          )}
                        </div>
                        <div className="text-[11px] font-mono text-muted-foreground">
                          {entry.secretType}
                        </div>
                      </button>
                    </td>
                    <td className="py-2.5 px-3 text-xs font-mono">{entry.provider}</td>
                    <td className="py-2.5 px-3 text-right font-mono font-bold">
                      {entry.totalCount}
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono text-xs text-muted-foreground">
                      {entry.openCount} / {entry.resolvedCount}
                    </td>
                    <td className="py-2.5 px-3">
                      <TrendBadge
                        direction={entry.trendDirection}
                        percent={entry.trendPercent}
                        delta={entry.delta}
                      />
                    </td>
                    <td className="py-2.5 px-3 text-xs text-muted-foreground">
                      {entry.topRepositories.length > 0 ? (
                        <div className="flex flex-wrap gap-1.5">
                          {entry.topRepositories.map((repo) => (
                            <Badge
                              key={repo.repositoryId}
                              variant="outline"
                              className="font-mono text-[11px] border-white/10"
                            >
                              {repo.repositoryFullName} ({repo.count})
                            </Badge>
                          ))}
                        </div>
                      ) : (
                        <span>—</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {/* Drill-down Findings Filtered by Selected Type (Value-Free) */}
        <div
          className="rounded-lg border border-white/10 bg-white/[0.02] p-4 space-y-3"
          data-testid="secret-findings-drilldown"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-primary" aria-hidden="true" />
              <h4 className="text-sm font-semibold">
                {selectedEntry
                  ? `${selectedEntry.label} Findings (${filteredFindings.length})`
                  : `All Secret Findings (${filteredFindings.length})`}
              </h4>
              {selectedEntry && (
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  onClick={() => setSelectedSecretType(null)}
                  data-testid="clear-secret-type-filter"
                  className="h-7 px-2 text-xs"
                >
                  <X className="w-3 h-3 mr-1" aria-hidden="true" />
                  Clear filter
                </Button>
              )}
            </div>

            <Link
              href={buildFindingsLink(selectedSecretType)}
              data-testid="view-in-findings-link"
              className="inline-flex items-center gap-1 text-xs font-mono text-primary hover:underline"
            >
              <span>View in Findings Dashboard</span>
              <ArrowRight className="w-3 h-3" aria-hidden="true" />
            </Link>
          </div>

          {loading ? (
            <p className="text-xs text-muted-foreground">Refreshing secret inventory...</p>
          ) : filteredFindings.length === 0 ? (
            <p className="text-xs text-muted-foreground" data-testid="secret-findings-empty">
              No secret findings matched the current filters.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-xs" data-testid="secret-findings-table">
                <thead>
                  <tr className="border-b border-white/10 text-left uppercase tracking-wider text-muted-foreground">
                    <th className="py-2 pr-3">Secret Type</th>
                    <th className="py-2 pr-3">Repository</th>
                    <th className="py-2 pr-3">File Location</th>
                    <th className="py-2 pr-3">Severity</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2">Detected</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/5">
                  {filteredFindings.slice(0, 50).map((f) => (
                    <tr key={f.id} data-testid={`secret-finding-row-${f.id}`}>
                      <td className="py-2 pr-3 font-medium">{f.secretLabel}</td>
                      <td className="py-2 pr-3 font-mono">{f.repositoryFullName}</td>
                      <td className="py-2 pr-3 font-mono text-muted-foreground">
                        {f.fileLocation}
                        {f.lineStart ? `:${f.lineStart}` : ""}
                      </td>
                      <td className="py-2 pr-3 font-mono">{f.severity}</td>
                      <td className="py-2 pr-3 font-mono">{f.status}</td>
                      <td className="py-2 font-mono text-muted-foreground">
                        {f.createdAt.slice(0, 10)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
