"use client";

import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { TimeAgo } from "@/components/time-ago";
import {
  AlertOctagon,
  CheckCircle2,
  Clock,
  ExternalLink,
  FileWarning,
  GitCommit,
  GitPullRequest,
  History,
  MinusCircle,
} from "lucide-react";
import { SCAN_HISTORY_STATUSES, type ScanHistoryRow } from "@/lib/scans/history";

interface ScanHistoryClientProps {
  items: ScanHistoryRow[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
  repositories: Array<{ id: string; fullName: string }>;
  selectedRepositoryId?: string | null;
  selectedStatus?: string | null;
}

export function formatDuration(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) return "—";
  if (ms < 1000) return `${ms}ms`;
  const seconds = ms / 1000;
  if (seconds < 60) return `${seconds.toFixed(1)}s`;
  const mins = Math.floor(seconds / 60);
  const rem = Math.round(seconds % 60);
  return `${mins}m ${rem}s`;
}

export function StatusBadge({ status }: { status: string }) {
  switch (status) {
    case "COMPLETED":
      return (
        <Badge className="bg-emerald-500/15 text-emerald-400 border-emerald-500/30 gap-1">
          <CheckCircle2 className="w-3 h-3" />
          COMPLETED
        </Badge>
      );
    case "PARTIAL":
      return (
        <Badge className="bg-amber-500/15 text-amber-300 border-amber-500/30 gap-1">
          <FileWarning className="w-3 h-3" />
          PARTIAL
        </Badge>
      );
    case "SKIPPED":
      return (
        <Badge className="bg-zinc-500/15 text-zinc-300 border-zinc-500/30 gap-1">
          <MinusCircle className="w-3 h-3" />
          SKIPPED
        </Badge>
      );
    case "FAILED":
      return (
        <Badge className="bg-red-500/15 text-red-400 border-red-500/30 gap-1">
          <AlertOctagon className="w-3 h-3" />
          FAILED
        </Badge>
      );
    default:
      return (
        <Badge className="bg-blue-500/15 text-blue-300 border-blue-500/30 gap-1">
          <Clock className="w-3 h-3" />
          {status}
        </Badge>
      );
  }
}

export default function ScanHistoryClient({
  items,
  total,
  page,
  totalPages,
  repositories,
  selectedRepositoryId,
  selectedStatus,
}: ScanHistoryClientProps) {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();

  const updateFilter = (key: "repositoryId" | "status" | "page", value: string | null) => {
    const params = new URLSearchParams(searchParams?.toString() ?? "");
    if (!value || value === "ALL") {
      params.delete(key);
    } else {
      params.set(key, value);
    }
    if (key !== "page") {
      params.delete("page");
    }
    const qs = params.toString();
    router.push(`${pathname}${qs ? `?${qs}` : ""}`);
  };

  return (
    <div className="space-y-6 w-full">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <span className="text-sm font-medium uppercase tracking-widest text-primary">
            Execution Telemetry
          </span>
          <h1 className="mt-1 font-headline text-4xl font-extrabold tracking-tight flex items-center gap-3">
            <History className="w-8 h-8 text-primary" />
            Scan History
          </h1>
          <p className="mt-2 max-w-2xl text-muted-foreground">
            Inspect every webhook-triggered pull request scan, duration, skipped files, LLM quota
            usage, and failure diagnostics.
          </p>
        </div>
        <div className="text-sm font-mono text-muted-foreground">
          Total recorded scans: <span className="text-foreground font-bold">{total}</span>
        </div>
      </div>

      {/* Filters */}
      <Card className="glass-card">
        <CardContent className="pt-6">
          <div className="flex flex-wrap items-end gap-4">
            <div className="flex flex-col gap-1.5 min-w-[220px]">
              <label
                htmlFor="scan-history-repo-filter"
                className="text-xs font-medium text-muted-foreground uppercase tracking-wider"
              >
                Repository
              </label>
              <select
                id="scan-history-repo-filter"
                aria-label="Filter by repository"
                value={selectedRepositoryId || "ALL"}
                onChange={(e) => updateFilter("repositoryId", e.target.value)}
                className="h-9 rounded-md border border-border bg-background px-3 text-sm"
              >
                <option value="ALL">All repositories</option>
                {repositories.map((repo) => (
                  <option key={repo.id} value={repo.id}>
                    {repo.fullName}
                  </option>
                ))}
              </select>
            </div>

            <div className="flex flex-col gap-1.5 min-w-[180px]">
              <label
                htmlFor="scan-history-status-filter"
                className="text-xs font-medium text-muted-foreground uppercase tracking-wider"
              >
                Status
              </label>
              <select
                id="scan-history-status-filter"
                aria-label="Filter by status"
                value={selectedStatus || "ALL"}
                onChange={(e) => updateFilter("status", e.target.value)}
                className="h-9 rounded-md border border-border bg-background px-3 text-sm"
              >
                <option value="ALL">All statuses</option>
                {SCAN_HISTORY_STATUSES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </div>

            {(selectedRepositoryId || selectedStatus) && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => router.push(pathname)}
                className="h-9"
              >
                Clear filters
              </Button>
            )}
          </div>
        </CardContent>
      </Card>

      {/* Scan table */}
      <Card className="glass-card">
        <CardHeader>
          <CardTitle className="text-lg">Recent Webhook Scans</CardTitle>
        </CardHeader>
        <CardContent>
          {items.length === 0 ? (
            <div className="py-12 text-center text-muted-foreground space-y-2">
              <p className="text-sm font-medium">
                No scan history records match the current filters.
              </p>
              <p className="text-xs">
                When GitHub delivers a pull request webhook, its scan outcome, duration, and skipped
                files appear here automatically.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-border/50 text-left text-xs uppercase text-muted-foreground font-mono">
                    <th className="py-3 pr-4">Status</th>
                    <th className="py-3 pr-4">Repository / PR</th>
                    <th className="py-3 pr-4">Commit</th>
                    <th className="py-3 pr-4">Files</th>
                    <th className="py-3 pr-4">Model &amp; Tokens</th>
                    <th className="py-3 pr-4">Duration</th>
                    <th className="py-3 pr-4">Started</th>
                    <th className="py-3 text-right">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/30">
                  {items.map((item) => (
                    <tr key={item.id} className="hover:bg-muted/20 transition-colors">
                      <td className="py-3 pr-4 align-top">
                        <StatusBadge status={item.status} />
                        {item.errorMessage && (
                          <p
                            className="mt-1.5 text-xs text-red-400 max-w-[260px] truncate"
                            title={item.errorMessage}
                          >
                            {item.errorMessage}
                          </p>
                        )}
                      </td>
                      <td className="py-3 pr-4 align-top">
                        <div className="font-medium text-foreground">{item.repositoryFullName}</div>
                        <div className="text-xs text-muted-foreground flex items-center gap-2 mt-0.5">
                          {item.prNumber !== null ? (
                            item.pullRequestId ? (
                              <Link
                                href={`/dashboard/pull-requests/${item.pullRequestId}`}
                                className="inline-flex items-center gap-1 text-primary hover:underline"
                              >
                                <GitPullRequest className="w-3 h-3" />
                                PR #{item.prNumber}
                              </Link>
                            ) : (
                              <span>PR #{item.prNumber}</span>
                            )
                          ) : (
                            <span>{item.eventType}</span>
                          )}
                          {item.findingsCount > 0 && (
                            <span className="font-mono text-amber-400">
                              {item.findingsCount} finding(s)
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="py-3 pr-4 align-top font-mono text-xs text-muted-foreground">
                        {item.headSha ? (
                          <span className="inline-flex items-center gap-1">
                            <GitCommit className="w-3 h-3" />
                            {item.headSha.slice(0, 7)}
                          </span>
                        ) : (
                          "—"
                        )}
                      </td>
                      <td className="py-3 pr-4 align-top font-mono text-xs">
                        <div>{item.filesScanned} scanned</div>
                        {item.filesSkipped > 0 && (
                          <div className="text-amber-400">{item.filesSkipped} skipped</div>
                        )}
                      </td>
                      <td className="py-3 pr-4 align-top font-mono text-xs">
                        <div className="text-foreground">{item.model || "—"}</div>
                        <div className="text-muted-foreground">
                          {item.totalTokens !== null
                            ? `${item.totalTokens.toLocaleString()} tokens`
                            : "Tokens: N/A"}
                        </div>
                      </td>
                      <td className="py-3 pr-4 align-top font-mono text-xs">
                        {formatDuration(item.durationMs)}
                      </td>
                      <td className="py-3 pr-4 align-top text-xs text-muted-foreground">
                        <TimeAgo date={item.startedAt} />
                      </td>
                      <td className="py-3 align-top text-right">
                        <Button asChild size="sm" variant="outline" className="h-7 text-xs gap-1">
                          <Link href={`/dashboard/scans/history/${item.id}`}>
                            Inspect
                            <ExternalLink className="w-3 h-3" />
                          </Link>
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {totalPages > 1 && (
            <div className="mt-4 flex items-center justify-between border-t border-border/40 pt-4 text-xs">
              <span className="text-muted-foreground">
                Page {page} of {totalPages}
              </span>
              <div className="flex gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={page <= 1}
                  onClick={() => updateFilter("page", String(page - 1))}
                >
                  Previous
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={page >= totalPages}
                  onClick={() => updateFilter("page", String(page + 1))}
                >
                  Next
                </Button>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
