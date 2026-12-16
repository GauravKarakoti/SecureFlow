import Link from "next/link";
import { History, Timer } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { TimeAgo } from "@/components/time-ago";
import {
  extractStageTimings,
  formatStageDuration,
  type ScanStageTimings,
} from "@/lib/scans/stage-timings";
import { extractScanCacheStatus } from "@/lib/scans/cache-status";

export interface PullRequestScanHistoryItem {
  id: string;
  headSha?: string | null;
  createdAt: Date | string;
  archivedAt?: Date | string | null;
  policyDecision?: string | null;
  riskScore?: number;
  findingsCount: number;
  isPartial?: boolean;
  reusedFromCache?: boolean;
  stageTimings?: ScanStageTimings | null;
  gateConfig?: unknown;
  hunkHashes?: unknown;
}

export interface PullRequestScanHistoryProps {
  scans: PullRequestScanHistoryItem[];
}

export function PullRequestScanHistory({ scans }: PullRequestScanHistoryProps) {
  return (
    <Card className="border-border/60 bg-card/60 backdrop-blur-md" data-testid="pr-scan-history">
      <CardHeader className="pb-3">
        <CardTitle className="text-base font-bold flex items-center gap-2">
          <History className="w-4 h-4 text-muted-foreground" aria-hidden="true" />
          Scan History ({scans.length})
        </CardTitle>
        <CardDescription>
          All recorded security scans triggered by push events on this pull request.
        </CardDescription>
      </CardHeader>
      <CardContent>
        {scans.length === 0 ? (
          <div
            data-testid="pr-scan-history-empty"
            className="rounded-lg border border-dashed border-border/60 py-8 px-4 text-center space-y-1"
          >
            <p className="text-sm font-medium text-foreground">No scans recorded yet</p>
            <p className="text-xs text-muted-foreground">
              Scans for this pull request will appear here once a push triggers analysis.
            </p>
          </div>
        ) : (
          <div className="divide-y divide-border/40" data-testid="pr-scan-history-list">
            {scans.map((scan, idx) => {
              const timings = extractStageTimings(scan);
              const decision = scan.policyDecision || "REVIEW";
              const shortSha = scan.headSha ? scan.headSha.slice(0, 7) : "unknown";

              return (
                <div
                  key={scan.id}
                  data-testid={`scan-history-row-${scan.id}`}
                  className="py-3 flex flex-col gap-2 text-sm"
                >
                  <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                    <div className="flex items-center gap-3">
                      <Badge
                        variant="outline"
                        className="font-mono text-xs"
                        title={scan.headSha || undefined}
                        data-testid="scan-commit-sha"
                      >
                        {shortSha}
                      </Badge>
                      <div>
                        <span className="font-medium text-xs">
                          {idx === 0 ? "Latest push" : `Push #${scans.length - idx}`}
                        </span>
                        <span className="text-muted-foreground text-xs ml-2">
                          <TimeAgo date={scan.createdAt} />
                        </span>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-3 text-xs">
                      <span className="text-muted-foreground">
                        Findings: <strong>{scan.findingsCount}</strong>
                      </span>
                      {extractScanCacheStatus(scan).reusedFromCache && (
                        <Badge
                          variant="outline"
                          data-testid="scan-cached-badge"
                          className="border-sky-500/40 text-sky-400 bg-sky-500/10"
                        >
                          Cached result
                        </Badge>
                      )}
                      {scan.archivedAt && (
                        <Badge
                          variant="outline"
                          data-testid="scan-archived-badge"
                          className="text-muted-foreground border-border/60"
                        >
                          Archived
                        </Badge>
                      )}
                      <Badge
                        variant="outline"
                        className={
                          decision === "PASS"
                            ? "text-emerald-400 border-emerald-500/30"
                            : decision === "BLOCK"
                              ? "text-red-400 border-red-500/30"
                              : "text-yellow-400 border-yellow-500/30"
                        }
                      >
                        {decision}
                      </Badge>
                      <Link
                        href={`/dashboard/scans/${scan.id}`}
                        className="text-primary hover:underline font-medium text-xs ml-1"
                      >
                        View scan →
                      </Link>
                    </div>
                  </div>

                  {timings && (
                    <div
                      data-testid="scan-stage-timings"
                      className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-muted-foreground pl-0 sm:pl-1"
                    >
                      <span className="inline-flex items-center gap-1 text-foreground/70">
                        <Timer className="w-3 h-3" aria-hidden="true" />
                        Stages:
                      </span>
                      {typeof timings.diffFetchMs === "number" && (
                        <Badge variant="secondary" className="text-[11px] font-mono font-normal">
                          Diff fetch: {formatStageDuration(timings.diffFetchMs)}
                        </Badge>
                      )}
                      {typeof timings.llmMs === "number" && (
                        <Badge variant="secondary" className="text-[11px] font-mono font-normal">
                          LLM: {formatStageDuration(timings.llmMs)}
                        </Badge>
                      )}
                      {typeof timings.postingMs === "number" && (
                        <Badge variant="secondary" className="text-[11px] font-mono font-normal">
                          Posting: {formatStageDuration(timings.postingMs)}
                        </Badge>
                      )}
                      {typeof timings.totalMs === "number" && (
                        <span className="text-muted-foreground">
                          (Total: {formatStageDuration(timings.totalMs)})
                        </span>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
