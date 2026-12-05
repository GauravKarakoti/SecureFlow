import { auth } from "@/auth";
import { notFound, redirect } from "next/navigation";
import Link from "next/link";
import { getScanHistoryDetailForUser } from "@/lib/scans/history";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  AlertOctagon,
  ArrowLeft,
  Clock,
  Cpu,
  FileText,
  GitCommit,
  GitPullRequest,
  ShieldAlert,
} from "lucide-react";

export const dynamic = "force-dynamic";

function formatDurationMs(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) return "N/A";
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

export default async function ScanHistoryDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const session = await auth();
  if (!session?.user?.id) {
    redirect("/api/auth/signin");
  }

  const { id } = await params;
  const scan = await getScanHistoryDetailForUser({ id, userId: session.user.id });
  if (!scan) {
    notFound();
  }

  return (
    <div className="space-y-6 w-full max-w-5xl">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <Button asChild variant="outline" size="sm" className="gap-1.5">
            <Link href="/dashboard/scans">
              <ArrowLeft className="w-4 h-4" />
              Back to Scan History
            </Link>
          </Button>
          <Badge variant="outline" className="font-mono">
            {scan.status}
          </Badge>
          {scan.policyDecision && (
            <Badge variant="secondary" className="font-mono">
              Decision: {scan.policyDecision}
            </Badge>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {scan.pullRequestId && (
            <Button asChild size="sm" variant="outline" className="gap-1.5">
              <Link href={`/dashboard/pull-requests/${scan.pullRequestId}`}>
                <GitPullRequest className="w-4 h-4" />
                View PR #{scan.prNumber ?? ""}
              </Link>
            </Button>
          )}
          {scan.repositoryId && (
            <Button asChild size="sm" variant="outline" className="gap-1.5">
              <Link href={`/dashboard/findings?repo=${encodeURIComponent(scan.repositoryId)}`}>
                <ShieldAlert className="w-4 h-4" />
                View Findings ({scan.findingsCount})
              </Link>
            </Button>
          )}
          {scan.scanResultId && (
            <Button asChild size="sm" variant="default" className="gap-1.5">
              <Link href={`/dashboard/scans/${scan.scanResultId}`}>
                <FileText className="w-4 h-4" />
                Scan Result &amp; Diff
              </Link>
            </Button>
          )}
        </div>
      </div>

      <div>
        <h1 className="font-headline text-3xl font-bold tracking-tight">
          {scan.repositoryFullName}
          {scan.prNumber !== null ? ` #${scan.prNumber}` : ""}
        </h1>
        <p className="mt-1 text-xs font-mono text-muted-foreground flex flex-wrap items-center gap-4">
          <span>ID: {scan.id}</span>
          {scan.headSha && (
            <span className="inline-flex items-center gap-1">
              <GitCommit className="w-3.5 h-3.5" />
              SHA: {scan.headSha}
            </span>
          )}
          {scan.deliveryId && <span>Delivery: {scan.deliveryId}</span>}
        </p>
      </div>

      {scan.errorMessage && (
        <Card className="border-red-500/40 bg-red-500/5">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-semibold text-red-400 flex items-center gap-2">
              <AlertOctagon className="w-4 h-4" />
              {scan.status === "SKIPPED" ? "Skip Reason" : "Failure / Diagnostic Reason"}
            </CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-sm font-mono text-red-200 whitespace-pre-wrap">
              {scan.errorMessage}
            </p>
          </CardContent>
        </Card>
      )}

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <Card className="glass-card">
          <CardHeader className="pb-2">
            <CardTitle className="text-xs uppercase text-muted-foreground flex items-center gap-1.5">
              <Clock className="w-3.5 h-3.5" />
              Timing
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-1 text-xs font-mono">
            <div>Started: {scan.startedAt.toISOString()}</div>
            <div>Finished: {scan.finishedAt ? scan.finishedAt.toISOString() : "In progress"}</div>
            <div className="pt-1 text-sm font-bold text-foreground">
              Duration: {formatDurationMs(scan.durationMs)}
            </div>
          </CardContent>
        </Card>

        <Card className="glass-card">
          <CardHeader className="pb-2">
            <CardTitle className="text-xs uppercase text-muted-foreground flex items-center gap-1.5">
              <FileText className="w-3.5 h-3.5" />
              File Coverage
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-1 text-xs font-mono">
            <div className="text-sm font-bold text-foreground">
              Files scanned: {scan.filesScanned}
            </div>
            <div>Files skipped: {scan.filesSkipped}</div>
            <div>Findings detected: {scan.findingsCount}</div>
          </CardContent>
        </Card>

        <Card className="glass-card">
          <CardHeader className="pb-2">
            <CardTitle className="text-xs uppercase text-muted-foreground flex items-center gap-1.5">
              <Cpu className="w-3.5 h-3.5" />
              LLM Model &amp; Quota
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-1 text-xs font-mono">
            <div className="text-sm font-bold text-foreground">{scan.model || "Not recorded"}</div>
            <div>
              Prompt tokens:{" "}
              {scan.promptTokens !== null ? scan.promptTokens.toLocaleString() : "N/A"}
            </div>
            <div>
              Completion tokens:{" "}
              {scan.completionTokens !== null ? scan.completionTokens.toLocaleString() : "N/A"}
            </div>
            <div>
              Total tokens: {scan.totalTokens !== null ? scan.totalTokens.toLocaleString() : "N/A"}
            </div>
          </CardContent>
        </Card>
      </div>

      {scan.skippedDetails.length > 0 && (
        <Card className="glass-card">
          <CardHeader>
            <CardTitle className="text-base">
              Skipped Files ({scan.skippedDetails.length})
            </CardTitle>
            <CardDescription>
              Files excluded by ignore rules, size caps, binary checks, or scan timeout budgets.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <ul className="space-y-2 text-xs font-mono">
              {scan.skippedDetails.map((entry, idx) => (
                <li
                  key={`${entry.filename}-${idx}`}
                  className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 rounded border border-border/40 bg-muted/20 px-3 py-2"
                >
                  <span className="text-foreground">{entry.filename}</span>
                  <span className="text-amber-300">{entry.reason}</span>
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
