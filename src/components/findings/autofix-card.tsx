"use client";

import { useState } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  AlertCircle,
  CheckCircle2,
  ExternalLink,
  GitPullRequest,
  Loader2,
  Wrench,
} from "lucide-react";

export interface LatestAutofixEvent {
  action: string;
  timestamp: string;
  metadata?: {
    pullRequestUrl?: string;
    branch?: string;
    branchDeleted?: boolean;
    error?: string;
    codemodId?: string;
    labels?: string[];
  } | null;
}

interface AutofixCardProps {
  findingId: string;
  codemodId: string | null;
  canRemediate: boolean;
  initialEvent?: LatestAutofixEvent | null;
}

export default function AutofixCard({
  findingId,
  codemodId,
  canRemediate,
  initialEvent = null,
}: AutofixCardProps) {
  const [submitting, setSubmitting] = useState(false);
  const [latestEvent, setLatestEvent] = useState<LatestAutofixEvent | null>(initialEvent);

  if (!codemodId && !latestEvent) {
    return null;
  }

  const handleTriggerAutofix = async () => {
    setSubmitting(true);
    try {
      const res = await fetch(`/api/findings/${findingId}/autofix`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ approved: true }),
      });
      const data = await res.json().catch(() => ({}));

      if (!res.ok) {
        setLatestEvent({
          action: "AUTOFIX_PR_FAILED",
          timestamp: new Date().toISOString(),
          metadata: {
            codemodId: data.codemodId ?? codemodId ?? undefined,
            branchDeleted: Boolean(data.branchDeleted),
            error: data.error || `Autofix failed (${res.status})`,
          },
        });
        return;
      }

      setLatestEvent({
        action: "AUTOFIX_PR_CREATED",
        timestamp: new Date().toISOString(),
        metadata: {
          codemodId: data.codemodId,
          branch: data.branch,
          pullRequestUrl: data.pullRequestUrl,
          labels: data.labels,
        },
      });
    } catch (err) {
      setLatestEvent({
        action: "AUTOFIX_PR_FAILED",
        timestamp: new Date().toISOString(),
        metadata: {
          codemodId: codemodId ?? undefined,
          error: err instanceof Error ? err.message : "Autofix request failed",
        },
      });
    } finally {
      setSubmitting(false);
    }
  };

  const isFailed = latestEvent?.action === "AUTOFIX_PR_FAILED";
  const isCreated = latestEvent?.action === "AUTOFIX_PR_CREATED";

  return (
    <Card
      data-testid="finding-autofix-card"
      className="border-white/10 bg-black/40 backdrop-blur-md"
    >
      <CardHeader className="pb-3 flex flex-row items-center justify-between gap-2">
        <CardTitle className="text-base font-semibold flex items-center gap-2">
          <Wrench className="w-4 h-4 text-primary" />
          Deterministic Autofix
          {codemodId && (
            <Badge variant="outline" className="font-mono text-[11px]">
              {codemodId}
            </Badge>
          )}
        </CardTitle>
        {canRemediate && codemodId && !isCreated && (
          <Button
            size="sm"
            onClick={handleTriggerAutofix}
            disabled={submitting}
            className="gap-1.5"
            data-testid="trigger-autofix-button"
          >
            {submitting ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <GitPullRequest className="w-3.5 h-3.5" />
            )}
            {submitting ? "Verifying & Creating PR..." : "Verify & Open Autofix PR"}
          </Button>
        )}
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {isCreated && latestEvent?.metadata?.pullRequestUrl && (
          <div
            data-testid="autofix-pr-success"
            className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 flex flex-wrap items-center justify-between gap-2"
          >
            <div className="flex items-center gap-2 text-emerald-300">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>Verification scan passed and Autofix PR opened.</span>
            </div>
            <a
              href={latestEvent.metadata.pullRequestUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 font-mono text-xs underline text-emerald-200"
            >
              View PR <ExternalLink className="w-3 h-3" />
            </a>
          </div>
        )}

        {isFailed && (
          <div
            role="alert"
            data-testid="autofix-pr-failure"
            className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-red-200 space-y-1"
          >
            <div className="flex items-center gap-2 font-medium text-red-300">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>Autofix aborted — no PR created</span>
            </div>
            <p className="text-xs font-mono">
              {latestEvent?.metadata?.error || "Verification failed."}
            </p>
            {latestEvent?.metadata?.branchDeleted && (
              <p className="text-xs text-red-300/80">Temporary branch cleaned up automatically.</p>
            )}
          </div>
        )}

        {!latestEvent && codemodId && (
          <p className="text-xs text-muted-foreground">
            Requires repository and rule opt-in in <code>.secureflow.json</code>. Applying runs a
            verification rescan on an isolated branch before creating the labeled PR.
          </p>
        )}
      </CardContent>
    </Card>
  );
}
