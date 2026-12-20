"use client";

import React, { useState } from "react";
import { useRouter } from "next/navigation";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Textarea } from "@/components/ui/textarea";
import { useToast } from "@/hooks/use-toast";
import { CheckCircle2, Clock, ShieldAlert, XCircle, Lock } from "lucide-react";
import type { DismissalApprovalRequestDto } from "@/lib/triage/approval-workflow";
import { TimeAgo } from "@/components/time-ago";

interface DismissalApprovalQueueProps {
  initialRequests?: DismissalApprovalRequestDto[];
  policyEnabled?: boolean;
}

const STATE_TABS = ["PENDING", "APPROVED", "REJECTED", "ALL"] as const;
type QueueTab = (typeof STATE_TABS)[number];

export default function DismissalApprovalQueue({
  initialRequests = [],
  policyEnabled = false,
}: DismissalApprovalQueueProps) {
  const router = useRouter();
  const { toast } = useToast();
  const [requests, setRequests] = useState<DismissalApprovalRequestDto[]>(initialRequests);
  const [activeTab, setActiveTab] = useState<QueueTab>("PENDING");
  const [comments, setComments] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  if (!policyEnabled && requests.length === 0) {
    return null;
  }

  const refreshQueue = async (tab: QueueTab = activeTab) => {
    setLoading(true);
    try {
      const res = await fetch(`/api/dismissals/approvals?state=${encodeURIComponent(tab)}`);
      const data = await res.json().catch(() => null);
      if (res.ok && data?.requests) {
        setRequests(data.requests);
      }
    } finally {
      setLoading(false);
    }
  };

  const handleTabChange = (tab: QueueTab) => {
    setActiveTab(tab);
    void refreshQueue(tab);
  };

  const submitReview = async (requestId: string, decision: "APPROVE" | "REJECT") => {
    setBusyId(requestId);
    try {
      const comment = comments[requestId]?.trim() || null;
      const res = await fetch(`/api/dismissals/approvals/${requestId}/review`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ decision, comment }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        toast({
          variant: "destructive",
          title: `Could not ${decision.toLowerCase()} dismissal`,
          description: data.error || "Request failed.",
        });
        return;
      }

      toast({
        variant: "success",
        title: decision === "APPROVE" ? "Dismissal approved" : "Dismissal rejected",
        description:
          decision === "APPROVE"
            ? "Finding dismissal approved and PR gate status queued for reconciliation."
            : "Finding dismissal rejected; the finding remains active and blocking.",
      });
      await refreshQueue(activeTab);
      router.refresh();
    } catch (err) {
      toast({
        variant: "destructive",
        title: "Review failed",
        description: err instanceof Error ? err.message : "Unexpected error",
      });
    } finally {
      setBusyId(null);
    }
  };

  const pendingCount = requests.filter((r) => r.state === "PENDING").length;

  return (
    <Card className="glass-card border-amber-500/20" data-testid="dismissal-approval-queue">
      <CardHeader className="pb-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <CardTitle className="text-base font-bold flex items-center gap-2">
              <Clock className="w-4 h-4 text-amber-400" aria-hidden="true" />
              Dismissal Approvals
              {pendingCount > 0 && (
                <Badge
                  variant="outline"
                  data-testid="dismissal-queue-pending-count"
                  className="font-mono text-[10px] border-amber-500/40 bg-amber-500/10 text-amber-300"
                >
                  {pendingCount} pending
                </Badge>
              )}
            </CardTitle>
            <CardDescription className="text-xs mt-1">
              Pending high-severity dismissals remain active and keep blocking the PR gate until a
              designated approver signs off.
            </CardDescription>
          </div>
          <div className="flex items-center gap-1 rounded-lg border border-foreground/10 p-0.5 bg-foreground/[0.02]">
            {STATE_TABS.map((tab) => (
              <Button
                key={tab}
                type="button"
                variant={activeTab === tab ? "secondary" : "ghost"}
                size="sm"
                onClick={() => handleTabChange(tab)}
                data-testid={`dismissal-queue-tab-${tab}`}
                className="h-7 px-2.5 text-[11px] font-mono"
              >
                {tab}
              </Button>
            ))}
          </div>
        </div>
      </CardHeader>

      <CardContent className="space-y-3">
        {loading ? (
          <p className="text-xs text-muted-foreground font-mono">Loading approval requests...</p>
        ) : requests.length === 0 ? (
          <p className="text-xs text-muted-foreground" data-testid="dismissal-queue-empty">
            No {activeTab === "ALL" ? "" : activeTab.toLowerCase() + " "}dismissal approval
            requests.
          </p>
        ) : (
          requests.map((req) => {
            const requesterLabel =
              req.requestedBy?.name ||
              req.requestedBy?.codename ||
              req.requestedBy?.email ||
              req.requestedById;
            return (
              <div
                key={req.id}
                data-testid={`dismissal-request-${req.id}`}
                className="rounded-xl border border-foreground/10 bg-foreground/[0.02] p-4 space-y-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <Badge
                      variant="outline"
                      className="font-mono text-[10px] border-red-500/30 bg-red-500/10 text-red-400"
                    >
                      <ShieldAlert className="w-3 h-3 me-1" aria-hidden="true" />
                      {req.findingSeverity}
                    </Badge>
                    <span className="font-semibold text-foreground">{req.repositoryFullName}</span>
                    <span className="font-mono text-muted-foreground">
                      {req.fingerprint.slice(0, 12)}
                    </span>
                    <Badge variant="outline" className="font-mono text-[10px]">
                      {req.requestedStatus}
                      {req.dismissalReason ? ` · ${req.dismissalReason}` : ""}
                    </Badge>
                  </div>
                  <Badge
                    variant="outline"
                    data-testid={`dismissal-request-state-${req.id}`}
                    className={`font-mono text-[10px] ${
                      req.state === "APPROVED"
                        ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
                        : req.state === "REJECTED"
                          ? "border-red-500/30 bg-red-500/10 text-red-400"
                          : "border-amber-500/30 bg-amber-500/10 text-amber-300"
                    }`}
                  >
                    {req.state}
                  </Badge>
                </div>

                <div className="text-xs text-muted-foreground flex flex-wrap items-center gap-x-3 gap-y-1">
                  <span>
                    Requested by <strong className="text-foreground">{requesterLabel}</strong>
                  </span>
                  <TimeAgo date={req.createdAt} />
                  {req.requestNote && (
                    <span className="italic text-foreground/80">
                      &ldquo;{req.requestNote}&rdquo;
                    </span>
                  )}
                </div>

                {req.state === "PENDING" ? (
                  req.canReview ? (
                    <div className="space-y-2 pt-1">
                      <Textarea
                        rows={2}
                        placeholder="Add an approval or rejection comment (recorded in audit log)..."
                        value={comments[req.id] ?? ""}
                        onChange={(e) =>
                          setComments((prev) => ({ ...prev, [req.id]: e.target.value }))
                        }
                        disabled={busyId === req.id}
                        data-testid={`dismissal-review-comment-${req.id}`}
                        className="text-xs"
                      />
                      <div className="flex flex-wrap items-center gap-2">
                        <Button
                          type="button"
                          size="sm"
                          disabled={busyId === req.id}
                          onClick={() => submitReview(req.id, "APPROVE")}
                          data-testid={`dismissal-approve-btn-${req.id}`}
                          className="gap-1.5 bg-emerald-600 hover:bg-emerald-700 text-white"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                          Approve Dismissal
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          disabled={busyId === req.id}
                          onClick={() => submitReview(req.id, "REJECT")}
                          data-testid={`dismissal-reject-btn-${req.id}`}
                          className="gap-1.5 border-red-500/30 text-red-400 hover:bg-red-500/10"
                        >
                          <XCircle className="w-3.5 h-3.5" aria-hidden="true" />
                          Reject
                        </Button>
                      </div>
                    </div>
                  ) : (
                    <div
                      data-testid={`dismissal-cannot-review-${req.id}`}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-foreground/10 bg-foreground/[0.03] px-2.5 py-1.5 text-xs text-muted-foreground"
                    >
                      <Lock className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                      <span>
                        {req.cannotReviewReason || "Another designated approver must review this."}
                      </span>
                    </div>
                  )
                ) : (
                  req.reviewComment && (
                    <div className="text-xs text-muted-foreground">
                      Reviewer comment: <span className="text-foreground">{req.reviewComment}</span>
                    </div>
                  )
                )}
              </div>
            );
          })
        )}
      </CardContent>
    </Card>
  );
}
