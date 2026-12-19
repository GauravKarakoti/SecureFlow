"use client";

import React, { useState } from "react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { TimeAgo } from "@/components/time-ago";
import type { WebhookSecuritySummary } from "@/lib/security/webhook-rejection-events";
import { ShieldAlert, ShieldCheck, AlertTriangle, Hash, Clock, RefreshCw } from "lucide-react";

export interface SecurityEventsClientProps {
  initialSummary: WebhookSecuritySummary;
}

export default function SecurityEventsClient({ initialSummary }: SecurityEventsClientProps) {
  const [summary, setSummary] = useState<WebhookSecuritySummary>(initialSummary);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [refreshError, setRefreshError] = useState<string | null>(null);

  const handleRefresh = async () => {
    setIsRefreshing(true);
    setRefreshError(null);
    try {
      const response = await fetch("/api/admin/security/events", {
        method: "GET",
        cache: "no-store",
      });
      const body = await response.json().catch(() => null);
      if (!response.ok || !body) {
        setRefreshError(body?.error || "Failed to refresh security events.");
        return;
      }
      setSummary(body as WebhookSecuritySummary);
    } catch (err) {
      setRefreshError(err instanceof Error ? err.message : "Failed to refresh security events.");
    } finally {
      setIsRefreshing(false);
    }
  };

  return (
    <div className="space-y-8 animate-in fade-in slide-in-from-bottom-2 duration-500">
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <div className="w-8 h-8 rounded-md bg-red-500/10 border border-red-500/30 flex items-center justify-center">
              <ShieldAlert className="w-4 h-4 text-red-400" />
            </div>
            <h1 className="text-3xl font-bold tracking-tight">Security Events</h1>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {summary.thresholdExceeded ? (
              <Badge
                variant="outline"
                data-testid="probing-alert-badge"
                className="border-red-500/40 bg-red-500/10 text-red-400"
              >
                <AlertTriangle className="w-3.5 h-3.5 mr-1.5" />
                Probing Alert Threshold Exceeded (&ge; {summary.thresholdConfig.threshold} in{" "}
                {summary.thresholdConfig.windowSeconds}s)
              </Badge>
            ) : (
              <Badge
                variant="outline"
                data-testid="probing-status-badge"
                className="border-emerald-500/40 bg-emerald-500/10 text-emerald-400"
              >
                <ShieldCheck className="w-3.5 h-3.5 mr-1.5" />
                {summary.thresholdConfig.enabled
                  ? `Alert threshold: ${summary.thresholdConfig.threshold} / ${summary.thresholdConfig.windowSeconds}s`
                  : "Alert threshold disabled"}
              </Badge>
            )}

            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={handleRefresh}
              disabled={isRefreshing}
              data-testid="refresh-security-events-button"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 mr-1.5 ${isRefreshing ? "animate-spin" : ""}`}
                aria-hidden="true"
              />
              {isRefreshing ? "Refreshing..." : "Refresh"}
            </Button>
          </div>
        </div>
        <p className="text-muted-foreground text-sm">
          Rejected GitHub webhook signature attempts logged with one-way hashed sources to detect
          unauthorized probing without storing request payloads or raw client IPs.
        </p>
        {refreshError && (
          <p className="text-xs text-red-400" role="alert" data-testid="security-events-error">
            {refreshError}
          </p>
        )}
      </div>

      {/* Summary Metrics */}
      <div className="grid gap-4 md:grid-cols-3">
        <Card className="glass-card border-red-500/20" data-testid="metric-rejections-24h">
          <CardHeader className="pb-2">
            <CardDescription className="uppercase tracking-wider text-xs font-semibold">
              Rejected Signatures (24h)
            </CardDescription>
            <CardTitle className="text-3xl font-black text-red-400">{summary.total24h}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            Invalid or missing <code className="text-foreground">x-hub-signature-256</code> attempts
            in the last 24 hours.
          </CardContent>
        </Card>

        <Card className="glass-card" data-testid="metric-rejections-7d">
          <CardHeader className="pb-2">
            <CardDescription className="uppercase tracking-wider text-xs font-semibold">
              Rejected Signatures (7d)
            </CardDescription>
            <CardTitle className="text-3xl font-black">{summary.total7d}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            Total recorded signature failures over the last 7 days ({summary.totalAllTime}{" "}
            all-time).
          </CardContent>
        </Card>

        <Card className="glass-card" data-testid="metric-unique-sources">
          <CardHeader className="pb-2">
            <CardDescription className="uppercase tracking-wider text-xs font-semibold">
              Unique Hashed Sources (24h)
            </CardDescription>
            <CardTitle className="text-3xl font-black">{summary.uniqueSources24h}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            Distinct one-way hashed source addresses seen in the past 24 hours.
          </CardContent>
        </Card>
      </div>

      {/* Recent Rejected Signature Events Table */}
      <Card className="glass-card">
        <CardHeader>
          <CardTitle className="text-lg font-bold flex items-center gap-2">
            <Clock className="w-4 h-4 text-primary" />
            Recent Signature Rejection Events
          </CardTitle>
          <CardDescription>
            Timestamp, one-way hashed source, and rejection reason only — payload bodies are never
            persisted.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {summary.recentEvents.length === 0 ? (
            <div
              data-testid="security-events-empty"
              className="rounded-lg border border-dashed border-border/60 p-8 text-center text-sm text-muted-foreground"
            >
              No rejected GitHub webhook signature events recorded.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm" data-testid="security-events-table">
                <thead>
                  <tr className="border-b border-border/50 text-left text-xs uppercase tracking-wider text-muted-foreground">
                    <th className="py-2 pr-4">Time</th>
                    <th className="py-2 pr-4">Hashed Source</th>
                    <th className="py-2 pr-4">Reason</th>
                    <th className="py-2 pr-4">Event</th>
                    <th className="py-2">Delivery ID</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/30">
                  {summary.recentEvents.map((evt) => (
                    <tr key={evt.id} data-testid={`security-event-row-${evt.id}`}>
                      <td className="py-2.5 pr-4 whitespace-nowrap text-xs text-muted-foreground">
                        <TimeAgo date={evt.createdAt} />
                      </td>
                      <td className="py-2.5 pr-4 font-mono text-xs">
                        <span className="inline-flex items-center gap-1">
                          <Hash className="w-3 h-3 text-muted-foreground" />
                          {evt.sourceHash}
                        </span>
                      </td>
                      <td className="py-2.5 pr-4">
                        <Badge
                          variant="outline"
                          className="font-mono text-[11px] border-red-500/30 text-red-400"
                        >
                          {evt.reason}
                        </Badge>
                      </td>
                      <td className="py-2.5 pr-4 font-mono text-xs text-muted-foreground">
                        {evt.eventType || "unknown"}
                      </td>
                      <td className="py-2.5 font-mono text-xs text-muted-foreground">
                        {evt.deliveryId || "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
