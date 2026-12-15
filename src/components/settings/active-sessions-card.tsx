"use client";

import React, { useState } from "react";
import Link from "next/link";
import { signOut } from "next-auth/react";
import { toast } from "sonner";
import { Laptop, LogOut, ShieldCheck, Globe, Clock, ExternalLink } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { TimeAgo } from "@/components/time-ago";
import type { ActiveSessionView } from "@/lib/auth/sessions";

export interface ActiveSessionsCardProps {
  initialSessions?: ActiveSessionView[];
  showStandaloneLink?: boolean;
}

export default function ActiveSessionsCard({
  initialSessions = [],
  showStandaloneLink = true,
}: ActiveSessionsCardProps) {
  const [sessions, setSessions] = useState<ActiveSessionView[]>(initialSessions);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [isRevokingAll, setIsRevokingAll] = useState(false);

  const handleRevokeSession = async (sessionItem: ActiveSessionView) => {
    setRevokingId(sessionItem.id);
    try {
      const res = await fetch(`/api/settings/sessions/${encodeURIComponent(sessionItem.id)}`, {
        method: "DELETE",
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        toast.error(body?.error || "Failed to revoke session.");
        return;
      }

      setSessions((prev) => prev.filter((item) => item.id !== sessionItem.id));
      toast.success(
        sessionItem.isCurrent || body?.revokedCurrent
          ? "Current session signed out."
          : "Session revoked.",
      );

      if (sessionItem.isCurrent || body?.revokedCurrent) {
        await signOut({ callbackUrl: "/login" });
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to revoke session.");
    } finally {
      setRevokingId(null);
    }
  };

  const handleSignOutEverywhere = async () => {
    setIsRevokingAll(true);
    try {
      const res = await fetch("/api/settings/sessions/revoke-all", {
        method: "POST",
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        toast.error(body?.error || "Failed to sign out everywhere.");
        return;
      }

      setSessions([]);
      toast.success("Signed out from all active sessions.");
      await signOut({ callbackUrl: "/login" });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to sign out everywhere.");
    } finally {
      setIsRevokingAll(false);
    }
  };

  return (
    <Card className="glass-card" data-testid="active-sessions-card">
      <CardHeader className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <CardTitle className="flex items-center gap-2 text-lg font-bold">
            <Laptop className="w-5 h-5 text-primary" aria-hidden="true" />
            Active Sessions
          </CardTitle>
          <CardDescription>
            Review signed-in devices (approximate browser/OS, masked network prefix, created and
            last seen times) and revoke lost or unrecognized sessions.
          </CardDescription>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {showStandaloneLink && (
            <Link
              href="/dashboard/settings/sessions"
              className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground transition-colors mr-1"
            >
              Full view
              <ExternalLink className="w-3 h-3" aria-hidden="true" />
            </Link>
          )}
          <Button
            type="button"
            variant="destructive"
            size="sm"
            onClick={handleSignOutEverywhere}
            disabled={isRevokingAll || revokingId !== null}
            data-testid="sign-out-everywhere-button"
          >
            <LogOut className="w-3.5 h-3.5 mr-1.5" aria-hidden="true" />
            {isRevokingAll ? "Signing out..." : "Sign out everywhere"}
          </Button>
        </div>
      </CardHeader>

      <CardContent>
        {sessions.length === 0 ? (
          <div
            data-testid="active-sessions-empty"
            className="rounded-lg border border-dashed border-border/60 p-6 text-center text-sm text-muted-foreground"
          >
            No active tracked sessions recorded yet.
          </div>
        ) : (
          <div className="divide-y divide-border/40" data-testid="active-sessions-list">
            {sessions.map((item) => {
              const busy = revokingId === item.id || isRevokingAll;
              return (
                <div
                  key={item.id}
                  data-testid={`session-row-${item.id}`}
                  className="py-3.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3"
                >
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-sm text-foreground">{item.userAgent}</span>
                      {item.isCurrent && (
                        <Badge
                          variant="outline"
                          data-testid="current-session-badge"
                          className="border-emerald-500/40 bg-emerald-500/10 text-emerald-400 text-[11px]"
                        >
                          <ShieldCheck className="w-3 h-3 mr-1" aria-hidden="true" />
                          Current session
                        </Badge>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
                      {item.ipPrefix && (
                        <span className="inline-flex items-center gap-1 font-mono">
                          <Globe className="w-3 h-3" aria-hidden="true" />
                          {item.ipPrefix}
                        </span>
                      )}
                      <span className="inline-flex items-center gap-1">
                        <Clock className="w-3 h-3" aria-hidden="true" />
                        Created <TimeAgo date={item.createdAt} />
                      </span>
                      <span>
                        Last seen <TimeAgo date={item.lastSeenAt} />
                      </span>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 self-start sm:self-center">
                    <Button
                      type="button"
                      variant={item.isCurrent ? "secondary" : "outline"}
                      size="sm"
                      disabled={busy}
                      onClick={() => handleRevokeSession(item)}
                      data-testid={`revoke-session-${item.id}`}
                    >
                      {revokingId === item.id
                        ? "Revoking..."
                        : item.isCurrent
                          ? "Sign out"
                          : "Revoke"}
                    </Button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
