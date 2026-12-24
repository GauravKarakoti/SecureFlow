"use client";

import React, { useState } from "react";
import { toast } from "sonner";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Calendar, Check, Copy, RefreshCw, Trash2 } from "lucide-react";

export interface RemediationCalendarCardProps {
  initialStatus?: {
    hasToken: boolean;
    tokenPrefix: string | null;
    createdAt: string | null;
  };
}

export default function RemediationCalendarCard({
  initialStatus = { hasToken: false, tokenPrefix: null, createdAt: null },
}: RemediationCalendarCardProps) {
  const [status, setStatus] = useState(initialStatus);
  const [rawToken, setRawToken] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);

  const origin =
    typeof window !== "undefined" && window.location?.origin ? window.location.origin : "";
  const feedUrl = rawToken ? `${origin}/api/findings/calendar?token=${rawToken}` : null;

  const handleRegenerate = async () => {
    setBusy(true);
    try {
      const res = await fetch("/api/findings/calendar/token", { method: "POST" });
      if (!res.ok) throw new Error("Failed to generate calendar feed URL.");
      const data = (await res.json()) as {
        token: string;
        tokenPrefix: string;
        createdAt: string;
      };
      setRawToken(data.token);
      setStatus({
        hasToken: true,
        tokenPrefix: data.tokenPrefix,
        createdAt: data.createdAt,
      });
      toast.success("Private calendar feed URL generated.");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to generate feed URL.");
    } finally {
      setBusy(false);
    }
  };

  const handleRevoke = async () => {
    setBusy(true);
    try {
      const res = await fetch("/api/findings/calendar/token", { method: "DELETE" });
      if (!res.ok) throw new Error("Failed to revoke calendar feed URL.");
      setRawToken(null);
      setStatus({ hasToken: false, tokenPrefix: null, createdAt: null });
      toast.info("Calendar feed token revoked.");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to revoke feed URL.");
    } finally {
      setBusy(false);
    }
  };

  const handleCopy = async () => {
    if (!feedUrl) return;
    try {
      await navigator.clipboard.writeText(feedUrl);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
      toast.success("Feed URL copied to clipboard.");
    } catch {
      toast.error("Could not copy feed URL.");
    }
  };

  return (
    <Card id="remediation-calendar" data-testid="remediation-calendar-settings-card">
      <CardHeader>
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Calendar className="h-5 w-5 text-primary" aria-hidden="true" />
            <CardTitle className="text-lg">Remediation Calendar Feed (.ics)</CardTitle>
          </div>
          {status.hasToken ? (
            <Badge variant="secondary" className="font-mono text-xs">
              Active ({status.tokenPrefix}...)
            </Badge>
          ) : (
            <Badge variant="outline" className="text-xs text-muted-foreground">
              Not active
            </Badge>
          )}
        </div>
        <CardDescription>
          Subscribe to open finding remediation due dates in Google Calendar, Outlook, or Apple
          Calendar. Events exclude secret values and remove completed findings automatically.
        </CardDescription>
      </CardHeader>

      <CardContent className="space-y-4">
        {feedUrl && (
          <div className="flex items-center gap-2">
            <Input
              readOnly
              value={feedUrl}
              aria-label="Private calendar feed URL"
              data-testid="settings-calendar-feed-url"
              className="font-mono text-xs"
            />
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={handleCopy}
              aria-label="Copy calendar feed URL"
            >
              {copied ? (
                <Check className="h-4 w-4 text-emerald-500" />
              ) : (
                <Copy className="h-4 w-4" />
              )}
            </Button>
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            size="sm"
            onClick={handleRegenerate}
            disabled={busy}
            data-testid="settings-regenerate-calendar-token"
            className="gap-1.5"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} />
            {status.hasToken ? "Regenerate Feed URL" : "Generate Feed URL"}
          </Button>
          {status.hasToken && (
            <Button
              type="button"
              size="sm"
              variant="destructive"
              onClick={handleRevoke}
              disabled={busy}
              data-testid="settings-revoke-calendar-token"
              className="gap-1.5"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Revoke Feed
            </Button>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
