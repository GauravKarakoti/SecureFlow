"use client";

import React, { useCallback, useMemo, useState } from "react";
import { toast } from "sonner";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Calendar, Check, Copy, Download, RefreshCw, ShieldAlert, Trash2 } from "lucide-react";

export interface RemediationCalendarDialogProps {
  repositories: Array<{ id: string; fullName: string }>;
  defaultRepositoryId?: string;
  defaultOwnerFilter?: string;
}

interface TokenStatusResponse {
  hasToken: boolean;
  tokenPrefix: string | null;
  createdAt: string | null;
}

function buildFeedQuery(repositoryId: string, ownerFilter: string): string {
  const params = new URLSearchParams();
  if (repositoryId && repositoryId !== "ALL") {
    params.set("repositoryId", repositoryId);
  }
  if (ownerFilter && ownerFilter !== "ALL") {
    params.set("owner", ownerFilter);
  }
  return params.toString();
}

export default function RemediationCalendarDialog({
  repositories,
  defaultRepositoryId = "ALL",
  defaultOwnerFilter = "ALL",
}: RemediationCalendarDialogProps) {
  const [open, setOpen] = useState(false);
  const [repositoryId, setRepositoryId] = useState(defaultRepositoryId);
  const [ownerFilter, setOwnerFilter] = useState(defaultOwnerFilter);
  const [status, setStatus] = useState<TokenStatusResponse | null>(null);
  const [rawToken, setRawToken] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);

  const loadTokenStatus = useCallback(async () => {
    try {
      const res = await fetch("/api/findings/calendar/token");
      if (!res.ok) return;
      const data = (await res.json()) as TokenStatusResponse;
      setStatus(data);
    } catch {
      // Non-fatal in offline/test contexts
    }
  }, []);

  const handleOpenChange = useCallback(
    (nextOpen: boolean) => {
      setOpen(nextOpen);
      if (nextOpen) {
        setRepositoryId(defaultRepositoryId);
        setOwnerFilter(defaultOwnerFilter);
        void loadTokenStatus();
      }
    },
    [defaultRepositoryId, defaultOwnerFilter, loadTokenStatus],
  );

  const filterQuery = useMemo(
    () => buildFeedQuery(repositoryId, ownerFilter),
    [repositoryId, ownerFilter],
  );

  const downloadHref = useMemo(() => {
    const params = new URLSearchParams(filterQuery);
    params.set("download", "1");
    return `/api/findings/calendar?${params.toString()}`;
  }, [filterQuery]);

  const feedUrl = useMemo(() => {
    if (!rawToken) return null;
    const origin =
      typeof window !== "undefined" && window.location?.origin ? window.location.origin : "";
    const params = new URLSearchParams(filterQuery);
    params.set("token", rawToken);
    return `${origin}/api/findings/calendar?${params.toString()}`;
  }, [rawToken, filterQuery]);

  const handleGenerateOrRegenerate = async () => {
    setBusy(true);
    try {
      const res = await fetch("/api/findings/calendar/token", { method: "POST" });
      if (!res.ok) {
        throw new Error("Could not generate calendar feed token.");
      }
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
      toast.error(err instanceof Error ? err.message : "Failed to generate feed token.");
    } finally {
      setBusy(false);
    }
  };

  const handleRevoke = async () => {
    setBusy(true);
    try {
      const res = await fetch("/api/findings/calendar/token", { method: "DELETE" });
      if (!res.ok) {
        throw new Error("Could not revoke calendar feed token.");
      }
      setRawToken(null);
      setStatus({ hasToken: false, tokenPrefix: null, createdAt: null });
      toast.info("Calendar feed URL revoked. Existing subscriptions will stop updating.");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to revoke feed token.");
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
      toast.success("Calendar feed URL copied.");
    } catch {
      toast.error("Failed to copy feed URL.");
    }
  };

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogTrigger asChild>
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="gap-2 min-h-[44px]"
          data-testid="calendar-feed-button"
        >
          <Calendar className="h-4 w-4" aria-hidden="true" />
          Calendar (.ics)
        </Button>
      </DialogTrigger>

      <DialogContent className="max-w-xl" data-testid="remediation-calendar-dialog">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Calendar className="h-5 w-5 text-primary" aria-hidden="true" />
            Remediation Due-Date Calendar
          </DialogTitle>
          <DialogDescription>
            Download a static `.ics` file or subscribe in Google Calendar, Outlook, or Apple
            Calendar. Events omit code snippets and secret values, and completed findings drop out
            automatically.
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label htmlFor="cal-repo-filter" className="text-xs font-medium">
                Repository Filter
              </label>
              <select
                id="cal-repo-filter"
                value={repositoryId}
                onChange={(e) => setRepositoryId(e.target.value)}
                className="h-9 w-full rounded-md border border-border bg-background px-2.5 text-xs"
              >
                <option value="ALL">All repositories</option>
                {repositories.map((repo) => (
                  <option key={repo.id} value={repo.id}>
                    {repo.fullName}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="cal-owner-filter" className="text-xs font-medium">
                Owner Filter
              </label>
              <select
                id="cal-owner-filter"
                value={ownerFilter}
                onChange={(e) => setOwnerFilter(e.target.value)}
                className="h-9 w-full rounded-md border border-border bg-background px-2.5 text-xs"
              >
                <option value="ALL">All owners</option>
                <option value="assigned_to_me">Assigned to me</option>
                <option value="unassigned">Unassigned only</option>
              </select>
            </div>
          </div>

          <div className="flex items-center justify-between gap-3 rounded-lg border border-border bg-muted/20 p-3">
            <div className="space-y-0.5">
              <p className="text-xs font-semibold">One-time Calendar Download</p>
              <p className="text-[11px] text-muted-foreground">
                Downloads an RFC 5545 `.ics` snapshot matching the filters above.
              </p>
            </div>
            <Button asChild size="sm" variant="outline" className="gap-1.5 shrink-0">
              <a href={downloadHref} download data-testid="download-ics-link">
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                Download .ics
              </a>
            </Button>
          </div>

          <div className="space-y-3 rounded-lg border border-border bg-muted/10 p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="space-y-0.5">
                <div className="text-xs font-semibold flex items-center gap-1.5">
                  <span>Private Subscribable Feed URL</span>
                  {status?.hasToken && (
                    <Badge variant="secondary" className="font-mono text-[10px]">
                      Active ({status.tokenPrefix}...)
                    </Badge>
                  )}
                </div>
                <p className="text-[11px] text-muted-foreground">
                  Paste this URL into Google Calendar (&ldquo;From URL&rdquo;), Outlook, or Apple
                  Calendar. Regenerating invalidates any previous URL.
                </p>
              </div>
            </div>

            {feedUrl ? (
              <div className="flex items-center gap-2">
                <Input
                  readOnly
                  value={feedUrl}
                  aria-label="Subscribable calendar feed URL"
                  data-testid="calendar-feed-url-input"
                  className="font-mono text-xs"
                />
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={handleCopy}
                  aria-label="Copy feed URL"
                >
                  {copied ? (
                    <Check className="h-3.5 w-3.5 text-emerald-500" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                </Button>
              </div>
            ) : status?.hasToken ? (
              <p className="text-[11px] text-muted-foreground flex items-center gap-1.5">
                <ShieldAlert className="h-3.5 w-3.5 text-amber-500 shrink-0" />A feed token is
                already active. Regenerate to reveal a fresh subscribable URL.
              </p>
            ) : null}

            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                size="sm"
                onClick={handleGenerateOrRegenerate}
                disabled={busy}
                data-testid="regenerate-calendar-token-button"
                className="gap-1.5 text-xs"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} />
                {status?.hasToken ? "Regenerate Feed URL" : "Generate Feed URL"}
              </Button>
              {status?.hasToken && (
                <Button
                  type="button"
                  size="sm"
                  variant="destructive"
                  onClick={handleRevoke}
                  disabled={busy}
                  data-testid="revoke-calendar-token-button"
                  className="gap-1.5 text-xs"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  Revoke Feed
                </Button>
              )}
            </div>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}
