"use client";

import React, { useCallback, useEffect, useId, useMemo, useState } from "react";
import Link from "next/link";
import * as DialogPrimitive from "@radix-ui/react-dialog";
import {
  Sparkles,
  X,
  ExternalLink,
  History,
  CheckCircle2,
  ShieldCheck,
  Wrench,
  Zap,
  Tag,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import {
  compareVersions,
  type ChangelogCategory,
  type ChangelogEntry,
  type WhatsNewState,
} from "@/lib/changelog";

export interface WhatsNewPanelProps {
  initialState?: WhatsNewState;
  onMarkRead?: (version: string) => Promise<void> | void;
}

const DEFAULT_WHATS_NEW_STATE: WhatsNewState = {
  latestVersion: "0.0.0",
  lastSeenVersion: null,
  unreadEntries: [],
  unreadCount: 0,
  hasUnread: false,
  shouldInitializeBaseline: false,
};

function getCategoryMeta(category: ChangelogCategory): {
  label: string;
  badgeClass: string;
  icon: React.ReactNode;
} {
  switch (category) {
    case "rule":
      return {
        label: "New Rule",
        badgeClass: "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30",
        icon: <ShieldCheck className="w-3 h-3" aria-hidden="true" />,
      };
    case "security":
      return {
        label: "Security",
        badgeClass:
          "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30",
        icon: <ShieldCheck className="w-3 h-3" aria-hidden="true" />,
      };
    case "feature":
      return {
        label: "Feature",
        badgeClass: "bg-primary/15 text-primary border-primary/30",
        icon: <Zap className="w-3 h-3" aria-hidden="true" />,
      };
    case "fix":
      return {
        label: "Fix",
        badgeClass: "bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/30",
        icon: <Wrench className="w-3 h-3" aria-hidden="true" />,
      };
    default:
      return {
        label: "Improvement",
        badgeClass: "bg-muted text-muted-foreground border-border",
        icon: <Tag className="w-3 h-3" aria-hidden="true" />,
      };
  }
}

function EntryDocsLink({ entry }: { entry: ChangelogEntry }) {
  const isExternal = /^https?:\/\//i.test(entry.docsUrl);
  const label = entry.docsLabel || "Read docs";

  if (isExternal) {
    return (
      <a
        href={entry.docsUrl}
        target="_blank"
        rel="noopener noreferrer"
        className="inline-flex items-center gap-1.5 text-xs font-semibold text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
      >
        <span>{label}</span>
        <ExternalLink className="w-3 h-3 shrink-0" aria-hidden="true" />
      </a>
    );
  }

  return (
    <Link
      href={entry.docsUrl}
      className="inline-flex items-center gap-1.5 text-xs font-semibold text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
    >
      <span>{label}</span>
      <ExternalLink className="w-3 h-3 shrink-0" aria-hidden="true" />
    </Link>
  );
}

export function WhatsNewPanel({ initialState, onMarkRead }: WhatsNewPanelProps) {
  const [fetchedState, setFetchedState] = useState<WhatsNewState | null>(null);
  const resolvedInitial = initialState ?? fetchedState ?? DEFAULT_WHATS_NEW_STATE;
  const [open, setOpen] = useState(false);
  const [markedForVersion, setMarkedForVersion] = useState<string | null>(null);
  const [displayedEntries, setDisplayedEntries] = useState<ChangelogEntry[]>([]);

  useEffect(() => {
    if (initialState !== undefined) return;
    let cancelled = false;
    fetch("/api/changelog/whats-new")
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!cancelled && data && typeof data.latestVersion === "string") {
          setFetchedState({
            latestVersion: data.latestVersion,
            lastSeenVersion: data.lastSeenVersion ?? null,
            unreadEntries: Array.isArray(data.unreadEntries) ? data.unreadEntries : [],
            unreadCount: Number(data.unreadCount ?? 0),
            hasUnread: Boolean(data.hasUnread),
            shouldInitializeBaseline: Boolean(data.shouldInitializeBaseline),
          });
        }
      })
      .catch(() => {
        // Non-fatal when API is unavailable in standalone renders
      });
    return () => {
      cancelled = true;
    };
  }, [initialState]);

  const titleId = useId();
  const descriptionId = useId();

  const isUnreadCleared =
    markedForVersion !== null &&
    compareVersions(markedForVersion, resolvedInitial.latestVersion) >= 0;
  const unreadEntries = useMemo(
    () => (isUnreadCleared ? [] : resolvedInitial.unreadEntries),
    [isUnreadCleared, resolvedInitial.unreadEntries],
  );
  const unreadCount = unreadEntries.length;
  const hasUnread = unreadCount > 0;
  const latestVersion = resolvedInitial.latestVersion;

  const persistMarkAsRead = useCallback(
    async (version: string) => {
      if (onMarkRead) {
        await onMarkRead(version);
        return;
      }
      try {
        await fetch("/api/changelog/read", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ version }),
        });
      } catch {
        // Non-fatal: UI already cleared optimistically
      }
    },
    [onMarkRead],
  );

  const handleOpenChange = useCallback(
    (nextOpen: boolean) => {
      setOpen(nextOpen);
      if (nextOpen) {
        if (unreadEntries.length > 0) {
          setDisplayedEntries(unreadEntries);
          setMarkedForVersion(latestVersion);
          void persistMarkAsRead(latestVersion);
        } else {
          setDisplayedEntries([]);
        }
      }
    },
    [unreadEntries, latestVersion, persistMarkAsRead],
  );

  const triggerAriaLabel = hasUnread
    ? `What's new (${unreadCount} unread update${unreadCount === 1 ? "" : "s"})`
    : "What's new";

  return (
    <DialogPrimitive.Root open={open} onOpenChange={handleOpenChange}>
      <DialogPrimitive.Trigger asChild>
        <button
          type="button"
          className="relative w-11 h-11 min-w-[44px] min-h-[44px] flex items-center justify-center rounded-full text-muted-foreground hover:text-foreground hover:bg-foreground/5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          title="What's new"
          aria-label={triggerAriaLabel}
          data-testid="whats-new-trigger"
        >
          <Sparkles className="w-4 h-4" aria-hidden="true" />
          {hasUnread && (
            <span
              data-testid="whats-new-unread-indicator"
              aria-hidden="true"
              className="absolute top-1.5 end-1.5 flex h-4 min-w-[16px] items-center justify-center rounded-full bg-primary px-1 text-[10px] font-bold leading-none text-primary-foreground shadow-sm"
            >
              {unreadCount > 9 ? "9+" : unreadCount}
            </span>
          )}
        </button>
      </DialogPrimitive.Trigger>

      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="fixed inset-0 z-50 bg-black/60 backdrop-blur-xs data-[state=open]:animate-in data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=open]:fade-in-0" />
        <DialogPrimitive.Content
          aria-modal="true"
          aria-labelledby={titleId}
          aria-describedby={descriptionId}
          data-testid="whats-new-panel"
          className="fixed inset-y-0 end-0 z-50 flex h-full w-full max-w-md flex-col border-s border-border bg-background text-foreground shadow-xl outline-none data-[state=open]:animate-in data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=open]:fade-in-0"
        >
          {/* Header */}
          <div className="flex items-start justify-between gap-3 border-b border-border px-5 py-4">
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-primary shrink-0" aria-hidden="true" />
                <DialogPrimitive.Title id={titleId} className="text-base font-bold tracking-tight">
                  What&apos;s New
                </DialogPrimitive.Title>
                {latestVersion && latestVersion !== "0.0.0" && (
                  <Badge variant="outline" className="font-mono text-[11px]">
                    v{latestVersion}
                  </Badge>
                )}
              </div>
              <DialogPrimitive.Description
                id={descriptionId}
                className="mt-1 text-xs text-muted-foreground"
              >
                {displayedEntries.length > 0
                  ? `${displayedEntries.length} new release update${displayedEntries.length === 1 ? "" : "s"} since your last visit.`
                  : "Recent rules, scanner capabilities, and platform updates."}
              </DialogPrimitive.Description>
            </div>

            <DialogPrimitive.Close
              type="button"
              aria-label="Close What's new panel"
              data-testid="whats-new-close"
              className="w-9 h-9 min-w-[36px] min-h-[36px] flex items-center justify-center rounded-md text-muted-foreground hover:text-foreground hover:bg-muted transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              <X className="w-4 h-4" aria-hidden="true" />
            </DialogPrimitive.Close>
          </div>

          {/* Body */}
          <div className="flex-1 overflow-y-auto px-5 py-4">
            {displayedEntries.length > 0 ? (
              <ul className="space-y-4" aria-label="New changelog entries">
                {displayedEntries.map((entry) => {
                  const categoryMeta = getCategoryMeta(entry.category);
                  return (
                    <li
                      key={entry.id}
                      data-testid={`whats-new-entry-${entry.version}`}
                      className="rounded-lg border border-border bg-card p-4 space-y-2.5"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <Badge variant="secondary" className="font-mono text-xs">
                            v{entry.version}
                          </Badge>
                          <span
                            className={cn(
                              "inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-medium",
                              categoryMeta.badgeClass,
                            )}
                          >
                            {categoryMeta.icon}
                            {categoryMeta.label}
                          </span>
                        </div>
                        <time
                          dateTime={entry.date}
                          className="text-xs font-mono text-muted-foreground"
                        >
                          {entry.date}
                        </time>
                      </div>

                      <h3 className="text-sm font-semibold leading-snug text-foreground">
                        {entry.title}
                      </h3>
                      <p className="text-xs leading-relaxed text-muted-foreground">
                        {entry.summary}
                      </p>

                      {entry.highlights && entry.highlights.length > 0 && (
                        <ul className="space-y-1 ps-4 list-disc text-xs text-muted-foreground">
                          {entry.highlights.map((highlight, idx) => (
                            <li key={idx}>{highlight}</li>
                          ))}
                        </ul>
                      )}

                      <div className="pt-1">
                        <EntryDocsLink entry={entry} />
                      </div>
                    </li>
                  );
                })}
              </ul>
            ) : (
              <div
                data-testid="whats-new-caught-up"
                className="flex flex-col items-center justify-center rounded-lg border border-dashed border-border bg-muted/20 px-5 py-10 text-center"
              >
                <CheckCircle2 className="w-8 h-8 text-emerald-500 mb-3" aria-hidden="true" />
                <p className="text-sm font-semibold text-foreground">You&apos;re all caught up</p>
                <p className="mt-1 text-xs text-muted-foreground max-w-xs">
                  {latestVersion && latestVersion !== "0.0.0"
                    ? `You have seen all updates through v${latestVersion}. Browse the full history to explore past rules and features.`
                    : "Browse the full changelog history to review recent rules and features."}
                </p>
              </div>
            )}
          </div>

          {/* Footer */}
          <div className="border-t border-border px-5 py-3 flex items-center justify-between gap-3 bg-muted/20">
            <Link
              href="/dashboard/whats-new"
              onClick={() => setOpen(false)}
              data-testid="whats-new-full-history-link"
              className="inline-flex items-center gap-2 text-xs font-semibold text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm py-1"
            >
              <History className="w-3.5 h-3.5" aria-hidden="true" />
              <span>View full history</span>
            </Link>
            <DialogPrimitive.Close
              type="button"
              className="px-3 py-1.5 rounded-md border border-border text-xs font-medium text-muted-foreground hover:text-foreground hover:bg-muted transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              Close
            </DialogPrimitive.Close>
          </div>
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  );
}
