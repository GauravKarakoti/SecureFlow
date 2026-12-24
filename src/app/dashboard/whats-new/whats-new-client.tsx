"use client";

import React, { useMemo, useState } from "react";
import Link from "next/link";
import {
  Sparkles,
  ExternalLink,
  Search,
  ShieldCheck,
  Zap,
  Wrench,
  Tag,
  History,
} from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";
import { compareVersions, type ChangelogCategory, type ChangelogEntry } from "@/lib/changelog";

export interface WhatsNewHistoryClientProps {
  entries: ChangelogEntry[];
  latestVersion: string;
  lastSeenVersion: string | null;
}

const CATEGORY_OPTIONS: Array<{ value: "all" | ChangelogCategory; label: string }> = [
  { value: "all", label: "All Updates" },
  { value: "feature", label: "Features" },
  { value: "rule", label: "New Rules" },
  { value: "security", label: "Security" },
  { value: "improvement", label: "Improvements" },
  { value: "fix", label: "Fixes" },
];

function getCategoryStyle(category: ChangelogCategory): {
  label: string;
  badgeClass: string;
  icon: React.ReactNode;
} {
  switch (category) {
    case "rule":
      return {
        label: "New Rule",
        badgeClass: "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30",
        icon: <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />,
      };
    case "security":
      return {
        label: "Security",
        badgeClass:
          "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30",
        icon: <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />,
      };
    case "feature":
      return {
        label: "Feature",
        badgeClass: "bg-primary/15 text-primary border-primary/30",
        icon: <Zap className="w-3.5 h-3.5" aria-hidden="true" />,
      };
    case "fix":
      return {
        label: "Fix",
        badgeClass: "bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/30",
        icon: <Wrench className="w-3.5 h-3.5" aria-hidden="true" />,
      };
    default:
      return {
        label: "Improvement",
        badgeClass: "bg-muted text-muted-foreground border-border",
        icon: <Tag className="w-3.5 h-3.5" aria-hidden="true" />,
      };
  }
}

export default function WhatsNewHistoryClient({
  entries,
  latestVersion,
  lastSeenVersion,
}: WhatsNewHistoryClientProps) {
  const [selectedCategory, setSelectedCategory] = useState<"all" | ChangelogCategory>("all");
  const [searchQuery, setSearchQuery] = useState("");

  const filteredEntries = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return entries.filter((entry) => {
      if (selectedCategory !== "all" && entry.category !== selectedCategory) {
        return false;
      }
      if (!q) return true;
      const haystack = [entry.version, entry.title, entry.summary, ...(entry.highlights ?? [])]
        .join(" ")
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [entries, selectedCategory, searchQuery]);

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <header className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between border-b border-border pb-5">
        <div>
          <p className="text-xs font-bold uppercase tracking-[0.2em] text-primary flex items-center gap-1.5">
            <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
            Release Changelog
          </p>
          <h1 className="mt-1 text-2xl sm:text-3xl font-bold tracking-tight text-foreground">
            What&apos;s New in SecureFlow
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Full history of security rules, scanner enhancements, and platform releases.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <Badge variant="outline" className="font-mono text-xs">
            Latest: v{latestVersion}
          </Badge>
          {lastSeenVersion && (
            <Badge variant="secondary" className="font-mono text-xs">
              Seen: v{lastSeenVersion}
            </Badge>
          )}
        </div>
      </header>

      {/* Filter & Search Bar */}
      <section aria-label="Filter changelog history" className="space-y-3">
        <div className="relative">
          <label htmlFor="changelog-search" className="sr-only">
            Search changelog entries
          </label>
          <Search
            className="w-4 h-4 text-muted-foreground absolute start-3 top-1/2 -translate-y-1/2 pointer-events-none"
            aria-hidden="true"
          />
          <Input
            id="changelog-search"
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search rules, features, or versions..."
            className="ps-9"
          />
        </div>

        <div className="flex flex-wrap gap-2" role="group" aria-label="Filter by category">
          {CATEGORY_OPTIONS.map((opt) => {
            const active = selectedCategory === opt.value;
            return (
              <button
                key={opt.value}
                type="button"
                aria-pressed={active}
                onClick={() => setSelectedCategory(opt.value)}
                className={cn(
                  "px-3 py-1.5 rounded-full text-xs font-medium border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                  active
                    ? "bg-primary text-primary-foreground border-primary"
                    : "bg-card text-muted-foreground border-border hover:text-foreground hover:bg-muted",
                )}
              >
                {opt.label}
              </button>
            );
          })}
        </div>
      </section>

      {/* Full Changelog Timeline */}
      {filteredEntries.length > 0 ? (
        <ol className="space-y-4" aria-label="Changelog release history">
          {filteredEntries.map((entry, idx) => {
            const style = getCategoryStyle(entry.category);
            const isLatest = idx === 0 && entry.version === latestVersion;
            const isNewerThanLastSeen =
              Boolean(lastSeenVersion) && compareVersions(entry.version, lastSeenVersion!) > 0;
            const isExternal = /^https?:\/\//i.test(entry.docsUrl);

            return (
              <li key={entry.id} data-testid={`changelog-history-entry-${entry.version}`}>
                <Card>
                  <CardHeader className="pb-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge variant="secondary" className="font-mono text-xs">
                          v{entry.version}
                        </Badge>
                        <span
                          className={cn(
                            "inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-medium",
                            style.badgeClass,
                          )}
                        >
                          {style.icon}
                          {style.label}
                        </span>
                        {isLatest && (
                          <Badge className="text-[11px] bg-primary/15 text-primary border border-primary/30 hover:bg-primary/20">
                            Latest
                          </Badge>
                        )}
                        {isNewerThanLastSeen && (
                          <Badge variant="destructive" className="text-[11px]">
                            New
                          </Badge>
                        )}
                      </div>
                      <time
                        dateTime={entry.date}
                        className="text-xs font-mono text-muted-foreground"
                      >
                        {entry.date}
                      </time>
                    </div>
                    <CardTitle className="text-lg pt-1">{entry.title}</CardTitle>
                    <CardDescription className="text-sm text-muted-foreground leading-relaxed">
                      {entry.summary}
                    </CardDescription>
                  </CardHeader>

                  <CardContent className="space-y-3">
                    {entry.highlights && entry.highlights.length > 0 && (
                      <ul className="space-y-1.5 ps-5 list-disc text-sm text-muted-foreground">
                        {entry.highlights.map((highlight, hIdx) => (
                          <li key={hIdx}>{highlight}</li>
                        ))}
                      </ul>
                    )}

                    <div className="pt-1">
                      {isExternal ? (
                        <a
                          href={entry.docsUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1.5 text-xs font-semibold text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
                        >
                          <span>{entry.docsLabel || "Read documentation"}</span>
                          <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                        </a>
                      ) : (
                        <Link
                          href={entry.docsUrl}
                          className="inline-flex items-center gap-1.5 text-xs font-semibold text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
                        >
                          <span>{entry.docsLabel || "Read documentation"}</span>
                          <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                        </Link>
                      )}
                    </div>
                  </CardContent>
                </Card>
              </li>
            );
          })}
        </ol>
      ) : (
        <Card>
          <CardContent className="flex flex-col items-center justify-center py-12 text-center">
            <History className="w-8 h-8 text-muted-foreground mb-3" aria-hidden="true" />
            <p className="text-sm font-semibold text-foreground">No matching changelog entries</p>
            <p className="mt-1 text-xs text-muted-foreground">
              Try clearing your search filter or switching to All Updates.
            </p>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
