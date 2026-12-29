"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import CountUp from "react-countup";
import { Badge } from "@/components/ui/badge";
import { Checkbox } from "@/components/ui/checkbox";
import {
  ShieldAlert,
  ShieldCheck,
  Info,
  CheckCircle2,
  AlertOctagon,
  AlertTriangle,
  Terminal,
  Download,
  ExternalLink,
  FileText,
  Clock,
  AlertCircle,
  X,
  MessageSquare,
  UserCheck,
  GitPullRequest,
  MinusCircle,
  RefreshCw,
} from "lucide-react";
import CreateIssueDialog from "@/components/findings/create-issue-dialog";
import ReportDetectorIssueDialog from "@/components/findings/report-detector-issue-dialog";
import CopyFindingSummaryButton from "@/components/findings/copy-finding-summary-button";
import RemediationCalendarDialog from "@/components/findings/remediation-calendar-dialog";
import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { Button } from "@/components/ui/button";
import { calculateHeistRiskScore, calculateVaultIntegrity } from "@/lib/reports/shareable-report";
import {
  Accordion,
  AccordionContent,
  AccordionItem,
  AccordionTrigger,
} from "@/components/ui/accordion";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { SeverityBadge } from "@/components/ui/severity-badge";
import { CweBadge } from "@/components/ui/cwe-badge";
import { OwaspBadge } from "@/components/ui/owasp-badge";
import { resolveOwaspCategory } from "@/lib/owasp";
import { ConfidenceBadge } from "@/components/ui/confidence-badge";
import StreamingExplanation from "@/components/streaming-explanation";
import FindingTriageControls, { BulkTriageBar } from "./finding-triage-controls";
import FindingAssigneeSelect from "./finding-assignee-select";
import BulkRemediationBar from "./bulk-remediation-bar";
import FindingsPagination from "./findings-pagination";
import FindingsToolbar from "./findings-toolbar";
import FindingAudioPlayer from "@/components/findings/finding-audio-player";
import { SbomReportCard } from "@/components/findings/sbom-report-card"; // [NEW] Import SBOM Card
import SecretHistoryRewriteCard from "@/components/findings/secret-history-rewrite-card";
import DismissalApprovalQueue from "@/components/findings/dismissal-approval-queue";
import type { DismissalApprovalRequestDto } from "@/lib/triage/approval-workflow";
import type { TriageStatus, DismissalReason } from "@/lib/actions/triage";
import {
  getUserFindings,
  type FindingFilterOptions,
  type FindingRow,
  type FindingsStats,
} from "@/lib/actions/findings";
import type { SbomScanResult } from "@/types/sbom"; // [NEW] Import SBOM Type
import { TimeAgo } from "@/components/time-ago";
import { formatAgeDays } from "@/lib/findings/age";
import { maskSecrets } from "@/lib/armor/secret-masking";
import { fromSearchParams, parseSort } from "@/lib/findings/query";
import type { SavedViewDto } from "@/lib/actions/saved-views";
import { detectFileLanguage } from "@/lib/scanner/language-detector";
import {
  formatRiskSignalsSummary,
  resolveFindingRiskAssessment,
} from "@/lib/scanner/finding-risk-score";
import {
  FindingsColumnsMenu,
  FindingsTablePreferencesProvider,
  useFindingsTablePreferences,
} from "./findings-columns-menu";
import { useTranslations } from "@/components/i18n-provider";

const TRIAGE_LABELS: Record<string, string> = {
  OPEN: "Open",
  DISMISSED: "Dismissed",
  RESOLVED: "Resolved",
  FALSE_POSITIVE: "False positive (legacy)",
  IGNORED: "Ignored (legacy)",
  PENDING_APPROVAL: "Pending approval",
};

/**
 * `findings` was typed `any[]`, so the page's data contract lived only in the
 * shape of the object the server component happened to build. `FindingRow` is
 * that contract, exported from the action module that produces it.
 */
interface FindingsClientProps {
  findings: FindingRow[];
  stats: FindingsStats;
  filterOptions: FindingFilterOptions;
  page: number;
  pageSize: number;
  total: number;
  totalIsApproximate?: boolean;
  totalPages: number;
  nextCursor?: string | null;
  prevCursor?: string | null;
  hasNextPage?: boolean;
  hasPreviousPage?: boolean;
  sbomReport?: SbomScanResult | null; // [NEW] Optional SBOM Report prop
  savedViews?: SavedViewDto[];
  userId?: string | null;
  initialDismissalApprovals?: DismissalApprovalRequestDto[];
  dismissalApprovalPolicyEnabled?: boolean;
}

export default function FindingsClient(props: FindingsClientProps) {
  return (
    <FindingsTablePreferencesProvider userId={props.userId}>
      <FindingsClientInner {...props} />
    </FindingsTablePreferencesProvider>
  );
}

function FindingsClientInner({
  findings,
  stats,
  filterOptions,
  page,
  pageSize,
  total,
  totalIsApproximate,
  totalPages,
  nextCursor,
  prevCursor,
  hasNextPage,
  hasPreviousPage,
  sbomReport, // [NEW] Destructure SBOM report
  savedViews = [],
  initialDismissalApprovals = [],
  dismissalApprovalPolicyEnabled = false,
}: FindingsClientProps) {
  const [prevFindings, setPrevFindings] = useState(findings);
  const [displayedFindings, setDisplayedFindings] = useState<FindingRow[]>(findings);
  const [cursor, setCursor] = useState<string | null | undefined>(nextCursor);
  const [isLoadingMore, setIsLoadingMore] = useState(false);
  const [isPageLoading, setIsPageLoading] = useState(false);
  const [nowMs] = useState(() => Date.now());

  if (findings !== prevFindings) {
    setPrevFindings(findings);
    setDisplayedFindings(findings);
    setCursor(nextCursor);
    if (isPageLoading) {
      setIsPageLoading(false);
    }
  }

  // Bulk triage (#732). Selection is keyed by finding id, but each selected
  // finding resolves to a (repositoryId, fingerprint) target for the action.
  const [bulkMode, setBulkMode] = useState(false);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const { preferences } = useFindingsTablePreferences();

  // Export every finding matching the current filters, not just this page:
  // `/api/findings/export` reads the same query string as this page and streams
  // the full result. Paging parameters are dropped because the export has none.
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const hasFilters = Boolean(
    searchParams?.get("q") ||
    searchParams?.get("severity") ||
    searchParams?.get("type") ||
    searchParams?.get("status") ||
    searchParams?.get("repo") ||
    searchParams?.get("from") ||
    searchParams?.get("to") ||
    searchParams?.get("tab") ||
    searchParams?.get("tag") ||
    searchParams?.get("path") ||
    searchParams?.get("pathPrefix"),
  );

  const [selectedBaselineRepoId, setSelectedBaselineRepoId] = useState<string>(
    () => searchParams?.get("repo") || filterOptions.repositories[0]?.id || "",
  );
  const [isRerunningBaseline, setIsRerunningBaseline] = useState(false);
  const [baselineRerunStatus, setBaselineRerunStatus] = useState<{
    type: "success" | "error";
    message: string;
  } | null>(null);

  const activeBaselineRepoId =
    searchParams?.get("repo") || selectedBaselineRepoId || filterOptions.repositories[0]?.id || "";

  const handleRerunBaseline = async () => {
    if (!activeBaselineRepoId || isRerunningBaseline) return;
    setIsRerunningBaseline(true);
    setBaselineRerunStatus(null);
    try {
      const response = await fetch("/api/baseline/rerun", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ repositoryId: activeBaselineRepoId }),
      });
      const data = await response.json();
      if (!response.ok) {
        setBaselineRerunStatus({
          type: "error",
          message: data?.error || "Unable to re-run baseline scan.",
        });
      } else {
        setBaselineRerunStatus({
          type: "success",
          message: `Baseline scan completed (${data?.findingsFound ?? 0} findings across ${data?.scannedFiles ?? 0} files).`,
        });
        router.refresh();
      }
    } catch {
      setBaselineRerunStatus({
        type: "error",
        message: "Failed to trigger baseline scan.",
      });
    } finally {
      setIsRerunningBaseline(false);
    }
  };

  const rawTab = searchParams?.get("tab")?.toLowerCase().replace(/-/g, "_");
  const rawTag = searchParams?.get("tag")?.toUpperCase();
  const currentTab =
    rawTab || (rawTag === "BASELINE" ? "baseline" : rawTag === "POST_MERGE" ? "post_merge" : "all");

  const handleTabChange = (newTab: string) => {
    const params = new URLSearchParams(searchParams?.toString() ?? "");
    if (newTab === "all") {
      params.delete("tab");
      params.delete("tag");
      params.delete("source");
    } else if (newTab === "baseline") {
      params.set("tab", "baseline");
      params.set("tag", "BASELINE");
    } else if (newTab === "post_merge") {
      params.set("tab", "post_merge");
      params.set("tag", "POST_MERGE");
    } else if (newTab === "prs") {
      params.set("tab", "prs");
      params.delete("tag");
    }
    params.delete("page");
    params.delete("cursor");
    const query = params.toString();
    router.push(`${pathname}${query ? `?${query}` : ""}`);
  };
  const exportHref = useMemo(() => {
    const params = new URLSearchParams(searchParams?.toString() ?? "");
    params.delete("page");
    params.delete("pageSize");
    params.delete("cursor");
    params.delete("dir");
    params.delete("cursorDir");
    params.delete("limit");
    const query = params.toString();
    return `/api/findings/export${query ? `?${query}` : ""}`;
  }, [searchParams]);

  const jsonExportHref = useMemo(() => {
    const separator = exportHref.includes("?") ? "&" : "?";
    return `${exportHref}${separator}format=json`;
  }, [exportHref]);

  const currentQuery = searchParams?.toString();
  const findingDetailHref = useCallback(
    (findingId: string) =>
      `/dashboard/findings/${findingId}${
        currentQuery ? `?returnTo=${encodeURIComponent(`${pathname}?${currentQuery}`)}` : ""
      }`,
    [pathname, currentQuery],
  );

  const heistRisk = useMemo(
    () =>
      calculateHeistRiskScore({
        critical: stats.criticalSecrets,
        high: stats.vulnerabilities,
        medium: stats.misconfigs,
        low: stats.other,
      }),
    [stats],
  );

  const vaultIntegrity = useMemo(
    () =>
      calculateVaultIntegrity({
        critical: stats.criticalSecrets,
        high: stats.vulnerabilities,
        medium: stats.misconfigs,
        low: stats.other,
      }),
    [stats],
  );

  const handleLoadMore = async () => {
    if (!cursor || isLoadingMore) return;
    setIsLoadingMore(true);
    try {
      const params = searchParams ?? new URLSearchParams();
      const query = fromSearchParams(
        Object.fromEntries(Array.from(new Set(params.keys()), (key) => [key, params.getAll(key)])),
      );
      const res = await getUserFindings({
        ...query,
        page: 1,
        cursor,
        cursorDir: "next",
        pageSize,
      });
      setDisplayedFindings((prev) => [...prev, ...res.findings]);
      setCursor(res.nextCursor);
    } catch (err) {
      console.error("Failed to load more findings:", err);
    } finally {
      setIsLoadingMore(false);
    }
  };

  // Only findings that carry both a repositoryId and a fingerprint can be
  // triaged, so those are the only ones selectable.
  const selectableIds = useMemo(
    () => displayedFindings.filter((f) => f.repositoryId && f.fingerprint).map((f) => f.id),
    [displayedFindings],
  );

  const toggleOne = (id: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const allSelected = selectableIds.length > 0 && selectableIds.every((id) => selected.has(id));

  const toggleAll = () => {
    setSelected(allSelected ? new Set() : new Set(selectableIds));
  };

  const clearSelection = () => setSelected(new Set());

  const enterBulkMode = () => setBulkMode(true);
  const exitBulkMode = () => {
    setBulkMode(false);
    clearSelection();
  };

  const bulkTargets = useMemo(
    () =>
      displayedFindings
        .filter((f) => selected.has(f.id) && f.repositoryId && f.fingerprint)
        .map((f) => ({ repositoryId: f.repositoryId!, fingerprint: f.fingerprint! })),
    [displayedFindings, selected],
  );

  const selectedFindings = useMemo(
    () => displayedFindings.filter((f) => selected.has(f.id)),
    [displayedFindings, selected],
  );

  // Virtualized findings table state (#2137): keeps only the visible slice +
  // overscan mounted while preserving sticky headers, full-dataset selection,
  // accordion expansion state, and keyboard navigation across large sets.
  const [openFindingId, setOpenFindingId] = useState<string>("");
  const [focusedRowIndex, setFocusedRowIndex] = useState<number>(0);
  const tableScrollRef = useRef<HTMLDivElement>(null);
  const pendingFocusIndexRef = useRef<number | null>(null);

  const currentSort = parseSort(searchParams?.get("sort") ?? undefined);
  const handleHeaderSort = useCallback(
    (nextSort: string) => {
      setIsPageLoading(true);
      const params = new URLSearchParams(searchParams?.toString() ?? "");
      params.set("sort", nextSort);
      params.delete("page");
      params.delete("cursor");
      const query = params.toString();
      const navigate = router.push ?? router.replace;
      navigate.call(router, query ? `${pathname}?${query}` : pathname, { scroll: false });
    },
    [pathname, router, searchParams],
  );

  const estimatedRowHeight = preferences.density === "compact" ? 72 : 92;
  const measureRowElement = useCallback(
    (element: Element, entry: ResizeObserverEntry | undefined) => {
      const measured = entry?.borderBoxSize?.[0]?.blockSize
        ? Math.round(entry.borderBoxSize[0].blockSize)
        : element instanceof HTMLElement
          ? element.offsetHeight
          : element.getBoundingClientRect().height;
      return measured > 0 ? measured : estimatedRowHeight;
    },
    [estimatedRowHeight],
  );

  const rowVirtualizer = useVirtualizer({
    count: displayedFindings.length,
    getScrollElement: () => tableScrollRef.current,
    estimateSize: () => estimatedRowHeight,
    getItemKey: (index) => displayedFindings[index]?.id ?? index,
    overscan: 5,
    gap: 12,
    scrollPaddingStart: 44,
    initialRect: { width: 1024, height: 640 },
    useFlushSync: false,
    measureElement: measureRowElement,
    observeElementRect: (instance, cb) => {
      const element = instance.scrollElement;
      if (!element) return;
      const targetWindow = instance.targetWindow;
      if (!targetWindow) return;
      if (
        element.clientHeight === 0 &&
        element.scrollHeight === 0 &&
        !Object.getOwnPropertyDescriptor(element, "scrollHeight")
      ) {
        Object.defineProperty(element, "clientHeight", {
          configurable: true,
          get: () => 640,
        });
        Object.defineProperty(element, "scrollHeight", {
          configurable: true,
          get: () => Math.max(640, instance.getTotalSize() + 44),
        });
      }
      const notify = (rect: { width: number; height: number }) => {
        cb({
          width: rect.width > 0 ? Math.round(rect.width) : 1024,
          height: rect.height > 0 ? Math.round(rect.height) : 640,
        });
      };
      notify({ width: element.offsetWidth, height: element.offsetHeight });
      if (!targetWindow.ResizeObserver) return;
      const observer = new targetWindow.ResizeObserver((entries) => {
        const entry = entries[0];
        if (entry?.borderBoxSize?.[0]) {
          notify({
            width: entry.borderBoxSize[0].inlineSize,
            height: entry.borderBoxSize[0].blockSize,
          });
          return;
        }
        notify({ width: element.offsetWidth, height: element.offsetHeight });
      });
      observer.observe(element, { box: "border-box" });
      return () => observer.unobserve(element);
    },
    scrollToFn: (offset, { adjustments = 0, behavior }, instance) => {
      const el = instance.scrollElement;
      if (!el) return;
      const targetOffset = offset + adjustments;
      if (typeof el.scrollTo === "function") {
        el.scrollTo({ top: targetOffset, behavior });
      } else {
        el.scrollTop = targetOffset;
        el.dispatchEvent(new Event("scroll"));
      }
    },
  });

  const virtualItems = rowVirtualizer.getVirtualItems();

  useEffect(() => {
    const targetIndex = pendingFocusIndexRef.current;
    if (targetIndex === null) return;
    const target = tableScrollRef.current?.querySelector<HTMLElement>(
      `[data-index="${targetIndex}"] [data-finding-row-trigger="true"]`,
    );
    if (target) {
      pendingFocusIndexRef.current = null;
      target.focus({ preventScroll: true });
    }
  }, [focusedRowIndex, virtualItems]);

  const handleGridKeyDown = useCallback(
    (e: React.KeyboardEvent<HTMLDivElement>) => {
      if (displayedFindings.length === 0) return;

      const targetEl = e.target as HTMLElement | null;
      if (!targetEl) return;
      if (
        targetEl.closest(
          'input, textarea, select, [contenteditable="true"], [role="listbox"], [role="menu"], [role="dialog"]',
        )
      ) {
        return;
      }

      const rowHost = targetEl.closest<HTMLElement>("[data-index]");
      const inStickyHeader = Boolean(targetEl.closest('[data-testid="findings-sticky-header"]'));
      const currentIndex = rowHost
        ? Number(rowHost.getAttribute("data-index") ?? focusedRowIndex)
        : inStickyHeader
          ? -1
          : focusedRowIndex;

      let nextIndex: number | null = null;
      switch (e.key) {
        case "x":
        case "X": {
          if (bulkMode && currentIndex >= 0 && currentIndex < displayedFindings.length) {
            const focusedFinding = displayedFindings[currentIndex];
            const isSelectable = Boolean(
              focusedFinding?.repositoryId && focusedFinding?.fingerprint,
            );
            if (isSelectable) {
              e.preventDefault();
              e.stopPropagation();
              toggleOne(focusedFinding.id);
            }
          }
          return;
        }
        case "ArrowDown":
          nextIndex = Math.min(displayedFindings.length - 1, currentIndex + 1);
          break;
        case "ArrowUp":
          if (currentIndex <= 0) nextIndex = 0;
          else nextIndex = currentIndex - 1;
          break;
        case "Home":
          nextIndex = 0;
          break;
        case "End":
          nextIndex = displayedFindings.length - 1;
          break;
        case "PageDown":
          nextIndex = Math.min(displayedFindings.length - 1, Math.max(0, currentIndex) + 10);
          break;
        case "PageUp":
          nextIndex = Math.max(0, Math.max(0, currentIndex) - 10);
          break;
        default:
          return;
      }

      e.preventDefault();
      e.stopPropagation();
      pendingFocusIndexRef.current = nextIndex;
      setFocusedRowIndex(nextIndex);
      rowVirtualizer.scrollToIndex(nextIndex, { align: "auto" });
    },
    [bulkMode, displayedFindings, focusedRowIndex, rowVirtualizer],
  );

  const t = useTranslations("findings");

  return (
    <div className="space-y-8 w-full animate-in fade-in duration-700">
      <div>
        <span className="text-sm font-medium uppercase tracking-widest text-primary">
          {t("eyebrow")}
        </span>

        <h1 className="mt-1 font-headline text-4xl font-extrabold tracking-tight">{t("title")}</h1>

        <p className="mt-2 max-w-2xl text-muted-foreground">{t("subtitle")}</p>
        <p className="text-muted-foreground">{t("subtext")}</p>
      </div>

      {/* Four tiles, not three. Every finding lands in exactly one bucket, so a
          type the model spelled in a way nobody has catalogued yet shows up as
          "Other" instead of being counted nowhere while sitting in the list
          below (#590). */}
      <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-6">
        <StatBox
          icon={<AlertOctagon />}
          value={stats.criticalSecrets}
          label={t("stats.criticalSecrets")}
          color="red"
        />
        <StatBox
          icon={<ShieldAlert />}
          value={stats.vulnerabilities}
          label={t("stats.vulnerabilities")}
          color="orange"
        />
        <StatBox
          icon={<Info />}
          value={stats.misconfigs}
          label={t("stats.misconfigs")}
          color="blue"
        />
        <StatBox icon={<Terminal />} value={stats.other} label={t("stats.other")} color="slate" />
      </div>

      {/* Themed Heist Risk & Vault Integrity Status (#1711) */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="p-4 rounded-xl bg-gradient-to-r from-[#5A29E4]/15 via-[#5A29E4]/5 to-transparent border border-[#5A29E4]/30 glass-card flex items-center justify-between">
          <div>
            <span className="text-xs font-mono font-bold uppercase tracking-wider text-violet-400">
              {t("heistRiskScore")}
            </span>
            <div className="flex items-baseline gap-2 mt-1">
              <span className="text-2xl font-headline font-bold text-foreground">
                {heistRisk.score}
              </span>
              <span className="text-xs font-mono text-muted-foreground">{t("indexSuffix")}</span>
            </div>
          </div>
          <Badge
            role="status"
            className="bg-[#5A29E4]/25 text-violet-300 border-[#5A29E4]/40 font-mono text-xs gap-1.5"
          >
            {heistRisk.score >= 80 ? (
              <AlertOctagon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            ) : heistRisk.score >= 50 ? (
              <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            ) : heistRisk.score >= 25 ? (
              <AlertCircle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            ) : (
              <ShieldCheck className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            )}
            <span>{heistRisk.level}</span>
          </Badge>
        </div>

        <div className="p-4 rounded-xl bg-gradient-to-r from-[#0A5C3E]/20 via-[#0A5C3E]/5 to-transparent border border-[#0A5C3E]/40 glass-card flex flex-wrap items-center justify-between gap-2">
          <div>
            <span className="text-xs font-mono font-bold uppercase tracking-wider text-emerald-400">
              Vault Integrity Status
            </span>
            <div className="flex items-baseline gap-2 mt-1">
              <span className="text-2xl font-headline font-bold text-foreground">
                {vaultIntegrity.percentage}%
              </span>
              <span className="text-xs font-mono text-muted-foreground">Defense Posture</span>
            </div>
          </div>
          <Badge
            role="status"
            className="bg-[#0A5C3E] text-emerald-100 border-emerald-500/40 font-mono text-xs gap-1.5"
          >
            {vaultIntegrity.percentage >= 75 ? (
              <ShieldCheck className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            ) : vaultIntegrity.percentage >= 50 ? (
              <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            ) : (
              <AlertOctagon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            )}
            <span>{vaultIntegrity.status}</span>
          </Badge>
        </div>
      </div>

      {sbomReport && (
        <div className="space-y-4">
          <h2 className="text-xl font-semibold text-gray-800 dark:text-gray-200 flex items-center gap-2">
            <ShieldAlert className="w-5 h-5 text-blue-500" />
            Dependency Security
          </h2>
          <SbomReportCard result={sbomReport} />
        </div>
      )}

      {/* Findings Source Tabs (#2011) */}
      <div
        className="flex flex-wrap items-center gap-2 border-b border-border/40 pb-2"
        role="tablist"
        aria-label="Findings source"
      >
        <button
          type="button"
          role="tab"
          aria-selected={currentTab === "all"}
          data-state={currentTab === "all" ? "active" : "inactive"}
          onClick={() => handleTabChange("all")}
          className={`px-3 py-2 min-h-[44px] text-xs font-medium rounded-md border border-transparent transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
            currentTab === "all"
              ? "bg-primary text-primary-foreground font-semibold"
              : "text-muted-foreground hover:text-foreground hover:bg-muted/50"
          }`}
          data-testid="tab-all-findings"
        >
          All Findings
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={currentTab === "prs"}
          data-state={currentTab === "prs" ? "active" : "inactive"}
          onClick={() => handleTabChange("prs")}
          className={`px-3 py-2 min-h-[44px] text-xs font-medium rounded-md border border-transparent transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
            currentTab === "prs"
              ? "bg-primary text-primary-foreground font-semibold"
              : "text-muted-foreground hover:text-foreground hover:bg-muted/50"
          }`}
          data-testid="tab-pr-findings"
        >
          PR Scans
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={currentTab === "baseline"}
          data-state={currentTab === "baseline" ? "active" : "inactive"}
          onClick={() => handleTabChange("baseline")}
          className={`px-3 py-2 min-h-[44px] text-xs font-medium rounded-md border border-transparent transition-colors flex items-center gap-1.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
            currentTab === "baseline"
              ? "bg-purple-700 text-white font-semibold"
              : "text-muted-foreground hover:text-foreground hover:bg-muted/50"
          }`}
          data-testid="tab-baseline-findings"
        >
          <span>Baseline Findings (Default Branch)</span>
          <Badge
            variant="outline"
            className={`text-[10px] py-0 px-1 ${
              currentTab === "baseline"
                ? "bg-purple-950/60 text-white border-purple-300/40"
                : "bg-purple-500/15 text-purple-900 dark:text-purple-200 border-purple-500/40"
            }`}
          >
            BASELINE
          </Badge>
        </button>
        <button
          onClick={() => handleTabChange("post_merge")}
          role="tab"
          aria-selected={currentTab === "post_merge"}
          data-state={currentTab === "post_merge" ? "active" : "inactive"}
          className={`px-3 py-2 min-h-[44px] text-xs font-medium rounded-md transition-colors border border-transparent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring flex items-center gap-1.5 ${
            currentTab === "post_merge"
              ? "bg-amber-800 text-white font-semibold"
              : "text-muted-foreground hover:text-foreground hover:bg-muted/50"
          }`}
          data-testid="tab-post-merge-findings"
        >
          <span>Post-Merge (Default Branch)</span>
          <Badge
            variant="outline"
            className={`text-[10px] py-0 px-1 ${
              currentTab === "post_merge"
                ? "bg-amber-950/60 text-white border-amber-300/40"
                : "bg-amber-500/15 text-amber-900 dark:text-amber-200 border-amber-500/40"
            }`}
          >
            POST_MERGE
          </Badge>
        </button>
      </div>

      {currentTab === "baseline" && (
        <div
          className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-lg border border-purple-500/30 bg-purple-500/5 p-3"
          data-testid="baseline-rerun-banner"
        >
          <div className="space-y-0.5">
            <p className="text-xs font-semibold text-purple-200">
              Default-Branch Baseline Scan Findings
            </p>
            <p className="text-xs text-muted-foreground">
              Tagged with <code className="text-purple-300">BASELINE</code> and excluded from PR
              blocking checks.
            </p>
            {baselineRerunStatus && (
              <p
                className={`text-xs ${
                  baselineRerunStatus.type === "error" ? "text-red-400" : "text-emerald-400"
                }`}
                role="status"
              >
                {baselineRerunStatus.message}
              </p>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {filterOptions.repositories.length > 0 && (
              <select
                value={activeBaselineRepoId}
                onChange={(e) => setSelectedBaselineRepoId(e.target.value)}
                aria-label="Repository for baseline scan"
                className="h-8 rounded-md border border-border bg-background px-2.5 text-xs"
              >
                {filterOptions.repositories.map((repo) => (
                  <option key={repo.id} value={repo.id}>
                    {repo.fullName}
                  </option>
                ))}
              </select>
            )}
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={handleRerunBaseline}
              disabled={!activeBaselineRepoId || isRerunningBaseline}
              data-testid="rerun-baseline-scan-button"
              className="h-8 gap-1.5 text-xs border-purple-500/40 hover:bg-purple-500/15"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${isRerunningBaseline ? "animate-spin" : ""}`} />
              {isRerunningBaseline ? "Scanning..." : "Re-run baseline scan"}
            </Button>
          </div>
        </div>
      )}

      <DismissalApprovalQueue
        initialRequests={initialDismissalApprovals}
        policyEnabled={dismissalApprovalPolicyEnabled}
      />

      <FindingsToolbar
        options={filterOptions}
        total={total}
        bulkMode={bulkMode}
        onToggleBulkMode={bulkMode ? exitBulkMode : enterBulkMode}
        canBulkSelect={selectableIds.length > 0}
        savedViews={savedViews}
        onLoadingChange={setIsPageLoading}
      />

      <Card className="glass-card">
        <CardHeader className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <CardTitle className="text-lg">Recent Findings</CardTitle>

          <div className="flex flex-wrap items-center gap-2">
            <FindingsColumnsMenu />
            <RemediationCalendarDialog
              repositories={filterOptions.repositories}
              defaultRepositoryId={searchParams?.get("repositoryId") ?? "ALL"}
              defaultOwnerFilter={searchParams?.get("assignee") ?? "ALL"}
            />
            {total === 0 ? (
              <>
                <Button variant="outline" size="sm" disabled className="gap-2 min-h-[44px]">
                  <Download className="h-4 w-4" />
                  Export CSV
                </Button>
                <Button variant="outline" size="sm" disabled className="gap-2 min-h-[44px]">
                  <Download className="h-4 w-4" />
                  Export JSON
                </Button>
                <Button variant="outline" size="sm" disabled className="gap-2 min-h-[44px]">
                  <FileText className="h-4 w-4" />
                  Shareable Report
                </Button>
              </>
            ) : (
              <>
                <Button asChild variant="outline" size="sm" className="gap-2 min-h-[44px]">
                  {/* A link, not an onClick over `findings`: that is only the loaded
                      page, while the export should cover the `total` beside it. */}
                  <a href={exportHref} download>
                    <Download className="h-4 w-4" />
                    Export CSV
                  </a>
                </Button>
                <Button asChild variant="outline" size="sm" className="gap-2 min-h-[44px]">
                  <a href={jsonExportHref} download>
                    <Download className="h-4 w-4" />
                    Export JSON
                  </a>
                </Button>
                <Button
                  asChild
                  variant="outline"
                  size="sm"
                  className="gap-2 min-h-[44px] border-[#5A29E4]/40 hover:border-[#5A29E4] bg-[#5A29E4]/10 text-[#451AB8] dark:text-violet-300"
                >
                  <a
                    href={`${exportHref}${exportHref.includes("?") ? "&" : "?"}format=html`}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    <FileText className="h-4 w-4" />
                    Shareable Report
                  </a>
                </Button>
              </>
            )}

            <Badge variant="outline" className="border-primary/20 bg-primary/5 text-primary">
              {/* The filtered total, not findings.length -- which was the page size and
                  read "50 Findings" on every account with more than fifty. */}
              {total.toLocaleString()} {total === 1 ? "Finding" : "Findings"}
            </Badge>
          </div>
        </CardHeader>

        <CardContent className="min-h-[520px]">
          {isPageLoading ? (
            <div
              className="space-y-4 py-2"
              data-testid="findings-skeleton-loading"
              role="status"
              aria-busy="true"
              aria-label="Loading security findings"
            >
              {Array.from({ length: Math.min(pageSize || 20, 8) }).map((_, index) => (
                <div
                  key={index}
                  data-testid="finding-skeleton-row"
                  className="border border-white/10 rounded-xl p-4 space-y-3 animate-pulse bg-white/[0.02]"
                >
                  <div className="flex items-center justify-between gap-4">
                    <div className="space-y-2 flex-1">
                      <div className="h-4 w-36 bg-white/10 rounded" />
                      <div className="h-3 w-72 bg-white/5 rounded" />
                    </div>
                    <div className="h-6 w-20 bg-white/10 rounded-full" />
                  </div>
                </div>
              ))}
            </div>
          ) : displayedFindings.length === 0 ? (
            <div className="flex min-h-[520px] flex-col items-center justify-center text-center">
              <ShieldAlert className="mb-5 h-16 w-16 text-red-500 opacity-70" />

              <h3 className="text-2xl font-bold">
                {hasFilters ? "No findings match these filters" : "No Security Findings"}
              </h3>

              <p className="mt-3 max-w-md text-sm text-muted-foreground">
                {hasFilters
                  ? "Every finding is filtered out by the current selection."
                  : "Great news! Your repositories are currently secure."}
              </p>

              <p className="mt-2 text-xs text-muted-foreground">
                {hasFilters
                  ? "Clear the filters above to see the full list again."
                  : "Continue scanning your repositories to detect future vulnerabilities."}
              </p>

              {hasFilters && (
                <Button
                  variant="outline"
                  size="sm"
                  className="mt-4 gap-2 min-h-[44px]"
                  onClick={() => {
                    const params = new URLSearchParams(searchParams?.toString() ?? "");
                    for (const key of [
                      "severity",
                      "confidence",
                      "type",
                      "status",
                      "category",
                      "cwe",
                      "owasp",
                      "repo",
                      "q",
                      "from",
                      "to",
                      "page",
                      "path",
                      "pathPrefix",
                    ]) {
                      params.delete(key);
                    }
                    const query = params.toString();
                    const navigate = router.push ?? router.replace;
                    navigate.call(router, query ? `${pathname}?${query}` : pathname, {
                      scroll: false,
                    });
                  }}
                >
                  <X className="h-4 w-4" />
                  Clear filters
                </Button>
              )}
            </div>
          ) : (
            <div className="space-y-4">
              {bulkMode && (
                <div className="space-y-3" role="region" aria-label="Bulk selection controls">
                  <div className="flex items-center gap-2 text-xs text-muted-foreground">
                    <Checkbox
                      id="findings-select-all"
                      checked={allSelected}
                      onCheckedChange={toggleAll}
                      aria-label="Select all findings on this page"
                    />
                    <label htmlFor="findings-select-all" className="cursor-pointer select-none">
                      {allSelected ? "Deselect all" : "Select all on this page"}
                    </label>
                    <span className="sr-only" aria-live="polite">
                      {bulkTargets.length} finding{bulkTargets.length === 1 ? "" : "s"} selected on
                      this page
                    </span>
                  </div>
                  {bulkTargets.length > 0 && (
                    <div className="space-y-4">
                      <BulkTriageBar targets={bulkTargets} onDone={clearSelection} />
                      <BulkRemediationBar
                        selectedFindings={selectedFindings}
                        onClearSelection={clearSelection}
                      />
                    </div>
                  )}
                </div>
              )}
              <div
                ref={tableScrollRef}
                role="grid"
                aria-label="Security findings"
                aria-rowcount={displayedFindings.length + 1}
                data-testid="findings-scroll-container"
                onKeyDown={handleGridKeyDown}
                className="max-h-[70vh] overflow-y-auto rounded-xl border border-white/10"
              >
                <div
                  role="rowgroup"
                  data-testid="findings-sticky-header"
                  className="sticky top-0 z-20 bg-background/95 backdrop-blur-md border-b border-white/10 px-4 py-2.5 text-[11px] font-mono uppercase tracking-wider text-muted-foreground"
                >
                  <div
                    role="row"
                    aria-rowindex={1}
                    className="flex items-center justify-between gap-4 w-full"
                  >
                    {(preferences.visibleColumns.type || preferences.visibleColumns.file) && (
                      <div
                        role="columnheader"
                        aria-sort={currentSort === "file" ? "ascending" : "none"}
                        className="flex-1 min-w-0"
                      >
                        <button
                          type="button"
                          onClick={() => handleHeaderSort("file")}
                          className="w-full text-left uppercase hover:text-foreground transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary rounded"
                        >
                          Finding / File {currentSort === "file" ? "↑" : ""}
                        </button>
                      </div>
                    )}
                    <div role="presentation" className="flex items-center gap-4 shrink-0">
                      {preferences.visibleColumns.age && (
                        <div
                          role="columnheader"
                          aria-sort={
                            currentSort === "newest"
                              ? "descending"
                              : currentSort === "oldest"
                                ? "ascending"
                                : "none"
                          }
                          className="hidden md:flex items-center"
                        >
                          <button
                            type="button"
                            onClick={() =>
                              handleHeaderSort(currentSort === "newest" ? "oldest" : "newest")
                            }
                            className="inline-flex items-center gap-1 uppercase hover:text-foreground transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary rounded"
                          >
                            Age{" "}
                            {currentSort === "newest" ? "↓" : currentSort === "oldest" ? "↑" : ""}
                          </button>
                        </div>
                      )}
                      {preferences.visibleColumns.assignee && (
                        <span role="columnheader" className="hidden md:inline-block">
                          Assignee
                        </span>
                      )}
                      {preferences.visibleColumns.confidence && (
                        <span role="columnheader" className="hidden md:inline-block">
                          Confidence
                        </span>
                      )}
                      <div
                        role="columnheader"
                        aria-sort={currentSort === "severity" ? "descending" : "none"}
                        className="flex items-center"
                      >
                        <button
                          type="button"
                          onClick={() => handleHeaderSort("severity")}
                          className="uppercase hover:text-foreground transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary rounded"
                        >
                          Severity {currentSort === "severity" ? "↓" : ""}
                        </button>
                      </div>
                      <span role="columnheader" className="hidden sm:inline-block">
                        Actions
                      </span>
                    </div>
                  </div>
                </div>
                <Accordion
                  type="single"
                  collapsible
                  value={openFindingId}
                  onValueChange={setOpenFindingId}
                  role="rowgroup"
                  className="relative w-full"
                  style={{ height: `${rowVirtualizer.getTotalSize()}px` }}
                  data-testid="findings-table"
                >
                  {virtualItems.map((virtualItem) => {
                    const finding = displayedFindings[virtualItem.index];
                    if (!finding) return null;
                    const selectable = Boolean(finding.repositoryId && finding.fingerprint);
                    const expiryDate = finding.triageExpiresAt
                      ? new Date(finding.triageExpiresAt)
                      : null;
                    const isExpired = expiryDate ? expiryDate.getTime() <= nowMs : false;

                    return (
                      <AccordionItem
                        key={finding.id}
                        value={finding.id}
                        data-index={virtualItem.index}
                        ref={rowVirtualizer.measureElement}
                        role="row"
                        aria-rowindex={virtualItem.index + 2}
                        data-testid="finding-row"
                        style={{
                          position: "absolute",
                          top: 0,
                          left: 0,
                          width: "100%",
                          transform: `translateY(${virtualItem.start}px)`,
                        }}
                        className="border border-white/10 rounded-xl overflow-hidden px-4 bg-card/40 transition-colors duration-300 hover:border-primary/40 hover:shadow-lg"
                      >
                        <div role="gridcell" className="w-full">
                          <div className="flex items-center gap-3">
                            {bulkMode && selectable && (
                              <Checkbox
                                checked={selected.has(finding.id)}
                                onCheckedChange={() => toggleOne(finding.id)}
                                aria-label={`Select finding in ${finding.fileLocation}`}
                                className="shrink-0 min-h-[20px] min-w-[20px]"
                              />
                            )}
                            <AccordionTrigger
                              data-finding-row-trigger="true"
                              onFocus={() => setFocusedRowIndex(virtualItem.index)}
                              className={`flex-1 hover:no-underline ${
                                preferences.density === "compact" ? "py-2" : "py-4"
                              }`}
                            >
                              <div
                                className={`flex flex-col md:flex-row md:items-center ${
                                  preferences.density === "compact"
                                    ? "gap-1.5 md:gap-2.5"
                                    : "gap-2.5 md:gap-4"
                                } w-full text-start pe-2 md:pe-0`}
                              >
                                {/* On mobile: flex header row. On desktop: contents unwraps children into the row */}
                                <div className="flex items-start justify-between md:contents gap-2">
                                  {(preferences.visibleColumns.type ||
                                    preferences.visibleColumns.file) && (
                                    <div className="flex-1 min-w-0" data-testid="finding-file">
                                      {preferences.visibleColumns.type && (
                                        <div className="font-bold text-sm mb-0.5 truncate">
                                          {finding.type} Detected
                                        </div>
                                      )}
                                      <div className="text-[10px] font-mono text-muted-foreground flex flex-wrap items-center gap-x-2 gap-y-0.5 break-all">
                                        {preferences.visibleColumns.file && (
                                          <span dir="ltr">{finding.fileLocation}</span>
                                        )}
                                        {finding.isBaseline && (
                                          <Badge
                                            variant="outline"
                                            className="border-purple-500/30 bg-purple-500/10 text-purple-800 dark:text-purple-400 font-mono text-[10px] shrink-0 uppercase py-0 px-1.5 h-4"
                                            data-testid="finding-baseline-badge"
                                          >
                                            BASELINE
                                          </Badge>
                                        )}
                                        {finding.presetName && (
                                          <Badge
                                            variant="outline"
                                            className="border-cyan-500/30 bg-cyan-500/10 text-cyan-800 dark:text-cyan-300 font-mono text-[10px] shrink-0 py-0 px-1.5 h-4"
                                            data-testid="finding-preset-badge"
                                          >
                                            {finding.presetName}
                                          </Badge>
                                        )}
                                        {(finding.isPostMerge || finding.tag === "POST_MERGE") && (
                                          <Badge
                                            variant="outline"
                                            className="border-amber-500/30 bg-amber-500/10 text-amber-900 dark:text-amber-300 font-mono text-[10px] shrink-0 uppercase py-0 px-1.5 h-4"
                                            data-testid="finding-post-merge-badge"
                                          >
                                            POST_MERGE
                                          </Badge>
                                        )}
                                        {finding.isShadow && (
                                          <Badge
                                            variant="outline"
                                            title={
                                              finding.shadowPolicyName
                                                ? `Shadow mode policy: ${finding.shadowPolicyName}`
                                                : "Shadow mode policy finding (non-blocking)"
                                            }
                                            className="border-sky-500/40 bg-sky-500/10 text-sky-900 dark:text-sky-300 font-mono text-[10px] shrink-0 uppercase py-0 px-1.5 h-4"
                                            data-testid="finding-shadow-badge"
                                          >
                                            SHADOW
                                            {finding.shadowPolicyName
                                              ? ` · ${finding.shadowPolicyName}`
                                              : ""}
                                          </Badge>
                                        )}
                                        {preferences.visibleColumns.language && (
                                          <Badge
                                            variant="outline"
                                            className="border-white/15 bg-white/5 text-muted-foreground font-mono text-[10px] shrink-0 capitalize py-0 px-1.5 h-4"
                                            data-testid="finding-language"
                                          >
                                            {finding.language ||
                                              detectFileLanguage(finding.fileLocation).language}
                                          </Badge>
                                        )}
                                        {preferences.visibleColumns.age && finding.createdAt && (
                                          <>
                                            <span>•</span>
                                            <TimeAgo date={finding.createdAt} />
                                          </>
                                        )}
                                        {preferences.visibleColumns.age && (
                                          <span className="inline-flex md:hidden items-center gap-1">
                                            <span>•</span>
                                            <Clock className="w-3 h-3" />
                                            {formatAgeDays(finding.createdAt)}
                                          </span>
                                        )}
                                      </div>
                                    </div>
                                  )}
                                  <div
                                    data-testid="finding-severity"
                                    className="shrink-0 md:order-5 flex items-center gap-1.5"
                                  >
                                    <SeverityBadge
                                      severity={finding.severity}
                                      title={`Raw severity: ${finding.severity}`}
                                    />
                                    {(() => {
                                      const risk = resolveFindingRiskAssessment(finding);
                                      const signalText = formatRiskSignalsSummary(
                                        risk.signals,
                                        true,
                                      );
                                      return (
                                        <Badge
                                          variant="outline"
                                          data-testid="finding-risk-score"
                                          className="font-mono text-[10px] border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300 shrink-0"
                                          title={signalText || `Risk score: ${risk.score}/100`}
                                        >
                                          Risk {risk.score}/100
                                        </Badge>
                                      );
                                    })()}
                                  </div>
                                </div>

                                {/* Badges: wrapped row on mobile, inline on desktop */}
                                <div className="flex flex-wrap items-center gap-1.5 pt-0.5 md:pt-0 md:contents">
                                  {preferences.visibleColumns.confidence && (
                                    <ConfidenceBadge
                                      confidence={finding.confidence}
                                      reason={finding.confidenceReason}
                                    />
                                  )}
                                  {preferences.visibleColumns.cwe && (
                                    <CweBadge cwe={finding.cwe} showLink={false} />
                                  )}
                                  {preferences.visibleColumns.owasp && (
                                    <OwaspBadge
                                      owasp={
                                        finding.owaspCategory ??
                                        resolveOwaspCategory({
                                          cwe: finding.cwe,
                                          complianceTags: finding.complianceTags,
                                        })
                                      }
                                      showLink={false}
                                    />
                                  )}
                                  {finding.promptInjectionSuspected && (
                                    <Badge
                                      className="bg-yellow-500 text-black shrink-0 text-[10px]"
                                      title="The scanned code may contain content crafted to influence the AI explanation. Trust the severity badge over the narrative below."
                                    >
                                      ⚠️ Verify manually
                                    </Badge>
                                  )}
                                  {preferences.visibleColumns.status &&
                                    finding.triageStatus &&
                                    finding.triageStatus !== "OPEN" && (
                                      <Badge
                                        variant="outline"
                                        role="status"
                                        className={
                                          finding.triageStatus === "RESOLVED"
                                            ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-800 dark:text-emerald-400 font-mono text-[10px] shrink-0 gap-1"
                                            : "border-border bg-muted/40 text-muted-foreground font-mono text-[10px] shrink-0 gap-1"
                                        }
                                        title={
                                          finding.triageStatus === "RESOLVED" &&
                                          finding.resolvedCommitSha
                                            ? `Resolved by commit ${finding.resolvedCommitSha}`
                                            : "Triage status"
                                        }
                                      >
                                        {finding.triageStatus === "RESOLVED" ? (
                                          <CheckCircle2
                                            className="w-3 h-3 shrink-0"
                                            aria-hidden="true"
                                          />
                                        ) : (
                                          <MinusCircle
                                            className="w-3 h-3 shrink-0"
                                            aria-hidden="true"
                                          />
                                        )}
                                        <span>
                                          {finding.triageStatus === "RESOLVED" &&
                                          finding.resolvedCommitSha
                                            ? `resolved by commit ${finding.resolvedCommitSha.slice(0, 7)}`
                                            : (TRIAGE_LABELS[finding.triageStatus] ??
                                              finding.triageStatus)}
                                        </span>
                                      </Badge>
                                    )}
                                  {finding.rotationState && (
                                    <Badge
                                      variant="outline"
                                      data-testid="finding-rotation-badge"
                                      className={
                                        finding.rotationState === "confirmed"
                                          ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-800 dark:text-emerald-400 font-mono text-[10px] shrink-0"
                                          : "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300 font-mono text-[10px] shrink-0"
                                      }
                                      title={
                                        finding.rotationState === "confirmed"
                                          ? "A triager confirmed the credential was rotated"
                                          : "Removed from code, but the credential is not confirmed rotated"
                                      }
                                    >
                                      {finding.rotationState === "confirmed"
                                        ? "Rotation confirmed"
                                        : "Rotation pending"}
                                    </Badge>
                                  )}
                                  {expiryDate && (
                                    <Badge
                                      variant="outline"
                                      className={
                                        isExpired
                                          ? "border-red-500/20 bg-red-500/10 text-red-700 dark:text-red-400 font-mono text-[10px] shrink-0"
                                          : "border-amber-500/20 bg-amber-500/10 text-amber-800 dark:text-amber-300 font-mono text-[10px] shrink-0"
                                      }
                                      title={`Dismissal expiry: ${expiryDate.toLocaleDateString()}`}
                                    >
                                      <Clock className="w-3 h-3 me-1 inline" />
                                      {isExpired
                                        ? "expired"
                                        : `expires on ${expiryDate.toLocaleDateString()}`}
                                    </Badge>
                                  )}
                                  {finding.triageNote?.includes(
                                    "previous dismissal expired on",
                                  ) && (
                                    <Badge
                                      variant="outline"
                                      className="border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300 font-mono text-[10px] shrink-0"
                                    >
                                      ⚠️ {finding.triageNote}
                                    </Badge>
                                  )}
                                  {/* Overdue badge */}
                                  {finding.isOverdue && (
                                    <Badge
                                      className="bg-red-700 dark:bg-red-600/80 text-white border-red-500/60 font-mono text-[10px] animate-pulse shrink-0"
                                      title="This finding has exceeded its target resolution age"
                                    >
                                      <AlertCircle className="w-3 h-3 me-1" />
                                      Overdue
                                    </Badge>
                                  )}
                                  {/* Reviewer discussion note count badge (#1920) */}
                                  {preferences.visibleColumns.notes &&
                                    Boolean(finding.noteCount && finding.noteCount > 0) && (
                                      <Badge
                                        variant="outline"
                                        className="border-blue-500/30 bg-blue-500/10 text-blue-800 dark:text-blue-400 font-mono text-[10px] shrink-0 inline-flex items-center gap-1"
                                        title={`${finding.noteCount} ${finding.noteCount === 1 ? "reviewer note" : "reviewer notes"}`}
                                        data-testid="finding-note-count"
                                      >
                                        <MessageSquare className="w-3 h-3" />
                                        <span>{finding.noteCount}</span>
                                      </Badge>
                                    )}
                                  {preferences.visibleColumns.issue && finding.issueUrl && (
                                    <Badge
                                      variant="outline"
                                      className="border-purple-500/30 bg-purple-500/10 text-purple-800 dark:text-purple-300 font-mono text-[10px] shrink-0 inline-flex items-center gap-1"
                                      title={`GitHub Issue: ${finding.issueUrl}`}
                                      data-testid="finding-table-issue-badge"
                                    >
                                      <GitPullRequest className="w-3 h-3 text-purple-700 dark:text-purple-400" />
                                      <span>Issue #{finding.issueUrl.split("/").pop()}</span>
                                    </Badge>
                                  )}
                                </div>

                                {/* Age column on desktop */}
                                {preferences.visibleColumns.age && (
                                  <span
                                    className="hidden md:inline-flex items-center gap-1 font-mono text-[10px] text-muted-foreground shrink-0 md:order-4"
                                    title="Finding age"
                                  >
                                    <Clock className="w-3 h-3" />
                                    {formatAgeDays(finding.createdAt)}
                                  </span>
                                )}

                                {/* Assignee display in header */}
                                {preferences.visibleColumns.assignee && (
                                  <div
                                    className="shrink-0 md:order-5 flex items-center gap-1.5"
                                    data-testid="finding-assignee-display"
                                  >
                                    {finding.assignee ? (
                                      <span
                                        className="inline-flex items-center gap-1.5 text-xs text-muted-foreground font-mono bg-white/5 border border-white/10 px-2 py-0.5 rounded-full"
                                        title={`Assigned to ${finding.assignee.name || finding.assignee.email}`}
                                      >
                                        <Avatar className="h-3.5 w-3.5">
                                          <AvatarImage
                                            src={finding.assignee.image ?? undefined}
                                            alt={finding.assignee.name ?? "Assignee"}
                                          />
                                          <AvatarFallback className="text-[8px]">
                                            {(
                                              finding.assignee.name ??
                                              finding.assignee.email ??
                                              "U"
                                            )
                                              .slice(0, 2)
                                              .toUpperCase()}
                                          </AvatarFallback>
                                        </Avatar>
                                        <span className="max-w-[80px] truncate">
                                          {finding.assignee.name || finding.assignee.email}
                                        </span>
                                      </span>
                                    ) : (
                                      <span className="text-[10px] text-muted-foreground font-mono">
                                        Unassigned
                                      </span>
                                    )}
                                  </div>
                                )}

                                {/* Mobile hint inside trigger; Details permalink sits outside button to avoid nested interactive elements */}
                                <div className="flex items-center justify-between md:hidden w-full pt-1">
                                  <span className="text-[11px] text-muted-foreground font-mono">
                                    Tap to view triage &amp; AI patch
                                  </span>
                                </div>
                              </div>
                            </AccordionTrigger>
                            <Link
                              href={findingDetailHref(finding.id)}
                              className="inline-flex items-center justify-center gap-1 text-xs text-muted-foreground hover:text-foreground font-mono transition-colors px-2 py-1 rounded-md hover:bg-white/5 border border-transparent hover:border-white/10 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary min-h-[44px] min-w-[44px] shrink-0"
                              title="View finding permalink"
                              aria-label={`View finding ${finding.id} details`}
                            >
                              <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                              <span className="hidden sm:inline">Details</span>
                            </Link>
                            <div className="flex items-center gap-1.5 shrink-0">
                              <CopyFindingSummaryButton finding={finding} compact />
                            </div>
                            <div className="hidden sm:flex items-center gap-1.5 shrink-0 pe-2">
                              <CreateIssueDialog
                                findingId={finding.id}
                                existingIssueUrl={finding.issueUrl}
                                onIssueCreated={(url) => {
                                  setDisplayedFindings((prev) =>
                                    prev.map((f) =>
                                      f.id === finding.id ? { ...f, issueUrl: url } : f,
                                    ),
                                  );
                                }}
                              />
                            </div>
                            {finding.repositoryId && finding.fingerprint && (
                              <div className="hidden lg:block shrink-0 pe-2">
                                <FindingAssigneeSelect
                                  repositoryId={finding.repositoryId}
                                  fingerprint={finding.fingerprint}
                                  currentAssignee={finding.assignee}
                                  variant="table"
                                />
                              </div>
                            )}
                          </div>
                          <AccordionContent className="pb-6 pt-2">
                            <div className="grid grid-cols-1 lg:grid-cols-2 gap-8 px-4">
                              <div className="space-y-6">
                                <FindingAudioPlayer
                                  findingId={finding.id}
                                  findingType={finding.type}
                                  severity={finding.severity}
                                />

                                {finding.promptInjectionSuspected && (
                                  <div className="bg-yellow-500/10 border border-yellow-500/30 rounded-xl p-4 text-xs text-yellow-200">
                                    ⚠️{" "}
                                    <strong>
                                      AI explanation may be unreliable for this finding — verify
                                      manually.
                                    </strong>{" "}
                                    The scanned code may contain content crafted to look like
                                    instructions. The severity badge is set by the static scanner
                                    and is not affected by this.
                                  </div>
                                )}
                                <StreamingExplanation
                                  findingId={finding.id}
                                  storedExplanation={
                                    finding.explanation || "No explanation provided."
                                  }
                                />

                                <div>
                                  <h4 className="text-xs font-bold text-emerald-700 dark:text-green-400 uppercase tracking-widest mb-3 flex items-center gap-2">
                                    <CheckCircle2 className="w-3 h-3" /> Remediation Steps
                                  </h4>
                                  <div className="text-sm text-muted-foreground leading-relaxed p-4 bg-white/5 border border-white/5 rounded-xl">
                                    {finding.remediation ||
                                      "Follow standard security practices to resolve this."}
                                  </div>
                                </div>

                                <SecretHistoryRewriteCard
                                  findingType={finding.type}
                                  fileLocation={finding.fileLocation}
                                  compact
                                />

                                {finding.repositoryId && finding.fingerprint && (
                                  <div className="space-y-4">
                                    <div className="p-4 rounded-xl bg-white/5 border border-white/5 space-y-2">
                                      <h4 className="text-xs font-bold text-muted-foreground uppercase tracking-widest flex items-center gap-2">
                                        <UserCheck className="w-3.5 h-3.5" /> Assigned Reviewer
                                      </h4>
                                      <FindingAssigneeSelect
                                        repositoryId={finding.repositoryId}
                                        fingerprint={finding.fingerprint}
                                        currentAssignee={finding.assignee}
                                        variant="detail"
                                      />
                                    </div>
                                    <FindingTriageControls
                                      repositoryId={finding.repositoryId}
                                      fingerprint={finding.fingerprint}
                                      currentStatus={
                                        (finding.triageStatus ?? "OPEN") as TriageStatus
                                      }
                                      currentNote={finding.triageNote ?? null}
                                      currentReason={finding.triageReason as DismissalReason | null}
                                      currentExpiresAt={finding.triageExpiresAt}
                                    />
                                    <div className="p-4 rounded-xl bg-white/5 border border-white/5 space-y-2">
                                      <h4 className="text-xs font-bold text-muted-foreground uppercase tracking-widest flex items-center gap-2">
                                        <GitPullRequest className="w-3.5 h-3.5 text-purple-400" />{" "}
                                        GitHub Issue Tracking
                                      </h4>
                                      <div className="pt-1 flex flex-wrap gap-2">
                                        <CreateIssueDialog
                                          findingId={finding.id}
                                          existingIssueUrl={finding.issueUrl}
                                          onIssueCreated={(url) => {
                                            setDisplayedFindings((prev) =>
                                              prev.map((f) =>
                                                f.id === finding.id ? { ...f, issueUrl: url } : f,
                                              ),
                                            );
                                          }}
                                          variant="detail"
                                        />
                                        <ReportDetectorIssueDialog
                                          finding={{
                                            type: finding.type,
                                            severity: finding.severity,
                                            cwe: finding.cwe,
                                            tag: finding.tag,
                                            complianceTags: finding.complianceTags,
                                            fileLocation: finding.fileLocation,
                                            lineStart: finding.lineStart,
                                            lineEnd: finding.lineEnd,
                                            codeSnippet: finding.codeSnippet,
                                            explanation: finding.explanation,
                                            isPrivateRepo: Boolean(finding.repositoryIsPrivate),
                                            language: finding.language,
                                          }}
                                          variant="detail"
                                        />
                                      </div>
                                    </div>
                                  </div>
                                )}
                              </div>

                              <div className="space-y-4">
                                <div className="flex items-center justify-between mb-1">
                                  <h4 className="text-xs font-bold text-muted-foreground uppercase tracking-widest flex items-center gap-2">
                                    <Terminal className="w-3 h-3" /> Source Context
                                  </h4>
                                  <Link
                                    href={findingDetailHref(finding.id)}
                                    className="text-xs text-primary hover:underline inline-flex items-center gap-1 font-mono"
                                  >
                                    Side-by-side review & fix &rarr;
                                  </Link>
                                </div>
                                <div
                                  dir="ltr"
                                  className="rounded-xl border border-primary/20 bg-black/60 p-6 font-mono text-[11px] text-primary overflow-x-auto whitespace-pre text-left shadow-inner"
                                >
                                  {finding.codeSnippet
                                    ? maskSecrets(finding.codeSnippet)
                                    : "Code snippet unavailable."}
                                </div>
                              </div>
                            </div>
                          </AccordionContent>
                        </div>
                      </AccordionItem>
                    );
                  })}
                </Accordion>
              </div>
            </div>
          )}
        </CardContent>

        {cursor && (
          <div className="flex justify-center p-4 border-t border-foreground/10">
            <Button
              variant="outline"
              size="sm"
              onClick={handleLoadMore}
              disabled={isLoadingMore}
              aria-label="Load more findings"
            >
              {isLoadingMore ? "Loading..." : "Load more findings"}
            </Button>
          </div>
        )}

        <FindingsPagination
          page={page}
          pageSize={pageSize}
          total={total}
          totalIsApproximate={totalIsApproximate}
          totalPages={totalPages}
          nextCursor={nextCursor}
          prevCursor={prevCursor}
          hasNextPage={hasNextPage}
          hasPreviousPage={hasPreviousPage}
          supportsCursor={currentSort === "newest" || currentSort === "oldest"}
          onLoadingChange={setIsPageLoading}
        />
      </Card>
    </div>
  );
}

function StatBox({
  icon,
  value,
  label,
  color,
}: {
  icon: React.ReactNode;
  value: number;
  label: string;
  color: "red" | "orange" | "blue" | "slate";
}) {
  const styles = {
    red: {
      border: "border-red-500/20",
      bg: "bg-red-500/10",
      text: "text-red-400",
    },
    orange: {
      border: "border-orange-500/20",
      bg: "bg-orange-500/10",
      text: "text-orange-400",
    },
    blue: {
      border: "border-blue-500/20",
      bg: "bg-blue-500/10",
      text: "text-blue-400",
    },
    // Deliberately the least alarming of the four. "Other" is an
    // unclassified finding, not a more severe one.
    slate: {
      border: "border-slate-500/20",
      bg: "bg-slate-500/10",
      text: "text-slate-400",
    },
  };

  const theme = styles[color];

  return (
    <Card
      className={`glass-card group overflow-hidden transition-all duration-300
      hover:-translate-y-2
      hover:shadow-2xl
      hover:border-primary/40
      cursor-pointer
      ${theme.border}`}
    >
      <CardContent className="flex flex-col items-center p-6">
        <div
          className={`mb-4 flex h-14 w-14 items-center justify-center rounded-full
          ${theme.bg} ${theme.text}
          transition-all duration-300
          group-hover:scale-110
          group-hover:rotate-6`}
        >
          {icon}
        </div>

        <h2 className="text-4xl font-bold">
          <CountUp end={value} duration={1.8} />
        </h2>

        <p className="mt-2 text-xs font-semibold uppercase tracking-widest text-muted-foreground">
          {label}
        </p>
      </CardContent>
    </Card>
  );
}
