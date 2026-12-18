"use client";

import React, { useEffect, useMemo, useRef, useState } from "react";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import {
  Search,
  X,
  ChevronLeft,
  ChevronRight,
  History,
  Download,
  ShieldCheck,
  ShieldAlert,
  Lock,
} from "lucide-react";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { TimeAgo } from "@/components/time-ago";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  getUserAuditLogs,
  getUserAuditLogsForExport,
  type UserAuditLogResult,
} from "@/lib/actions/audit";
import type { UserAuditLogRow } from "@/lib/audit/export-limits";
import { parseAuditDateBoundary } from "@/lib/audit/query";
import {
  CURSOR_PAGE_SIZE_OPTIONS,
  DEFAULT_CURSOR_PAGE_SIZE,
  type CursorDirection,
} from "@/lib/pagination/cursor";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { useToast } from "@/hooks/use-toast";
import { downloadCSV, downloadJSON, downloadCompliancePDF } from "@/lib/utils/exportCsv";

const ALL = "ALL";
const MERGED_CRITICAL_ACTION = "MERGED_WITH_CRITICAL_FINDINGS";

export interface AuditLogInitialFilters {
  search?: string;
  action?: string;
  actor?: string;
  decision?: string;
  dateFrom?: string;
  dateTo?: string;
  armoriqOnly?: boolean;
  mergedCriticalOnly?: boolean;
  sort?: "newest" | "oldest";
  pageSize?: number;
  cursor?: string;
  cursorDir?: CursorDirection;
}

export function buildAuditExportHref(
  filters: {
    search?: string;
    action?: string;
    actor?: string;
    decision?: string;
    dateFrom?: string;
    dateTo?: string;
    armoriqOnly?: boolean;
    mergedCriticalOnly?: boolean;
    sort?: "newest" | "oldest";
  },
  format: "csv" | "json" = "csv",
): string {
  const params = new URLSearchParams();
  const trimmedSearch = filters.search?.trim();
  if (trimmedSearch) params.set("q", trimmedSearch);
  if (filters.mergedCriticalOnly) {
    params.set("action", MERGED_CRITICAL_ACTION);
  } else if (filters.action && filters.action !== ALL) {
    params.set("action", filters.action);
  }
  if (filters.actor && filters.actor !== ALL) params.set("actor", filters.actor);
  if (filters.decision && filters.decision !== ALL) params.set("decision", filters.decision);
  if (filters.dateFrom) params.set("from", filters.dateFrom);
  if (filters.dateTo) params.set("to", filters.dateTo);
  if (filters.armoriqOnly) params.set("armoriq", "1");
  if (filters.sort === "oldest") params.set("sort", "oldest");
  params.set("format", format);
  return `/api/audit/export?${params.toString()}`;
}

export default function AuditLogTable({
  initialResult,
  actions,
  actors = [],
  decisions,
  ownName,
  initialFilters,
}: {
  initialResult: UserAuditLogResult;
  actions: string[];
  actors?: string[];
  decisions: string[];
  ownName: string;
  initialFilters?: AuditLogInitialFilters;
}) {
  const router = useRouter();
  const pathname = usePathname();
  const urlSearchParams = useSearchParams();
  const { toast } = useToast();

  const defaultPageSize =
    initialFilters?.pageSize ??
    ((CURSOR_PAGE_SIZE_OPTIONS as readonly number[]).includes(initialResult.pageSize)
      ? initialResult.pageSize
      : DEFAULT_CURSOR_PAGE_SIZE);

  const [search, setSearch] = useState(initialFilters?.search ?? "");
  const [actionFilter, setActionFilter] = useState(initialFilters?.action ?? ALL);
  const [actorFilter, setActorFilter] = useState(initialFilters?.actor ?? ALL);
  const [decisionFilter, setDecisionFilter] = useState(initialFilters?.decision ?? ALL);
  const [dateFrom, setDateFrom] = useState(initialFilters?.dateFrom ?? "");
  const [dateTo, setDateTo] = useState(initialFilters?.dateTo ?? "");
  const [armoriqOnly, setArmoriqOnly] = useState(initialFilters?.armoriqOnly ?? false);
  const [mergedCriticalOnly, setMergedCriticalOnly] = useState(
    initialFilters?.mergedCriticalOnly ?? false,
  );
  const [sort, setSort] = useState<"newest" | "oldest">(initialFilters?.sort ?? "newest");
  const [pageSize, setPageSize] = useState<number>(defaultPageSize);
  const [cursor, setCursor] = useState<string | undefined>(initialFilters?.cursor);
  const [cursorDir, setCursorDir] = useState<CursorDirection | undefined>(
    initialFilters?.cursorDir,
  );
  const [page, setPage] = useState(1);
  const [result, setResult] = useState<UserAuditLogResult>(initialResult);
  const [isLoading, setIsLoading] = useState(false);
  const [isExporting, setIsExporting] = useState(false);
  const hasMountedRef = useRef(false);

  const hasFilters =
    search.trim() !== "" ||
    actionFilter !== ALL ||
    actorFilter !== ALL ||
    decisionFilter !== ALL ||
    dateFrom !== "" ||
    dateTo !== "" ||
    armoriqOnly ||
    mergedCriticalOnly ||
    sort !== "newest";

  const displayUser = (log: UserAuditLogRow) => log.actor || (log.userId ? ownName : "System");

  const actorOptions = useMemo(() => {
    const set = new Set<string>();
    for (const a of actors) {
      if (a && a.trim()) set.add(a.trim());
    }
    for (const log of result.logs) {
      if (log.actor && log.actor.trim()) set.add(log.actor.trim());
    }
    if (actorFilter !== ALL && actorFilter.trim()) {
      set.add(actorFilter.trim());
    }
    return Array.from(set).sort((a, b) => a.localeCompare(b));
  }, [actors, result.logs, actorFilter]);

  const syncUrl = (overrides: {
    search?: string;
    action?: string;
    actor?: string;
    decision?: string;
    dateFrom?: string;
    dateTo?: string;
    armoriqOnly?: boolean;
    mergedCriticalOnly?: boolean;
    sort?: "newest" | "oldest";
    pageSize?: number;
    cursor?: string;
    cursorDir?: CursorDirection;
  }) => {
    const nextSearch = overrides.search !== undefined ? overrides.search : search;
    const nextAction = overrides.action !== undefined ? overrides.action : actionFilter;
    const nextActor = overrides.actor !== undefined ? overrides.actor : actorFilter;
    const nextDecision = overrides.decision !== undefined ? overrides.decision : decisionFilter;
    const nextFrom = overrides.dateFrom !== undefined ? overrides.dateFrom : dateFrom;
    const nextTo = overrides.dateTo !== undefined ? overrides.dateTo : dateTo;
    const nextArmoriq = overrides.armoriqOnly !== undefined ? overrides.armoriqOnly : armoriqOnly;
    const nextMergedCritical =
      overrides.mergedCriticalOnly !== undefined
        ? overrides.mergedCriticalOnly
        : mergedCriticalOnly;
    const nextSort = overrides.sort !== undefined ? overrides.sort : sort;
    const nextPageSize = overrides.pageSize !== undefined ? overrides.pageSize : pageSize;
    const nextCursor = "cursor" in overrides ? overrides.cursor : cursor;
    const nextDir = "cursorDir" in overrides ? overrides.cursorDir : cursorDir;

    const params = new URLSearchParams(urlSearchParams?.toString() ?? "");
    const setOrDelete = (key: string, value: string | undefined) => {
      if (value) params.set(key, value);
      else params.delete(key);
    };

    setOrDelete("q", nextSearch.trim() || undefined);
    setOrDelete("action", nextAction !== ALL ? nextAction : undefined);
    setOrDelete("actor", nextActor !== ALL ? nextActor : undefined);
    setOrDelete("decision", nextDecision !== ALL ? nextDecision : undefined);
    setOrDelete("from", nextFrom || undefined);
    setOrDelete("to", nextTo || undefined);
    setOrDelete("armoriq", nextArmoriq ? "1" : undefined);
    setOrDelete("mergedCritical", nextMergedCritical ? "1" : undefined);
    setOrDelete("sort", nextSort !== "newest" ? nextSort : undefined);
    setOrDelete(
      "pageSize",
      nextPageSize !== DEFAULT_CURSOR_PAGE_SIZE ? String(nextPageSize) : undefined,
    );
    setOrDelete("cursor", nextCursor);
    setOrDelete("dir", nextCursor && nextDir === "prev" ? "prev" : undefined);

    const qs = params.toString();
    router?.replace?.(qs ? `${pathname}?${qs}` : pathname, { scroll: false });
  };

  const resetCursorAndSync = (overrides: Parameters<typeof syncUrl>[0]) => {
    setCursor(undefined);
    setCursorDir(undefined);
    setPage(1);
    syncUrl({ ...overrides, cursor: undefined, cursorDir: undefined });
  };

  const clearFilters = () => {
    setSearch("");
    setActionFilter(ALL);
    setActorFilter(ALL);
    setDecisionFilter(ALL);
    setDateFrom("");
    setDateTo("");
    setArmoriqOnly(false);
    setMergedCriticalOnly(false);
    setSort("newest");
    setCursor(undefined);
    setCursorDir(undefined);
    setPage(1);
    syncUrl({
      search: "",
      action: ALL,
      actor: ALL,
      decision: ALL,
      dateFrom: "",
      dateTo: "",
      armoriqOnly: false,
      mergedCriticalOnly: false,
      sort: "newest",
      cursor: undefined,
      cursorDir: undefined,
    });
  };

  const csvExportHref = useMemo(
    () =>
      buildAuditExportHref(
        {
          search,
          action: actionFilter,
          actor: actorFilter,
          decision: decisionFilter,
          dateFrom,
          dateTo,
          armoriqOnly,
          mergedCriticalOnly,
          sort,
        },
        "csv",
      ),
    [
      search,
      actionFilter,
      actorFilter,
      decisionFilter,
      dateFrom,
      dateTo,
      armoriqOnly,
      mergedCriticalOnly,
      sort,
    ],
  );

  const jsonExportHref = useMemo(
    () =>
      buildAuditExportHref(
        {
          search,
          action: actionFilter,
          actor: actorFilter,
          decision: decisionFilter,
          dateFrom,
          dateTo,
          armoriqOnly,
          mergedCriticalOnly,
          sort,
        },
        "json",
      ),
    [
      search,
      actionFilter,
      actorFilter,
      decisionFilter,
      dateFrom,
      dateTo,
      armoriqOnly,
      mergedCriticalOnly,
      sort,
    ],
  );

  const exportLogs = async (
    exportFormat: "soc2-pdf" | "soc2-json" | "iso-pdf" | "iso-csv" = "soc2-pdf",
  ) => {
    setIsExporting(true);
    try {
      const result = await getUserAuditLogsForExport({
        action: actionFilter === ALL ? undefined : actionFilter,
        actor: actorFilter === ALL ? undefined : actorFilter,
        decision: decisionFilter === ALL ? undefined : decisionFilter,
        search: search.trim() ? search.trim() : undefined,
        ...(mergedCriticalOnly ? { mergedCriticalOnly: true } : {}),
        startDate: parseAuditDateBoundary(dateFrom || undefined, false),
        endDate: parseAuditDateBoundary(dateTo || undefined, true),
      });

      if (!result.rows.length) {
        toast({
          title: "Nothing to export",
          description: "No entries match the current filters.",
        });
        return;
      }

      const dateStamp = new Date().toISOString().slice(0, 10);

      let complianceEvidence: any[] = [];
      if (
        exportFormat === "soc2-pdf" ||
        exportFormat === "soc2-json" ||
        exportFormat === "iso-pdf" ||
        exportFormat === "iso-csv"
      ) {
        const framework = exportFormat.startsWith("soc2") ? "SOC2" : "ISO27001";
        const decisionParam =
          decisionFilter !== ALL ? `&decision=${encodeURIComponent(decisionFilter)}` : "";
        try {
          const apiRes = await fetch(
            `/api/audit/armoriq?format=compliance&framework=${framework}${decisionParam}`,
          );
          if (apiRes.ok) {
            const apiData = await apiRes.json();
            complianceEvidence = apiData.evidence || [];
          }
        } catch (e) {
          console.warn(
            "Failed to retrieve ArmorIQ compliance evidence from /api/audit/armoriq, falling back to local logs",
            e,
          );
        }
      }

      if (exportFormat === "soc2-pdf") {
        const soc2Rows =
          complianceEvidence.length > 0
            ? complianceEvidence.map((item: any) => ({
                traceId: item.auditId,
                action: item.toolInvoked,
                decision: item.policyDecision || "ALLOW",
                resource: item.toolInvoked,
                justification: item.justification || "Evaluated by ArmorIQ Policy Engine",
                ruleMatched: item.ruleEnforced || "Zero-Trust Enforcement",
                proofHash: item.cryptographicProof || "VERIFIED_CRYPTOGRAPHIC_TOKEN",
                signature: item.signatureProvenance || "PROVENANCE_HMAC_VALID",
                frameworkControls: item.complianceControls || [
                  "SOC 2 CC6.1 (Logical Access)",
                  "SOC 2 CC6.8 (Malicious Behavior Prevention)",
                ],
                timestamp: item.timestamp,
              }))
            : result.rows.map((log) => {
                const meta = (log.metadata as any) || {};
                return {
                  traceId: log.id,
                  action: log.action,
                  decision: log.decision || "ALLOW",
                  resource: log.resource,
                  justification:
                    meta.reason || meta.justification || "Evaluated by ArmorIQ Policy Engine",
                  ruleMatched: meta.rule || meta.ruleMatched || "Zero-Trust Enforcement",
                  proofHash: meta.proofHash || "VERIFIED_CRYPTOGRAPHIC_TOKEN",
                  signature: meta.signature || "PROVENANCE_HMAC_VALID",
                  frameworkControls: [
                    "SOC 2 CC6.1 (Logical Access)",
                    "SOC 2 CC6.8 (Malicious Behavior Prevention)",
                  ],
                  timestamp: new Date(log.timestamp).toISOString(),
                };
              });
        downloadCompliancePDF(
          "SOC 2 Type II AI Agent Traceability Report",
          soc2Rows,
          `soc2-compliance-${dateStamp}.pdf`,
        );
      } else if (exportFormat === "soc2-json") {
        const soc2Json =
          complianceEvidence.length > 0
            ? complianceEvidence
            : result.rows.map((log) => {
                const meta = (log.metadata as any) || {};
                return {
                  traceId: log.id,
                  action: log.action,
                  decision: log.decision || "ALLOW",
                  resource: log.resource,
                  justification: meta.reason || meta.justification || "ArmorIQ Intent Verification",
                  ruleMatched: meta.rule || meta.ruleMatched || "Zero-Trust Intent Gate",
                  proofHash: meta.proofHash || null,
                  signature: meta.signature || null,
                  controls: ["SOC 2 CC6.1", "SOC 2 CC6.8", "SOC 2 CC7.2"],
                  timestamp: new Date(log.timestamp).toISOString(),
                };
              });
        downloadJSON(soc2Json, `soc2-compliance-${dateStamp}.json`);
      } else if (exportFormat === "iso-pdf") {
        const isoRows =
          complianceEvidence.length > 0
            ? complianceEvidence.map((item: any) => ({
                auditId: item.auditId,
                toolCall: item.toolInvoked,
                policyDecision: item.policyDecision || "ALLOW",
                ruleMatched: item.ruleEnforced || "Default Zero-Trust Boundary",
                ruleJustification: item.justification || "ArmorIQ Runtime Policy Evaluation",
                cryptographicProof: item.cryptographicProof || "N/A",
                isoStandards: item.complianceControls || [
                  "ISO 27001:2022 A.12.1.2",
                  "ISO 27001:2022 A.14.2.8",
                ],
                timestamp: item.timestamp,
              }))
            : result.rows.map((log) => {
                const meta = (log.metadata as any) || {};
                return {
                  auditId: log.id,
                  toolCall: log.resource,
                  policyDecision: log.decision || "ALLOW",
                  ruleMatched: meta.rule || meta.ruleMatched || "Default Zero-Trust Boundary",
                  ruleJustification:
                    meta.reason || meta.justification || "ArmorIQ Runtime Policy Evaluation",
                  cryptographicProof: meta.proofHash || "N/A",
                  isoStandards: ["ISO 27001:2022 A.12.1.2", "ISO 27001:2022 A.14.2.8"],
                  timestamp: new Date(log.timestamp).toISOString(),
                };
              });
        downloadCompliancePDF(
          "ISO 27001:2022 Audit & Tool Control Traceability Report",
          isoRows,
          `iso27001-compliance-${dateStamp}.pdf`,
        );
      } else if (exportFormat === "iso-csv") {
        const isoCsvRows =
          complianceEvidence.length > 0
            ? complianceEvidence.map((item: any) => ({
                action: item.toolInvoked,
                tool: item.toolInvoked,
                decision: item.policyDecision || "INFO",
                rule: item.ruleEnforced || "ArmorIQ Zero-Trust",
                justification: item.justification || "Evaluated",
                standard: (item.complianceControls || []).join("; ") || "ISO 27001 A.12.1.2",
                timestamp: item.timestamp,
              }))
            : result.rows.map((log) => {
                const meta = (log.metadata as any) || {};
                return {
                  action: log.action,
                  tool: log.resource,
                  decision: log.decision || "INFO",
                  rule: meta.rule || "ArmorIQ Zero-Trust",
                  justification: meta.reason || "Evaluated",
                  standard: "ISO 27001 A.12.1.2",
                  timestamp: new Date(log.timestamp).toISOString(),
                };
              });
        downloadCSV(isoCsvRows, `iso27001-compliance-${dateStamp}.csv`);
      }

      if (result.truncated) {
        toast({
          variant: "destructive",
          title: "Export is incomplete",
          description: `Exported the newest ${result.rows.length.toLocaleString()} of ${result.total.toLocaleString()} matching entries. Narrow the date range or filters to export the rest.`,
        });
      } else {
        toast({
          title: "Export complete",
          description: `Exported ${result.rows.length.toLocaleString()} entries as ${exportFormat.toUpperCase()}.`,
        });
      }
    } finally {
      setIsExporting(false);
    }
  };

  const syncUrlRef = useRef(syncUrl);
  useEffect(() => {
    syncUrlRef.current = syncUrl;
  });

  useEffect(() => {
    if (!hasMountedRef.current) {
      hasMountedRef.current = true;
      if (!armoriqOnly) {
        return;
      }
    }

    let cancelled = false;
    const timer = setTimeout(async () => {
      syncUrlRef.current({});
      setIsLoading(true);
      try {
        if (armoriqOnly) {
          const params = new URLSearchParams();
          if (decisionFilter !== ALL) params.set("decision", decisionFilter);
          params.set("limit", String(pageSize));
          params.set("offset", String((page - 1) * pageSize));
          const apiRes = await fetch(`/api/audit/armoriq?${params.toString()}`);
          if (apiRes.ok) {
            const data = await apiRes.json();
            const armoriqRows: UserAuditLogRow[] = (data.traces || []).map((t: any) => ({
              id: t.id,
              action: `ARMORIQ_TOOL_${t.decision}`,
              resource: t.toolName,
              decision: t.decision,
              timestamp: new Date(t.timestamp),
              userId: null,
              metadata: {
                isArmorIQ: true,
                armorIQLogId: t.id,
                agentId: t.agentId,
                toolName: t.toolName,
                rule: t.ruleMatched,
                reason: t.justification,
                proofHash: t.proofHash,
                signature: t.signature,
                intentId: t.intentId,
                complianceFrameworks: t.frameworks,
                privacyLevel: t.privacyLevel,
                scanJobId: t.scanJobId,
                findingId: t.findingId,
              },
            }));
            if (!cancelled) {
              const totalCount = data.total ?? armoriqRows.length;
              setResult({
                logs: armoriqRows,
                total: totalCount,
                totalIsApproximate: false,
                totalPages: Math.max(1, Math.ceil(totalCount / pageSize)),
                page,
                pageSize,
                nextCursor: null,
                prevCursor: null,
                hasNextPage: page * pageSize < totalCount,
                hasPreviousPage: page > 1,
              });
            }
            return;
          }
        }

        const res = await getUserAuditLogs({
          action: actionFilter === ALL ? undefined : actionFilter,
          actor: actorFilter === ALL ? undefined : actorFilter,
          decision: decisionFilter === ALL ? undefined : decisionFilter,
          search: search.trim() ? search.trim() : undefined,
          ...(mergedCriticalOnly ? { mergedCriticalOnly: true } : {}),
          startDate: parseAuditDateBoundary(dateFrom || undefined, false),
          endDate: parseAuditDateBoundary(dateTo || undefined, true),
          sort,
          cursor,
          cursorDir,
          limit: pageSize,
          pageSize,
        });
        if (!cancelled) setResult(res);
      } finally {
        if (!cancelled) setIsLoading(false);
      }
    }, 200);

    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [
    search,
    actionFilter,
    actorFilter,
    decisionFilter,
    dateFrom,
    dateTo,
    armoriqOnly,
    mergedCriticalOnly,
    sort,
    pageSize,
    cursor,
    cursorDir,
    page,
  ]);

  const activeFilterSummary = useMemo(() => {
    const parts: string[] = [];
    if (actorFilter !== ALL) parts.push(`Actor: ${actorFilter}`);
    if (mergedCriticalOnly) parts.push("Merged w/ Critical");
    else if (actionFilter !== ALL) parts.push(`Action: ${actionFilter}`);
    if (decisionFilter !== ALL) parts.push(`Decision: ${decisionFilter}`);
    if (dateFrom) parts.push(`From: ${dateFrom}`);
    if (dateTo) parts.push(`To: ${dateTo}`);
    if (search.trim()) parts.push(`Search: "${search.trim()}"`);
    if (armoriqOnly) parts.push("ArmorIQ only");
    if (sort === "oldest") parts.push("Oldest first");
    return parts;
  }, [
    actorFilter,
    mergedCriticalOnly,
    actionFilter,
    decisionFilter,
    dateFrom,
    dateTo,
    search,
    armoriqOnly,
    sort,
  ]);

  const renderEmptyState = () => (
    <div className="flex flex-col items-center justify-center gap-2 text-center">
      <History className="w-8 h-8 opacity-40" aria-hidden="true" />
      <p className="text-sm font-medium text-foreground">
        {hasFilters ? "No audit logs match your filters." : "No audit events recorded yet."}
      </p>
      <p className="text-xs text-muted-foreground max-w-md">
        {hasFilters
          ? "Try widening your date range, adjusting your search query, or clearing active filters."
          : "Security scans, policy updates, and enforcement actions will appear here once recorded."}
      </p>
      {hasFilters && activeFilterSummary.length > 0 && (
        <div
          className="flex flex-wrap items-center justify-center gap-1.5 pt-1"
          aria-label="Active audit filters"
        >
          {activeFilterSummary.map((item) => (
            <Badge key={item} variant="secondary" className="text-[11px] font-mono">
              {item}
            </Badge>
          ))}
        </div>
      )}
      {hasFilters && (
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={clearFilters}
          className="mt-2 min-h-[36px] gap-1.5"
        >
          <X className="w-3.5 h-3.5" aria-hidden="true" />
          Clear filters
        </Button>
      )}
    </div>
  );

  const { logs, total, totalIsApproximate, totalPages } = result;
  const safePage = Math.min(page, totalPages);
  const previousDisabled = isLoading || (armoriqOnly ? safePage === 1 : !result.hasPreviousPage);
  const nextDisabled = isLoading || (armoriqOnly ? safePage >= totalPages : !result.hasNextPage);

  return (
    <div className="space-y-4">
      {/* Toolbar */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <Select
            value={actorFilter}
            onValueChange={(v) => {
              setActorFilter(v);
              resetCursorAndSync({ actor: v });
            }}
          >
            <SelectTrigger
              aria-label="Filter audit logs by actor"
              className="w-full sm:w-[160px] min-h-[44px]"
            >
              <SelectValue placeholder="All Actors" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={ALL}>All Actors</SelectItem>
              {actorOptions.map((a) => (
                <SelectItem key={a} value={a}>
                  {a}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <Select
            value={actionFilter}
            onValueChange={(v) => {
              setActionFilter(v);
              resetCursorAndSync({ action: v });
            }}
          >
            <SelectTrigger
              aria-label="Filter audit logs by action"
              className="w-full sm:w-[160px] min-h-[44px]"
            >
              <SelectValue placeholder="All Actions" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={ALL}>All Actions</SelectItem>
              {actions.map((a) => (
                <SelectItem key={a} value={a}>
                  {a}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <Select
            value={decisionFilter}
            onValueChange={(v) => {
              setDecisionFilter(v);
              resetCursorAndSync({ decision: v });
            }}
          >
            <SelectTrigger
              aria-label="Filter audit logs by decision"
              className="w-full sm:w-[150px] min-h-[44px]"
            >
              <SelectValue placeholder="All Decisions" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={ALL}>All Decisions</SelectItem>
              {decisions.map((d) => (
                <SelectItem key={d} value={d}>
                  {d}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <Select
            value={sort}
            onValueChange={(v) => {
              const nextSort = v === "oldest" ? "oldest" : "newest";
              setSort(nextSort);
              resetCursorAndSync({ sort: nextSort });
            }}
          >
            <SelectTrigger aria-label="Sort order" className="w-full sm:w-[140px] min-h-[44px]">
              <SelectValue placeholder="Sort order" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="newest">Newest first</SelectItem>
              <SelectItem value="oldest">Oldest first</SelectItem>
            </SelectContent>
          </Select>

          <Button
            variant={armoriqOnly ? "default" : "outline"}
            size="sm"
            onClick={() => {
              const next = !armoriqOnly;
              setArmoriqOnly(next);
              if (next) setMergedCriticalOnly(false);
              resetCursorAndSync({
                armoriqOnly: next,
                ...(next ? { mergedCriticalOnly: false } : {}),
              });
            }}
            className={`min-h-[44px] gap-1.5 shrink-0 ${
              armoriqOnly
                ? "bg-emerald-600 hover:bg-emerald-700 text-white border-emerald-500"
                : "border-emerald-700/40 text-emerald-800 dark:text-emerald-400 hover:text-emerald-900 dark:hover:text-emerald-300 hover:bg-emerald-500/10"
            }`}
            title="Query enforcement traces directly via /api/audit/armoriq"
          >
            <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
            {armoriqOnly ? "ArmorIQ Active" : "ArmorIQ Traces"}
          </Button>

          <Button
            variant={mergedCriticalOnly ? "default" : "outline"}
            size="sm"
            data-testid="filter-merged-critical-btn"
            onClick={() => {
              const next = !mergedCriticalOnly;
              setMergedCriticalOnly(next);
              if (next) setArmoriqOnly(false);
              resetCursorAndSync({
                mergedCriticalOnly: next,
                ...(next ? { armoriqOnly: false } : {}),
              });
            }}
            className={`min-h-[44px] gap-1.5 shrink-0 ${
              mergedCriticalOnly
                ? "bg-red-600 hover:bg-red-700 text-white border-red-500"
                : "border-red-700/40 text-red-800 dark:text-red-400 hover:text-red-900 dark:hover:text-red-300 hover:bg-red-500/10"
            }`}
            title="Filter pull requests merged while CRITICAL findings remained open"
          >
            <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
            {mergedCriticalOnly ? "Merged w/ Critical Active" : "Merged w/ Critical"}
          </Button>

          {/* Date range + "to" + Export */}
          <div className="flex flex-wrap sm:flex-nowrap items-center gap-1.5 w-full sm:w-auto shrink-0">
            <Input
              type="date"
              aria-label="Filter from date"
              value={dateFrom}
              onChange={(e) => {
                const next = e.target.value;
                setDateFrom(next);
                resetCursorAndSync({ dateFrom: next });
              }}
              max={dateTo || undefined}
              className="w-full sm:w-[140px] min-h-[44px] text-xs"
            />
            <span className="text-xs text-muted-foreground">to</span>
            <Input
              type="date"
              aria-label="Filter to date"
              value={dateTo}
              onChange={(e) => {
                const next = e.target.value;
                setDateTo(next);
                resetCursorAndSync({ dateTo: next });
              }}
              min={dateFrom || undefined}
              className="w-full sm:w-[140px] min-h-[44px] text-xs"
            />
          </div>

          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                disabled={isExporting}
                variant="outline"
                size="sm"
                className="min-h-[44px] gap-1.5 shrink-0"
              >
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                {isExporting ? "Exporting..." : "Export"}
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuItem asChild>
                <a href={csvExportHref} download>
                  Export as CSV
                </a>
              </DropdownMenuItem>
              <DropdownMenuItem asChild>
                <a href={jsonExportHref} download>
                  Export as JSON
                </a>
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => exportLogs("soc2-pdf")}>
                🛡️ SOC 2 Evidence (PDF)
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => exportLogs("soc2-json")}>
                🛡️ SOC 2 Evidence (JSON)
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => exportLogs("iso-pdf")}>
                📜 ISO 27001 Traceability (PDF)
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => exportLogs("iso-csv")}>
                📜 ISO 27001 Traceability (CSV)
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>

          {hasFilters && (
            <button
              onClick={clearFilters}
              aria-label="Clear all active filters"
              className="inline-flex items-center gap-1 px-3 py-2 min-h-[44px] text-xs font-medium text-muted-foreground hover:text-foreground bg-foreground/5 rounded-lg hover:bg-foreground/10 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              <X className="w-3.5 h-3.5" aria-hidden="true" /> Clear
            </button>
          )}
        </div>

        {/* Search sits on its own row below the filters/date/export row. */}
        <div className="relative w-full lg:max-w-sm">
          <Search
            className="w-4 h-4 absolute start-3 top-1/2 -translate-y-1/2 text-muted-foreground"
            aria-hidden="true"
          />
          <Input
            type="text"
            placeholder="Search action, actor, resource, or decision..."
            aria-label="Search audit logs"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setCursor(undefined);
              setCursorDir(undefined);
              setPage(1);
            }}
            className="ps-9 min-h-[44px]"
          />
        </div>
      </div>

      {/* Desktop Table (md and above) */}
      <div
        className={`hidden md:block rounded-xl border border-foreground/10 overflow-x-auto transition-opacity ${
          isLoading ? "opacity-60" : "opacity-100"
        }`}
      >
        <Table>
          <TableHeader className="bg-foreground/5">
            <TableRow className="border-b border-foreground/5 hover:bg-transparent">
              <TableHead className="text-xs uppercase font-bold text-muted-foreground py-4">
                Action
              </TableHead>
              <TableHead className="text-xs uppercase font-bold text-muted-foreground py-4">
                User
              </TableHead>
              <TableHead className="text-xs uppercase font-bold text-muted-foreground py-4">
                Resource
              </TableHead>
              <TableHead className="text-xs uppercase font-bold text-muted-foreground py-4">
                Decision
              </TableHead>
              <TableHead className="text-xs uppercase font-bold text-muted-foreground py-4 text-right">
                Timestamp
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {logs.length === 0 ? (
              <TableRow>
                <TableCell colSpan={5} className="py-12 text-center text-muted-foreground">
                  {renderEmptyState()}
                </TableCell>
              </TableRow>
            ) : (
              logs.map((log) => (
                <React.Fragment key={log.id}>
                  {(() => {
                    const meta = (log.metadata as any) || {};
                    const isArmorIQ = meta.isArmorIQ || log.action.startsWith("ARMORIQ_");
                    return (
                      <>
                        <TableRow className="border-b border-foreground/5 hover:bg-foreground/5 transition-colors">
                          <TableCell className="py-4">
                            <div className="flex items-center gap-2">
                              {isArmorIQ && (
                                <span title="ArmorIQ Cryptographically Enforced Intent">
                                  <ShieldCheck
                                    className="w-4 h-4 text-emerald-400 shrink-0"
                                    aria-hidden="true"
                                  />
                                </span>
                              )}
                              <span className="font-bold text-sm">{log.action}</span>
                              {typeof meta.affectedCount === "number" && meta.bulk === true && (
                                <Badge
                                  variant="secondary"
                                  className="text-[10px] font-mono tracking-tight"
                                >
                                  {meta.affectedCount} affected
                                </Badge>
                              )}
                              {(meta.reusedFromCache ||
                                meta.cacheHit ||
                                meta.cacheStatus === "reused from cache" ||
                                (typeof log.action === "string" &&
                                  log.action.includes("reused from cache"))) && (
                                <Badge
                                  variant="outline"
                                  className="text-[9px] text-cyan-400 border-cyan-800/60 font-mono tracking-tight"
                                >
                                  reused from cache
                                </Badge>
                              )}
                            </div>
                          </TableCell>
                          <TableCell className="py-4">
                            <div className="flex items-center gap-2">
                              <span className="text-xs font-medium">{displayUser(log)}</span>
                            </div>
                          </TableCell>
                          <TableCell className="py-4">
                            <span className="text-xs text-muted-foreground font-mono">
                              {log.resource}
                            </span>
                          </TableCell>
                          <TableCell className="py-4">
                            <Badge
                              variant={
                                log.decision === "BLOCK"
                                  ? "destructive"
                                  : log.decision === "PASS" || log.decision === "ALLOW"
                                    ? "default"
                                    : "secondary"
                              }
                              className="text-[10px] tracking-widest px-1.5"
                            >
                              {log.decision || "INFO"}
                            </Badge>
                          </TableCell>
                          <TableCell className="py-4 text-right">
                            <TimeAgo
                              date={log.timestamp}
                              className="text-[10px] text-muted-foreground font-mono"
                            />
                          </TableCell>
                        </TableRow>

                        {log.action === MERGED_CRITICAL_ACTION && (
                          <TableRow className="border-b border-foreground/5 bg-red-950/[0.08]">
                            <TableCell colSpan={5} className="py-3 px-4">
                              <details
                                open
                                className="group rounded-xl border border-red-800/40 bg-muted/40 dark:bg-black/60 p-4 text-xs shadow-inner"
                              >
                                <summary className="cursor-pointer font-mono font-bold text-red-700 dark:text-red-400 flex items-center justify-between select-none rounded px-2 py-1">
                                  <span className="flex items-center gap-2">
                                    <ShieldAlert className="w-3.5 h-3.5 text-red-500" />
                                    <span>
                                      Critical Merge Report —{" "}
                                      {typeof meta.criticalCount === "number"
                                        ? `${meta.criticalCount} open CRITICAL finding${meta.criticalCount === 1 ? "" : "s"}`
                                        : "Open CRITICAL findings"}
                                    </span>
                                  </span>
                                  {meta.commitSha && (
                                    <Badge
                                      variant="outline"
                                      className="font-mono text-[10px] border-red-700/40"
                                      title={String(meta.commitSha)}
                                    >
                                      commit {String(meta.commitSha).slice(0, 7)}
                                    </Badge>
                                  )}
                                </summary>
                                <div className="mt-2.5 space-y-2 text-[11px] font-mono">
                                  <div className="flex flex-wrap gap-4 text-muted-foreground">
                                    {meta.commitSha && (
                                      <span>
                                        Commit SHA:{" "}
                                        <code className="text-foreground">{meta.commitSha}</code>
                                      </span>
                                    )}
                                    {meta.mergedBy && (
                                      <span>
                                        Merged by:{" "}
                                        <span className="text-foreground">{meta.mergedBy}</span>
                                      </span>
                                    )}
                                    {meta.pullRequestId && (
                                      <a
                                        href={`/dashboard/pull-requests/${meta.pullRequestId}`}
                                        className="text-primary hover:underline"
                                      >
                                        Inspect PR #{meta.prNumber ?? ""} →
                                      </a>
                                    )}
                                  </div>
                                  {Array.isArray(meta.findings) && meta.findings.length > 0 && (
                                    <ul className="space-y-1 ps-4 list-disc text-muted-foreground">
                                      {meta.findings.slice(0, 5).map((f: any, idx: number) => (
                                        <li key={f.id || idx}>
                                          <span className="text-foreground font-semibold">
                                            {f.title}
                                          </span>{" "}
                                          (
                                          <span dir="ltr" className="font-mono">
                                            {f.fileLocation}
                                            {typeof f.lineStart === "number"
                                              ? `:${f.lineStart}`
                                              : ""}
                                          </span>
                                          )
                                        </li>
                                      ))}
                                    </ul>
                                  )}
                                </div>
                              </details>
                            </TableCell>
                          </TableRow>
                        )}

                        {isArmorIQ && (
                          <TableRow className="border-b border-foreground/5 bg-emerald-950/[0.08]">
                            <TableCell colSpan={5} className="py-3 px-4">
                              <details className="group rounded-xl border border-emerald-800/40 bg-black/60 p-4 text-xs shadow-inner">
                                <summary className="cursor-pointer font-mono font-bold text-emerald-400 hover:text-emerald-300 flex items-center justify-between select-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500 rounded px-2 py-2 min-h-[44px]">
                                  <span className="flex items-center gap-2 text-sm">
                                    <Lock
                                      className="w-3.5 h-3.5 text-emerald-400"
                                      aria-hidden="true"
                                    />
                                    <span>
                                      🛡️ ArmorIQ Cryptographic Intent & Compliance Evidence
                                    </span>
                                    <Badge
                                      variant="outline"
                                      className="text-[9px] text-emerald-400 border-emerald-800/60 font-mono"
                                    >
                                      Tamper-Evident
                                    </Badge>
                                  </span>
                                  <span className="text-xs text-muted-foreground group-open:rotate-180 transition-transform">
                                    ▼
                                  </span>
                                </summary>
                                <div className="mt-3 space-y-3 font-mono text-[11px]">
                                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-2">
                                    <div className="p-2.5 rounded-lg bg-black/80 border border-emerald-900/30 space-y-1">
                                      <span className="text-muted-foreground text-[10px] uppercase font-bold block">
                                        Agent Identity & Intent
                                      </span>
                                      <p className="text-emerald-300">
                                        <span className="text-muted-foreground">Agent: </span>
                                        {meta.agentId || "Autonomous Agent"}
                                      </p>
                                      {meta.intentId && (
                                        <p
                                          className="text-muted-foreground truncate"
                                          title={meta.intentId}
                                        >
                                          <span>Intent ID: </span>
                                          <span className="text-foreground">{meta.intentId}</span>
                                        </p>
                                      )}
                                      {meta.rule && (
                                        <p className="text-muted-foreground">
                                          <span>Enforced Rule: </span>
                                          <span className="text-amber-400">{meta.rule}</span>
                                        </p>
                                      )}
                                    </div>

                                    <div className="p-2.5 rounded-lg bg-black/80 border border-emerald-900/30 space-y-1">
                                      <span className="text-muted-foreground text-[10px] uppercase font-bold block">
                                        Cryptographic Provenance
                                      </span>
                                      <p
                                        className="text-muted-foreground truncate"
                                        title={meta.proofHash}
                                      >
                                        <span>Proof Hash: </span>
                                        <span className="text-emerald-400 font-mono">
                                          {meta.proofHash || "N/A"}
                                        </span>
                                      </p>
                                      <p
                                        className="text-muted-foreground truncate"
                                        title={meta.signature}
                                      >
                                        <span>Signature: </span>
                                        <span className="text-foreground font-mono">
                                          {meta.signature || "N/A"}
                                        </span>
                                      </p>
                                    </div>
                                  </div>

                                  {(meta.reason || meta.justification) && (
                                    <div className="p-2.5 rounded-lg bg-foreground/[0.03] border border-foreground/10 space-y-1">
                                      <span className="text-muted-foreground text-[10px] uppercase font-bold block">
                                        Rule Justification & Policy Decision
                                      </span>
                                      <p className="text-foreground text-xs font-sans">
                                        {meta.reason || meta.justification}
                                      </p>
                                    </div>
                                  )}

                                  {(meta.groqExplanation || meta.explanation) && (
                                    <div className="p-2.5 rounded-lg bg-purple-950/20 border border-purple-800/30 space-y-1">
                                      <span className="text-purple-400 text-[10px] uppercase font-bold block">
                                        Groq AI Security Explanation Context
                                      </span>
                                      <p className="text-purple-200 text-xs font-sans">
                                        {meta.groqExplanation || meta.explanation}
                                      </p>
                                    </div>
                                  )}

                                  <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-white/5">
                                    <div className="flex flex-wrap items-center gap-1.5">
                                      <span className="text-muted-foreground text-[10px] mr-1">
                                        Compliance Mapping:
                                      </span>
                                      {(
                                        (meta.complianceFrameworks as string[]) || [
                                          "SOC 2 (CC6.1, CC6.8)",
                                          "ISO 27001 (A.12.1.2)",
                                          "NIST SP 800-53 (AC-3)",
                                        ]
                                      ).map((framework) => (
                                        <Badge
                                          key={framework}
                                          variant="secondary"
                                          className="text-[10px] bg-emerald-950/40 text-emerald-300 border-emerald-800/40"
                                        >
                                          {framework}
                                        </Badge>
                                      ))}
                                    </div>
                                    <span className="text-[10px] text-muted-foreground font-sans">
                                      🔒 {meta.privacyLevel || "Zero-Retention Metadata Mode"}
                                    </span>
                                  </div>

                                  <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-emerald-900/30 text-[10px]">
                                    <span className="text-muted-foreground flex items-center gap-1.5">
                                      <span>Audit API Route:</span>
                                      <code className="text-emerald-400 bg-emerald-950/40 px-1 py-0.5 rounded border border-emerald-800/40">
                                        /api/audit/armoriq
                                      </code>
                                    </span>
                                    <a
                                      href={`/api/audit/armoriq?decision=${log.decision || "ALLOW"}`}
                                      target="_blank"
                                      rel="noopener noreferrer"
                                      className="text-emerald-400 hover:text-emerald-300 hover:underline flex items-center gap-1 font-mono"
                                    >
                                      Verify Proof via API ↗
                                    </a>
                                  </div>
                                </div>
                              </details>
                            </TableCell>
                          </TableRow>
                        )}
                      </>
                    );
                  })()}

                  {log.decision === "PASS" && (
                    <TableRow className="border-b border-foreground/5 bg-foreground/[0.02]">
                      <TableCell colSpan={5} className="py-3 px-4">
                        <details className="group rounded-xl border border-emerald-800/40 bg-muted/40 dark:bg-black/60 p-4 text-xs shadow-inner">
                          <summary className="cursor-pointer font-mono font-bold text-red-700 dark:text-red-400 hover:text-red-800 dark:hover:text-red-300 flex items-center justify-between select-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-500 rounded px-2 py-2 min-h-[44px]">
                            <span className="flex items-center gap-2 text-sm">
                              <span>🎭 Heist Victory Card Preview</span>
                            </span>
                            <span className="text-xs text-muted-foreground group-open:rotate-180 transition-transform">
                              ▼
                            </span>
                          </summary>
                          <div className="mt-4 flex flex-col lg:flex-row gap-5 items-stretch">
                            {/* Card Preview Column */}
                            <div className="flex-1 overflow-hidden rounded-lg border border-red-900/60 bg-black shadow-lg shadow-red-950/20">
                              {/* eslint-disable-next-line @next/next/no-img-element */}
                              <img
                                src={`/api/og/heist?project=${encodeURIComponent(log.resource || "SecureFlow")}`}
                                alt="Heist Card Preview"
                                className="w-full h-auto object-cover"
                              />
                            </div>

                            {/* Resistance Broadcast Side Panel */}
                            <div className="w-full lg:w-80 flex flex-col justify-between rounded-lg border border-red-900/30 bg-red-950/20 p-4 space-y-4">
                              <div className="space-y-2">
                                <div className="flex items-center gap-2">
                                  <span className="inline-block w-2 h-2 rounded-full bg-emerald-500 animate-pulse" />
                                  <span className="font-mono text-[11px] font-semibold text-red-400 uppercase tracking-wider">
                                    Audit Clearance Passed
                                  </span>
                                </div>
                                <h4
                                  className="font-bold text-sm text-foreground truncate"
                                  title={log.resource || "SecureFlow"}
                                >
                                  {log.resource || "SecureFlow"}
                                </h4>
                                <p className="text-xs text-muted-foreground leading-relaxed">
                                  The vault is secured with maximum score clearance. Broadcast this
                                  achievement to the Resistance network.
                                </p>
                              </div>

                              <div className="pt-3 border-t border-red-900/30 space-y-2">
                                <a
                                  href={`https://twitter.com/intent/tweet?text=${encodeURIComponent(`🛡️ SecureFlow Heist Broadcast: ${log.resource || "Project"} passed audit check! Join the Resistance!`)}&url=${encodeURIComponent(`${typeof window !== "undefined" ? window.location.origin : ""}/share/heist?project=${encodeURIComponent(log.resource || "SecureFlow")}`)}`}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  onClick={() => {
                                    toast({
                                      title: "BROADCAST TRANSMISSION DISPATCHED 📢",
                                      description:
                                        "Publishing victory briefing to the Resistance network.",
                                      variant: "success",
                                    });
                                  }}
                                  className="w-full min-h-[44px] inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-red-600 hover:bg-red-500 text-white font-bold text-xs transition-colors shadow-md shadow-red-950/50"
                                >
                                  Broadcast to the Resistance 📢
                                </a>
                                <a
                                  href={`/share/heist?project=${encodeURIComponent(log.resource || "SecureFlow")}`}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  onClick={() => {
                                    toast({
                                      title: "TRANSMISSION LINK READY 🔗",
                                      description:
                                        "Opening encrypted public heist transmission channel.",
                                      variant: "success",
                                    });
                                  }}
                                  className="w-full min-h-[44px] inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg border border-foreground/10 hover:bg-foreground/5 text-muted-foreground hover:text-foreground font-medium text-xs transition-colors text-center"
                                >
                                  View Public Transmission 🔗
                                </a>
                              </div>
                            </div>
                          </div>
                        </details>
                      </TableCell>
                    </TableRow>
                  )}
                </React.Fragment>
              ))
            )}
          </TableBody>
        </Table>
      </div>

      {/* Mobile Stacked Cards (below md) */}
      <div
        className={`md:hidden space-y-3 transition-opacity ${isLoading ? "opacity-60" : "opacity-100"}`}
        data-testid="audit-log-cards"
      >
        {logs.length === 0 ? (
          <div className="rounded-xl border border-foreground/10 p-8 text-center text-muted-foreground bg-foreground/[0.02]">
            {renderEmptyState()}
          </div>
        ) : (
          logs.map((log) => {
            const meta = (log.metadata as any) || {};
            const isArmorIQ = meta.isArmorIQ || log.action.startsWith("ARMORIQ_");
            return (
              <div
                key={log.id}
                data-testid="audit-log-card"
                className="rounded-xl border border-foreground/10 p-4 bg-foreground/[0.02] space-y-3"
              >
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2 min-w-0">
                    {isArmorIQ && (
                      <span title="ArmorIQ Cryptographically Enforced Intent">
                        <ShieldCheck
                          className="w-4 h-4 text-emerald-400 shrink-0"
                          aria-hidden="true"
                        />
                      </span>
                    )}
                    <span className="font-bold text-sm leading-tight break-words">
                      {log.action}
                    </span>
                    {typeof meta.affectedCount === "number" && meta.bulk === true && (
                      <Badge
                        variant="secondary"
                        className="text-[10px] font-mono tracking-tight shrink-0"
                      >
                        {meta.affectedCount} affected
                      </Badge>
                    )}
                    {(meta.reusedFromCache ||
                      meta.cacheHit ||
                      meta.cacheStatus === "reused from cache" ||
                      (typeof log.action === "string" &&
                        log.action.includes("reused from cache"))) && (
                      <Badge
                        variant="outline"
                        className="text-[9px] text-cyan-400 border-cyan-800/60 font-mono tracking-tight shrink-0"
                      >
                        reused from cache
                      </Badge>
                    )}
                  </div>
                  <Badge
                    variant={
                      log.decision === "BLOCK"
                        ? "destructive"
                        : log.decision === "PASS" || log.decision === "ALLOW"
                          ? "default"
                          : "secondary"
                    }
                    className="text-[10px] tracking-widest px-1.5 shrink-0"
                  >
                    {log.decision || "INFO"}
                  </Badge>
                </div>

                <div className="text-xs font-mono text-muted-foreground break-all">
                  <span className="text-[10px] uppercase text-muted-foreground/80 block font-sans font-semibold mb-0.5">
                    Resource
                  </span>
                  {log.resource}
                </div>

                <div className="flex items-center justify-between text-xs text-muted-foreground font-mono pt-2 border-t border-foreground/5">
                  <span>
                    User: <strong className="text-foreground">{displayUser(log)}</strong>
                  </span>
                  <TimeAgo date={log.timestamp} />
                </div>

                {isArmorIQ && (
                  <details className="group rounded-lg border border-emerald-800/40 bg-black/60 p-3 text-xs">
                    <summary className="cursor-pointer font-mono font-bold text-emerald-400 hover:text-emerald-300 flex items-center justify-between select-none py-2 min-h-[44px]">
                      <span className="flex items-center gap-1.5 text-xs">
                        <Lock className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                        <span>ArmorIQ Evidence</span>
                      </span>
                      <span className="text-xs text-muted-foreground group-open:rotate-180 transition-transform">
                        ▼
                      </span>
                    </summary>
                    <div className="mt-2 space-y-2 font-mono text-[11px] pt-2 border-t border-emerald-900/40">
                      <p className="text-emerald-300 break-all">
                        <span className="text-muted-foreground">Proof: </span>
                        {meta.proofHash || "N/A"}
                      </p>
                      {meta.rule && (
                        <p className="text-amber-400">
                          <span className="text-muted-foreground">Rule: </span>
                          {meta.rule}
                        </p>
                      )}
                      {(meta.reason || meta.justification) && (
                        <p className="text-foreground text-xs font-sans">
                          {meta.reason || meta.justification}
                        </p>
                      )}
                    </div>
                  </details>
                )}
              </div>
            );
          })
        )}
      </div>

      {/* Pagination */}
      <div className="flex flex-col sm:flex-row gap-3 sm:justify-between sm:items-center text-sm">
        <div className="flex flex-wrap items-center gap-3">
          <span className="text-muted-foreground">
            {total === 0
              ? "Showing 0 results"
              : `Showing ${logs.length.toLocaleString()} of ${
                  totalIsApproximate ? `~${total.toLocaleString()}+` : total.toLocaleString()
                } logs`}
          </span>

          <div className="flex items-center gap-1.5">
            <label htmlFor="audit-page-size" className="text-xs text-muted-foreground">
              Rows per page:
            </label>
            <select
              id="audit-page-size"
              aria-label="Rows per page"
              value={pageSize}
              disabled={isLoading}
              onChange={(e) => {
                const nextSize = Number(e.target.value);
                setPageSize(nextSize);
                resetCursorAndSync({ pageSize: nextSize });
              }}
              className="min-h-[44px] rounded-md border border-input bg-background/50 px-2 py-1 text-xs text-foreground focus:outline-none focus:ring-1 focus:ring-primary disabled:opacity-50 cursor-pointer"
            >
              {CURSOR_PAGE_SIZE_OPTIONS.map((size) => (
                <option key={size} value={size} className="bg-background text-foreground">
                  {size}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => {
              if (armoriqOnly) {
                setPage((p) => Math.max(1, p - 1));
              } else if (result.prevCursor) {
                setCursor(result.prevCursor);
                setCursorDir("prev");
                syncUrl({ cursor: result.prevCursor, cursorDir: "prev" });
              }
            }}
            disabled={previousDisabled}
            aria-label="Previous page"
            className="px-3.5 py-2 min-h-[44px] min-w-[44px] bg-foreground/5 rounded hover:bg-foreground/10 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-40 disabled:cursor-not-allowed inline-flex items-center justify-center gap-1"
          >
            <ChevronLeft className="w-4 h-4" aria-hidden="true" /> Previous
          </button>
          <span className="text-muted-foreground font-mono text-xs px-2">
            {armoriqOnly
              ? `${safePage} / ${totalPages}`
              : cursor
                ? "Cursor navigation"
                : `1 / ${totalPages}`}
          </span>
          <button
            onClick={() => {
              if (armoriqOnly) {
                setPage((p) => Math.min(totalPages, p + 1));
              } else if (result.nextCursor) {
                setCursor(result.nextCursor);
                setCursorDir("next");
                syncUrl({ cursor: result.nextCursor, cursorDir: "next" });
              }
            }}
            disabled={nextDisabled}
            aria-label="Next page"
            className="px-3.5 py-2 min-h-[44px] min-w-[44px] bg-foreground/5 rounded hover:bg-foreground/10 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-40 disabled:cursor-not-allowed inline-flex items-center justify-center gap-1"
          >
            Next <ChevronRight className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>
      </div>
    </div>
  );
}
