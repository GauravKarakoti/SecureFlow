import {
  CURSOR_PAGE_SIZE_OPTIONS,
  parseCursorDirection,
  type CursorDirection,
} from "@/lib/pagination/cursor";
import { computeCanonicalFilterDigest } from "./paginated-range-proof";

export const MERGED_CRITICAL_ACTION = "MERGED_WITH_CRITICAL_FINDINGS";
export const MAX_AUDIT_SEARCH_LENGTH = 200;
export const DEFAULT_AUDIT_PAGE_SIZE = 25;

export type AuditLogSort = "newest" | "oldest";

export interface UserAuditLogQuery {
  action?: string;
  actor?: string;
  decision?: string;
  search?: string;
  mergedCriticalOnly?: boolean;
  sort?: AuditLogSort;
  page?: number;
  pageSize?: number;
  limit?: number;
  cursor?: string;
  cursorDir?: CursorDirection;
  startDate?: Date;
  endDate?: Date;
}

export interface AuditLogsFilterState {
  search: string;
  action: string;
  actor: string;
  decision: string;
  dateFrom: string;
  dateTo: string;
  armoriqOnly: boolean;
  mergedCriticalOnly: boolean;
  sort: AuditLogSort;
  pageSize: number;
  cursor?: string;
  dir?: CursorDirection;
}

export interface ParsedAuditLogsSearchParams {
  queryOptions: UserAuditLogQuery;
  initialFilters: Omit<AuditLogsFilterState, "cursor" | "dir">;
}

function firstParam(value: string | string[] | undefined): string | undefined {
  if (typeof value === "string") return value;
  if (Array.isArray(value) && value.length > 0) return value[0];
  return undefined;
}

/**
 * Normalizes a discrete filter dropdown value, treating blanks and `"ALL"` as unset.
 */
export function normalizeAuditFilterValue(raw?: string | null): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (!trimmed || trimmed === "ALL") return undefined;
  return trimmed;
}

/**
 * Parses a date or `YYYY-MM-DD` string into a Date boundary in UTC so SSR and
 * CSV/JSON export queries evaluate the exact same window.
 */
export function parseAuditDateBoundary(
  raw: string | undefined,
  endOfDay: boolean,
): Date | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;

  if (/^\d{4}-\d{2}-\d{2}$/.test(trimmed)) {
    const parsed = new Date(endOfDay ? `${trimmed}T23:59:59.999Z` : `${trimmed}T00:00:00.000Z`);
    return Number.isNaN(parsed.getTime()) ? undefined : parsed;
  }

  const parsed = new Date(trimmed);
  return Number.isNaN(parsed.getTime()) ? undefined : parsed;
}

/**
 * Parses URL search parameters from `/dashboard/audit` into query options and
 * normalized initial UI filter state.
 */
export function parseAuditLogsSearchParams(
  resolvedParams: Record<string, string | string[] | undefined>,
): ParsedAuditLogsSearchParams {
  const q = (firstParam(resolvedParams.q) ?? firstParam(resolvedParams.search) ?? "")
    .trim()
    .slice(0, MAX_AUDIT_SEARCH_LENGTH);
  const action = normalizeAuditFilterValue(firstParam(resolvedParams.action)) ?? "";
  const actor = normalizeAuditFilterValue(firstParam(resolvedParams.actor)) ?? "";
  const decision = normalizeAuditFilterValue(firstParam(resolvedParams.decision)) ?? "";
  const from = firstParam(resolvedParams.from)?.trim() ?? "";
  const to = firstParam(resolvedParams.to)?.trim() ?? "";
  const armoriqRaw = firstParam(resolvedParams.armoriq) ?? firstParam(resolvedParams.armoriqOnly);
  const armoriqOnly = armoriqRaw === "1" || armoriqRaw === "true";
  const mergedCriticalRaw = firstParam(resolvedParams.mergedCritical);
  const mergedCriticalOnly = mergedCriticalRaw === "1" || mergedCriticalRaw === "true";
  const sort: AuditLogSort = firstParam(resolvedParams.sort) === "oldest" ? "oldest" : "newest";

  const rawPageSize = Number(
    firstParam(resolvedParams.pageSize) ?? firstParam(resolvedParams.limit),
  );
  const pageSize = (CURSOR_PAGE_SIZE_OPTIONS as readonly number[]).includes(rawPageSize)
    ? rawPageSize
    : DEFAULT_AUDIT_PAGE_SIZE;

  const cursor = firstParam(resolvedParams.cursor)?.trim() || undefined;
  const cursorDir = cursor ? parseCursorDirection(firstParam(resolvedParams.dir)) : undefined;

  let startDate = parseAuditDateBoundary(from || undefined, false);
  let endDate = parseAuditDateBoundary(to || undefined, true);
  if (startDate && endDate && startDate > endDate) {
    startDate = undefined;
    endDate = undefined;
  }

  return {
    queryOptions: {
      action: action || undefined,
      actor: actor || undefined,
      decision: decision || undefined,
      search: q || undefined,
      ...(mergedCriticalOnly ? { mergedCriticalOnly: true } : {}),
      startDate,
      endDate,
      sort,
      cursor,
      cursorDir,
      limit: pageSize,
      pageSize,
    },
    initialFilters: {
      search: q,
      action: action || "ALL",
      actor: actor || "ALL",
      decision: decision || "ALL",
      dateFrom: from,
      dateTo: to,
      armoriqOnly,
      mergedCriticalOnly,
      sort,
      pageSize,
    },
  };
}

import {
  decodeAndVerifySortBoundCursor,
  type KeysetSortOrder,
  type SortBoundCursorResult,
} from "@/lib/pagination/keyset-affinity-slice";

/**
 * Verifies that a sort-bound audit cursor matches the active `sort` order
 * before keyset comparison, blocking cross-sort cursor replay (#3377).
 */
export function validateAuditCursorSortParity(
  rawCursor: string | null | undefined,
  activeSort: KeysetSortOrder,
  sortKey = "timestamp",
): SortBoundCursorResult {
  return decodeAndVerifySortBoundCursor(rawCursor, {
    sortKey,
    sortOrder: activeSort,
  });
}

/**
 * Builds an indexed, user-scoped Prisma `where` filter for `AuditLog` queries.
 *
 * Indexed predicates (`userId`, `actor`, `action`, `decision`, `timestamp`) are
 * always placed on the top-level object so Postgres can pick the composite
 * `[userId, <dim>, timestamp, id]` B-tree indexes.
 */
export function buildUserAuditLogWhere(
  userId: string,
  query: Pick<
    UserAuditLogQuery,
    "action" | "actor" | "decision" | "search" | "mergedCriticalOnly" | "startDate" | "endDate"
  >,
): Record<string, unknown> {
  const where: Record<string, unknown> = { userId };

  if (query.mergedCriticalOnly) {
    where.action = MERGED_CRITICAL_ACTION;
  } else {
    const action = normalizeAuditFilterValue(query.action);
    if (action) where.action = action;
  }

  const actor = normalizeAuditFilterValue(query.actor);
  if (actor) where.actor = actor;

  const decision = normalizeAuditFilterValue(query.decision);
  if (decision) where.decision = decision;

  const trimmedSearch = query.search?.trim().slice(0, MAX_AUDIT_SEARCH_LENGTH);
  if (trimmedSearch) {
    where.OR = [
      { action: { contains: trimmedSearch, mode: "insensitive" } },
      { actor: { contains: trimmedSearch, mode: "insensitive" } },
      { resource: { contains: trimmedSearch, mode: "insensitive" } },
      { decision: { contains: trimmedSearch, mode: "insensitive" } },
    ];
  }

  if (query.startDate || query.endDate) {
    const timestampFilter: Record<string, Date> = {};
    if (query.startDate) timestampFilter.gte = query.startDate;
    if (query.endDate) timestampFilter.lte = query.endDate;
    where.timestamp = timestampFilter;
  }

  return where;
}

/**
 * Combines `baseWhere` with a keyset `cursorWhere` using `AND` so a search
 * filter's `OR` clause is preserved alongside cursor boundary conditions.
 */
export function combineAuditLogWhereWithCursor(
  baseWhere: Record<string, unknown>,
  cursorWhere: Record<string, unknown> | null | undefined,
): Record<string, unknown> {
  if (!cursorWhere || Object.keys(cursorWhere).length === 0) {
    return baseWhere;
  }
  return {
    AND: [baseWhere, cursorWhere],
  };
}

/**
 * Serializes active Vault Logs filter and pagination state into `URLSearchParams`,
 * omitting default values to keep shareable URLs concise.
 */
export function buildAuditLogsUrlSearchParams(
  filters: Partial<AuditLogsFilterState>,
): URLSearchParams {
  const params = new URLSearchParams();
  const q = filters.search?.trim();
  if (q) params.set("q", q);

  const action = normalizeAuditFilterValue(filters.action);
  if (action) params.set("action", action);

  const actor = normalizeAuditFilterValue(filters.actor);
  if (actor) params.set("actor", actor);

  const decision = normalizeAuditFilterValue(filters.decision);
  if (decision) params.set("decision", decision);

  const from = filters.dateFrom?.trim();
  if (from) params.set("from", from);

  const to = filters.dateTo?.trim();
  if (to) params.set("to", to);

  if (filters.armoriqOnly) params.set("armoriq", "1");
  if (filters.mergedCriticalOnly) params.set("mergedCritical", "1");
  if (filters.sort && filters.sort !== "newest") params.set("sort", filters.sort);
  if (filters.pageSize && filters.pageSize !== DEFAULT_AUDIT_PAGE_SIZE) {
    params.set("pageSize", String(filters.pageSize));
  }
  if (filters.cursor) {
    params.set("cursor", filters.cursor);
    if (filters.dir === "prev") params.set("dir", "prev");
  }

  return params;
}

/**
 * Formats a Vault Logs URL from pathname and active filters.
 */
export function serializeAuditLogsUrl(
  pathname: string,
  filters: Partial<AuditLogsFilterState>,
): string {
  const qs = buildAuditLogsUrlSearchParams(filters).toString();
  return qs ? `${pathname}?${qs}` : pathname;
}

/**
 * Computes a deterministic filter-binding digest for a `UserAuditLogQuery` so
 * paginated exports can assert filter parity across all exported slices.
 */
export function computeAuditQueryFilterDigest(query: UserAuditLogQuery): string {
  const action = query.mergedCriticalOnly
    ? MERGED_CRITICAL_ACTION
    : normalizeAuditFilterValue(query.action);
  const actor = normalizeAuditFilterValue(query.actor);
  const decision = normalizeAuditFilterValue(query.decision);
  const search = query.search?.trim().slice(0, MAX_AUDIT_SEARCH_LENGTH);

  return computeCanonicalFilterDigest({
    action,
    actor,
    decision,
    search: search || undefined,
    mergedCriticalOnly: Boolean(query.mergedCriticalOnly),
    sort: query.sort === "oldest" ? "oldest" : "newest",
    startDateIso: query.startDate ? query.startDate.toISOString() : null,
    endDateIso: query.endDate ? query.endDate.toISOString() : null,
  });
}
