/**
 * Query construction for the Security Findings dashboard (#561).
 *
 * `src/app/dashboard/findings/page.tsx` used to inline a `findMany` with a
 * hard-coded `take: 50`, no `skip`, and no filters. Two things followed from
 * that, and both were bugs rather than missing features:
 *
 *  1. The three stat tiles were counted with `...notDismissed` while the list
 *     query was not, so a user who triaged everything away saw `0 / 0 / 0` in
 *     the tiles above a table of fifty dismissed rows, with the header badge
 *     reading "50 Findings" because it rendered `findings.length` — the page
 *     size, not a total.
 *  2. Dismissed findings still occupied slots in that fifty. A repository with
 *     one noisy rule could fill the whole visible window with FALSE_POSITIVEs,
 *     and marking them as false positives did not free the slots. There was no
 *     filter to hide them and no page 2 to escape to, so the rest of the
 *     findings were permanently unreachable.
 *
 * Everything here is pure and takes its inputs as arguments. The `"use server"`
 * action module cannot host these — a `"use server"` file may only export async
 * functions — and keeping them separate is what makes the clamping, the sort
 * mapping and the where-builder unit-testable without a database.
 *
 * The public shapes deliberately mirror `src/lib/actions/audit.ts`, which
 * already solved this problem for the audit log.
 */

import {
  STORED_SEVERITIES,
  isSeverity,
  isStoredSeverity,
  parseStoredSeverity,
  type Severity,
  type StoredSeverity,
} from "@/lib/severity";
import { CONFIDENCE_LEVELS, parseConfidence, type ConfidenceLevel } from "@/lib/confidence";
import { SUPPRESSED_STATUSES, TRIAGE_STATUSES, type TriageStatus } from "@/lib/triage/statuses";
import { SUPERSEDED_SUPPRESSION_STATUS } from "@/lib/scanner/pull-request-head";
import { isValidCwe, normalizeCwe } from "@/lib/cwe";
import {
  OWASP_CATEGORY_IDS,
  getCwesForOwaspCategory,
  getOwaspTagVariants,
  isValidOwaspCategory,
  normalizeOwaspCategory,
  type OwaspCategoryId,
} from "@/lib/owasp";
import {
  buildCursorPaginationPlan,
  clampCursorLimit,
  computeFilterSignature,
  decodeFilterBoundCursor,
  encodeFilterBoundCursor,
  type CursorDecodeResult,
  type CursorPaginationPlan,
  type CursorPayload,
} from "./cursor-filter";
import { getSecretTypeDefinition, isValidSecretType } from "@/lib/analytics/secret-catalog";

/**
 * Triage states a finding can be filtered by, and the ones that hide it from
 * the stat tiles.
 *
 * Both were written out by hand here and kept "identical to
 * `SUPPRESSED_STATUSES` in `src/lib/triage/queries.ts`" by a test asserting
 * they agree — which is a workaround for their not being one thing. They come
 * from `@/lib/triage/statuses` now, which holds the vocabulary and nothing
 * else, so this module can import it without pulling a database client in
 * behind it (#689).
 *
 * Re-exported under the existing names, so callers and their tests are
 * unchanged.
 */
export const FINDING_STATUSES = TRIAGE_STATUSES;
export type FindingStatus = TriageStatus;

export const DISMISSED_STATUSES: readonly FindingStatus[] = SUPPRESSED_STATUSES;

export const VALID_FINDING_TYPES = ["SECRET", "VULNERABILITY", "MISCONFIG"] as const;
export type ValidFindingType = (typeof VALID_FINDING_TYPES)[number];

/** Sort keys the UI exposes. */
export const FINDING_SORTS = ["newest", "oldest", "severity", "file"] as const;
export type FindingSort = (typeof FINDING_SORTS)[number];

export const DEFAULT_SORT: FindingSort = "newest";
export const DEFAULT_PAGE_SIZE = 20;

/**
 * Hard ceiling on rows per request.
 *
 * A hand-edited `?pageSize=100000` would otherwise pull the entire findings
 * table — every code snippet and AI explanation the user owns — in one
 * response. Matches the cap `getUserAuditLogs` already applies.
 */
export const MAX_PAGE_SIZE = 100;

/**
 * A raw, untrusted query.
 *
 * Nullable rather than merely optional so an already-normalized query can be
 * fed straight back in — `normalizeFindingsQuery` is idempotent, which is what
 * lets the page normalize once from `searchParams` and hand the result to the
 * server action without a second shape in between.
 */
export interface FindingsQuery {
  page?: number | null;
  pageSize?: number | null;
  cursor?: string | null;
  cursorDir?: "next" | "prev" | null;
  limit?: number | null;
  severity?: string[] | null;
  confidence?: string[] | null;
  type?: string[] | null;
  status?: string[] | null;
  category?: string[] | null;
  repositoryId?: string | null;
  search?: string | null;
  sort?: string | null;
  from?: string | null;
  to?: string | null;
  expiring?: string | null;
  assignee?: string | null;
  tab?: string | null;
  tag?: string | null;
  source?: string | null;
  pathPrefix?: string | null;
  path?: string | null;
  groupId?: string | null;
  groupRepositoryIds?: readonly string[] | null;
  secretType?: string | null;
}

export type AssigneeFilter = "me" | "unassigned" | null;

/** Keep only recognised assignee filters. */
export function parseAssigneeFilter(value: unknown): AssigneeFilter {
  if (typeof value !== "string") return null;
  const lower = value.trim().toLowerCase();
  if (lower === "me" || lower === "assigned_to_me") return "me";
  if (lower === "unassigned") return "unassigned";
  return null;
}

/** A query with every field resolved to a safe, in-range value. */
export interface NormalizedFindingsQuery {
  page: number;
  pageSize: number;
  cursor?: string | null;
  cursorDir?: "next" | "prev";
  limit?: number | null;
  severity: StoredSeverity[];
  confidence: ConfidenceLevel[];
  type: ValidFindingType[];
  status: FindingStatus[];
  category: string[];
  repositoryId: string | null;
  search: string | null;
  sort: FindingSort;
  from: string | null;
  to: string | null;
  expiring: string | null;
  assignee: AssigneeFilter;
  tab: string | null;
  tag: string | null;
  source: string | null;
  pathPrefix: string | null;
  groupId?: string | null;
  groupRepositoryIds?: string[];
  secretType?: string | null;
}

/** Longest search string worth sending to Postgres as an ILIKE pattern. */
const MAX_SEARCH_LENGTH = 200;

/** Cap on how many values a single multi-select filter may carry. */
const MAX_FILTER_VALUES = 20;

/**
 * Clamp a page number to `>= 1`.
 *
 * `?page=0` produces `skip: -20`, which Prisma rejects at runtime with an
 * unhelpful error, and `?page=-5` is worse. Non-numeric input falls back to
 * page 1 rather than to `NaN`, which would make `skip` `NaN` and silently
 * return nothing.
 */
export function clampPage(value: unknown): number {
  const parsed = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(parsed)) return 1;
  return Math.max(1, Math.floor(parsed));
}

/** Clamp a page size into `1..MAX_PAGE_SIZE`, defaulting when unparseable. */
export function clampPageSize(value: unknown, fallback: number = DEFAULT_PAGE_SIZE): number {
  const parsed = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.min(MAX_PAGE_SIZE, Math.max(1, Math.floor(parsed)));
}

/**
 * Read a repeatable search param into a list.
 *
 * `searchParams` hands over `string | string[] | undefined`, and a single value
 * arrives as a bare string. Comma-separated values are also accepted so
 * `?severity=CRITICAL,HIGH` works as well as `?severity=CRITICAL&severity=HIGH`
 * — the second form is what the filter UI emits, the first is what people type.
 */
export function parseListParam(value: string | string[] | undefined | null): string[] {
  if (value === undefined || value === null) return [];

  const raw = Array.isArray(value) ? value : [value];
  const out: string[] = [];
  const seen = new Set<string>();

  for (const entry of raw) {
    if (typeof entry !== "string") continue;
    for (const token of entry.split(",")) {
      const trimmed = token.trim();
      if (!trimmed || seen.has(trimmed)) continue;
      seen.add(trimmed);
      out.push(trimmed);
      if (out.length >= MAX_FILTER_VALUES) return out;
    }
  }

  return out;
}

/**
 * Resolve requested severities onto the levels the column can hold.
 *
 * This used to filter `SEVERITY_ORDER`, the *ranking* vocabulary, and hand the
 * survivors straight to Prisma. `Finding.severity` is a `FindingSeverity` enum
 * (`CRITICAL HIGH MEDIUM LOW INFO`), and the two lists are not the same list:
 *
 *  - `?severity=NONE` produced `{ in: ['NONE'] }`. Prisma validates enum filter
 *    values against the schema, so the page returned a 500 for a value this
 *    module's own parser had just handed out.
 *  - `?severity=INFO` produced `[]`. `INFO` is not in `SEVERITY_ORDER`, so the
 *    filter was dropped: the unfiltered list rendered, `hasActiveFilters`
 *    reported nothing was filtered, and `toSearchParams` rewrote the parameter
 *    out of the URL. The severity dropdown offers `INFO` as soon as one such
 *    finding exists, so this was reachable by clicking.
 *
 * Every value now goes through `parseStoredSeverity`, so a request can only ever
 * name a bucket that exists. `NONE` resolves onto `INFO` rather than being
 * discarded — it is the enum's "nothing to see" level, which is what the caller
 * asked for. The result is ordered by `STORED_SEVERITIES` and de-duplicated, so
 * `?severity=NONE&severity=INFO` is one bucket rather than two.
 */
export function parseSeverityFilter(values: readonly string[]): StoredSeverity[] {
  if (!Array.isArray(values)) return [];
  const wanted = new Set<StoredSeverity>();

  for (const value of values) {
    const stored = parseStoredSeverity(value);
    if (stored) wanted.add(stored);
  }

  return STORED_SEVERITIES.filter((severity) => wanted.has(severity));
}

/** Keep only recognised triage statuses, de-duplicated and in declared order. */
export function parseStatusFilter(values: readonly string[]): FindingStatus[] {
  if (!Array.isArray(values)) return [];
  const wanted = new Set(
    values
      .filter((value): value is string => typeof value === "string")
      .map((value) => value.trim().toUpperCase()),
  );
  return FINDING_STATUSES.filter((status) => wanted.has(status));
}

/** Keep only recognised confidence levels, de-duplicated and in declared order. */
export function parseConfidenceFilter(values: readonly string[]): ConfidenceLevel[] {
  if (!Array.isArray(values)) return [];
  const wanted = new Set<ConfidenceLevel>();

  for (const value of values) {
    const parsed = parseConfidence(value);
    if (parsed) wanted.add(parsed);
  }

  return CONFIDENCE_LEVELS.filter((level) => wanted.has(level));
}

/** Keep only recognised finding types, de-duplicated and in declared order. */
export function parseTypeFilter(values: readonly string[]): ValidFindingType[] {
  if (!Array.isArray(values)) return [];
  const wanted = new Set(
    values.filter((v): v is string => typeof v === "string").map((v) => v.trim().toUpperCase()),
  );
  return VALID_FINDING_TYPES.filter((t) => wanted.has(t));
}

/**
 * Keep only recognised CWE or OWASP Top 10 (2021) category identifiers,
 * normalized and ordered deterministically (OWASP A01..A10 first, then CWE numeric order).
 */
export function parseCategoryFilter(values: readonly string[]): string[] {
  if (!Array.isArray(values)) return [];
  const owaspWanted = new Set<OwaspCategoryId>();
  const cweWanted = new Set<string>();

  for (const raw of values) {
    if (typeof raw !== "string") continue;
    const trimmed = raw.trim();
    if (!trimmed) continue;

    if (isValidCwe(trimmed)) {
      cweWanted.add(normalizeCwe(trimmed));
      continue;
    }

    const owasp = normalizeOwaspCategory(trimmed);
    if (owasp) {
      owaspWanted.add(owasp);
    }
  }

  const orderedOwasp = OWASP_CATEGORY_IDS.filter((id) => owaspWanted.has(id));
  const orderedCwe = Array.from(cweWanted).sort((a, b) => Number(a.slice(4)) - Number(b.slice(4)));
  return [...orderedOwasp, ...orderedCwe];
}

/**
 * Build a Prisma filter clause matching one or more canonical category IDs (`A01:2021`, `CWE-89`).
 */
export function buildCategoryWhereClause(
  categories: readonly string[],
): Record<string, unknown> | null {
  if (!Array.isArray(categories) || categories.length === 0) return null;

  const cwes: string[] = [];
  const owasps: OwaspCategoryId[] = [];

  for (const category of categories) {
    if (isValidCwe(category)) {
      cwes.push(normalizeCwe(category));
    } else if (isValidOwaspCategory(category)) {
      owasps.push(category);
    }
  }

  const orConditions: Record<string, unknown>[] = [];
  if (cwes.length > 0) {
    orConditions.push({ cwe: { in: cwes } });
  }
  if (owasps.length > 0) {
    orConditions.push({ owaspCategory: { in: owasps } });
    const tagVariants = getOwaspTagVariants(owasps);
    if (tagVariants.length > 0) {
      orConditions.push({ complianceTags: { hasSome: tagVariants } });
    }
    const mappedCwes = Array.from(new Set(owasps.flatMap((id) => getCwesForOwaspCategory(id))));
    if (mappedCwes.length > 0) {
      orConditions.push({ cwe: { in: mappedCwes } });
    }
  }

  if (orConditions.length === 0) return null;
  return orConditions.length === 1 ? orConditions[0]! : { OR: orConditions };
}

/** Resolve a sort key, falling back to `newest` for anything unrecognised. */
export function parseSort(value: unknown): FindingSort {
  if (typeof value !== "string") return DEFAULT_SORT;
  const candidate = value.trim().toLowerCase();
  return (FINDING_SORTS as readonly string[]).includes(candidate)
    ? (candidate as FindingSort)
    : DEFAULT_SORT;
}

/**
 * Trim and bound a free-text search term.
 *
 * Returns `null` for anything empty so callers can test one thing rather than
 * distinguishing `undefined` from `''` from `'   '` — an empty-string search
 * would otherwise build an `OR` of three `contains: ''` clauses that match every
 * row while looking like a filter.
 */
export function normalizeSearch(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  return trimmed.slice(0, MAX_SEARCH_LENGTH);
}

/**
 * Validate and normalize an ISO date string (YYYY-MM-DD).
 *
 * Falls back to null for any non-string, malformed, or out-of-range value
 * without throwing errors, preventing malicious or broken query parameters
 * from crashing the server.
 */
export function parseDateParam(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(trimmed)) return null;

  const [yearStr, monthStr, dayStr] = trimmed.split("-");
  const year = Number(yearStr);
  const month = Number(monthStr);
  const day = Number(dayStr);

  if (year < 1970 || year > 2100 || month < 1 || month > 12 || day < 1 || day > 31) {
    return null;
  }

  const date = new Date(Date.UTC(year, month - 1, day));
  if (isNaN(date.getTime())) return null;

  // Strict roundtrip check to prevent rolling overflow (e.g. Feb 31 becoming Mar 3)
  if (
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() + 1 !== month ||
    date.getUTCDate() !== day
  ) {
    return null;
  }

  return trimmed;
}

/** Resolve a raw query into safe, in-range values. */
export function normalizeFindingsQuery(query: FindingsQuery = {}): NormalizedFindingsQuery {
  let from = parseDateParam(query.from);
  let to = parseDateParam(query.to);

  // If both dates exist and from is after to, gracefully swap them without erroring
  if (from && to && from > to) {
    const tmp = from;
    from = to;
    to = tmp;
  }

  const result: NormalizedFindingsQuery = {
    page: clampPage(query.page ?? 1),
    pageSize: clampPageSize(query.pageSize ?? query.limit ?? DEFAULT_PAGE_SIZE),
    severity: parseSeverityFilter(query.severity ?? []),
    confidence: parseConfidenceFilter(query.confidence ?? []),
    type: parseTypeFilter(query.type ?? []),
    status: parseStatusFilter(query.status ?? []),
    category: parseCategoryFilter(query.category ?? []),
    repositoryId:
      typeof query.repositoryId === "string" && query.repositoryId.trim()
        ? query.repositoryId.trim()
        : null,
    search: normalizeSearch(query.search),
    sort: parseSort(query.sort),
    from,
    to,
    expiring:
      typeof query.expiring === "string" &&
      (query.expiring.trim().toLowerCase() === "14d" ||
        query.expiring.trim().toLowerCase() === "14" ||
        query.expiring.trim().toLowerCase() === "true")
        ? "14d"
        : null,
    assignee: parseAssigneeFilter(query.assignee),
    tab:
      typeof query.tab === "string" && query.tab.trim()
        ? query.tab.trim().toLowerCase().replace(/-/g, "_")
        : null,
    tag: typeof query.tag === "string" && query.tag.trim() ? query.tag.trim().toUpperCase() : null,
    source:
      typeof query.source === "string" && query.source.trim()
        ? query.source.trim().toLowerCase().replace(/-/g, "_")
        : null,
    pathPrefix:
      typeof query.pathPrefix === "string" && query.pathPrefix.trim()
        ? query.pathPrefix.trim()
        : typeof query.path === "string" && query.path.trim()
          ? query.path.trim()
          : null,
  };

  if (query.cursor !== undefined) {
    result.cursor =
      typeof query.cursor === "string" && query.cursor.trim() ? query.cursor.trim() : null;
  }
  if (query.cursorDir !== undefined && query.cursorDir !== null) {
    result.cursorDir = query.cursorDir === "prev" ? "prev" : "next";
  }
  if (query.limit !== undefined) {
    result.limit = query.limit !== null ? clampCursorLimit(query.limit, DEFAULT_PAGE_SIZE) : null;
  }
  if (typeof query.groupId === "string" && query.groupId.trim()) {
    result.groupId = query.groupId.trim();
  }
  if (Array.isArray(query.groupRepositoryIds)) {
    result.groupRepositoryIds = query.groupRepositoryIds.map((id) => String(id));
  }
  if (typeof query.secretType === "string" && isValidSecretType(query.secretType)) {
    result.secretType = query.secretType.trim().toLowerCase();
  }

  return result;
}

export function planFindingsCursorPagination(query: FindingsQuery = {}): CursorPaginationPlan {
  return buildCursorPaginationPlan(normalizeFindingsQuery(query));
}

/** Prisma `orderBy` for a sort key. */
export function buildFindingsOrderBy(sort: FindingSort): Record<string, unknown>[] {
  switch (sort) {
    case "oldest":
      return [{ createdAt: "asc" }];
    case "file":
      return [{ fileLocation: "asc" }, { createdAt: "desc" }];
    case "severity":
      // Handled by planSeverityPage rather than by an orderBy — see below. This
      // is only the within-bucket tiebreaker.
      return [{ createdAt: "desc" }];
    case "newest":
    default:
      return [{ createdAt: "desc" }];
  }
}

/** True when the sort cannot be expressed as a plain Prisma `orderBy`. */
export function requiresSeverityPlan(sort: FindingSort): boolean {
  return sort === "severity";
}

/** One contiguous read from a single severity bucket. */
export interface SeveritySlice {
  severity: StoredSeverity;
  skip: number;
  take: number;
}

/**
 * Plan a severity-ordered page as a list of per-bucket reads.
 *
 * `Finding.severity` is a plain `String` column, so `orderBy: { severity: 'asc' }`
 * sorts alphabetically — CRITICAL, HIGH, LOW, MEDIUM — which puts LOW above
 * MEDIUM and is not what anyone means by "sort by severity".
 *
 * Sorting the page in memory after fetching it does not fix that either: it can
 * only reorder rows the database already returned, so page 2 of a severity sort
 * would be "the second twenty rows by date, ranked among themselves" rather than
 * the twenty next-most-severe findings. That is wrong in a way that looks right,
 * which is worse than being obviously wrong.
 *
 * The column has exactly five values, so the correct page is expressible as a
 * bounded walk: take the counts per bucket in CRITICAL→NONE order, skip forward
 * to the requested offset, and read at most `pageSize` rows spanning at most
 * five buckets. Each read is an ordinary indexed `skip`/`take` on one severity.
 *
 * The walk goes over `STORED_SEVERITIES`, not `SEVERITY_ORDER`. Walking the
 * ranking vocabulary meant no slice was ever emitted for `INFO`, while `total`
 * — a plain `count()` over the same `where` — did include those rows. Ten
 * CRITICAL and twenty INFO findings at `pageSize: 20` therefore advertised two
 * pages, rendered ten rows on the first and nothing at all on the second (#686).
 *
 * Pure, so the arithmetic is testable without a database.
 */
export function planSeverityPage(
  counts: Readonly<Partial<Record<StoredSeverity, number>>>,
  page: number,
  pageSize: number,
): SeveritySlice[] {
  const safePage = clampPage(page);
  const safeSize = clampPageSize(pageSize);

  let offset = (safePage - 1) * safeSize;
  let remaining = safeSize;
  const slices: SeveritySlice[] = [];

  for (const severity of STORED_SEVERITIES) {
    if (remaining <= 0) break;

    const available = Math.max(0, Math.floor(counts[severity] ?? 0));
    if (available === 0) continue;

    if (offset >= available) {
      // The whole bucket sits before the requested window.
      offset -= available;
      continue;
    }

    const take = Math.min(remaining, available - offset);
    slices.push({ severity, skip: offset, take });

    remaining -= take;
    offset = 0;
  }

  return slices;
}

/**
 * The finding types whose name contains `search`, case-insensitively — what a
 * `contains` on the column would have matched had it been a string.
 */
export function typesMatchingSearch(search: string): ValidFindingType[] {
  const needle = search.trim().toLowerCase();
  if (!needle) return [];
  return VALID_FINDING_TYPES.filter((type) => type.toLowerCase().includes(needle));
}

export interface FindingsWhereContext {
  /** Owner of the repositories whose findings are in scope. */
  userId: string;
  /** Optional explicit list of accessible repository IDs across the installation. */
  accessibleRepositoryIds?: readonly string[];
  /** Fingerprints the user has dismissed, from `getUserTriage`. */
  dismissedFingerprints: readonly string[];
  /**
   * Fingerprints carrying each triage status, used by the status filter.
   * Absent statuses are treated as empty.
   */
  fingerprintsByStatus?: Partial<Record<FindingStatus, readonly string[]>>;
  /** Fingerprints whose triage expiry falls within the next 14 days. */
  expiringFingerprints?: readonly string[];
  /** Fingerprints assigned to the current user. */
  assignedToMeFingerprints?: readonly string[];
  /** All assigned fingerprints (for unassigned filter). */
  assignedFingerprints?: readonly string[];
}

/**
 * Group triaged fingerprints by status so the status filter can resolve to a
 * fingerprint set. Triage keys off the fingerprint, not `Finding.id`, so this
 * cannot be a relational include.
 *
 * `byKey` is `getUserTriage`'s `${repositoryId}:${fingerprint}` map. Shared by
 * the findings page and `/api/findings/export`, so the two filter identically.
 */
export function groupFingerprintsByStatus(
  byKey: ReadonlyMap<string, { status: string }>,
): Partial<Record<FindingStatus, string[]>> {
  const grouped: Partial<Record<FindingStatus, string[]>> = {};

  for (const [key, entry] of byKey) {
    const fingerprint = key.slice(key.indexOf(":") + 1);
    const status = entry.status as FindingStatus;
    (grouped[status] ??= []).push(fingerprint);
  }

  return grouped;
}

/**
 * Derive all fingerprint filter buckets from `getUserTriage`'s map in one pass,
 * shared by `getUserFindings` and `/api/findings/export`.
 */
export function buildFindingsWhereContext(
  userId: string,
  triage: {
    suppressedFingerprints: readonly string[];
    byKey: ReadonlyMap<
      string,
      { status: string; expiresAt?: Date | string | null; assigneeId?: string | null }
    >;
  },
  nowMs: number = Date.now(),
): FindingsWhereContext {
  const fourteenDaysMs = 14 * 24 * 60 * 60 * 1000;
  const expiringFingerprints: string[] = [];
  const assignedToMeFingerprints: string[] = [];
  const assignedFingerprints: string[] = [];

  for (const [key, entry] of triage.byKey) {
    const fingerprint = key.slice(key.indexOf(":") + 1);
    if (entry.expiresAt) {
      const expTime = new Date(entry.expiresAt).getTime();
      if (expTime > nowMs && expTime <= nowMs + fourteenDaysMs) {
        expiringFingerprints.push(fingerprint);
      }
    }
    if (entry.assigneeId) {
      assignedFingerprints.push(fingerprint);
      if (entry.assigneeId === userId) {
        assignedToMeFingerprints.push(fingerprint);
      }
    }
  }

  return {
    userId,
    dismissedFingerprints: triage.suppressedFingerprints,
    fingerprintsByStatus: groupFingerprintsByStatus(triage.byKey),
    expiringFingerprints,
    assignedToMeFingerprints,
    assignedFingerprints,
  };
}

/**
 * Build the Prisma `where` clause.
 *
 * Used by **both** the list query and every count, which is the point: the two
 * previously diverged, and a single builder is the only durable fix.
 *
 * `includeDismissed` is the one knob. The stat tiles pass `false` (their whole
 * purpose is to count outstanding risk); the list passes `false` too unless the
 * user has explicitly filtered to a dismissed status, in which case hiding the
 * rows they just asked for would be absurd.
 */
export function buildFindingsWhere(
  context: FindingsWhereContext,
  query: NormalizedFindingsQuery,
  options: { includeDismissed?: boolean; includeSuperseded?: boolean } = {},
): Record<string, unknown> {
  const { userId, dismissedFingerprints, fingerprintsByStatus = {} } = context;

  const asksForDismissed = query.status.some((status) => DISMISSED_STATUSES.includes(status));
  const asksForExpiring = Boolean(query.expiring);
  const includeDismissed = options.includeDismissed ?? (asksForDismissed || asksForExpiring);

  const scopedRepositoryFilter: Record<string, unknown> = Array.isArray(
    context.accessibleRepositoryIds,
  )
    ? { id: { in: [...context.accessibleRepositoryIds] } }
    : { userId };
  if (Array.isArray(query.groupRepositoryIds)) {
    const allowedSet = new Set(query.groupRepositoryIds);
    if (query.repositoryId) {
      scopedRepositoryFilter.id = allowedSet.has(query.repositoryId)
        ? query.repositoryId
        : "__none__";
    } else {
      scopedRepositoryFilter.id = { in: [...allowedSet] };
    }
  } else if (query.repositoryId) {
    scopedRepositoryFilter.id = query.repositoryId;
  }

  const where: Record<string, unknown> = {
    scanResult: {
      pullRequest: {
        repository: scopedRepositoryFilter,
      },
    },
    ...(options.includeSuperseded
      ? {}
      : { NOT: { suppressionStatus: SUPERSEDED_SUPPRESSION_STATUS } }),
  };

  if (!includeDismissed && dismissedFingerprints.length > 0) {
    where.fingerprint = { notIn: [...dismissedFingerprints] };
  }

  if (query.severity.length > 0) {
    where.severity = { in: query.severity };
  }

  if (query.confidence.length > 0) {
    where.confidence = { in: query.confidence };
  }

  if (query.type.length > 0) {
    where.type = { in: query.type };
  }

  // Keep filter disjunctions together with the cursor's separate OR clause.
  const andClauses: Record<string, unknown>[] = [];

  // Tag / Source filter (#2011, #2167)
  if (query.tag) {
    where.tag = query.tag;
  } else if (query.tab === "baseline" || query.source === "baseline") {
    where.tag = "BASELINE";
  } else if (query.tab === "post_merge" || query.source === "post_merge") {
    where.tag = "POST_MERGE";
  } else if (
    query.tab === "prs" ||
    query.tab === "pr" ||
    query.source === "pr" ||
    query.source === "prs"
  ) {
    andClauses.push({ OR: [{ tag: null }, { tag: { notIn: ["BASELINE", "POST_MERGE"] } }] });
  }

  if (query.from || query.to) {
    const createdAtClause: Record<string, Date> = {};
    if (query.from) {
      const fromDate = new Date(`${query.from}T00:00:00.000Z`);
      if (!isNaN(fromDate.getTime())) {
        createdAtClause.gte = fromDate;
      }
    }
    if (query.to) {
      const toDate = new Date(`${query.to}T23:59:59.999Z`);
      if (!isNaN(toDate.getTime())) {
        createdAtClause.lte = toDate;
      }
    }
    if (Object.keys(createdAtClause).length > 0) {
      where.createdAt = createdAtClause;
    }
  }

  // The status clause goes into `AND` alongside the blanket dismissal filter
  // rather than replacing it. For the list `includeDismissed` is already true
  // whenever a dismissed status was asked for, so `where.fingerprint` is unset
  // and only the explicit selection applies; for the stat tiles it stays set, so
  // asking the tiles to count FALSE_POSITIVEs correctly yields zero — their
  // whole purpose is to count outstanding risk.
  if (query.status.length > 0) {
    // Triage keys off the stable fingerprint rather than Finding.id (see
    // src/lib/triage/queries.ts), so a status filter resolves to a fingerprint
    // set rather than to a relation.
    const explicit: string[] = [];
    let includesOpen = false;

    for (const status of query.status) {
      if (status === "OPEN") {
        // OPEN applies both to findings with no triage row and findings explicitly in OPEN state.
        includesOpen = true;
        if ((fingerprintsByStatus.OPEN?.length ?? 0) > 0) {
          explicit.push(...(fingerprintsByStatus.OPEN ?? []));
        }
        continue;
      }
      explicit.push(...(fingerprintsByStatus[status] ?? []));
    }

    const triaged = new Set<string>();
    for (const values of Object.values(fingerprintsByStatus)) {
      for (const fingerprint of values ?? []) triaged.add(fingerprint);
    }

    if (includesOpen && explicit.length > 0) {
      andClauses.push({
        OR: [
          { fingerprint: { notIn: [...triaged] } },
          { fingerprint: { in: [...new Set(explicit)] } },
        ],
      });
    } else if (includesOpen) {
      andClauses.push({ fingerprint: { notIn: [...triaged] } });
    } else {
      andClauses.push({ fingerprint: { in: [...new Set(explicit)] } });
    }
  }

  if (query.search) {
    // `Finding.type` is the `FindingType` enum, and Prisma's enum filter has no
    // `contains`: `{ type: { contains: … } }` is rejected at runtime ("Unknown
    // argument `contains`") before the query is sent, so every search on the
    // page failed. The enum has three members, so "type contains the search"
    // is resolved here to the members that match and sent as an `in`.
    const matchingTypes = typesMatchingSearch(query.search);

    andClauses.push({
      OR: [
        ...(matchingTypes.length > 0 ? [{ type: { in: matchingTypes } }] : []),
        { fileLocation: { contains: query.search, mode: "insensitive" } },
        { explanation: { contains: query.search, mode: "insensitive" } },
        { remediation: { contains: query.search, mode: "insensitive" } },
      ],
    });
  }

  const categoryClause = buildCategoryWhereClause(query.category);
  if (categoryClause) {
    andClauses.push(categoryClause);
  }

  if (query.secretType) {
    const secretDef = getSecretTypeDefinition(query.secretType);
    if (secretDef) {
      where.type = "SECRET";
      const matchOr: Record<string, unknown>[] = [];
      for (const term of secretDef.matchTerms) {
        matchOr.push({ explanation: { contains: term, mode: "insensitive" } });
        matchOr.push({ tag: { contains: term, mode: "insensitive" } });
        matchOr.push({ complianceTags: { has: term } });
      }
      if (matchOr.length > 0) {
        andClauses.push({ OR: matchOr });
      }
    }
  }

  if (query.pathPrefix) {
    const prefix = query.pathPrefix.trim();
    if (prefix === "(root)" || prefix === "root" || prefix === "/") {
      where.fileLocation = {
        not: { contains: "/" },
      };
    } else {
      const normalizedPrefix = prefix.endsWith("/") ? prefix : `${prefix}/`;
      andClauses.push({
        OR: [
          { fileLocation: { startsWith: normalizedPrefix } },
          { fileLocation: { equals: prefix.replace(/\/+$/, "") } },
        ],
      });
    }
  }

  if (query.expiring === "14d") {
    const targetFingerprints = context.expiringFingerprints ?? [];
    andClauses.push({ fingerprint: { in: [...new Set(targetFingerprints)] } });
  }

  if (query.assignee === "me") {
    const targetFingerprints = context.assignedToMeFingerprints ?? [];
    andClauses.push({ fingerprint: { in: [...new Set(targetFingerprints)] } });
  } else if (query.assignee === "unassigned") {
    const anyAssigned = context.assignedFingerprints ?? [];
    if (anyAssigned.length > 0) {
      andClauses.push({ fingerprint: { notIn: [...new Set(anyAssigned)] } });
    }
  }

  if (andClauses.length > 0) {
    where.AND = andClauses;
  }

  return where;
}

/** Total pages for a result count, floored at 1 so an empty list is "page 1 of 1". */
export function totalPagesFor(total: number, pageSize: number): number {
  if (!Number.isFinite(total) || total <= 0) return 1;
  return Math.max(1, Math.ceil(total / Math.max(1, pageSize)));
}

/**
 * Clamp a requested page against the real total.
 *
 * Deleting the last finding on page 4 otherwise leaves the reader on an empty
 * page with no indication that anything exists.
 */
export function resolvePage(requested: number, total: number, pageSize: number): number {
  return Math.min(clampPage(requested), totalPagesFor(total, pageSize));
}

/** True when any filter is active, so the UI can offer "clear filters". */
export function hasActiveFilters(query: NormalizedFindingsQuery): boolean {
  return (
    query.severity.length > 0 ||
    query.confidence.length > 0 ||
    query.type.length > 0 ||
    query.status.length > 0 ||
    query.category.length > 0 ||
    query.repositoryId !== null ||
    query.search !== null ||
    query.from !== null ||
    query.to !== null ||
    query.expiring !== null ||
    query.assignee !== null ||
    query.tab !== null ||
    query.tag !== null ||
    query.source !== null ||
    query.pathPrefix !== null ||
    Boolean(query.groupId) ||
    Boolean(query.secretType)
  );
}

/**
 * Resolves search params for the dedicated My Findings view (#3204):
 * strictly open findings assigned to the current user, sorted by severity.
 */
export function buildMyFindingsQuery(
  rawParams: Record<string, string | string[] | undefined> = {},
): NormalizedFindingsQuery {
  const parsed = fromSearchParams(rawParams);
  return {
    ...parsed,
    assignee: "me",
    status: ["OPEN"],
    sort: "severity",
  };
}

/** Serialise a query back into a query string, omitting defaults. */
export function toSearchParams(query: NormalizedFindingsQuery): string {
  const params = new URLSearchParams();

  if (query.cursor) {
    params.set("cursor", query.cursor);
    if (query.cursorDir === "prev") params.set("dir", "prev");
  } else if (query.page > 1) {
    params.set("page", String(query.page));
  }
  if (query.pageSize !== DEFAULT_PAGE_SIZE) params.set("pageSize", String(query.pageSize));
  if (query.sort !== DEFAULT_SORT) params.set("sort", query.sort);
  if (query.repositoryId) params.set("repo", query.repositoryId);
  if (query.search) params.set("q", query.search);
  if (query.from) params.set("from", query.from);
  if (query.to) params.set("to", query.to);
  if (query.expiring) params.set("expiring", query.expiring);
  if (query.tab) params.set("tab", query.tab);
  if (query.tag) params.set("tag", query.tag);
  if (query.source) params.set("source", query.source);
  if (query.pathPrefix) params.set("path", query.pathPrefix);
  if (query.groupId) params.set("group", query.groupId);
  if (query.secretType) params.set("secretType", query.secretType);
  for (const severity of query.severity) params.append("severity", severity);
  for (const confidence of query.confidence) params.append("confidence", confidence);
  for (const type of query.type) params.append("type", type);
  for (const status of query.status) params.append("status", status);
  for (const category of query.category) params.append("category", category);

  return params.toString();
}

/** Parse the `searchParams` object a server component receives. */
export function fromSearchParams(
  params: Record<string, string | string[] | undefined> = {},
): NormalizedFindingsQuery {
  if (!params || typeof params !== "object") {
    return normalizeFindingsQuery({});
  }

  const single = (value: string | string[] | undefined): string | undefined =>
    Array.isArray(value) ? value[0] : value;

  const rawDir = single(params.dir) ?? single(params.cursorDir);

  return normalizeFindingsQuery({
    page: Number(single(params.page) ?? 1),
    pageSize: Number(single(params.pageSize) ?? single(params.limit) ?? DEFAULT_PAGE_SIZE),
    cursor: single(params.cursor),
    ...(rawDir ? { cursorDir: rawDir === "prev" ? "prev" : "next" } : {}),
    limit: params.limit !== undefined ? Number(single(params.limit)) : undefined,
    severity: parseListParam(params.severity),
    confidence: parseListParam(params.confidence),
    type: parseListParam(params.type),
    status: parseListParam(params.status),
    category: [
      ...parseListParam(params.category),
      ...parseListParam(params.cwe),
      ...parseListParam(params.owasp),
    ],
    repositoryId: single(params.repo),
    search: single(params.q),
    sort: single(params.sort),
    from: single(params.from),
    to: single(params.to),
    expiring: single(params.expiring),
    assignee: single(params.assignee),
    tab: single(params.tab),
    tag: single(params.tag),
    source: single(params.source),
    pathPrefix: single(params.path) ?? single(params.pathPrefix),
    ...(single(params.group) || single(params.groupId)
      ? { groupId: (single(params.group) ?? single(params.groupId))! }
      : {}),
    ...(single(params.secretType) ? { secretType: single(params.secretType) } : {}),
  });
}

/**
 * Re-exported so callers can type-guard a severity without a second import.
 *
 * `isStoredSeverity` is the one a query builder wants: it answers "will the
 * database accept this", which `isSeverity` does not.
 */
export { isSeverity, isStoredSeverity };
export type { Severity, StoredSeverity };
export {
  buildCursorPaginationPlan,
  clampCursorLimit,
  computeFilterSignature,
  decodeFilterBoundCursor,
  encodeFilterBoundCursor,
};
export type { CursorDecodeResult, CursorPaginationPlan, CursorPayload };
