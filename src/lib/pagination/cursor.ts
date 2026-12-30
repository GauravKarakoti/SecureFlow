/**
 * Opaque cursor pagination utilities for stable keyset-ordered queries (#2371).
 */
import {
  signPaginationCursor,
  verifyPaginationCursor,
  type CursorVerificationResult,
} from "../api/cursor-hmac-guard";
import {
  clampPaginationLimit,
  decodeAndVerifyScopeBoundCursor,
  encodeScopeBoundCursor,
  type ScopedSignedCursorResult,
} from "./signed-cursor-guard";

export interface DecodedCursor {
  createdAt: Date;
  id: string;
}

export type CursorDirection = "next" | "prev";
export type CursorSortOrder = "desc" | "asc";

export const DEFAULT_PAGE_LIMIT = 20;
export const DEFAULT_CURSOR_PAGE_SIZE = 25;
export const CURSOR_PAGE_SIZE_OPTIONS = [25, 50] as const;
export const MAX_PAGE_LIMIT = 100;
export const EXACT_COUNT_LIMIT = 10_000;

/**
 * Encodes an item with a date (createdAt or timestamp) and an id into a URL-safe base64 opaque cursor string.
 */
export function encodeCursor(item: {
  createdAt?: Date | string;
  timestamp?: Date | string;
  id: string;
}): string {
  const rawDate = item.createdAt ?? item.timestamp;
  const dateStr =
    rawDate instanceof Date ? rawDate.toISOString() : new Date(rawDate ?? Date.now()).toISOString();
  return Buffer.from(JSON.stringify({ createdAt: dateStr, id: item.id })).toString("base64url");
}

/**
 * Decodes a URL-safe base64 opaque cursor string back into a Date and ID.
 * Returns null if the cursor is malformed or invalid.
 */
export function decodeCursor(cursorStr?: string | null): DecodedCursor | null {
  if (!cursorStr || typeof cursorStr !== "string") return null;
  try {
    const raw = Buffer.from(cursorStr, "base64url").toString("utf-8");
    const parsed = JSON.parse(raw);
    const dateVal = parsed.createdAt ?? parsed.timestamp;
    if (!parsed.id || !dateVal) return null;
    const date = new Date(dateVal);
    if (Number.isNaN(date.getTime())) return null;
    return { createdAt: date, id: String(parsed.id) };
  } catch {
    return null;
  }
}

/**
 * Encodes and signs a keyset pagination cursor with HMAC-SHA256.
 */
export function encodeSignedCursor(
  item: { createdAt?: Date | string; timestamp?: Date | string; id: string },
  secret: string,
  options?: { ttlMs?: number; nowMs?: number },
): string {
  return signPaginationCursor(item, secret, options);
}

/**
 * Verifies an HMAC-SHA256 signed pagination cursor in constant time.
 */
export function decodeSignedCursor(
  cursorStr: string | null | undefined,
  secret: string,
  options?: { nowMs?: number },
): CursorVerificationResult {
  return verifyPaginationCursor(cursorStr, secret, options);
}

/**
 * Normalizes a cursor navigation direction query value.
 */
export function parseCursorDirection(value: unknown): CursorDirection {
  if (typeof value === "string" && value.trim().toLowerCase() === "prev") {
    return "prev";
  }
  return "next";
}

/**
 * Parse and clamp a limit query parameter with a sane default and maximum.
 */
export function parseLimit(
  value: string | number | null | undefined,
  defaultLimit: number = DEFAULT_PAGE_LIMIT,
  maxLimit: number = MAX_PAGE_LIMIT,
): number {
  if (value === null || value === undefined || value === "") return defaultLimit;
  const parsed = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(parsed) || parsed < 1) return defaultLimit;
  return Math.min(Math.floor(parsed), maxLimit);
}

/**
 * Builds the keyset condition for querying strictly older rows than the cursor:
 * (date < cursor.date) OR (date == cursor.date AND id < cursor.id)
 */
export function buildCursorWhere(
  cursor: DecodedCursor | null,
  field: "createdAt" | "timestamp" = "createdAt",
) {
  return buildKeysetCursorWhere(cursor, { field, direction: "next", sortOrder: "desc" });
}

/**
 * Builds a directional keyset condition supporting both forward ("next") and
 * backward ("prev") traversal on descending ("desc") or ascending ("asc") ordered queries.
 */
export function buildKeysetCursorWhere(
  cursor: DecodedCursor | null,
  options: {
    field?: "createdAt" | "timestamp";
    direction?: CursorDirection;
    sortOrder?: CursorSortOrder;
  } = {},
) {
  if (!cursor) return {};
  const field = options.field ?? "createdAt";
  const direction = options.direction ?? "next";
  const sortOrder = options.sortOrder ?? "desc";

  // Forward on DESC or backward on ASC walks toward strictly smaller (date, id).
  // Backward on DESC or forward on ASC walks toward strictly larger (date, id).
  const useLt =
    (sortOrder === "desc" && direction === "next") || (sortOrder === "asc" && direction === "prev");
  const op = useLt ? "lt" : "gt";

  return {
    OR: [
      { [field]: { [op]: cursor.createdAt } },
      {
        AND: [{ [field]: cursor.createdAt }, { id: { [op]: cursor.id } }],
      },
    ],
  };
}

/**
 * Computes the Prisma `orderBy` clause for a keyset query, flipping sort direction
 * when walking backwards (`direction === "prev"`) so `take: pageSize + 1` grabs
 * the immediately preceding page cleanly.
 */
export function buildKeysetOrderBy(
  field: "createdAt" | "timestamp" = "createdAt",
  sortOrder: CursorSortOrder = "desc",
  direction: CursorDirection = "next",
): Array<Record<string, "asc" | "desc">> {
  const effective: "asc" | "desc" =
    direction === "prev" ? (sortOrder === "desc" ? "asc" : "desc") : sortOrder;
  return [{ [field]: effective }, { id: effective }];
}

export interface CursorPageSlice<T> {
  items: T[];
  hasNextPage: boolean;
  hasPreviousPage: boolean;
  nextCursor: string | null;
  prevCursor: string | null;
}

/**
 * Slices `pageSize + 1` rows returned by a keyset query into a stable page with
 * `nextCursor` and `prevCursor`, reversing rows back into display order when
 * navigating backwards (`direction === "prev"`).
 */
export function sliceCursorPage<
  T extends { id: string; createdAt?: Date | string; timestamp?: Date | string },
>(
  rawRows: T[],
  options: {
    pageSize: number;
    direction?: CursorDirection;
    hasCursor?: boolean;
  },
): CursorPageSlice<T> {
  const direction = options.direction ?? "next";
  const hasCursor = options.hasCursor ?? false;
  const pageSize = Math.max(1, options.pageSize);
  const hasExtra = rawRows.length > pageSize;
  const sliced = hasExtra ? rawRows.slice(0, pageSize) : [...rawRows];
  const items = direction === "prev" ? sliced.reverse() : sliced;

  if (items.length === 0) {
    return {
      items: [],
      hasNextPage: false,
      hasPreviousPage: false,
      nextCursor: null,
      prevCursor: null,
    };
  }

  const firstCursor = encodeCursor(items[0]);
  const lastCursor = encodeCursor(items[items.length - 1]);

  if (!hasCursor) {
    return {
      items,
      hasNextPage: hasExtra,
      hasPreviousPage: false,
      nextCursor: hasExtra ? lastCursor : null,
      prevCursor: null,
    };
  }

  if (direction === "prev") {
    return {
      items,
      hasNextPage: true,
      hasPreviousPage: hasExtra,
      nextCursor: lastCursor,
      prevCursor: hasExtra ? firstCursor : null,
    };
  }

  return {
    items,
    hasNextPage: hasExtra,
    hasPreviousPage: true,
    nextCursor: hasExtra ? lastCursor : null,
    prevCursor: firstCursor,
  };
}

export interface EfficientCountResult {
  total: number;
  isApproximate: boolean;
}

/**
 * Returns an exact count up to `exactLimit`, and switches to an approximate count
 * (`pg_class.reltuples` or `exactLimit+` lower bound) for very large result sets so
 * page loads remain flat at 100k+ rows.
 */
export async function resolveEfficientTotalCount(options: {
  countUpToLimit: (takeLimit: number) => Promise<number>;
  estimateTotal?: () => Promise<number | null>;
  exactLimit?: number;
}): Promise<EfficientCountResult> {
  const exactLimit = options.exactLimit ?? EXACT_COUNT_LIMIT;
  const boundedCount = await options.countUpToLimit(exactLimit + 1);

  if (boundedCount <= exactLimit) {
    return { total: boundedCount, isApproximate: false };
  }

  if (options.estimateTotal) {
    try {
      const estimated = await options.estimateTotal();
      if (typeof estimated === "number" && Number.isFinite(estimated) && estimated >= exactLimit) {
        return { total: Math.floor(estimated), isApproximate: true };
      }
    } catch {
      // Fallback to bounded lower bound cleanly
    }
  }

  return { total: exactLimit, isApproximate: true };
}

export function clampStrictPaginationLimit(
  rawLimit: unknown,
  options: { min?: number; max?: number; defaultLimit?: number } = {},
): number {
  return clampPaginationLimit(rawLimit, options);
}

export function encodeScopeBoundPaginationCursor<T>(
  payload: T,
  secret: string,
  options: { scope: string; ttlMs?: number; nowMs?: number },
): string {
  return encodeScopeBoundCursor(payload, secret, options);
}

export function verifyScopeBoundPaginationCursor<T>(
  token: string | null | undefined,
  secret: string,
  options: { expectedScope: string; nowMs?: number },
): ScopedSignedCursorResult<T> {
  return decodeAndVerifyScopeBoundCursor<T>(token, secret, options);
}

import {
  decodeAndVerifySortBoundCursor,
  encodeSortBoundCursor,
  normalizeKeysetWindow,
  type EncodeSortBoundCursorInput,
  type KeysetSortOrder,
  type NormalizedKeysetWindow,
  type NormalizeKeysetWindowOptions,
  type SortBoundCursorResult,
} from "./keyset-affinity-slice";

export function encodeSortBoundKeysetCursor(input: EncodeSortBoundCursorInput): string {
  return encodeSortBoundCursor(input);
}

export function verifySortBoundKeysetCursor(
  rawCursor: string | null | undefined,
  expected: { sortKey: string; sortOrder: KeysetSortOrder },
): SortBoundCursorResult {
  return decodeAndVerifySortBoundCursor(rawCursor, expected);
}

export function normalizeKeysetPageWindow<T>(
  rowsPlusOne: readonly T[],
  options: NormalizeKeysetWindowOptions<T>,
): NormalizedKeysetWindow<T> {
  return normalizeKeysetWindow(rowsPlusOne, options);
}
