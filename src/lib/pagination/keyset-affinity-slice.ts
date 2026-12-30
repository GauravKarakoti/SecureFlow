export type KeysetSortOrder = "asc" | "desc" | "newest" | "oldest";
export type KeysetDirection = "next" | "prev";

export interface SortBoundCursorPayload {
  v: 1;
  primaryValue: string | number;
  secondaryCreatedAt: string;
  id: string;
  sortKey: string;
  sortOrder: "asc" | "desc";
  direction: KeysetDirection;
}

export type SortCursorVerificationError =
  "EMPTY_CURSOR" | "MALFORMED_CURSOR" | "SORT_KEY_MISMATCH" | "SORT_ORDER_MISMATCH";

export type SortBoundCursorResult =
  | { valid: true; cursor: SortBoundCursorPayload }
  | { valid: false; errorCode: SortCursorVerificationError; reason: string };

export interface EncodeSortBoundCursorInput {
  primaryValue?: string | number;
  secondaryCreatedAt: Date | string | number;
  id: string;
  sortKey: string;
  sortOrder: KeysetSortOrder;
  direction?: KeysetDirection;
}

export interface NormalizeKeysetWindowOptions<T> {
  limit: number;
  direction?: KeysetDirection;
  hasCursor?: boolean;
  sortKey?: string;
  sortOrder?: KeysetSortOrder;
  encodeItemCursor?: (item: T, direction: KeysetDirection) => string;
}

export interface NormalizedKeysetWindow<T> {
  items: T[];
  hasMoreForward: boolean;
  hasMoreBackward: boolean;
  nextCursor: string | null;
  prevCursor: string | null;
}

export function normalizeCanonicalSortOrder(order: KeysetSortOrder): "asc" | "desc" {
  const lower = String(order).trim().toLowerCase();
  return lower === "asc" || lower === "oldest" ? "asc" : "desc";
}

function toIsoTimestamp(value: Date | string | number): string {
  if (value instanceof Date) {
    if (Number.isNaN(value.getTime())) {
      throw new Error("Invalid secondaryCreatedAt Date in cursor payload");
    }
    return value.toISOString();
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw new Error(`Invalid secondaryCreatedAt timestamp: "${String(value)}"`);
  }
  return date.toISOString();
}

/**
 * Encodes a multi-column keyset pagination cursor binding primary sort value,
 * tie-break timestamp/id, sort key, sort order, and traversal direction.
 */
export function encodeSortBoundCursor(input: EncodeSortBoundCursorInput): string {
  const id = String(input.id ?? "").trim();
  const sortKey = String(input.sortKey ?? "").trim();
  if (!id || !sortKey) {
    throw new Error("Both id and sortKey are required to encode a sort-bound cursor");
  }

  const secondaryCreatedAt = toIsoTimestamp(input.secondaryCreatedAt);
  const payload: SortBoundCursorPayload = {
    v: 1,
    primaryValue: input.primaryValue ?? secondaryCreatedAt,
    secondaryCreatedAt,
    id,
    sortKey,
    sortOrder: normalizeCanonicalSortOrder(input.sortOrder),
    direction: input.direction === "prev" ? "prev" : "next",
  };

  return Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
}

/**
 * Decodes a sort-bound cursor and rejects cross-sort or cross-key cursor reuse.
 */
export function decodeAndVerifySortBoundCursor(
  rawCursor: string | null | undefined,
  expected: { sortKey: string; sortOrder: KeysetSortOrder },
): SortBoundCursorResult {
  if (!rawCursor || !rawCursor.trim()) {
    return {
      valid: false,
      errorCode: "EMPTY_CURSOR",
      reason: "Pagination cursor is empty",
    };
  }

  let parsed: Partial<SortBoundCursorPayload>;
  try {
    const json = Buffer.from(rawCursor.trim(), "base64url").toString("utf8");
    parsed = JSON.parse(json) as Partial<SortBoundCursorPayload>;
  } catch {
    return {
      valid: false,
      errorCode: "MALFORMED_CURSOR",
      reason: "Malformed sort-bound pagination cursor",
    };
  }

  if (
    !parsed ||
    parsed.v !== 1 ||
    typeof parsed.id !== "string" ||
    !parsed.id ||
    typeof parsed.sortKey !== "string" ||
    !parsed.sortKey ||
    (parsed.sortOrder !== "asc" && parsed.sortOrder !== "desc") ||
    typeof parsed.secondaryCreatedAt !== "string" ||
    Number.isNaN(new Date(parsed.secondaryCreatedAt).getTime())
  ) {
    return {
      valid: false,
      errorCode: "MALFORMED_CURSOR",
      reason: "Sort-bound pagination cursor is missing required fields",
    };
  }

  if (parsed.sortKey !== expected.sortKey) {
    return {
      valid: false,
      errorCode: "SORT_KEY_MISMATCH",
      reason: `Cursor sortKey '${parsed.sortKey}' does not match active query sortKey '${expected.sortKey}'`,
    };
  }

  const expectedOrder = normalizeCanonicalSortOrder(expected.sortOrder);
  if (parsed.sortOrder !== expectedOrder) {
    return {
      valid: false,
      errorCode: "SORT_ORDER_MISMATCH",
      reason: `Cursor sortOrder '${parsed.sortOrder}' conflicts with requested '${expectedOrder}'`,
    };
  }

  return {
    valid: true,
    cursor: {
      v: 1,
      primaryValue: parsed.primaryValue ?? parsed.secondaryCreatedAt,
      secondaryCreatedAt: parsed.secondaryCreatedAt,
      id: parsed.id,
      sortKey: parsed.sortKey,
      sortOrder: parsed.sortOrder,
      direction: parsed.direction === "prev" ? "prev" : "next",
    },
  };
}

function defaultCursorEncoder<T>(
  item: T,
  direction: KeysetDirection,
  sortKey: string,
  sortOrder: KeysetSortOrder,
): string {
  const rec = item as Record<string, unknown>;
  const id = String(rec.id ?? "");
  const ts = (rec.createdAt ?? rec.timestamp ?? new Date(0)) as Date | string | number;
  const pv = rec[sortKey];
  return encodeSortBoundCursor({
    primaryValue: typeof pv === "number" || typeof pv === "string" ? pv : undefined,
    secondaryCreatedAt: ts,
    id,
    sortKey,
    sortOrder,
    direction,
  });
}

/**
 * Normalizes a `limit + 1` lookahead DB slice into canonical display order,
 * reversing backward (`prev`) pages and emitting boundary cursors without overlap.
 */
export function normalizeKeysetWindow<T>(
  rowsPlusOne: readonly T[],
  options: NormalizeKeysetWindowOptions<T>,
): NormalizedKeysetWindow<T> {
  const limit = Math.max(1, Math.floor(options.limit));
  const direction: KeysetDirection = options.direction === "prev" ? "prev" : "next";
  const hasCursor = Boolean(options.hasCursor);
  const sortKey = options.sortKey ?? "createdAt";
  const sortOrder = options.sortOrder ?? "desc";

  const hasExtra = rowsPlusOne.length > limit;
  const bounded = hasExtra ? rowsPlusOne.slice(0, limit) : [...rowsPlusOne];
  const items = direction === "prev" ? [...bounded].reverse() : bounded;

  if (items.length === 0) {
    return {
      items: [],
      hasMoreForward: false,
      hasMoreBackward: false,
      nextCursor: null,
      prevCursor: null,
    };
  }

  const encode =
    options.encodeItemCursor ??
    ((item: T, dir: KeysetDirection) => defaultCursorEncoder(item, dir, sortKey, sortOrder));

  const firstItem = items[0]!;
  const lastItem = items[items.length - 1]!;

  if (!hasCursor) {
    return {
      items,
      hasMoreForward: hasExtra,
      hasMoreBackward: false,
      nextCursor: hasExtra ? encode(lastItem, "next") : null,
      prevCursor: null,
    };
  }

  if (direction === "prev") {
    return {
      items,
      hasMoreForward: true,
      hasMoreBackward: hasExtra,
      nextCursor: encode(lastItem, "next"),
      prevCursor: hasExtra ? encode(firstItem, "prev") : null,
    };
  }

  return {
    items,
    hasMoreForward: hasExtra,
    hasMoreBackward: true,
    nextCursor: hasExtra ? encode(lastItem, "next") : null,
    prevCursor: encode(firstItem, "prev"),
  };
}
