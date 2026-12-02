import {
  decodeCursor,
  parseCursorDirection,
  buildKeysetCursorWhere,
  buildKeysetOrderBy,
  sliceCursorPage,
  resolveEfficientTotalCount,
} from "./cursor";
import { describe, it, expect } from "vitest";
import {
  encodeCursor,
  decodeCursor,
  parseLimit,
  buildCursorWhere,
  DEFAULT_PAGE_LIMIT,
  MAX_PAGE_LIMIT,
} from "./cursor";

describe("cursor pagination utilities", () => {
  it("encodes and decodes a cursor round-trip", () => {
    const originalDate = new Date("2026-11-15T10:00:00.000Z");
    const id = "finding-123";

    const encoded = encodeCursor({ createdAt: originalDate, id });
    expect(typeof encoded).toBe("string");
    expect(encoded).not.toContain(" ");

    const decoded = decodeCursor(encoded);
    expect(decoded).not.toBeNull();
    expect(decoded?.createdAt.toISOString()).toBe(originalDate.toISOString());
    expect(decoded?.id).toBe(id);
  });

  it("handles timestamp property as fallback for createdAt", () => {
    const timestamp = new Date("2026-11-14T08:30:00.000Z");
    const id = "audit-456";

    const encoded = encodeCursor({ timestamp, id });
    const decoded = decodeCursor(encoded);
    expect(decoded?.createdAt.toISOString()).toBe(timestamp.toISOString());
    expect(decoded?.id).toBe(id);
  });

  it("returns null for malformed or invalid cursors", () => {
    expect(decodeCursor(null)).toBeNull();
    expect(decodeCursor(undefined)).toBeNull();
    expect(decodeCursor("")).toBeNull();
    expect(decodeCursor("not-base-64!")).toBeNull();
    expect(decodeCursor(Buffer.from("not json").toString("base64url"))).toBeNull();
    expect(decodeCursor(Buffer.from(JSON.stringify({ id: "1" })).toString("base64url"))).toBeNull();
    expect(
      decodeCursor(
        Buffer.from(JSON.stringify({ createdAt: "invalid-date", id: "1" })).toString("base64url"),
      ),
    ).toBeNull();
  });

  it("handles string dates and missing date fallback in encodeCursor", () => {
    const encodedStr = encodeCursor({ createdAt: "2026-11-15T10:00:00.000Z", id: "item-1" });
    const decodedStr = decodeCursor(encodedStr);
    expect(decodedStr?.id).toBe("item-1");

    const encodedFallback = encodeCursor({ id: "item-2" });
    const decodedFallback = decodeCursor(encodedFallback);
    expect(decodedFallback?.id).toBe("item-2");

    const encodedTimestampOnly = Buffer.from(
      JSON.stringify({ timestamp: "2026-11-15T10:00:00.000Z", id: "item-3" }),
    ).toString("base64url");
    const decodedTimestampOnly = decodeCursor(encodedTimestampOnly);
    expect(decodedTimestampOnly?.id).toBe("item-3");
  });

  describe("parseLimit", () => {
    it("returns default limit when parameter is omitted or empty", () => {
      expect(parseLimit(null)).toBe(DEFAULT_PAGE_LIMIT);
      expect(parseLimit(undefined)).toBe(DEFAULT_PAGE_LIMIT);
      expect(parseLimit("")).toBe(DEFAULT_PAGE_LIMIT);
    });

    it("clamps limit above maximum", () => {
      expect(parseLimit(500)).toBe(MAX_PAGE_LIMIT);
      expect(parseLimit("1000")).toBe(MAX_PAGE_LIMIT);
      expect(parseLimit(500, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)).toBe(MAX_PAGE_LIMIT);
    });

    it("returns default limit for negative or non-numeric input", () => {
      expect(parseLimit("-5")).toBe(DEFAULT_PAGE_LIMIT);
      expect(parseLimit("abc")).toBe(DEFAULT_PAGE_LIMIT);
      expect(parseLimit(0)).toBe(DEFAULT_PAGE_LIMIT);
    });

    it("accepts valid limits within range", () => {
      expect(parseLimit("25")).toBe(25);
      expect(parseLimit(50)).toBe(50);
      expect(parseLimit(1)).toBe(1);
    });
  });

  describe("buildCursorWhere", () => {
    it("returns empty object when cursor is null", () => {
      expect(buildCursorWhere(null)).toEqual({});
    });

    it("builds compound keyset condition for createdAt", () => {
      const date = new Date("2026-11-15T12:00:00.000Z");
      const cursor = { createdAt: date, id: "item-99" };
      const where = buildCursorWhere(cursor, "createdAt");

      expect(where).toEqual({
        OR: [
          { createdAt: { lt: date } },
          {
            AND: [{ createdAt: date }, { id: { lt: "item-99" } }],
          },
        ],
      });
    });

    it("builds compound keyset condition for timestamp", () => {
      const date = new Date("2026-11-15T12:00:00.000Z");
      const cursor = { createdAt: date, id: "item-99" };
      const where = buildCursorWhere(cursor, "timestamp");

      expect(where).toEqual({
        OR: [
          { timestamp: { lt: date } },
          {
            AND: [{ timestamp: date }, { id: { lt: "item-99" } }],
          },
        ],
      });
    });
  });
});

describe("Bidirectional keyset pagination and efficient counts (#2371)", () => {
  it("normalizes cursor direction with next as default", () => {
    expect(parseCursorDirection(undefined)).toBe("next");
    expect(parseCursorDirection("next")).toBe("next");
    expect(parseCursorDirection("PREV")).toBe("prev");
    expect(parseCursorDirection("invalid")).toBe("next");
  });

  it("builds bidirectional keyset where clauses for desc and asc sort orders", () => {
    const ts = new Date("2026-06-01T12:00:00.000Z");
    const decoded = { createdAt: ts, id: "row-50" };

    expect(buildKeysetCursorWhere(null)).toEqual({});
    expect(
      buildKeysetCursorWhere(decoded, { field: "timestamp", direction: "next", sortOrder: "desc" }),
    ).toEqual({
      OR: [{ timestamp: { lt: ts } }, { AND: [{ timestamp: ts }, { id: { lt: "row-50" } }] }],
    });
    expect(
      buildKeysetCursorWhere(decoded, { field: "timestamp", direction: "prev", sortOrder: "desc" }),
    ).toEqual({
      OR: [{ timestamp: { gt: ts } }, { AND: [{ timestamp: ts }, { id: { gt: "row-50" } }] }],
    });
    expect(
      buildKeysetCursorWhere(decoded, { field: "createdAt", direction: "next", sortOrder: "asc" }),
    ).toEqual({
      OR: [{ createdAt: { gt: ts } }, { AND: [{ createdAt: ts }, { id: { gt: "row-50" } }] }],
    });
    expect(
      buildKeysetCursorWhere(decoded, { field: "createdAt", direction: "prev", sortOrder: "asc" }),
    ).toEqual({
      OR: [{ createdAt: { lt: ts } }, { AND: [{ createdAt: ts }, { id: { lt: "row-50" } }] }],
    });
  });

  it("flips keyset orderBy when traversing backwards so slice captures adjacent rows", () => {
    expect(buildKeysetOrderBy("createdAt", "desc", "next")).toEqual([
      { createdAt: "desc" },
      { id: "desc" },
    ]);
    expect(buildKeysetOrderBy("createdAt", "desc", "prev")).toEqual([
      { createdAt: "asc" },
      { id: "asc" },
    ]);
    expect(buildKeysetOrderBy("timestamp", "asc", "prev")).toEqual([
      { timestamp: "desc" },
      { id: "desc" },
    ]);
  });

  it("slices pages without duplicating or skipping rows when new rows arrive between requests", () => {
    type Item = { id: string; createdAt: Date };
    const makeDataset = (ids: number[]): Item[] =>
      ids.map((n) => ({
        id: `row-${String(n).padStart(3, "0")}`,
        createdAt: new Date(Date.UTC(2026, 0, 1, 0, n, 0)),
      }));

    // Simulate a descending table query against an in-memory dataset.
    const queryDesc = (
      dataset: Item[],
      opts: { cursor?: string | null; direction?: "next" | "prev"; pageSize: number },
    ) => {
      const direction = opts.direction ?? "next";
      const decoded = decodeCursor(opts.cursor);
      const where = buildKeysetCursorWhere(decoded, {
        field: "createdAt",
        direction,
        sortOrder: "desc",
      }) as any;
      const orderBy = buildKeysetOrderBy("createdAt", "desc", direction);
      const dirFactor = orderBy[0]!.createdAt === "asc" ? 1 : -1;

      const filtered = dataset.filter((row) => {
        if (!where.OR) return true;
        const cmpKey = Object.keys(where.OR[0].createdAt)[0];
        const tsTarget = where.OR[0].createdAt[cmpKey].getTime();
        const idTarget = where.OR[1].AND[1].id[cmpKey];
        if (cmpKey === "lt") {
          return (
            row.createdAt.getTime() < tsTarget ||
            (row.createdAt.getTime() === tsTarget && row.id < idTarget)
          );
        }
        return (
          row.createdAt.getTime() > tsTarget ||
          (row.createdAt.getTime() === tsTarget && row.id > idTarget)
        );
      });

      const sorted = [...filtered].sort((a, b) => {
        const diff = a.createdAt.getTime() - b.createdAt.getTime();
        if (diff !== 0) return diff * dirFactor;
        return a.id.localeCompare(b.id) * dirFactor;
      });

      return sliceCursorPage(sorted.slice(0, opts.pageSize + 1), {
        pageSize: opts.pageSize,
        direction,
        hasCursor: Boolean(decoded),
      });
    };

    const initial = makeDataset([1, 2, 3, 4, 5, 6]);
    const page1 = queryDesc(initial, { pageSize: 3 });
    expect(page1.items.map((i) => i.id)).toEqual(["row-006", "row-005", "row-004"]);
    expect(page1.hasNextPage).toBe(true);
    expect(page1.hasPreviousPage).toBe(false);

    // Concurrent writes add row-007 and row-008 before user advances to page 2.
    const withNewRows = makeDataset([1, 2, 3, 4, 5, 6, 7, 8]);
    const page2 = queryDesc(withNewRows, {
      cursor: page1.nextCursor,
      direction: "next",
      pageSize: 3,
    });
    expect(page2.items.map((i) => i.id)).toEqual(["row-003", "row-002", "row-001"]);
    expect(page2.hasNextPage).toBe(false);
    expect(page2.hasPreviousPage).toBe(true);

    // Navigating backwards recovers strictly > row-003 without duplicating row-003 or skipping anything.
    const backToPrev = queryDesc(withNewRows, {
      cursor: page2.prevCursor,
      direction: "prev",
      pageSize: 3,
    });
    expect(backToPrev.items.map((i) => i.id)).toEqual(["row-006", "row-005", "row-004"]);
    expect(backToPrev.hasNextPage).toBe(true);
    expect(backToPrev.hasPreviousPage).toBe(true);
  });

  it("uses exact count up to limit and switches to approximate estimate for 100k+ tables", async () => {
    const exact = await resolveEfficientTotalCount({
      countUpToLimit: async () => 420,
      estimateTotal: async () => 100_000,
    });
    expect(exact).toEqual({ total: 420, isApproximate: false });

    const approx = await resolveEfficientTotalCount({
      countUpToLimit: async (limit) => limit,
      estimateTotal: async () => 100_250,
    });
    expect(approx).toEqual({ total: 100_250, isApproximate: true });

    const fallback = await resolveEfficientTotalCount({
      countUpToLimit: async (limit) => limit,
      estimateTotal: async () => null,
      exactLimit: 10_000,
    });
    expect(fallback).toEqual({ total: 10_000, isApproximate: true });
  });
});
