import { describe, expect, it } from "vitest";
import {
  decodeAndVerifySortBoundCursor,
  encodeSortBoundCursor,
  normalizeKeysetWindow,
} from "./keyset-affinity-slice";
import {
  encodeSortBoundKeysetCursor,
  normalizeKeysetPageWindow,
  verifySortBoundKeysetCursor,
} from "./cursor";
import { validateAuditCursorSortParity } from "../audit/query";

describe("keyset-affinity-slice (#3377)", () => {
  it("rejects cross-sort and cross-key cursor reuse deterministically", () => {
    const newestCursor = encodeSortBoundCursor({
      primaryValue: 95,
      secondaryCreatedAt: "2026-12-30T10:00:00.000Z",
      id: "find-10",
      sortKey: "severityScore",
      sortOrder: "desc",
      direction: "next",
    });

    const okSame = decodeAndVerifySortBoundCursor(newestCursor, {
      sortKey: "severityScore",
      sortOrder: "newest",
    });
    expect(okSame.valid).toBe(true);

    const flippedOrder = decodeAndVerifySortBoundCursor(newestCursor, {
      sortKey: "severityScore",
      sortOrder: "oldest",
    });
    expect(flippedOrder.valid).toBe(false);
    if (!flippedOrder.valid) {
      expect(flippedOrder.errorCode).toBe("SORT_ORDER_MISMATCH");
    }

    const wrongKey = decodeAndVerifySortBoundCursor(newestCursor, {
      sortKey: "createdAt",
      sortOrder: "desc",
    });
    expect(wrongKey.valid).toBe(false);
    if (!wrongKey.valid) {
      expect(wrongKey.errorCode).toBe("SORT_KEY_MISMATCH");
    }
  });

  it("handles exact-limit boundaries and bi-directional prev slicing without duplicates", () => {
    const dataset = [
      { id: "a5", createdAt: "2026-12-30T10:00:00.000Z", severityScore: 90 },
      { id: "a4", createdAt: "2026-12-30T10:00:00.000Z", severityScore: 80 },
      { id: "a3", createdAt: "2026-12-30T10:00:00.000Z", severityScore: 70 },
      { id: "a2", createdAt: "2026-12-30T10:00:00.000Z", severityScore: 60 },
      { id: "a1", createdAt: "2026-12-30T10:00:00.000Z", severityScore: 50 },
    ];

    // Forward page 1 (limit 2, 3 rows supplied -> hasExtra = true)
    const page1 = normalizeKeysetWindow(dataset.slice(0, 3), {
      limit: 2,
      direction: "next",
      hasCursor: false,
      sortKey: "severityScore",
      sortOrder: "desc",
    });
    expect(page1.items.map((x) => x.id)).toEqual(["a5", "a4"]);
    expect(page1.hasMoreForward).toBe(true);
    expect(page1.hasMoreBackward).toBe(false);

    // Exact boundary end (2 items for limit 2 -> hasMoreForward = false)
    const exactEnd = normalizeKeysetWindow(dataset.slice(3, 5), {
      limit: 2,
      direction: "next",
      hasCursor: true,
      sortKey: "severityScore",
      sortOrder: "desc",
    });
    expect(exactEnd.items.map((x) => x.id)).toEqual(["a2", "a1"]);
    expect(exactEnd.hasMoreForward).toBe(false);
    expect(exactEnd.nextCursor).toBeNull();
    expect(exactEnd.hasMoreBackward).toBe(true);

    // Backward prev fetch returns ascending rows [a4, a5, (extra)] reversed back to [a5, a4]
    const backToStart = normalizeKeysetWindow([dataset[1]!, dataset[0]!], {
      limit: 2,
      direction: "prev",
      hasCursor: true,
      sortKey: "severityScore",
      sortOrder: "desc",
    });
    expect(backToStart.items.map((x) => x.id)).toEqual(["a5", "a4"]);
    expect(backToStart.hasMoreForward).toBe(true);
    expect(backToStart.hasMoreBackward).toBe(false);
    expect(backToStart.prevCursor).toBeNull();
  });

  it("integrates runtime sort-affinity validation into pagination/cursor and audit/query", () => {
    const cursor = encodeSortBoundKeysetCursor({
      primaryValue: "2026-12-30T11:00:00.000Z",
      secondaryCreatedAt: "2026-12-30T11:00:00.000Z",
      id: "log-1",
      sortKey: "timestamp",
      sortOrder: "newest",
    });
    const verified = verifySortBoundKeysetCursor(cursor, {
      sortKey: "timestamp",
      sortOrder: "desc",
    });
    expect(verified.valid).toBe(true);

    const paged = normalizeKeysetPageWindow(
      [{ id: "log-2", timestamp: "2026-12-30T10:59:00.000Z" }],
      { limit: 2, sortKey: "timestamp", sortOrder: "desc" },
    );
    expect(paged.items).toHaveLength(1);
    expect(paged.hasMoreForward).toBe(false);

    const auditValid = validateAuditCursorSortParity(cursor, "newest");
    expect(auditValid.valid).toBe(true);
    const auditMismatch = validateAuditCursorSortParity(cursor, "oldest");
    expect(auditMismatch.valid).toBe(false);
  });
});
