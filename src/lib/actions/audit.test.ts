import { describe, it, expect, vi, beforeEach } from "vitest";

/**
 * Server-action behaviour for /dashboard/audit (#659).
 *
 * The two things worth pinning: the filter dropdowns aggregate rather than
 * reading every row the user has ever produced, and the CSV export tells the
 * caller when it truncated.
 */

let session: { user: { id: string } } | null = { user: { id: "user-1" } };

vi.mock("@/auth", () => ({
  auth: vi.fn(async () => session),
}));

const mockFindMany = vi.hoisted(() => vi.fn());
const mockCount = vi.hoisted(() => vi.fn());
const mockGroupBy = vi.hoisted(() => vi.fn());

vi.mock("@/lib/prisma", () => ({
  default: {
    auditLog: {
      findMany: mockFindMany,
      count: mockCount,
      groupBy: mockGroupBy,
    },
  },
}));

import * as auditActions from "./audit";
import { getUserAuditLogFilters, getUserAuditLogs, getUserAuditLogsForExport } from "./audit";
import { MAX_EXPORT_ROWS } from "@/lib/audit/export-limits";
import { encodeCursor } from "@/lib/pagination/cursor";
import { __setUserFilterClockForTests } from "@/lib/audit/user-filter-cache";

function logRow(i: number) {
  return {
    id: `log-${i}`,
    userId: "user-1",
    action: "SCAN",
    resource: "acme/api",
    decision: "PASS",
    metadata: null,
    timestamp: new Date("2026-01-01T00:00:00.000Z"),
  };
}

let now = 5_000_000;

beforeEach(() => {
  vi.clearAllMocks();
  session = { user: { id: "user-1" } };
  now = 5_000_000;
  __setUserFilterClockForTests(() => now);

  mockFindMany.mockResolvedValue([]);
  mockCount.mockResolvedValue(0);
  mockGroupBy.mockResolvedValue([]);
});

describe("getUserAuditLogFilters (#659)", () => {
  it("aggregates instead of reading every row", async () => {
    mockGroupBy
      .mockResolvedValueOnce([{ action: "SCAN" }, { action: "TRIAGE" }])
      .mockResolvedValueOnce([{ decision: "PASS" }, { decision: "BLOCK" }]);

    const filters = await getUserAuditLogFilters();

    expect(filters).toEqual({ actions: ["SCAN", "TRIAGE"], decisions: ["BLOCK", "PASS"] });
    // The shape this replaced: findMany({ distinct }) with no take.
    expect(mockFindMany).not.toHaveBeenCalled();
  });

  it("scopes both aggregates to the caller", async () => {
    await getUserAuditLogFilters();

    expect(mockGroupBy).toHaveBeenNthCalledWith(1, {
      by: ["action"],
      where: { userId: "user-1" },
      orderBy: { action: "asc" },
    });
    expect(mockGroupBy).toHaveBeenNthCalledWith(2, {
      by: ["decision"],
      where: { userId: "user-1", decision: { not: null } },
      orderBy: { decision: "asc" },
    });
  });

  it("serves the second call from cache, so a filter change costs no query", async () => {
    mockGroupBy
      .mockResolvedValueOnce([{ action: "SCAN" }])
      .mockResolvedValueOnce([{ decision: "PASS" }]);

    const first = await getUserAuditLogFilters();
    mockGroupBy.mockClear();
    const second = await getUserAuditLogFilters();

    expect(second).toEqual(first);
    expect(mockGroupBy).not.toHaveBeenCalled();
  });

  it("does not serve one user the other user's filter list", async () => {
    mockGroupBy.mockResolvedValueOnce([{ action: "ALICE_ONLY" }]).mockResolvedValueOnce([]);
    await getUserAuditLogFilters();

    session = { user: { id: "user-2" } };
    mockGroupBy.mockResolvedValueOnce([{ action: "BOB_ONLY" }]).mockResolvedValueOnce([]);

    expect((await getUserAuditLogFilters()).actions).toEqual(["BOB_ONLY"]);
  });

  it("re-queries once the cached list has expired", async () => {
    mockGroupBy.mockResolvedValue([]);
    await getUserAuditLogFilters();

    now += 60_001;
    mockGroupBy.mockClear();
    await getUserAuditLogFilters();

    expect(mockGroupBy).toHaveBeenCalledTimes(2);
  });

  it("rejects an unauthenticated caller before querying", async () => {
    session = null;

    await expect(getUserAuditLogFilters()).rejects.toThrow("Unauthorized");
    expect(mockGroupBy).not.toHaveBeenCalled();
  });
});

describe("getUserAuditLogsForExport (#659)", () => {
  it("reports a complete export honestly", async () => {
    mockFindMany.mockResolvedValue([logRow(1), logRow(2)]);
    mockCount.mockResolvedValue(2);

    const result = await getUserAuditLogsForExport();

    expect(result).toMatchObject({ total: 2, truncated: false, limit: MAX_EXPORT_ROWS });
    expect(result.rows).toHaveLength(2);
  });

  it("flags a truncated export instead of returning a bare array", async () => {
    // The previous shape returned only the rows, so the caller could not tell
    // "here are all 4,000" from "here are the newest 5,000 of 40,000" — and
    // handed the user a CSV that looked complete.
    mockFindMany.mockResolvedValue(Array.from({ length: MAX_EXPORT_ROWS }, (_, i) => logRow(i)));
    mockCount.mockResolvedValue(40_000);

    const result = await getUserAuditLogsForExport();

    expect(result.truncated).toBe(true);
    expect(result.total).toBe(40_000);
    expect(result.rows).toHaveLength(MAX_EXPORT_ROWS);
  });

  it("is not truncated when the match lands exactly on the cap", async () => {
    mockFindMany.mockResolvedValue(Array.from({ length: MAX_EXPORT_ROWS }, (_, i) => logRow(i)));
    mockCount.mockResolvedValue(MAX_EXPORT_ROWS);

    expect((await getUserAuditLogsForExport()).truncated).toBe(false);
  });

  it("caps the read and counts against the same filters", async () => {
    await getUserAuditLogsForExport({ action: "SCAN" });

    const findArgs = mockFindMany.mock.calls[0][0];
    const countArgs = mockCount.mock.calls[0][0];

    expect(findArgs.take).toBe(MAX_EXPORT_ROWS);
    expect(findArgs.where).toEqual(countArgs.where);
    expect(findArgs.where).toMatchObject({ userId: "user-1", action: "SCAN" });
  });

  it("handles an empty result without claiming truncation", async () => {
    const result = await getUserAuditLogsForExport();

    expect(result).toMatchObject({ total: 0, truncated: false });
    expect(result.rows).toEqual([]);
  });

  it("rejects an unauthenticated caller", async () => {
    session = null;

    await expect(getUserAuditLogsForExport()).rejects.toThrow("Unauthorized");
  });
});

describe("getUserAuditLogs (#659 regression guard)", () => {
  it("still pages and still scopes to the caller", async () => {
    mockFindMany.mockResolvedValue([logRow(1)]);
    mockCount.mockResolvedValue(31);

    const result = await getUserAuditLogs({ page: 2, pageSize: 10 });

    expect(result).toMatchObject({ total: 31, page: 2, pageSize: 10, totalPages: 4 });
    expect(mockFindMany.mock.calls[0][0]).toMatchObject({
      skip: 10,
      take: 10,
      where: { userId: "user-1" },
    });
  });

  it("clamps an absurd page size rather than passing it through", async () => {
    await getUserAuditLogs({ pageSize: 100_000 });

    expect(mockFindMany.mock.calls[0][0].take).toBe(100);
  });

  const invalidPaginationCases: Array<
    [string, { page?: number; pageSize?: number }, number, number, number]
  > = [
    ["NaN page", { page: Number.NaN }, 1, 10, 0],
    ["infinite page", { page: Number.POSITIVE_INFINITY }, 1, 10, 0],
    ["negative infinite page", { page: Number.NEGATIVE_INFINITY }, 1, 10, 0],
    ["negative page", { page: -4 }, 1, 10, 0],
    ["fractional page", { page: 2.9 }, 2, 10, 10],
    ["NaN page size", { pageSize: Number.NaN }, 1, 10, 0],
    ["infinite page size", { pageSize: Number.POSITIVE_INFINITY }, 1, 10, 0],
    ["fractional page size", { pageSize: 10.9 }, 1, 10, 0],
  ];

  it.each(invalidPaginationCases)(
    "normalizes %s before building the Prisma query",
    async (_label, query, expectedPage, expectedPageSize, expectedSkip) => {
      const result = await getUserAuditLogs(query);

      expect(result).toMatchObject({ page: expectedPage, pageSize: expectedPageSize });
      expect(mockFindMany.mock.calls[0][0]).toMatchObject({
        skip: expectedSkip,
        take: expectedPageSize,
      });
    },
  );

  it("supports cursor-based pagination and returns nextCursor when more items exist", async () => {
    // 3 logs returned when pageSize is 2 -> should slice to 2 and return nextCursor
    mockFindMany.mockResolvedValueOnce([logRow(1), logRow(2), logRow(3)]);
    mockCount.mockResolvedValueOnce(5);

    const result = await getUserAuditLogs({
      cursor: "eyJjcmVhdGVkQXQiOiIyMDI2LTAxLTAxVDAwOjAwOjAwLjAwMFoiLCJpZCI6ImxvZy0wIn0=",
      pageSize: 2,
      search: "test",
      startDate: new Date("2026-01-01"),
      endDate: new Date("2026-01-02"),
    });

    expect(result.logs).toHaveLength(2);
    expect(result.nextCursor).toBeDefined();
    expect(mockFindMany.mock.calls[0][0].take).toBe(3);
    expect(mockFindMany.mock.calls[0][0].skip).toBe(0);
  });

  it("handles cursor on final page without nextCursor", async () => {
    mockFindMany.mockResolvedValueOnce([logRow(1)]);
    mockCount.mockResolvedValueOnce(1);

    const result = await getUserAuditLogs({
      cursor: "eyJjcmVhdGVkQXQiOiIyMDI2LTAxLTAxVDAwOjAwOjAwLjAwMFoiLCJpZCI6ImxvZy0wIn0=",
      pageSize: 5,
    });

    expect(result.logs).toHaveLength(1);
    expect(result.nextCursor).toBeNull();
  });

  it("computes nextCursor for offset pagination when more logs exist", async () => {
    mockFindMany.mockResolvedValueOnce([logRow(1), logRow(2)]);
    mockCount.mockResolvedValueOnce(5);

    const result = await getUserAuditLogs({ page: 1, pageSize: 2 });
    expect(result.nextCursor).toBeDefined();
  });
});

describe('"use server" module contract', () => {
  // The bug this guards against does not reproduce under Vitest or `tsc`.
  // Both read `audit.ts` as ordinary TypeScript, so `export const
  // MAX_EXPORT_ROWS = 5000` resolves to the number and everything passes. Only
  // the RSC bundler rewrites the exports of a `"use server"` module into
  // server-reference stubs, at which point an importer that expected a number
  // gets a callable and every arithmetic use of it produces `undefined` --
  // including the `take:` that bounds the export query.
  //
  // Asserting the shape of the module's own exports is the part of that rule
  // that is checkable here, and it fails loudly the next time a plain value is
  // added to this file.
  it("exports only async functions", () => {
    const offenders = Object.entries(auditActions).filter(
      ([, value]) => typeof value !== "function" || value.constructor.name !== "AsyncFunction",
    );

    expect(offenders.map(([name]) => name)).toEqual([]);
  });

  it("exports at least the three server actions the dashboard calls", () => {
    expect(Object.keys(auditActions).sort()).toEqual([
      "getUserAuditLogFilters",
      "getUserAuditLogs",
      "getUserAuditLogsForExport",
    ]);
  });

  it("reverses backward cursor pages cleanly and preserves nextCursor/prevCursor", async () => {
    const cursor = encodeCursor({
      timestamp: new Date("2026-01-01T00:00:00.000Z"),
      id: "log-2",
    });

    mockFindMany.mockResolvedValue([logRow(3), logRow(4), logRow(5)]);
    mockCount.mockResolvedValue(10);

    const res = await getUserAuditLogs({
      cursor,
      cursorDir: "prev",
      limit: 2,
      pageSize: 2,
    });

    expect(mockFindMany).toHaveBeenCalledWith(
      expect.objectContaining({
        orderBy: [{ timestamp: "asc" }, { id: "asc" }],
        take: 3,
        skip: 0,
      }),
    );
    expect(res.logs.map((l) => l.id)).toEqual(["log-4", "log-3"]);
    expect(res.hasNextPage).toBe(true);
    expect(res.hasPreviousPage).toBe(true);
    expect(res.prevCursor).toBeTruthy();
    expect(res.nextCursor).toBeTruthy();
  });

  it("supports oldest sort order and reports exact count within threshold", async () => {
    mockFindMany.mockResolvedValue([logRow(1), logRow(2)]);
    mockCount.mockResolvedValue(2);

    const res = await getUserAuditLogs({ sort: "oldest", limit: 25 });

    expect(mockFindMany).toHaveBeenCalledWith(
      expect.objectContaining({
        orderBy: [{ timestamp: "asc" }, { id: "asc" }],
        take: 25,
      }),
    );
    expect(res.total).toBe(2);
    expect(res.totalIsApproximate).toBe(false);
    expect(res.hasNextPage).toBe(false);
  });

  it("combines actor, action, decision, date range, search, and cursor without clobbering search OR (#2653)", async () => {
    const cursor = encodeCursor({
      timestamp: new Date("2026-12-05T00:00:00.000Z"),
      id: "log-9",
    });
    const startDate = new Date("2026-12-01T00:00:00.000Z");
    const endDate = new Date("2026-12-10T23:59:59.999Z");

    mockFindMany.mockResolvedValueOnce([logRow(1)]);
    mockCount.mockResolvedValueOnce(1);

    await getUserAuditLogs({
      actor: "alice",
      action: "SCAN_COMPLETED",
      decision: "BLOCK",
      search: "acme/repo",
      startDate,
      endDate,
      cursor,
      pageSize: 25,
    });

    const findArgs = mockFindMany.mock.calls[0][0];
    expect(findArgs.where).toMatchObject({
      AND: [
        {
          userId: "user-1",
          actor: "alice",
          action: "SCAN_COMPLETED",
          decision: "BLOCK",
          timestamp: { gte: startDate, lte: endDate },
          OR: [
            { action: { contains: "acme/repo", mode: "insensitive" } },
            { actor: { contains: "acme/repo", mode: "insensitive" } },
            { resource: { contains: "acme/repo", mode: "insensitive" } },
            { decision: { contains: "acme/repo", mode: "insensitive" } },
          ],
        },
        expect.objectContaining({
          OR: expect.any(Array),
        }),
      ],
    });
  });
});
