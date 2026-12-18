import { describe, expect, it } from "vitest";
import {
  MERGED_CRITICAL_ACTION,
  buildAuditLogsUrlSearchParams,
  buildUserAuditLogWhere,
  combineAuditLogWhereWithCursor,
  normalizeAuditFilterValue,
  parseAuditDateBoundary,
  parseAuditLogsSearchParams,
  serializeAuditLogsUrl,
} from "./query";

describe("audit query helpers (#2653)", () => {
  it("normalizes blank and ALL discrete filter values", () => {
    expect(normalizeAuditFilterValue(undefined)).toBeUndefined();
    expect(normalizeAuditFilterValue("")).toBeUndefined();
    expect(normalizeAuditFilterValue("   ")).toBeUndefined();
    expect(normalizeAuditFilterValue("ALL")).toBeUndefined();
    expect(normalizeAuditFilterValue(" alice ")).toBe("alice");
  });

  it("expands YYYY-MM-DD date boundaries in UTC and rejects invalid dates", () => {
    expect(parseAuditDateBoundary("2026-12-01", false)?.toISOString()).toBe(
      "2026-12-01T00:00:00.000Z",
    );
    expect(parseAuditDateBoundary("2026-12-01", true)?.toISOString()).toBe(
      "2026-12-01T23:59:59.999Z",
    );
    expect(parseAuditDateBoundary("not-a-date", false)).toBeUndefined();
  });

  it("builds indexed Prisma where clause combining actor, action, decision, date range, and search", () => {
    const startDate = new Date("2026-12-01T00:00:00.000Z");
    const endDate = new Date("2026-12-07T23:59:59.999Z");

    const where = buildUserAuditLogWhere("user-1", {
      actor: "alice",
      action: "SCAN_COMPLETED",
      decision: "BLOCK",
      search: "  acme/repo ",
      startDate,
      endDate,
    });

    expect(where).toEqual({
      userId: "user-1",
      actor: "alice",
      action: "SCAN_COMPLETED",
      decision: "BLOCK",
      timestamp: {
        gte: startDate,
        lte: endDate,
      },
      OR: [
        { action: { contains: "acme/repo", mode: "insensitive" } },
        { actor: { contains: "acme/repo", mode: "insensitive" } },
        { resource: { contains: "acme/repo", mode: "insensitive" } },
        { decision: { contains: "acme/repo", mode: "insensitive" } },
      ],
    });
  });

  it("prioritizes mergedCriticalOnly over explicit action and treats ALL as unset", () => {
    const where = buildUserAuditLogWhere("user-2", {
      actor: "ALL",
      action: "SCAN_COMPLETED",
      decision: "ALL",
      mergedCriticalOnly: true,
    });

    expect(where).toEqual({
      userId: "user-2",
      action: MERGED_CRITICAL_ACTION,
    });
  });

  it("combines base filter and cursor boundary using AND so search OR is never clobbered", () => {
    const baseWhere = buildUserAuditLogWhere("user-1", {
      actor: "alice",
      search: "token",
    });
    const cursorWhere = {
      OR: [
        { timestamp: { lt: new Date("2026-12-05T10:00:00.000Z") } },
        { timestamp: new Date("2026-12-05T10:00:00.000Z"), id: { gt: "log-10" } },
      ],
    };

    expect(combineAuditLogWhereWithCursor(baseWhere, null)).toBe(baseWhere);

    const combined = combineAuditLogWhereWithCursor(baseWhere, cursorWhere);
    expect(combined).toEqual({
      AND: [baseWhere, cursorWhere],
    });
  });

  it("parses combined URL searchParams including actor, action, decision, date range, search, and pagination", () => {
    const parsed = parseAuditLogsSearchParams({
      q: "  secret ",
      actor: "bot:scanner",
      action: "POLICY_CHECK",
      decision: "BLOCK",
      from: "2026-12-01",
      to: "2026-12-10",
      sort: "oldest",
      pageSize: "50",
      cursor: "cur-1",
      dir: "prev",
    });

    expect(parsed.queryOptions).toEqual({
      search: "secret",
      actor: "bot:scanner",
      action: "POLICY_CHECK",
      decision: "BLOCK",
      startDate: new Date("2026-12-01T00:00:00.000Z"),
      endDate: new Date("2026-12-10T23:59:59.999Z"),
      sort: "oldest",
      pageSize: 50,
      limit: 50,
      cursor: "cur-1",
      cursorDir: "prev",
    });
    expect(parsed.initialFilters).toEqual({
      search: "secret",
      actor: "bot:scanner",
      action: "POLICY_CHECK",
      decision: "BLOCK",
      dateFrom: "2026-12-01",
      dateTo: "2026-12-10",
      armoriqOnly: false,
      mergedCriticalOnly: false,
      sort: "oldest",
      pageSize: 50,
    });
  });

  it("drops inverted date ranges safely instead of failing server render", () => {
    const parsed = parseAuditLogsSearchParams({
      from: "2026-12-15",
      to: "2026-12-01",
      actor: "alice",
    });

    expect(parsed.queryOptions.actor).toBe("alice");
    expect(parsed.queryOptions.startDate).toBeUndefined();
    expect(parsed.queryOptions.endDate).toBeUndefined();
  });

  it("serializes combined filters to URL query while omitting default values", () => {
    const params = buildAuditLogsUrlSearchParams({
      search: "jwt",
      actor: "alice",
      action: "SCAN_COMPLETED",
      decision: "ALL",
      dateFrom: "2026-12-01",
      dateTo: "2026-12-10",
      sort: "newest",
      pageSize: 25,
    });

    expect(params.toString()).toBe(
      "q=jwt&action=SCAN_COMPLETED&actor=alice&from=2026-12-01&to=2026-12-10",
    );
    expect(
      serializeAuditLogsUrl("/dashboard/audit", {
        search: "",
        action: "ALL",
        actor: "ALL",
        decision: "ALL",
      }),
    ).toBe("/dashboard/audit");
  });
});
