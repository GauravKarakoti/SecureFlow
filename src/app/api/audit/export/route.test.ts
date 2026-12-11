import { describe, it, expect, vi, beforeEach } from "vitest";
import { NextRequest } from "next/server";

const { authMock, apiTokenFindUniqueMock, auditLogFindMany } = vi.hoisted(() => ({
  authMock: vi.fn(),
  apiTokenFindUniqueMock: vi.fn(),
  auditLogFindMany: vi.fn(),
}));

vi.mock("@/auth", () => ({ auth: authMock }));

vi.mock("@/lib/prisma", () => ({
  default: {
    auditLog: { findMany: auditLogFindMany },
    apiToken: {
      findUnique: apiTokenFindUniqueMock,
      update: vi.fn().mockResolvedValue({}),
    },
  },
}));

vi.mock("@/lib/middleware/rate-limit", () => ({
  TIERS: { ADMIN: { limit: 30, windowSeconds: 60, fallbackStrategy: "fail-closed" } },
  withRateLimit: <T>(handler: T): T => handler,
}));

import {
  AUDIT_EXPORT_BATCH_SIZE,
  AUDIT_EXPORT_COLUMNS,
  GET,
  auditExportFilename,
  buildAuditExportPageWhere,
  buildAuditExportWhere,
} from "./route";
import { collectCsvStream } from "@/lib/utils/csv-stream";
import { CSV_BOM } from "@/lib/utils/csv";

const withoutBom = (csv: string) => (csv.startsWith(CSV_BOM) ? csv.slice(CSV_BOM.length) : csv);

async function collectJsonStream(stream: ReadableStream<Uint8Array>): Promise<any[]> {
  const decoder = new TextDecoder("utf-8");
  const reader = stream.getReader();
  let text = "";
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) text += decoder.decode(value, { stream: true });
  }
  text += decoder.decode();
  return JSON.parse(text);
}

function makeAuditRow(index: number, overrides: Record<string, unknown> = {}) {
  return {
    id: `aud-${String(index).padStart(4, "0")}`,
    userId: "user-123",
    action: "SCAN_COMPLETED",
    resource: `acme/repo-${index}#12`,
    decision: "ALLOW",
    metadata: { prNumber: 12 },
    timestamp: new Date(Date.UTC(2026, 8, 10) - index * 1000),
    ...overrides,
  };
}

function makeReq(query = "", headers: Record<string, string> = {}): NextRequest {
  return new NextRequest(`http://localhost:3000/api/audit/export${query}`, { headers });
}

function serve(rows: ReturnType<typeof makeAuditRow>[]) {
  let offset = 0;
  auditLogFindMany.mockImplementation(async ({ take }: { take: number }) => {
    const page = rows.slice(offset, offset + take);
    offset += page.length;
    return page;
  });
}

describe("audit export helpers", () => {
  it("stamps csv and json export filenames", () => {
    const d = new Date("2026-09-22T10:00:00Z");
    expect(auditExportFilename("csv", d)).toBe("secureflow-audit-logs-2026-09-22.csv");
    expect(auditExportFilename("json", d)).toBe("secureflow-audit-logs-2026-09-22.json");
  });

  it("scopes where clause to signed-in userId without clobbering OR clauses", () => {
    const where = buildAuditExportWhere("user-1", {
      action: "POLICY_CHECK",
      decision: "BLOCK",
      search: "auth",
      armoriqOnly: true,
    });
    expect(where.userId).toBe("user-1");
    expect(where.action).toBe("POLICY_CHECK");
    expect(where.decision).toBe("BLOCK");
    expect(Array.isArray(where.AND)).toBe(true);
    expect(where.AND).toHaveLength(2);
  });

  it("chains keyset cursor via AND for newest and oldest sort orders", () => {
    const ts = new Date("2026-09-10T00:00:00Z");
    const filter = { userId: "user-1", AND: [{ OR: [{ action: { contains: "a" } }] }] };
    const newest = buildAuditExportPageWhere(filter, { timestamp: ts, id: "aud-5" }, "newest");
    const oldest = buildAuditExportPageWhere(filter, { timestamp: ts, id: "aud-5" }, "oldest");
    expect((newest as any).AND[1].OR[0]).toEqual({ timestamp: { lt: ts } });
    expect((oldest as any).AND[1].OR[0]).toEqual({ timestamp: { gt: ts } });
  });
});

describe("GET /api/audit/export", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    authMock.mockResolvedValue({ user: { id: "user-123" } });
  });

  it("returns 401 when unauthenticated", async () => {
    authMock.mockResolvedValue(null);
    const res = await GET(makeReq());
    expect(res.status).toBe(401);
    expect(auditLogFindMany).not.toHaveBeenCalled();
  });

  it("returns 403 when Bearer token lacks audit:read scope", async () => {
    authMock.mockResolvedValue(null);
    apiTokenFindUniqueMock.mockResolvedValue({
      id: "tok-1",
      userId: "user-123",
      scopes: ["findings:read"],
      expiresAt: null,
      revokedAt: null,
      user: { id: "user-123", name: "User", email: "u@example.com" },
    });

    const res = await GET(makeReq("", { authorization: "Bearer sft_secret_token" }));
    expect(res.status).toBe(403);
    expect(auditLogFindMany).not.toHaveBeenCalled();
  });

  it("streams multi-batch CSV matching userId and active filters", async () => {
    const rows = Array.from({ length: AUDIT_EXPORT_BATCH_SIZE + 25 }, (_, i) => makeAuditRow(i));
    serve(rows);

    const res = await GET(
      makeReq(
        "?action=SCAN_COMPLETED&decision=ALLOW&q=repo&from=2026-09-01&to=2026-09-30&sort=oldest",
      ),
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toContain("text/csv");
    expect(res.headers.get("Content-Disposition")).toMatch(
      /attachment; filename="secureflow-audit-logs-\d{4}-\d{2}-\d{2}\.csv"/,
    );
    expect(res.headers.get("Cache-Control")).toBe("no-store");

    const csv = await collectCsvStream(res.body!);
    const lines = withoutBom(csv).trimEnd().split(/\r\n/);
    expect(lines[0]).toBe(AUDIT_EXPORT_COLUMNS.join(","));
    expect(lines).toHaveLength(rows.length + 1);
    expect(auditLogFindMany).toHaveBeenCalledTimes(2);

    const firstCall = auditLogFindMany.mock.calls[0][0];
    expect(firstCall.where.userId).toBe("user-123");
    expect(firstCall.where.action).toBe("SCAN_COMPLETED");
    expect(firstCall.where.decision).toBe("ALLOW");
    expect(firstCall.orderBy).toEqual([{ timestamp: "asc" }, { id: "asc" }]);
  });

  it("streams JSON array when format=json", async () => {
    serve([makeAuditRow(1), makeAuditRow(2, { decision: null })]);

    const res = await GET(makeReq("?format=json&armoriq=1"));
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toContain("application/json");
    expect(res.headers.get("Content-Disposition")).toMatch(
      /attachment; filename="secureflow-audit-logs-\d{4}-\d{2}-\d{2}\.json"/,
    );

    const json = await collectJsonStream(res.body!);
    expect(json).toHaveLength(2);
    expect(json[0].id).toBe("aud-0001");
    expect(json[1].decision).toBe("INFO");
    expect(auditLogFindMany.mock.calls[0][0].where.userId).toBe("user-123");
  });

  it("neutralises CSV formula injection (=, +, -, @) and quotes commas, quotes, and newlines", async () => {
    serve([
      makeAuditRow(1, {
        resource: `=cmd|'/c calc'!A1`,
        action: "+DANGEROUS_ACTION",
        decision: "-BLOCKED",
        metadata: { note: "meta" },
      }),
      makeAuditRow(2, {
        resource: "@SUM(1+1)*cmd|' /C calc'!A0",
      }),
      makeAuditRow(3, {
        resource: 'repo, "quoted"\nline2',
      }),
    ]);

    const res = await GET(makeReq());
    const csv = withoutBom(await collectCsvStream(res.body!));

    expect(csv).toContain(",'=cmd|'/c calc'!A1,");
    expect(csv).toContain(",'+DANGEROUS_ACTION,");
    expect(csv).toContain(",'-BLOCKED,");
    expect(csv).toContain(",'@SUM(1+1)*cmd|' /C calc'!A0,");
    expect(csv).toContain('"repo, ""quoted""\nline2"');
  });

  it("returns 400 for invalid date ranges or unsupported formats", async () => {
    const badRange = await GET(makeReq("?from=2026-10-10&to=2026-10-01"));
    expect(badRange.status).toBe(400);

    const badFormat = await GET(makeReq("?format=xml"));
    expect(badFormat.status).toBe(400);
  });

  it("filters exported audit logs by combined actor, action, decision, date range, and search", async () => {
    serve([makeAuditRow(1, { actor: "alice" })]);

    const res = await GET(
      makeReq("?format=json&actor=alice&action=SCAN_COMPLETED&decision=BLOCK&q=acme"),
    );
    expect(res.status).toBe(200);

    const firstCall = auditLogFindMany.mock.calls[0][0];
    expect(firstCall.where).toMatchObject({
      userId: "user-123",
      actor: "alice",
      action: "SCAN_COMPLETED",
      decision: "BLOCK",
    });

    const json = await collectJsonStream(res.body!);
    expect(json[0].actor).toBe("alice");
  });
});
