import { describe, it, expect, vi, beforeEach } from "vitest";
import { NextRequest } from "next/server";
import {
  authenticateApiToken,
  generateApiToken,
  hashApiToken,
  isValidScope,
  normalizeApiTokenScope,
} from "@/lib/auth/api-token";

const {
  mockAuth,
  mockTokens,
  mockAuditLogs,
  mockRevalidatePath,
  mockScannerScanPullRequest,
  mockLoadScanJobOwnership,
  mockGetScanJobStatus,
} = vi.hoisted(() => ({
  mockAuth: vi.fn(),
  mockTokens: new Map<string, any>(),
  mockAuditLogs: [] as any[],
  mockRevalidatePath: vi.fn(),
  mockScannerScanPullRequest: vi.fn(async () => []),
  mockLoadScanJobOwnership: vi.fn(async () => ({ repositoryOwnerId: "user-1" })),
  mockGetScanJobStatus: vi.fn(async () => ({ id: "job-1", status: "COMPLETED", progress: 100 })),
}));

vi.mock("next/cache", () => ({
  revalidatePath: mockRevalidatePath,
}));

vi.mock("@/auth", () => ({
  auth: mockAuth,
}));

vi.mock("@/lib/scanner/gate-config", () => ({
  DEFAULT_GATE_CONFIG: { blockOn: ["CRITICAL"], reviewOn: ["HIGH"] },
  parseGateLevel: vi.fn(),
  normalizeGateLevel: vi.fn(),
}));

vi.mock("@/lib/auth/permissions", () => ({
  can: vi.fn(() => true),
  assertCan: vi.fn(),
}));

vi.mock("@/lib/client-ip", () => ({
  getClientIp: vi.fn(() => "203.0.113.77"),
}));

vi.mock("@/lib/redis", () => ({
  checkRateLimitDetailed: vi.fn(async () => ({
    allowed: true,
    limit: 10,
    remaining: 9,
    resetAt: Date.now() + 60_000,
    degraded: false,
  })),
}));

vi.mock("@/lib/armor/scanner", () => ({
  scanner: { scanPullRequest: mockScannerScanPullRequest },
}));

vi.mock("@/lib/findings/scan-authorization", () => ({
  loadScanJobOwnership: mockLoadScanJobOwnership,
  scanJobVisibility: vi.fn(() => "visible"),
}));

vi.mock("@/lib/queue/scanQueue", () => ({
  getScanJobStatus: mockGetScanJobStatus,
}));

vi.mock("@/lib/middleware/rate-limit", () => ({
  withRateLimit: <T>(fn: T): T => fn,
  TIERS: {
    SCAN: { limit: 20, windowSeconds: 60 },
    SCAN_USER: { limit: 10, windowSeconds: 60 },
    STANDARD: { limit: 120, windowSeconds: 60 },
  },
  buildRateLimitHeaders: () => ({}),
  secondsUntilReset: () => 60,
}));

vi.mock("@/lib/middleware/error-handler", () => ({
  AppError: class AppError extends Error {
    statusCode: number;
    constructor(msg: string, code = 400) {
      super(msg);
      this.statusCode = code;
    }
  },
  withErrorHandler:
    (fn: (...args: unknown[]) => unknown) =>
    async (...args: unknown[]) => {
      try {
        return await fn(...args);
      } catch (err: any) {
        return {
          status: err?.statusCode || 500,
          async json() {
            return { error: err?.message || "Internal error" };
          },
        };
      }
    },
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    apiToken: {
      create: vi.fn(async ({ data }: any) => {
        const record = {
          id: `tok-${mockTokens.size + 1}`,
          revokedAt: null,
          lastUsedAt: null,
          lastUsedIp: null,
          createdAt: new Date(),
          updatedAt: new Date(),
          ...data,
        };
        mockTokens.set(record.id, record);
        return record;
      }),
      findUnique: vi.fn(async ({ where }: any) => {
        const found = Array.from(mockTokens.values()).find((t) => t.tokenHash === where.tokenHash);
        if (!found) return null;
        return {
          ...found,
          user: { id: found.userId, name: "CLI User", email: "cli@secureflow.test" },
        };
      }),
      findFirst: vi.fn(async ({ where }: any) => {
        const t = mockTokens.get(where.id);
        return t && t.userId === where.userId ? t : null;
      }),
      findMany: vi.fn(async ({ where }: any) =>
        Array.from(mockTokens.values()).filter((t) => t.userId === where.userId),
      ),
      update: vi.fn(async ({ where, data }: any) => {
        const existing = mockTokens.get(where.id);
        if (!existing) return null;
        const updated = { ...existing, ...data };
        mockTokens.set(where.id, updated);
        return updated;
      }),
    },
    auditLog: {
      create: vi.fn(async ({ data }: any) => {
        mockAuditLogs.push(data);
        return { id: `audit-${mockAuditLogs.length}`, ...data };
      }),
    },
    scanJob: {},
  },
}));

import { createApiToken, getApiTokens, revokeApiToken } from "@/lib/actions/settings";
import { DELETE as deleteToken } from "./[id]/route";
import { POST as postCliScan } from "../cli/scan/route";
import { GET as getJobStatus } from "../findings/status/[jobId]/route";

describe("Scoped API Tokens End-to-End Lifecycle (#2406)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockTokens.clear();
    mockAuditLogs.length = 0;
    mockAuth.mockResolvedValue({ user: { id: "user-1" } });
  });

  it("supports scan:write alias, SHA-256 hashing, optional expiry, and one-time secret display", async () => {
    expect(isValidScope("scan:write")).toBe(true);
    expect(normalizeApiTokenScope("scan:write")).toBe("scans:write");

    const { token, tokenHash, tokenPrefix } = generateApiToken();
    expect(hashApiToken(token)).toBe(tokenHash);
    expect(tokenPrefix).toHaveLength(12);

    const created = await createApiToken({
      name: "CLI No-Expiry Token",
      scopes: ["scan:write", "findings:read"],
      neverExpires: true,
    });

    expect(created.success).toBe(true);
    expect(created.token).toMatch(/^sft_[0-9a-f]{64}$/);
    expect(created.tokenItem?.expiresAt).toBeNull();
    expect(created.tokenItem?.scopes).toEqual(["scans:write", "findings:read"]);

    // Plaintext secret is never stored or returned on subsequent list queries
    const stored = Array.from(mockTokens.values())[0];
    expect(stored.tokenHash).toBe(hashApiToken(created.token!));
    expect(JSON.stringify(stored)).not.toContain(created.token!);
    const listed = await getApiTokens();
    expect(JSON.stringify(listed)).not.toContain(created.token!);

    // Audit log recorded creation
    expect(mockAuditLogs.some((l) => l.action === "API_TOKEN_CREATE")).toBe(true);
  });

  it("enforces scopes (403), last-used IP/timestamp, expiry (401), and revocation (401) in CLI routes", async () => {
    // 1. Read-only token (findings:read) rejected with 403 on POST /api/cli/scan
    const readOnly = await createApiToken({
      name: "Read Only",
      scopes: ["findings:read"],
      expiresInDays: 30,
    });
    expect(readOnly.success).toBe(true);

    const cliReqForbidden = new NextRequest("http://localhost/api/cli/scan", {
      method: "POST",
      headers: {
        authorization: `Bearer ${readOnly.token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ files: [{ path: "app.ts", content: "const a = 1;" }] }),
    });
    const forbiddenRes = await postCliScan(cliReqForbidden);
    expect(forbiddenRes.status).toBe(403);

    // 2. Scan-write token passes POST /api/cli/scan & GET /api/findings/status/[jobId] and tracks lastUsedAt + lastUsedIp
    const cliWrite = await createApiToken({
      name: "CLI Write",
      scopes: ["scan:write"],
      neverExpires: true,
    });
    expect(cliWrite.success).toBe(true);

    const cliReqOk = new NextRequest("http://localhost/api/cli/scan", {
      method: "POST",
      headers: {
        authorization: `Bearer ${cliWrite.token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ files: [{ path: "app.ts", content: "const a = 1;" }] }),
    });
    const okRes = await postCliScan(cliReqOk);
    expect(okRes.status).toBe(200);

    const statusRes = await getJobStatus(
      new NextRequest("http://localhost/api/findings/status/job-1", {
        headers: { authorization: `Bearer ${cliWrite.token}` },
      }),
      { params: Promise.resolve({ jobId: "job-1" }) },
    );
    expect(statusRes.status).toBe(200);

    const updatedToken = mockTokens.get(cliWrite.tokenItem!.id);
    expect(updatedToken.lastUsedAt).toBeInstanceOf(Date);
    expect(updatedToken.lastUsedIp).toBe("203.0.113.77");

    // 3. Revoked token returns 401 immediately and writes API_TOKEN_REVOKE audit log
    const delRes = await deleteToken(new NextRequest("http://localhost/api/tokens/tok-2"), {
      params: Promise.resolve({ id: cliWrite.tokenItem!.id }),
    });
    expect(delRes.status).toBe(200);
    expect(mockAuditLogs.some((l) => l.action === "API_TOKEN_REVOKE")).toBe(true);

    const revokedCliRes = await postCliScan(cliReqOk);
    expect(revokedCliRes.status).toBe(401);

    // 4. Expired token returns 401 immediately
    const expiring = await createApiToken({
      name: "Expired Soon",
      scopes: ["scan:write"],
      expiresInDays: 1,
    });
    mockTokens.get(expiring.tokenItem!.id).expiresAt = new Date(Date.now() - 60_000);
    const expiredAuth = await authenticateApiToken({
      headers: new Headers({ Authorization: `Bearer ${expiring.token}` }),
    });
    expect(expiredAuth.ok).toBe(false);
    if (!expiredAuth.ok) {
      expect(expiredAuth.status).toBe(401);
      expect(expiredAuth.error).toBe("TOKEN_EXPIRED");
    }

    // Also test idempotency/revoke action directly on already-revoked token
    const again = await revokeApiToken(cliWrite.tokenItem!.id);
    expect(again.success).toBe(true);
  });
});
