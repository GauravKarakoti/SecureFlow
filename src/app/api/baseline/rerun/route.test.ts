import { describe, it, expect, vi, beforeEach } from "vitest";
import { resetBaselineRerunRateLimitForTest } from "@/lib/baseline/rate-limit";

const { mockAuth, mockPrismaRepoFindFirst, mockExecuteBaselineScan } = vi.hoisted(() => ({
  mockAuth: vi.fn(),
  mockPrismaRepoFindFirst: vi.fn(),
  mockExecuteBaselineScan: vi.fn(),
}));

vi.mock("next/server", () => ({
  NextRequest: class NextRequest {},
  NextResponse: {
    json: (body: unknown, init?: { status?: number; headers?: Record<string, string> }) => ({
      status: init?.status ?? 200,
      headers: new Headers(init?.headers ?? {}),
      async json() {
        return body;
      },
    }),
  },
}));

vi.mock("@/auth", () => ({
  auth: mockAuth,
}));

vi.mock("@/lib/redis", () => ({
  redis: null,
}));

vi.mock("@/lib/github/app-auth", () => ({
  getGitHubAppCredentials: () => {
    throw new Error("not configured in unit test");
  },
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    repository: {
      findFirst: mockPrismaRepoFindFirst,
    },
  },
}));

vi.mock("@/lib/baseline/baseline-scanner", () => ({
  executeBaselineScan: mockExecuteBaselineScan,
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
          headers: new Headers(),
          async json() {
            return { error: err?.message || "Internal error" };
          },
        };
      }
    },
}));

import { POST } from "./route";

function makeRequest(body: unknown) {
  return {
    async json() {
      return body;
    },
  } as any;
}

describe("POST /api/baseline/rerun (#2404)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    resetBaselineRerunRateLimitForTest();
  });

  it("rejects unauthenticated callers with 401", async () => {
    mockAuth.mockResolvedValue(null);
    const res = await POST(makeRequest({ repositoryId: "repo-1" }));
    expect(res.status).toBe(401);
  });

  it("runs baseline scan for owned repo and enforces per-repository 429 cooldown", async () => {
    mockAuth.mockResolvedValue({ user: { id: "user-1" } });
    mockPrismaRepoFindFirst.mockResolvedValue({ id: "repo-1", fullName: "acme/api" });
    mockExecuteBaselineScan.mockResolvedValue({
      scanResultId: "scan-baseline-99",
      status: "COMPLETED",
      scannedFiles: 12,
      findingsFound: 2,
    });

    const first = await POST(makeRequest({ repositoryId: "repo-1" }));
    expect(first.status).toBe(200);
    expect(first.headers.get("X-RateLimit-Limit")).toBe("6");
    expect(first.headers.get("X-RateLimit-Remaining")).toBe("5");
    expect(first.headers.get("X-RateLimit-Reset")).toBeTruthy();
    expect(await first.json()).toMatchObject({
      ok: true,
      scanResultId: "scan-baseline-99",
      findingsFound: 2,
    });

    const second = await POST(makeRequest({ repositoryId: "repo-1" }));
    expect(second.status).toBe(429);
    expect(second.headers.get("Retry-After")).toBeTruthy();
    expect(second.headers.get("X-RateLimit-Limit")).toBe("6");
    expect(second.headers.get("X-RateLimit-Remaining")).toBe("0");
    expect(second.headers.get("X-RateLimit-Reset")).toBeTruthy();
  });
});
