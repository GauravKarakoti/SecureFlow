import { describe, it, expect, vi, beforeEach } from "vitest";

const { mockAuth, mockListScanHistoryForUser } = vi.hoisted(() => ({
  mockAuth: vi.fn(),
  mockListScanHistoryForUser: vi.fn(),
}));

vi.mock("next/server", () => ({
  NextRequest: class NextRequest {},
  NextResponse: {
    json: (body: unknown, init?: { status?: number }) => ({
      status: init?.status ?? 200,
      async json() {
        return body;
      },
    }),
  },
}));

vi.mock("@/auth", () => ({
  auth: mockAuth,
}));

vi.mock("@/lib/scans/history", () => ({
  listScanHistoryForUser: mockListScanHistoryForUser,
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

import { GET } from "./route";

describe("GET /api/scans/history (#2405)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("returns 401 when unauthenticated", async () => {
    mockAuth.mockResolvedValue(null);
    const res = await GET({ url: "http://localhost:9002/api/scans/history" } as any);
    expect(res.status).toBe(401);
  });

  it("returns user-scoped scan history filtered by repository and status", async () => {
    mockAuth.mockResolvedValue({ user: { id: "user-99" } });
    mockListScanHistoryForUser.mockResolvedValue({
      items: [{ id: "h-1", status: "FAILED", errorMessage: "Timeout" }],
      total: 1,
      page: 1,
      pageSize: 25,
      totalPages: 1,
      repositories: [{ id: "repo-1", fullName: "acme/api" }],
    });

    const res = await GET({
      url: "http://localhost:9002/api/scans/history?repositoryId=repo-1&status=FAILED&page=2",
    } as any);

    expect(res.status).toBe(200);
    expect(mockListScanHistoryForUser).toHaveBeenCalledWith({
      userId: "user-99",
      repositoryId: "repo-1",
      status: "FAILED",
      page: 2,
      pageSize: 25,
    });
    const json = await res.json();
    expect(json.total).toBe(1);
    expect(json.items[0].errorMessage).toBe("Timeout");
  });
});
