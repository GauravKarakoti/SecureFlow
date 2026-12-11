import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

const { authMock, getApiTokensMock, createApiTokenMock, checkRateLimitDetailedMock } = vi.hoisted(
  () => ({
    authMock: vi.fn(),
    getApiTokensMock: vi.fn(),
    createApiTokenMock: vi.fn(),
    checkRateLimitDetailedMock: vi.fn(),
  }),
);

vi.mock("@/auth", () => ({ auth: authMock }));
vi.mock("@/lib/actions/settings", () => ({
  getApiTokens: getApiTokensMock,
  createApiToken: createApiTokenMock,
}));
vi.mock("@/lib/redis", () => ({
  checkRateLimitDetailed: checkRateLimitDetailedMock,
}));
vi.mock("@/lib/client-ip", () => ({
  getClientIp: () => "203.0.113.55",
}));

import { GET, POST } from "./route";

describe("/api/tokens rate-limit headers (#2650)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    authMock.mockResolvedValue({ user: { id: "user-1" } });
    getApiTokensMock.mockResolvedValue([]);
    createApiTokenMock.mockResolvedValue({
      success: true,
      token: "sft_test_token",
      tokenItem: { id: "tok-1", name: "CI Token" },
    });
  });

  it("includes X-RateLimit-* headers on allowed GET and POST responses", async () => {
    const resetAt = Date.now() + 45_000;
    checkRateLimitDetailedMock.mockResolvedValue({
      allowed: true,
      limit: 120,
      remaining: 119,
      resetAt,
      degraded: false,
    });

    const getRes = await GET(new NextRequest("http://localhost:3000/api/tokens"));
    expect(getRes.status).toBe(200);
    expect(getRes.headers.get("X-RateLimit-Limit")).toBe("120");
    expect(getRes.headers.get("X-RateLimit-Remaining")).toBe("119");
    expect(getRes.headers.get("X-RateLimit-Reset")).toBe(String(Math.ceil(resetAt / 1000)));

    const postRes = await POST(
      new NextRequest("http://localhost:3000/api/tokens", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: "CI Token", scopes: ["findings:read"], expiresInDays: 30 }),
      }),
    );
    expect(postRes.status).toBe(201);
    expect(postRes.headers.get("X-RateLimit-Limit")).toBe("120");
    expect(postRes.headers.get("X-RateLimit-Remaining")).toBe("119");
  });

  it("returns 429 with Retry-After and X-RateLimit-* headers when rate limited", async () => {
    const resetAt = Date.now() + 25_000;
    checkRateLimitDetailedMock.mockResolvedValue({
      allowed: false,
      limit: 120,
      remaining: 0,
      resetAt,
      degraded: false,
    });

    const res = await GET(new NextRequest("http://localhost:3000/api/tokens"));
    expect(res.status).toBe(429);
    expect(res.headers.get("Retry-After")).toBeTruthy();
    expect(Number(res.headers.get("Retry-After"))).toBeGreaterThan(0);
    expect(res.headers.get("X-RateLimit-Limit")).toBe("120");
    expect(res.headers.get("X-RateLimit-Remaining")).toBe("0");
    expect(res.headers.get("X-RateLimit-Reset")).toBe(String(Math.ceil(resetAt / 1000)));
  });
});
