import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

const { authMock, fetchSeverityTrendMock, getSuppressedFingerprintsMock } = vi.hoisted(() => ({
  authMock: vi.fn(),
  fetchSeverityTrendMock: vi.fn(),
  getSuppressedFingerprintsMock: vi.fn(),
}));

vi.mock("@/auth", () => ({ auth: authMock }));
vi.mock("@/lib/analytics/scan-history", () => ({
  fetchSeverityTrend: fetchSeverityTrendMock,
}));
vi.mock("@/lib/triage/queries", () => ({
  getSuppressedFingerprints: getSuppressedFingerprintsMock,
}));
vi.mock("@/lib/middleware/rate-limit", () => ({
  withRateLimit: <T extends (...args: unknown[]) => unknown>(handler: T): T => handler,
}));

import { GET } from "./route";

describe("GET /api/dashboard/severity-trend (#2503)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    getSuppressedFingerprintsMock.mockResolvedValue({ fingerprints: ["fp-suppressed"] });
    fetchSeverityTrendMock.mockResolvedValue([
      { date: "Sep 19", critical: 1, high: 2, medium: 0, low: 1 },
    ]);
  });

  it("returns 401 when unauthenticated", async () => {
    authMock.mockResolvedValue(null);

    const res = await GET(new NextRequest("http://localhost:3000/api/dashboard/severity-trend"));
    expect(res.status).toBe(401);
    expect(fetchSeverityTrendMock).not.toHaveBeenCalled();
  });

  it("queries severity trend for default 30d window and all repositories", async () => {
    authMock.mockResolvedValue({ user: { id: "user-1" } });

    const res = await GET(new NextRequest("http://localhost:3000/api/dashboard/severity-trend"));
    expect(res.status).toBe(200);

    const body = await res.json();
    expect(body).toEqual({
      rangeDays: 30,
      repositoryId: "all",
      severityTrend: [{ date: "Sep 19", critical: 1, high: 2, medium: 0, low: 1 }],
    });
    expect(fetchSeverityTrendMock).toHaveBeenCalledWith("user-1", 30, undefined, ["fp-suppressed"]);
  });

  it("passes selected range and repositoryId while clamping invalid ranges to 30", async () => {
    authMock.mockResolvedValue({ user: { id: "user-1" } });

    const res7 = await GET(
      new NextRequest(
        "http://localhost:3000/api/dashboard/severity-trend?range=7&repositoryId=repo-9",
      ),
    );
    expect(res7.status).toBe(200);
    expect(await res7.json()).toMatchObject({ rangeDays: 7, repositoryId: "repo-9" });
    expect(fetchSeverityTrendMock).toHaveBeenCalledWith("user-1", 7, "repo-9", ["fp-suppressed"]);

    const resInvalid = await GET(
      new NextRequest(
        "http://localhost:3000/api/dashboard/severity-trend?range=999&repositoryId=all",
      ),
    );
    expect(resInvalid.status).toBe(200);
    expect(await resInvalid.json()).toMatchObject({ rangeDays: 30, repositoryId: "all" });
    expect(fetchSeverityTrendMock).toHaveBeenLastCalledWith("user-1", 30, undefined, [
      "fp-suppressed",
    ]);
  });

  it("emits weak ETag and Cache-Control: private, returns 304 on If-None-Match, and rotates ETag on change (#2652)", async () => {
    authMock.mockResolvedValue({ user: { id: "user-1" } });

    const res200 = await GET(new NextRequest("http://localhost:3000/api/dashboard/severity-trend"));
    expect(res200.status).toBe(200);
    const etag = res200.headers.get("ETag");
    expect(etag).toMatch(/^W\/"[0-9a-f]{32}"$/);
    expect(res200.headers.get("Cache-Control")).toContain("private");
    expect(res200.headers.get("Cache-Control")).toContain("no-cache");

    const res304 = await GET(
      new NextRequest("http://localhost:3000/api/dashboard/severity-trend", {
        headers: { "If-None-Match": etag! },
      }),
    );
    expect(res304.status).toBe(304);
    expect(res304.headers.get("ETag")).toBe(etag);
    expect(res304.headers.get("Cache-Control")).toContain("private");

    fetchSeverityTrendMock.mockResolvedValueOnce([
      { date: "Sep 19", critical: 2, high: 2, medium: 0, low: 1 },
    ]);

    const resChanged = await GET(
      new NextRequest("http://localhost:3000/api/dashboard/severity-trend", {
        headers: { "If-None-Match": etag! },
      }),
    );
    expect(resChanged.status).toBe(200);
    expect(resChanged.headers.get("ETag")).not.toBe(etag);
  });
});
