import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

const authMock = vi.hoisted(() => ({
  authenticateUserOrToken: vi.fn(),
}));

const serviceMock = vi.hoisted(() => ({
  fetchSecretInventoryAnalytics: vi.fn(),
}));

vi.mock("@/lib/auth/api-token", () => ({
  authenticateUserOrToken: authMock.authenticateUserOrToken,
}));

vi.mock("@/lib/analytics/secret-inventory", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/analytics/secret-inventory")>();
  return {
    ...actual,
    fetchSecretInventoryAnalytics: serviceMock.fetchSecretInventoryAnalytics,
  };
});

import { GET } from "./route";

describe("GET /api/analytics/secrets (#3006)", () => {
  const samplePayload = {
    inventory: [
      {
        secretType: "aws-access-key-id",
        label: "AWS Access Key ID",
        provider: "AWS",
        totalCount: 4,
        openCount: 3,
        resolvedCount: 1,
        previousCount: 2,
        delta: 2,
        trendPercent: 100,
        trendDirection: "up" as const,
        repositoryCount: 1,
        topRepositories: [{ repositoryId: "repo-1", repositoryFullName: "acme/api", count: 4 }],
      },
    ],
    providers: [],
    timeline: [{ date: "2026-12-19", count: 4 }],
    findings: [],
    repositories: [{ id: "repo-1", fullName: "acme/api" }],
    summary: {
      totalFindings: 4,
      openFindings: 3,
      resolvedFindings: 1,
      previousTotalFindings: 2,
      delta: 2,
      trendPercent: 100,
      trendDirection: "up" as const,
      detectedSecretTypes: 1,
      trackedSecretTypes: 1,
      affectedRepositories: 1,
      topProvider: "AWS",
      topSecretType: "AWS Access Key ID",
    },
    filter: {
      repositoryId: "all",
      provider: "all",
      secretType: null,
      days: 30,
      startDate: "2026-11-21T00:00:00.000Z",
      endDate: "2026-12-20T23:59:59.999Z",
      previousStartDate: "2026-10-22T00:00:00.000Z",
      previousEndDate: "2026-11-20T23:59:59.999Z",
    },
  };

  beforeEach(() => {
    vi.clearAllMocks();
    authMock.authenticateUserOrToken.mockResolvedValue({ ok: true, userId: "user-1" });
    serviceMock.fetchSecretInventoryAnalytics.mockResolvedValue(samplePayload);
  });

  it("returns 401 when unauthenticated", async () => {
    authMock.authenticateUserOrToken.mockResolvedValueOnce({
      ok: false,
      status: 401,
      message: "Unauthorized",
    });

    const res = await GET(new NextRequest("http://localhost/api/analytics/secrets"));
    expect(res.status).toBe(401);
  });

  it("validates query parameters cleanly", async () => {
    const badDays = await GET(new NextRequest("http://localhost/api/analytics/secrets?days=45"));
    expect(badDays.status).toBe(400);

    const badType = await GET(
      new NextRequest("http://localhost/api/analytics/secrets?secretType=unknown_type"),
    );
    expect(badType.status).toBe(400);

    const badFormat = await GET(
      new NextRequest("http://localhost/api/analytics/secrets?format=xml"),
    );
    expect(badFormat.status).toBe(400);
  });

  it("returns JSON inventory payload and CSV export matching on-screen counts", async () => {
    const jsonRes = await GET(
      new NextRequest("http://localhost/api/analytics/secrets?repositoryId=repo-1&days=30"),
    );
    expect(jsonRes.status).toBe(200);
    expect(serviceMock.fetchSecretInventoryAnalytics).toHaveBeenCalledWith("user-1", {
      repositoryId: "repo-1",
      provider: undefined,
      secretType: undefined,
      days: 30,
      from: undefined,
      to: undefined,
    });
    expect(await jsonRes.json()).toEqual(samplePayload);

    const csvRes = await GET(new NextRequest("http://localhost/api/analytics/secrets?format=csv"));
    expect(csvRes.status).toBe(200);
    expect(csvRes.headers.get("content-type")).toContain("text/csv");
    const csvText = await csvRes.text();
    expect(csvText).toContain("Secret Type ID,Secret Type,Provider,Total Count");
    expect(csvText).toContain(
      "aws-access-key-id,AWS Access Key ID,AWS,4,3,1,2,2,up,100,1,acme/api (4)",
    );
  });

  it("returns 404 when requesting an unowned repository", async () => {
    const res = await GET(
      new NextRequest("http://localhost/api/analytics/secrets?repositoryId=repo-other"),
    );
    expect(res.status).toBe(404);
  });
});
