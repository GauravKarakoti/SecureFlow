import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

const authMock = vi.hoisted(() => vi.fn());
const fetchMock = vi.hoisted(() => vi.fn());

vi.mock("@/lib/auth/api-token", () => ({
  authenticateUserOrToken: authMock,
}));

vi.mock("@/lib/middleware/rate-limit", () => ({
  TIERS: { STANDARD: { limit: 120, windowSeconds: 60 } },
  withRateLimit: (handler: unknown) => handler,
}));

vi.mock("@/lib/analytics/rule-dismissal", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/analytics/rule-dismissal")>();
  return {
    ...actual,
    fetchRuleDismissalAnalytics: fetchMock,
  };
});

import { GET } from "./route";

describe("GET /api/analytics/rules (#2921)", () => {
  beforeEach(() => {
    authMock.mockReset();
    fetchMock.mockReset();
  });

  it("returns 401 when unauthenticated", async () => {
    authMock.mockResolvedValueOnce({ ok: false, status: 401, message: "Unauthorized" });
    const req = new NextRequest("http://localhost:3000/api/analytics/rules");
    const res = await GET(req);
    expect(res.status).toBe(401);
  });

  it("returns 400 for invalid days or date parameters", async () => {
    authMock.mockResolvedValue({ ok: true, userId: "user-1", scopes: ["policies:read"] });

    const badDays = await GET(
      new NextRequest("http://localhost:3000/api/analytics/rules?days=999"),
    );
    expect(badDays.status).toBe(400);

    const badDate = await GET(
      new NextRequest("http://localhost:3000/api/analytics/rules?from=2026-02-31"),
    );
    expect(badDate.status).toBe(400);
  });

  it("returns 404 when requesting a repository not owned by the authenticated user", async () => {
    authMock.mockResolvedValueOnce({ ok: true, userId: "user-1", scopes: ["policies:read"] });
    fetchMock.mockResolvedValueOnce({
      rules: [],
      repositories: [{ id: "repo-owned", fullName: "user/owned" }],
      summary: {
        totalRules: 0,
        totalFindings: 0,
        totalDismissedFalsePositive: 0,
        totalConfirmedOrFixed: 0,
        overallDismissalRate: 0,
        lowConfidenceRules: 0,
        minFindingsForConfidence: 5,
      },
      filter: {
        repositoryId: "repo-other-user",
        days: 30,
        startDate: "2026-11-19T00:00:00.000Z",
        endDate: "2026-12-18T23:59:59.999Z",
      },
    });

    const res = await GET(
      new NextRequest("http://localhost:3000/api/analytics/rules?repositoryId=repo-other-user"),
    );
    expect(res.status).toBe(404);
  });

  it("returns 200 with filtered metrics for owned repository and date range", async () => {
    authMock.mockResolvedValueOnce({ ok: true, userId: "user-1", scopes: ["policies:read"] });
    fetchMock.mockResolvedValueOnce({
      rules: [
        {
          ruleId: "SEC_NOISY_RULE",
          source: "deterministic",
          totalCount: 10,
          dismissedFalsePositiveCount: 8,
          confirmedOrFixedCount: 2,
          otherDismissedCount: 0,
          openCount: 0,
          dismissalRate: 80,
          lowConfidence: false,
        },
      ],
      repositories: [{ id: "repo-1", fullName: "user/api" }],
      summary: {
        totalRules: 1,
        totalFindings: 10,
        totalDismissedFalsePositive: 8,
        totalConfirmedOrFixed: 2,
        overallDismissalRate: 80,
        lowConfidenceRules: 0,
        minFindingsForConfidence: 5,
      },
      filter: {
        repositoryId: "repo-1",
        days: null,
        startDate: "2026-12-01T00:00:00.000Z",
        endDate: "2026-12-18T23:59:59.999Z",
      },
    });

    const res = await GET(
      new NextRequest(
        "http://localhost:3000/api/analytics/rules?repositoryId=repo-1&from=2026-12-01&to=2026-12-18",
      ),
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toContain("private");
    expect(fetchMock).toHaveBeenCalledWith("user-1", {
      repositoryId: "repo-1",
      days: undefined,
      from: "2026-12-01",
      to: "2026-12-18",
    });
    const body = await res.json();
    expect(body.rules[0].ruleId).toBe("SEC_NOISY_RULE");
    expect(body.rules[0].dismissalRate).toBe(80);
  });
});
