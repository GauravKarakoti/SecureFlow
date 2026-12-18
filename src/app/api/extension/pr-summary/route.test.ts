import { NextRequest } from "next/server";
import { describe, it, expect, vi, beforeEach } from "vitest";

const { mockAuthenticateUserOrToken, mockPrisma } = vi.hoisted(() => ({
  mockAuthenticateUserOrToken: vi.fn(),
  mockPrisma: {
    repository: { findFirst: vi.fn() },
    pullRequest: { findFirst: vi.fn() },
  },
}));

vi.mock("@/lib/auth/api-token", () => ({
  authenticateUserOrToken: mockAuthenticateUserOrToken,
}));
vi.mock("@/lib/prisma", () => ({
  default: mockPrisma,
}));

import { GET } from "./route";

describe("GET /api/extension/pr-summary (#2843)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("returns 401 on invalid or expired API token", async () => {
    mockAuthenticateUserOrToken.mockResolvedValueOnce({
      ok: false,
      status: 401,
      message: "Invalid or expired API token",
    });

    const req = new NextRequest(
      "https://app.secureflow.test/api/extension/pr-summary?repository=acme/app&pr=42",
    );
    const res = await GET(req);
    expect(res.status).toBe(401);
    const body = await res.json();
    expect(body.code).toBe("INVALID_OR_EXPIRED_TOKEN");
  });

  it("returns 404 connected: false when repository is not connected", async () => {
    mockAuthenticateUserOrToken.mockResolvedValueOnce({
      ok: true,
      userId: "user-1",
    });
    mockPrisma.repository.findFirst.mockResolvedValueOnce(null);

    const req = new NextRequest(
      "https://app.secureflow.test/api/extension/pr-summary?repository=other/repo&pr=10",
    );
    const res = await GET(req);
    expect(res.status).toBe(404);
    const body = await res.json();
    expect(body.connected).toBe(false);
  });

  it("returns verdict, severity counts, top 3 findings without code snippets, and Mission Control link", async () => {
    mockAuthenticateUserOrToken.mockResolvedValueOnce({
      ok: true,
      userId: "user-1",
    });
    mockPrisma.repository.findFirst.mockResolvedValueOnce({
      id: "repo-1",
      fullName: "acme/app",
    });
    mockPrisma.pullRequest.findFirst.mockResolvedValueOnce({
      id: "pr-1",
      prNumber: 42,
      title: "Add billing webhook",
      status: "BLOCKED",
      scans: [
        {
          id: "scan-1",
          riskScore: 90,
          policyDecision: "BLOCK",
          completedAt: new Date("2026-12-17T10:00:00.000Z"),
          createdAt: new Date("2026-12-17T09:59:00.000Z"),
          findings: [
            {
              id: "f1",
              type: "Low Info",
              severity: "LOW",
              fileLocation: "a.ts",
              lineStart: 3,
              lineEnd: 3,
            },
            {
              id: "f2",
              type: "SQL Injection",
              severity: "CRITICAL",
              fileLocation: "b.ts",
              lineStart: 12,
              lineEnd: 12,
            },
            {
              id: "f3",
              type: "SSRF",
              severity: "HIGH",
              fileLocation: "c.ts",
              lineStart: 20,
              lineEnd: 20,
            },
            {
              id: "f4",
              type: "Hardcoded Secret",
              severity: "CRITICAL",
              fileLocation: "d.ts",
              lineStart: 5,
              lineEnd: 5,
            },
          ],
        },
      ],
    });

    const req = new NextRequest(
      "https://app.secureflow.test/api/extension/pr-summary?repository=acme/app&pr=42",
      { headers: { origin: "chrome-extension://abcdefghijklmnop" } },
    );
    const res = await GET(req);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.connected).toBe(true);
    expect(body.verdict).toBe("BLOCK");
    expect(body.totalFindings).toBe(4);
    expect(body.severityCounts).toEqual({ CRITICAL: 2, HIGH: 1, MEDIUM: 0, LOW: 1, INFO: 0 });
    expect(body.topFindings).toHaveLength(3);
    expect(body.topFindings.map((f: { severity: string }) => f.severity)).toEqual([
      "CRITICAL",
      "CRITICAL",
      "HIGH",
    ]);
    expect(JSON.stringify(body)).not.toContain("codeSnippet");
    expect(body.missionControlUrl).toContain("/dashboard?repository=acme%2Fapp&pr=42");
  });
});
