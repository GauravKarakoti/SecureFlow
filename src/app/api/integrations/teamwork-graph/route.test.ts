import { describe, it, expect, vi, beforeEach } from "vitest";
import { NextRequest } from "next/server";

const { authenticateMock, findingFindManyMock } = vi.hoisted(() => ({
  authenticateMock: vi.fn(),
  findingFindManyMock: vi.fn(),
}));

vi.mock("@/lib/auth/api-token", () => ({
  authenticateUserOrToken: authenticateMock,
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    finding: { findMany: findingFindManyMock },
  },
}));

vi.mock("@/lib/middleware/rate-limit", () => ({
  TIERS: {
    STANDARD: { limit: 120, windowSeconds: 60 },
    SCAN: { limit: 20, windowSeconds: 60 },
  },
  withRateLimit: (fn: (...args: unknown[]) => unknown) => fn,
}));

vi.mock("@/lib/security/finding-encryption", () => ({
  decryptFindings: (rows: unknown[]) => rows,
}));

import { GET, POST } from "./route";

describe("/api/integrations/teamwork-graph (#2215)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    delete process.env.ATLASSIAN_SITE_URL;
    delete process.env.ATLASSIAN_TWG_GRAPHQL_URL;
    delete process.env.ATLASSIAN_OAUTH_ACCESS_TOKEN;
    delete process.env.SECUREFLOW_FORGE_INGEST_URL;
  });

  it("rejects unauthenticated callers on GET and POST", async () => {
    authenticateMock.mockResolvedValueOnce({
      ok: false,
      status: 401,
      message: "Unauthorized",
    });

    const getRes = await GET(
      new NextRequest("http://localhost:9002/api/integrations/teamwork-graph?issueKey=SEC-1"),
    );
    expect(getRes.status).toBe(401);

    authenticateMock.mockResolvedValueOnce({
      ok: false,
      status: 403,
      message: "Insufficient scope",
    });
    const postRes = await POST(
      new NextRequest("http://localhost:9002/api/integrations/teamwork-graph", {
        method: "POST",
        body: JSON.stringify({ issueKey: "SEC-1" }),
      }),
    );
    expect(postRes.status).toBe(403);
  });

  it("queries scoped Prisma findings + real Teamwork Graph context on GET", async () => {
    authenticateMock.mockResolvedValue({
      ok: true,
      userId: "user-1",
    });
    findingFindManyMock.mockResolvedValue([
      {
        id: "finding-1",
        type: "VULNERABILITY",
        severity: "CRITICAL",
        fileLocation: "src/server.ts",
        explanation: "SQL injection risk",
        remediation: "Use parameterized query",
        scanResult: {
          pullRequest: {
            repository: { fullName: "org/service-api" },
          },
        },
      },
    ]);

    process.env.ATLASSIAN_SITE_URL = "https://acme.atlassian.net";
    process.env.ATLASSIAN_CLOUD_ID = "cloud-1";
    process.env.ATLASSIAN_OAUTH_ACCESS_TOKEN = "oauth-123";

    const origFetch = globalThis.fetch;
    globalThis.fetch = vi.fn(async (url: string | URL | Request) => {
      const targetUrl = String(url);
      if (targetUrl.includes("/rest/api/3/issue/")) {
        return new Response(
          JSON.stringify({
            id: "1001",
            fields: { issuelinks: [] },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(
        JSON.stringify({
          data: {
            graphStore: {
              jiraWorkItemGoals: {
                edges: [
                  {
                    node: {
                      id: "g1",
                      name: "Harden API Security",
                      state: { label: "On track" },
                    },
                  },
                ],
              },
              jiraWorkItemDevelopmentArtifacts: { edges: [] },
            },
          },
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }) as typeof fetch;

    try {
      const res = await GET(
        new NextRequest(
          "http://localhost:9002/api/integrations/teamwork-graph?issueKey=SEC-10&repositoryId=repo-1",
        ),
      );
      expect(res.status).toBe(200);
      expect(res.headers.get("cache-control")).toBe("no-store");

      const json = await res.json();
      expect(json.ok).toBe(true);
      expect(json.findings).toHaveLength(1);
      expect(json.teamworkGraph.status).toBe("ok");
      expect(json.teamworkGraph.goals[0].name).toBe("Harden API Security");
      expect(json.recommendation.effectiveGate).toBe("BLOCK");
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it("validates payload and pushes structured finding context on POST", async () => {
    authenticateMock.mockResolvedValue({
      ok: true,
      userId: "user-1",
    });

    const badJson = await POST(
      new NextRequest("http://localhost:9002/api/integrations/teamwork-graph", {
        method: "POST",
        body: "{bad-json",
      }),
    );
    expect(badJson.status).toBe(400);

    findingFindManyMock.mockResolvedValue([
      {
        id: "finding-2",
        type: "MISCONFIG",
        severity: "HIGH",
        fileLocation: "Dockerfile",
        explanation: "Running as root",
        scanResult: {
          pullRequest: { repository: { fullName: "org/app" } },
        },
      },
    ]);

    process.env.SECUREFLOW_FORGE_INGEST_URL = "https://forge.example.com/ingest";
    process.env.SECUREFLOW_FORGE_INGEST_TOKEN = "secret";

    const origFetch = globalThis.fetch;
    globalThis.fetch = vi.fn(
      async () =>
        new Response(JSON.stringify({ rejected: [] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    ) as typeof fetch;

    try {
      const res = await POST(
        new NextRequest("http://localhost:9002/api/integrations/teamwork-graph", {
          method: "POST",
          body: JSON.stringify({
            repositoryId: "repo-1",
            issueKey: "SEC-22",
          }),
        }),
      );
      expect(res.status).toBe(200);
      const data = await res.json();
      expect(data.ok).toBe(true);
      expect(data.pushResult.pushedCount).toBe(1);
      expect(data.syncPayload.relationships[0].to.value.issueId).toBe("SEC-22");
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});
