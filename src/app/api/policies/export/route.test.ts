import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

const { authenticateUserOrTokenMock, policyTemplateFindManyMock, userPolicyToggleFindManyMock } =
  vi.hoisted(() => ({
    authenticateUserOrTokenMock: vi.fn(),
    policyTemplateFindManyMock: vi.fn(),
    userPolicyToggleFindManyMock: vi.fn(),
  }));

vi.mock("@/auth", () => ({ auth: vi.fn() }));
vi.mock("@/lib/auth/api-token", () => ({
  authenticateUserOrToken: authenticateUserOrTokenMock,
}));
vi.mock("@/lib/prisma", () => ({
  default: {
    policyTemplate: { findMany: policyTemplateFindManyMock },
    userPolicyToggle: { findMany: userPolicyToggleFindManyMock },
  },
}));
vi.mock("@/lib/middleware/rate-limit", () => ({
  TIERS: { STANDARD: { limit: 120, windowSeconds: 60, fallbackStrategy: "fail-open" } },
  withRateLimit: <T>(handler: T): T => handler,
}));

import { GET } from "./route";

describe("GET /api/policies/export conditional GET (#2652)", () => {
  const sampleTemplates = [
    {
      id: "pol-1",
      name: "No Hardcoded Secrets",
      description: "Blocks hardcoded API keys",
      severity: "CRITICAL",
      action: "BLOCK",
      rules: { patterns: ["sk_live_"] },
      complianceTags: ["CWE-798"],
      isDefault: true,
      helpUrl: null,
      guidance: null,
    },
  ];

  beforeEach(() => {
    vi.clearAllMocks();
    authenticateUserOrTokenMock.mockResolvedValue({
      ok: true,
      userId: "user-1",
      method: "session",
    });
    policyTemplateFindManyMock.mockResolvedValue(sampleTemplates);
    userPolicyToggleFindManyMock.mockResolvedValue([]);
  });

  it("returns 401 when unauthenticated", async () => {
    authenticateUserOrTokenMock.mockResolvedValueOnce({
      ok: false,
      status: 401,
      message: "Unauthorized",
    });

    const res = await GET(new NextRequest("http://localhost:3000/api/policies/export"));
    expect(res.status).toBe(401);
  });

  it("returns 200 with Cache-Control: private, weak ETag, and 304 for unchanged policies", async () => {
    const first = await GET(new NextRequest("http://localhost:3000/api/policies/export"));
    expect(first.status).toBe(200);
    const etag = first.headers.get("ETag");
    expect(etag).toMatch(/^W\/"[0-9a-f]{32}"$/);
    expect(first.headers.get("Cache-Control")).toContain("private");
    expect(first.headers.get("Cache-Control")).toContain("no-cache");

    const parsed = await first.json();
    expect(parsed.policies).toHaveLength(1);
    expect(parsed.policies[0].enabled).toBe(true);

    // Subsequent poll succeeds with 304 even as exportedAt timestamp changes
    const second = await GET(
      new NextRequest("http://localhost:3000/api/policies/export", {
        headers: { "If-None-Match": etag! },
      }),
    );
    expect(second.status).toBe(304);
    expect(second.headers.get("ETag")).toBe(etag);
    expect(second.headers.get("Cache-Control")).toContain("private");
    expect(await second.text()).toBe("");
  });

  it("returns 200 with a new ETag when policy toggle state changes", async () => {
    const first = await GET(new NextRequest("http://localhost:3000/api/policies/export"));
    const firstEtag = first.headers.get("ETag")!;

    userPolicyToggleFindManyMock.mockResolvedValueOnce([
      { policyTemplateId: "pol-1", isActive: false },
    ]);

    const changed = await GET(
      new NextRequest("http://localhost:3000/api/policies/export", {
        headers: { "If-None-Match": firstEtag },
      }),
    );
    expect(changed.status).toBe(200);
    expect(changed.headers.get("ETag")).not.toBe(firstEtag);
    expect(changed.headers.get("Cache-Control")).toContain("private");

    const parsed = await changed.json();
    expect(parsed.policies[0].enabled).toBe(false);
  });
});
