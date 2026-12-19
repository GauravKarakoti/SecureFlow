import { describe, it, expect, vi, beforeEach } from "vitest";

const { mockAuth, mockResolveUser, mockGetWebhookSecuritySummary } = vi.hoisted(() => ({
  mockAuth: vi.fn(),
  mockResolveUser: vi.fn(),
  mockGetWebhookSecuritySummary: vi.fn(),
}));

vi.mock("@/auth", () => ({ auth: mockAuth }));
vi.mock("@/lib/auth/org-role", () => ({
  resolveUserWithOrgRole: mockResolveUser,
}));
vi.mock("@/lib/security/webhook-rejection-events", () => ({
  getWebhookSecuritySummary: mockGetWebhookSecuritySummary,
}));

import { GET } from "./route";

describe("GET /api/admin/security/events (#2730)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("returns 403 for unauthenticated or non-admin users", async () => {
    mockAuth.mockResolvedValueOnce(null);
    mockResolveUser.mockResolvedValueOnce(undefined);
    const unauthRes = await GET();
    expect(unauthRes.status).toBe(403);

    mockAuth.mockResolvedValueOnce({ user: { id: "viewer-1", role: "VIEWER" } });
    mockResolveUser.mockResolvedValueOnce({ id: "viewer-1", role: "VIEWER", roles: ["VIEWER"] });
    const viewerRes = await GET();
    expect(viewerRes.status).toBe(403);
  });

  it("returns aggregated rejection counts and recent events for admins", async () => {
    mockAuth.mockResolvedValueOnce({ user: { id: "admin-1", role: "ADMIN" } });
    mockResolveUser.mockResolvedValueOnce({ id: "admin-1", role: "ADMIN", roles: ["ADMIN"] });
    mockGetWebhookSecuritySummary.mockResolvedValueOnce({
      total24h: 12,
      total7d: 28,
      totalAllTime: 90,
      uniqueSources24h: 3,
      reasonBreakdown: [{ reason: "BAD_SIGNATURE", count: 12 }],
      recentEvents: [
        {
          id: "evt-1",
          type: "WEBHOOK_SIGNATURE_REJECTED",
          sourceHash: "0123456789abcdef0123456789abcdef",
          reason: "BAD_SIGNATURE",
          deliveryId: "del-1",
          eventType: "push",
          createdAt: new Date("2026-12-14T12:00:00Z"),
        },
      ],
      thresholdConfig: { threshold: 10, windowSeconds: 300, enabled: true },
      thresholdExceeded: true,
    });

    const res = await GET();
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.total24h).toBe(12);
    expect(body.thresholdExceeded).toBe(true);
    expect(body.recentEvents[0].createdAt).toBe("2026-12-14T12:00:00.000Z");
  });
});
