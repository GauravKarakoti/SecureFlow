import { describe, it, expect, vi, beforeEach } from "vitest";
import { NextRequest } from "next/server";

const mockAuth = vi.hoisted(() => vi.fn());
const mockRecover = vi.hoisted(() => vi.fn());

vi.mock("@/auth", () => ({
  auth: () => mockAuth(),
}));

vi.mock("@/lib/auth/org-role", () => ({
  resolveUserWithOrgRole: vi.fn(async (user) => user),
}));

vi.mock("@/lib/webhooks/delivery-recovery", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/webhooks/delivery-recovery")>();
  return {
    ...actual,
    recoverFailedWebhookDeliveries: (...args: unknown[]) => mockRecover(...args),
  };
});

import { POST } from "./route";

describe("POST /api/admin/webhooks/recover (#3206)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockAuth.mockResolvedValue({
      user: { id: "owner-1", organizationRole: "OWNER", roles: ["OWNER"] },
    });
    mockRecover.mockResolvedValue({
      status: "completed",
      trigger: "manual",
      windowMinutes: 120,
      maxAttempts: 3,
      scannedDeliveries: 5,
      failedInWindow: 2,
      alreadySucceededSkipped: 0,
      alreadyProcessedSkipped: 1,
      maxAttemptsSkipped: 0,
      rateLimitSkipped: 0,
      redeliveredCount: 1,
      redeliveryFailedCount: 0,
      rateLimited: false,
      redeliveredIds: ["guid-1"],
      durationMs: 25,
    });
  });

  it("returns 403 for unauthenticated or non-OWNER callers", async () => {
    mockAuth.mockResolvedValueOnce(null);
    const unauth = await POST(
      new NextRequest("http://localhost/api/admin/webhooks/recover", { method: "POST" }),
    );
    expect(unauth.status).toBe(403);

    mockAuth.mockResolvedValueOnce({
      user: { id: "admin-1", organizationRole: "ADMIN", roles: ["ADMIN"] },
    });
    const forbidden = await POST(
      new NextRequest("http://localhost/api/admin/webhooks/recover", { method: "POST" }),
    );
    expect(forbidden.status).toBe(403);
    expect(mockRecover).not.toHaveBeenCalled();
  });

  it("validates optional JSON body parameters", async () => {
    const badJson = await POST(
      new NextRequest("http://localhost/api/admin/webhooks/recover", {
        method: "POST",
        body: "{bad",
      }),
    );
    expect(badJson.status).toBe(400);

    const outOfRange = await POST(
      new NextRequest("http://localhost/api/admin/webhooks/recover", {
        method: "POST",
        body: JSON.stringify({ windowMinutes: 99999 }),
      }),
    );
    expect(outOfRange.status).toBe(400);
    expect(mockRecover).not.toHaveBeenCalled();
  });

  it("runs manual recovery with validated overrides and returns counts", async () => {
    const res = await POST(
      new NextRequest("http://localhost/api/admin/webhooks/recover", {
        method: "POST",
        body: JSON.stringify({ windowMinutes: 60, maxAttempts: 2, maxRedeliveriesPerRun: 10 }),
      }),
    );

    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json.redeliveredCount).toBe(1);
    expect(mockRecover).toHaveBeenCalledWith({
      trigger: "manual",
      triggeredByUserId: "owner-1",
      force: true,
      windowMinutes: 60,
      maxAttempts: 2,
      maxRedeliveriesPerRun: 10,
    });
  });

  it("returns 429 when GitHub rate limit prevents redeliveries", async () => {
    mockRecover.mockResolvedValueOnce({
      status: "rate_limited",
      trigger: "manual",
      windowMinutes: 120,
      maxAttempts: 3,
      scannedDeliveries: 5,
      failedInWindow: 2,
      alreadySucceededSkipped: 0,
      alreadyProcessedSkipped: 0,
      maxAttemptsSkipped: 0,
      rateLimitSkipped: 2,
      redeliveredCount: 0,
      redeliveryFailedCount: 0,
      rateLimited: true,
      retryAfterMs: 60_000,
      redeliveredIds: [],
      durationMs: 12,
    });

    const res = await POST(
      new NextRequest("http://localhost/api/admin/webhooks/recover", { method: "POST" }),
    );
    expect(res.status).toBe(429);
  });
});
