import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import type { NextRequest } from "next/server";
import prisma from "@/lib/prisma";
import { _resetWebhookSecurityEventsForTest } from "@/lib/security/webhook-rejection-events";
import { _resetDeliveryRateLimitsForTest } from "@/lib/webhooks/delivery-recorder";

const { mockAddWebhookJob } = vi.hoisted(() => ({
  mockAddWebhookJob: vi.fn(async () => {}),
}));

vi.mock("@/lib/middleware/rate-limit", () => ({
  withRateLimit: <T extends (...args: unknown[]) => unknown>(handler: T): T => handler,
}));

vi.mock("@/lib/queue/webhookQueue", () => ({
  addWebhookJob: mockAddWebhookJob,
}));

import { POST } from "./route";

function makeReq(options: {
  body?: string;
  signature?: string | null;
  deliveryId?: string;
  event?: string;
  forwardedFor?: string;
}) {
  const headers = new Headers({
    "x-github-delivery": options.deliveryId ?? "del-probe-1",
    "x-github-event": options.event ?? "pull_request",
    "content-type": "application/json",
  });
  if (options.signature !== null) {
    headers.set("x-hub-signature-256", options.signature ?? `sha256=${"0".repeat(64)}`);
  }
  if (options.forwardedFor) {
    headers.set("x-forwarded-for", options.forwardedFor);
  }
  const payload = options.body ?? JSON.stringify({ secretPayload: "DO_NOT_STORE_THIS_IN_DB" });
  return {
    headers,
    body: null,
    text: async () => payload,
  } as unknown as NextRequest;
}

describe("POST /api/webhooks/github signature rejection security events (#2730)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    _resetWebhookSecurityEventsForTest();
    _resetDeliveryRateLimitsForTest();
    process.env.GITHUB_WEBHOOK_SECRET = "super-secret-webhook-key";
    process.env.TRUSTED_PROXY_HOP_COUNT = "1";
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    delete process.env.TRUSTED_PROXY_HOP_COUNT;
  });

  it("creates a SecurityEvent with hashed source and reason without payload content for invalid signatures", async () => {
    const req = makeReq({
      body: JSON.stringify({ sensitive_probe_payload: "SECRET_BODY_CONTENT" }),
      signature: "sha256=" + "f".repeat(64),
      deliveryId: "del-bad-sig-1",
      forwardedFor: "203.0.113.99",
    });

    const res = await POST(req);
    expect(res.status).toBe(401);
    expect(mockAddWebhookJob).not.toHaveBeenCalled();

    expect(prisma.securityEvent.create).toHaveBeenCalledTimes(1);
    const created = vi.mocked(prisma.securityEvent.create).mock.calls[0][0] as any;
    expect(created.data.reason).toBe("BAD_SIGNATURE");
    expect(created.data.deliveryId).toBe("del-bad-sig-1");
    expect(created.data.sourceHash).toMatch(/^[a-f0-9]{32}$/);
    const serialized = JSON.stringify(created);
    expect(serialized).not.toContain("SECRET_BODY_CONTENT");
    expect(serialized).not.toContain("203.0.113.99");
  });

  it("creates a SecurityEvent for missing/malformed x-hub-signature-256 headers", async () => {
    const req = makeReq({
      signature: null,
      deliveryId: "del-missing-sig-1",
      forwardedFor: "198.51.100.44",
    });

    const res = await POST(req);
    expect(res.status).toBe(401);
    expect(prisma.securityEvent.create).toHaveBeenCalledWith({
      data: expect.objectContaining({
        reason: "MISSING_SIGNATURE",
        deliveryId: "del-missing-sig-1",
      }),
    });
  });

  it("rate limits SecurityEvent DB writes when an attacker floods invalid webhooks", async () => {
    vi.stubEnv("WEBHOOK_SECURITY_EVENT_MAX_PER_MINUTE", "2");
    vi.stubEnv("WEBHOOK_REJECTION_ALERT_THRESHOLD", "3");

    for (let i = 0; i < 4; i++) {
      const res = await POST(
        makeReq({
          deliveryId: `del-flood-${i}`,
          forwardedFor: `203.0.113.${10 + i}`,
        }),
      );
      expect(res.status).toBe(401);
    }

    // Only 2 SecurityEvents persisted despite 4 rejected requests
    expect(prisma.securityEvent.create).toHaveBeenCalledTimes(2);
  });
});
