import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { NextRequest } from "next/server";
import { _resetWebhookIpAllowlistForTest } from "@/lib/github/webhook-ip-allowlist";
import { WEBHOOK_REASON_CODES } from "@/lib/webhooks/delivery-recorder";

const { mockRecordWebhookDelivery, mockAddWebhookJob } = vi.hoisted(() => ({
  mockRecordWebhookDelivery: vi.fn(async () => true),
  mockAddWebhookJob: vi.fn(async () => {}),
}));

vi.mock("@/lib/logger", () => {
  const logger = {
    warn: vi.fn(),
    info: vi.fn(),
    error: vi.fn(),
    debug: vi.fn(),
    child: () => logger,
  };
  return { logger, createLogger: () => logger };
});

vi.mock("@/lib/middleware/rate-limit", () => ({
  withRateLimit: <T extends (...args: unknown[]) => unknown>(handler: T): T => handler,
}));

vi.mock("@/lib/webhooks/delivery-recorder", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/webhooks/delivery-recorder")>();
  return {
    ...actual,
    recordWebhookDelivery: mockRecordWebhookDelivery,
  };
});

vi.mock("@/lib/queue/webhookQueue", () => ({
  addWebhookJob: mockAddWebhookJob,
}));

import { POST } from "@/app/api/webhooks/github/route";

describe("POST /api/webhooks/github IP allowlist gate (#2136)", () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    _resetWebhookIpAllowlistForTest();
    mockRecordWebhookDelivery.mockClear();
    mockAddWebhookJob.mockClear();
    process.env.GITHUB_WEBHOOK_SECRET = "test-secret-12345";
    process.env.GITHUB_WEBHOOK_IP_ALLOWLIST_ENABLED = "true";
    process.env.TRUSTED_PROXY_HOP_COUNT = "1";
  });

  afterEach(() => {
    _resetWebhookIpAllowlistForTest();
    globalThis.fetch = originalFetch;
    delete process.env.GITHUB_WEBHOOK_IP_ALLOWLIST_ENABLED;
    delete process.env.TRUSTED_PROXY_HOP_COUNT;
  });

  it("rejects non-GitHub source IPs with 403 BEFORE reading the request body and logs IP_NOT_ALLOWED", async () => {
    globalThis.fetch = vi.fn(
      async () =>
        new Response(
          JSON.stringify({
            hooks: ["192.30.252.0/22", "2a0a:a440::/29"],
          }),
          { status: 200 },
        ),
    ) as unknown as typeof fetch;

    const textSpy = vi.fn(async () => '{"zen":"should not be read"}');
    const fakeReq = {
      headers: new Headers({
        "x-github-delivery": "delivery-junk-1",
        "x-github-event": "push",
        "x-forwarded-for": "192.30.252.1, 203.0.113.55",
        "x-hub-signature-256": "sha256=" + "0".repeat(64),
      }),
      body: null,
      text: textSpy,
    } as unknown as NextRequest;

    const res = await POST(fakeReq);
    expect(res.status).toBe(403);
    expect(textSpy).not.toHaveBeenCalled();
    expect(mockAddWebhookJob).not.toHaveBeenCalled();
    expect(mockRecordWebhookDelivery).toHaveBeenCalledWith(
      expect.objectContaining({
        deliveryId: "delivery-junk-1",
        eventType: "push",
        outcome: "rejected",
        reasonCode: WEBHOOK_REASON_CODES.IP_NOT_ALLOWED,
      }),
    );
  });

  it("allows GitHub IPv6 requests through the IP gate to proceed to normal signature verification", async () => {
    globalThis.fetch = vi.fn(
      async () =>
        new Response(
          JSON.stringify({
            hooks: ["192.30.252.0/22", "2a0a:a440::/29"],
          }),
          { status: 200 },
        ),
    ) as unknown as typeof fetch;

    const textSpy = vi.fn(async () => '{"zen":"ok"}');
    const fakeReq = {
      headers: new Headers({
        "x-github-delivery": "delivery-gh-ipv6-1",
        "x-github-event": "ping",
        "x-forwarded-for": "2a0a:a440::10",
        "x-hub-signature-256": "sha256=" + "0".repeat(64),
      }),
      body: null,
      text: textSpy,
    } as unknown as NextRequest;

    const res = await POST(fakeReq);
    // Passes the IP gate (does not return 403), reads body and fails on dummy HMAC with 401
    expect(res.status).toBe(401);
    expect(textSpy).toHaveBeenCalledTimes(1);
    expect(mockRecordWebhookDelivery).toHaveBeenCalledWith(
      expect.objectContaining({
        deliveryId: "delivery-gh-ipv6-1",
        reasonCode: WEBHOOK_REASON_CODES.BAD_SIGNATURE,
      }),
    );
  });
});
