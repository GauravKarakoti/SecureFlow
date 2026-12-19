import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import prisma from "@/lib/prisma";
import { logger } from "@/lib/logger";
import {
  _resetWebhookSecurityEventsForTest,
  getWebhookSecuritySummary,
  hashWebhookSource,
  recordWebhookSignatureRejection,
  WEBHOOK_SECURITY_EVENT_TYPE,
} from "./webhook-rejection-events";

describe("webhook-rejection-events (#2730)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    _resetWebhookSecurityEventsForTest();
  });

  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("hashes source IPs deterministically without storing raw IPs or payloads", async () => {
    const hashA1 = hashWebhookSource("203.0.113.42", "salt-1");
    const hashA2 = hashWebhookSource("203.0.113.42", "salt-1");
    const hashB = hashWebhookSource("198.51.100.7", "salt-1");

    expect(hashA1).toBe(hashA2);
    expect(hashA1).not.toBe(hashB);
    expect(hashA1).not.toContain("203.0.113.42");
    expect(hashA1).toMatch(/^[a-f0-9]{32}$/);

    const result = await recordWebhookSignatureRejection({
      clientIp: "203.0.113.42",
      sourceSalt: "salt-1",
      reason: "BAD_SIGNATURE",
      deliveryId: "del-123",
      eventType: "pull_request",
      alertThreshold: 0,
      nowMs: 1_700_000_000_000,
    });

    expect(result.recorded).toBe(true);
    expect(result.rateLimited).toBe(false);
    expect(result.sourceHash).toBe(hashA1);
    expect(prisma.securityEvent.create).toHaveBeenCalledTimes(1);

    const createArg = vi.mocked(prisma.securityEvent.create).mock.calls[0][0] as any;
    expect(createArg.data).toEqual({
      type: WEBHOOK_SECURITY_EVENT_TYPE,
      sourceHash: hashA1,
      reason: "BAD_SIGNATURE",
      deliveryId: "del-123",
      eventType: "pull_request",
      createdAt: new Date(1_700_000_000_000),
    });
    expect(createArg.data).not.toHaveProperty("payload");
    expect(createArg.data).not.toHaveProperty("body");
    expect(createArg.data).not.toHaveProperty("rawIp");
  });

  it("rate limits DB event writes to prevent database flooding across per-source and global ceilings", async () => {
    const warnSpy = vi.spyOn(logger, "warn").mockImplementation(() => {});
    const now = 1_700_000_000_000;

    // Per-source limit = 3
    for (let i = 0; i < 3; i++) {
      const res = await recordWebhookSignatureRejection({
        clientIp: "203.0.113.10",
        reason: "BAD_SIGNATURE",
        maxDbWritesPerSourcePerMinute: 3,
        maxDbWritesPerMinute: 5,
        alertThreshold: 0,
        nowMs: now + i * 100,
      });
      expect(res.recorded).toBe(true);
      expect(res.rateLimited).toBe(false);
    }

    // 4th and 5th from same source are throttled before hitting Prisma
    const dropped1 = await recordWebhookSignatureRejection({
      clientIp: "203.0.113.10",
      reason: "BAD_SIGNATURE",
      maxDbWritesPerSourcePerMinute: 3,
      maxDbWritesPerMinute: 5,
      alertThreshold: 0,
      nowMs: now + 400,
    });
    const dropped2 = await recordWebhookSignatureRejection({
      clientIp: "203.0.113.10",
      reason: "BAD_SIGNATURE",
      maxDbWritesPerSourcePerMinute: 3,
      maxDbWritesPerMinute: 5,
      alertThreshold: 0,
      nowMs: now + 500,
    });

    expect(dropped1).toMatchObject({ recorded: false, rateLimited: true });
    expect(dropped2).toMatchObject({ recorded: false, rateLimited: true });
    expect(prisma.securityEvent.create).toHaveBeenCalledTimes(3);
    // Throttled warning logged only once per source in the window
    expect(warnSpy).toHaveBeenCalledTimes(1);

    // Different sources can write up to remaining global limit (5 total => 2 more)
    const other1 = await recordWebhookSignatureRejection({
      clientIp: "203.0.113.11",
      reason: "BAD_SIGNATURE",
      maxDbWritesPerSourcePerMinute: 3,
      maxDbWritesPerMinute: 5,
      alertThreshold: 0,
      nowMs: now + 600,
    });
    const other2 = await recordWebhookSignatureRejection({
      clientIp: "203.0.113.12",
      reason: "BAD_SIGNATURE",
      maxDbWritesPerSourcePerMinute: 3,
      maxDbWritesPerMinute: 5,
      alertThreshold: 0,
      nowMs: now + 700,
    });
    const globalBlocked = await recordWebhookSignatureRejection({
      clientIp: "203.0.113.13",
      reason: "BAD_SIGNATURE",
      maxDbWritesPerSourcePerMinute: 3,
      maxDbWritesPerMinute: 5,
      alertThreshold: 0,
      nowMs: now + 800,
    });

    expect(other1.recorded).toBe(true);
    expect(other2.recorded).toBe(true);
    expect(globalBlocked).toMatchObject({ recorded: false, rateLimited: true });
    expect(prisma.securityEvent.create).toHaveBeenCalledTimes(5);

    // Next minute window resets counters
    const nextWindow = await recordWebhookSignatureRejection({
      clientIp: "203.0.113.10",
      reason: "BAD_SIGNATURE",
      maxDbWritesPerSourcePerMinute: 3,
      maxDbWritesPerMinute: 5,
      alertThreshold: 0,
      nowMs: now + 61_000,
    });
    expect(nextWindow.recorded).toBe(true);
    expect(prisma.securityEvent.create).toHaveBeenCalledTimes(6);
  });

  it("raises a single alert log and admin notifications per cooldown when configurable threshold is exceeded", async () => {
    const errorSpy = vi.spyOn(logger, "error").mockImplementation(() => {});
    const mockDb = {
      securityEvent: { create: vi.fn(async () => ({ id: "ev-1" })) },
      organizationMember: {
        findMany: vi.fn(async () => [{ userId: "owner-1" }, { userId: "admin-1" }]),
      },
      notification: { create: vi.fn(async () => ({ id: "notif-1" })) },
    } as any;

    const now = 1_700_000_000_000;

    // 1st and 2nd rejections below threshold of 3
    for (let i = 0; i < 2; i++) {
      const res = await recordWebhookSignatureRejection({
        clientIp: "198.51.100.25",
        reason: "BAD_SIGNATURE",
        alertThreshold: 3,
        alertWindowSeconds: 60,
        alertCooldownSeconds: 120,
        maxDbWritesPerSourcePerMinute: 2, // force DB throttle on 3rd to verify alerts still fire!
        nowMs: now + i * 1000,
        db: mockDb,
      });
      expect(res.alertTriggered).toBe(false);
    }
    expect(errorSpy).not.toHaveBeenCalled();

    // 3rd rejection reaches threshold=3 (even though DB write is rate-limited)
    const triggered = await recordWebhookSignatureRejection({
      clientIp: "198.51.100.25",
      reason: "BAD_SIGNATURE",
      alertThreshold: 3,
      alertWindowSeconds: 60,
      alertCooldownSeconds: 120,
      maxDbWritesPerSourcePerMinute: 2,
      nowMs: now + 2000,
      db: mockDb,
    });
    expect(triggered.alertTriggered).toBe(true);
    expect(triggered.rateLimited).toBe(true);
    expect(triggered.windowCount).toBe(3);
    expect(errorSpy).toHaveBeenCalledTimes(1);
    expect(errorSpy.mock.calls[0][0]).toContain("[SECURITY_ALERT]");
    expect(mockDb.notification.create).toHaveBeenCalledTimes(2);
    expect(mockDb.notification.create).toHaveBeenCalledWith({
      data: expect.objectContaining({
        userId: "owner-1",
        type: "SECURITY_ALERT",
        link: "/admin/security",
      }),
    });

    // 4th rejection inside cooldown does not spam alerts
    const suppressedByCooldown = await recordWebhookSignatureRejection({
      clientIp: "198.51.100.25",
      reason: "BAD_SIGNATURE",
      alertThreshold: 3,
      alertWindowSeconds: 60,
      alertCooldownSeconds: 120,
      nowMs: now + 5000,
      db: mockDb,
    });
    expect(suppressedByCooldown.alertTriggered).toBe(false);
    expect(errorSpy).toHaveBeenCalledTimes(1);
  });

  it("summarizes counts, unique hashed sources, and threshold state for the Security page", async () => {
    vi.stubEnv("WEBHOOK_REJECTION_ALERT_THRESHOLD", "5");
    vi.stubEnv("WEBHOOK_REJECTION_ALERT_WINDOW_SECONDS", "300");

    vi.mocked(prisma.securityEvent.count)
      .mockResolvedValueOnce(6) // 24h
      .mockResolvedValueOnce(14) // 7d
      .mockResolvedValueOnce(40) // all-time
      .mockResolvedValueOnce(5); // windowCount >= 5

    vi.mocked(prisma.securityEvent.findMany)
      .mockResolvedValueOnce([
        {
          id: "evt-1",
          type: WEBHOOK_SECURITY_EVENT_TYPE,
          sourceHash: "abcd1234abcd1234abcd1234abcd1234",
          reason: "BAD_SIGNATURE",
          deliveryId: "del-1",
          eventType: "push",
          createdAt: new Date("2026-12-14T10:00:00Z"),
        },
      ] as any)
      .mockResolvedValueOnce([
        { sourceHash: "abcd1234abcd1234abcd1234abcd1234" },
        { sourceHash: "ffff0000ffff0000ffff0000ffff0000" },
      ] as any);

    vi.mocked(prisma.securityEvent.groupBy).mockResolvedValueOnce([
      { reason: "BAD_SIGNATURE", _count: { _all: 10 } },
      { reason: "MISSING_SIGNATURE", _count: { _all: 4 } },
    ] as any);

    const summary = await getWebhookSecuritySummary({ limit: 25 });

    expect(summary.total24h).toBe(6);
    expect(summary.total7d).toBe(14);
    expect(summary.totalAllTime).toBe(40);
    expect(summary.uniqueSources24h).toBe(2);
    expect(summary.thresholdExceeded).toBe(true);
    expect(summary.thresholdConfig).toEqual({ threshold: 5, windowSeconds: 300, enabled: true });
    expect(summary.reasonBreakdown).toEqual([
      { reason: "BAD_SIGNATURE", count: 10 },
      { reason: "MISSING_SIGNATURE", count: 4 },
    ]);
    expect(summary.recentEvents).toHaveLength(1);
  });
});
