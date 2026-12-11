import { describe, it, expect, vi, beforeEach } from "vitest";
import { NextRequest } from "next/server";
import {
  IDEMPOTENCY_KEY_HEADER,
  IDEMPOTENCY_REPLAYED_HEADER,
  IDEMPOTENCY_TTL_MS,
  InMemoryIdempotencyStorage,
  clearIdempotencyMemoryStore,
  executeWithIdempotency,
  hashIdempotencyBody,
  withIdempotencyResponse,
} from "./idempotency-store";
import {
  deliverOutboundWebhook,
  buildScanCompletedPayload,
} from "@/lib/webhooks/outbound-dispatcher";
import {
  OUTBOUND_DELIVERY_ID_HEADER,
  computeStableDeliveryId,
} from "@/lib/webhooks/outbound-signature";

describe("API Idempotency-Key store & endpoints (#2138)", () => {
  beforeEach(() => {
    clearIdempotencyMemoryStore();
  });

  it("executes once on first request and replays cached response for repeated identical key + body", async () => {
    const storage = new InMemoryIdempotencyStorage();
    let createCount = 0;

    const first = await executeWithIdempotency({
      userId: "user-1",
      scope: "POST:/api/findings/f-1/issue",
      idempotencyKey: "req-issue-123",
      body: { title: "Fix SQLi", body: "Parameterize query" },
      storage,
      execute: async () => {
        createCount += 1;
        return {
          status: 201,
          body: { ok: true, issueNumber: 42, issueUrl: "https://github.com/acme/repo/issues/42" },
        };
      },
    });

    // Retry with same key and same semantic JSON payload (reordered keys)
    const retry = await executeWithIdempotency({
      userId: "user-1",
      scope: "POST:/api/findings/f-1/issue",
      idempotencyKey: "req-issue-123",
      body: { body: "Parameterize query", title: "Fix SQLi" },
      storage,
      execute: async () => {
        createCount += 1;
        return { status: 201, body: { ok: true, issueNumber: 99 } };
      },
    });

    expect(createCount).toBe(1);
    expect(first.status).toBe(201);
    expect(first.replayed).toBe(false);
    expect(retry.status).toBe(201);
    expect(retry.replayed).toBe(true);
    expect(retry.body).toEqual(first.body);
  });

  it("returns 422 Unprocessable Entity when the same key is reused with a different request body", async () => {
    const storage = new InMemoryIdempotencyStorage();
    let execCount = 0;

    await executeWithIdempotency({
      userId: "user-1",
      scope: "POST:/api/tokens",
      idempotencyKey: "tok-key-1",
      body: { name: "CI Token", scopes: ["findings:read"] },
      storage,
      execute: async () => {
        execCount += 1;
        return { status: 201, body: { ok: true, id: "tok_1" } };
      },
    });

    const mismatch = await executeWithIdempotency({
      userId: "user-1",
      scope: "POST:/api/tokens",
      idempotencyKey: "tok-key-1",
      body: { name: "Different Token", scopes: ["scans:write"] },
      storage,
      execute: async () => {
        execCount += 1;
        return { status: 201, body: { ok: true, id: "tok_2" } };
      },
    });

    expect(execCount).toBe(1);
    expect(mismatch.status).toBe(422);
    expect(mismatch.mismatch).toBe(true);
    expect(mismatch.replayed).toBe(false);
    expect((mismatch.body as { error: string }).error).toContain("different request payload");
  });

  it("expires keys after the 24-hour retention window", async () => {
    const storage = new InMemoryIdempotencyStorage();
    let currentTime = new Date("2026-12-01T00:00:00.000Z").getTime();
    let execCount = 0;

    await executeWithIdempotency({
      userId: "user-1",
      scope: "POST:/api/findings/bulk-dismiss",
      idempotencyKey: "dismiss-key-1",
      body: { items: [{ repositoryId: "r1", fingerprint: "fp1" }], status: "IGNORED" },
      storage,
      now: () => currentTime,
      execute: async () => {
        execCount += 1;
        return { status: 200, body: { ok: true, updatedCount: 1 } };
      },
    });

    // At 23h 59m: still replayed
    currentTime += IDEMPOTENCY_TTL_MS - 60_000;
    const beforeExpiry = await executeWithIdempotency({
      userId: "user-1",
      scope: "POST:/api/findings/bulk-dismiss",
      idempotencyKey: "dismiss-key-1",
      body: { items: [{ repositoryId: "r1", fingerprint: "fp1" }], status: "IGNORED" },
      storage,
      now: () => currentTime,
      execute: async () => {
        execCount += 1;
        return { status: 200, body: { ok: true, updatedCount: 99 } };
      },
    });
    expect(beforeExpiry.replayed).toBe(true);
    expect(execCount).toBe(1);

    // Past 24h: expired key is evicted and fresh request executes
    currentTime += 120_000;
    const afterExpiry = await executeWithIdempotency({
      userId: "user-1",
      scope: "POST:/api/findings/bulk-dismiss",
      idempotencyKey: "dismiss-key-1",
      body: { items: [{ repositoryId: "r1", fingerprint: "fp2" }], status: "FALSE_POSITIVE" },
      storage,
      now: () => currentTime,
      execute: async () => {
        execCount += 1;
        return { status: 200, body: { ok: true, updatedCount: 1 } };
      },
    });
    expect(afterExpiry.replayed).toBe(false);
    expect(afterExpiry.status).toBe(200);
    expect(execCount).toBe(2);
  });

  it("isolates idempotency keys per user and validates NextRequest wrapper headers", async () => {
    const storage = new InMemoryIdempotencyStorage();
    let hits = 0;

    const req1 = new NextRequest("http://localhost/api/tokens", {
      method: "POST",
      headers: { [IDEMPOTENCY_KEY_HEADER]: "shared-client-key" },
    });
    const res1 = await withIdempotencyResponse(
      req1,
      { userId: "user-a", scope: "POST:/api/tokens", body: { name: "A" }, storage },
      async () => {
        hits += 1;
        return { status: 201, body: { ok: true, owner: "user-a" } };
      },
    );

    // Same user replay returns cached response with Idempotency-Replayed header
    const resReplay = await withIdempotencyResponse(
      req1,
      { userId: "user-a", scope: "POST:/api/tokens", body: { name: "A" }, storage },
      async () => {
        hits += 1;
        return { status: 201, body: { ok: true, owner: "unexpected" } };
      },
    );
    expect(res1.status).toBe(201);
    expect(res1.headers.get(IDEMPOTENCY_KEY_HEADER)).toBe("shared-client-key");
    expect(resReplay.headers.get(IDEMPOTENCY_REPLAYED_HEADER)).toBe("true");
    expect(hits).toBe(1);

    // Different user executes independently even with identical key
    const resOtherUser = await withIdempotencyResponse(
      req1,
      { userId: "user-b", scope: "POST:/api/tokens", body: { name: "B" }, storage },
      async () => {
        hits += 1;
        return { status: 201, body: { ok: true, owner: "user-b" } };
      },
    );
    expect(resOtherUser.status).toBe(201);
    expect(resOtherUser.headers.get(IDEMPOTENCY_REPLAYED_HEADER)).toBeNull();
    expect(hits).toBe(2);

    // Same user with different body returns 422 without invoking handler
    const resMismatch = await withIdempotencyResponse(
      req1,
      { userId: "user-a", scope: "POST:/api/tokens", body: { name: "Tampered" }, storage },
      async () => {
        hits += 1;
        return { status: 201, body: { ok: true } };
      },
    );
    expect(resMismatch.status).toBe(422);
    expect(hits).toBe(2);
  });

  it("sends a stable X-SecureFlow-Delivery header across outbound webhook retries", async () => {
    const seenDeliveryHeaders: string[] = [];
    const mockFetch = vi
      .fn()
      .mockImplementationOnce(async (_url: string, init: RequestInit) => {
        seenDeliveryHeaders.push(
          (init.headers as Record<string, string>)[OUTBOUND_DELIVERY_ID_HEADER],
        );
        return { ok: false, status: 503, statusText: "Service Unavailable" };
      })
      .mockImplementationOnce(async (_url: string, init: RequestInit) => {
        seenDeliveryHeaders.push(
          (init.headers as Record<string, string>)[OUTBOUND_DELIVERY_ID_HEADER],
        );
        return { ok: true, status: 200, statusText: "OK" };
      });

    const envelope = buildScanCompletedPayload({
      repository: "acme/repo",
      prNumber: 7,
      commitSha: "sha777",
      decision: "PASS",
      findings: [],
    });

    const res = await deliverOutboundWebhook(
      {
        id: "wh_stable_1",
        url: "https://example.com/hook",
        secret: "whsec_" + "a".repeat(64),
      },
      envelope,
      {
        fetchFn: mockFetch as unknown as typeof fetch,
        dnsLookup: async () => ["93.184.216.34"],
        maxAttempts: 2,
        initialBackoffMs: 1,
        persistLog: false,
      },
    );

    const expectedDeliveryId = computeStableDeliveryId("wh_stable_1", envelope.id);
    expect(seenDeliveryHeaders).toEqual([expectedDeliveryId, expectedDeliveryId]);
    expect(res.deliveryId).toBe(expectedDeliveryId);
    expect(computeStableDeliveryId("wh_other_2", envelope.id)).not.toBe(expectedDeliveryId);
    expect(hashIdempotencyBody({ a: 1, b: 2 })).toBe(hashIdempotencyBody({ b: 2, a: 1 }));
  });

  it("reuses client Idempotency-Key across identical retries and rotates on payload changes", async () => {
    const { resolveClientIdempotencyKey } = await import("./client-key");
    const ref: { current: { signature: string; key: string } | null } = { current: null };

    const k1 = resolveClientIdempotencyKey(
      ref,
      JSON.stringify({ name: "CI", scopes: ["scans:write"] }),
    );
    const kRetry = resolveClientIdempotencyKey(
      ref,
      JSON.stringify({ name: "CI", scopes: ["scans:write"] }),
    );
    expect(kRetry).toBe(k1);

    const kChanged = resolveClientIdempotencyKey(
      ref,
      JSON.stringify({ name: "CI-2", scopes: ["scans:write"] }),
    );
    expect(kChanged).not.toBe(k1);
  });
});
