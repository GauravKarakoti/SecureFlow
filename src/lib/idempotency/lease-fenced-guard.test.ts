import { describe, expect, it } from "vitest";
import { LeaseFencedIdempotencyGuard, computeCanonicalPayloadDigest } from "./lease-fenced-guard";
import { acquireFencedRequest } from "./request-guard";
import { classifyFencedIdempotencyOutcome } from "./replay-classifier";

describe("lease-fenced-guard", () => {
  it("computes key-order-independent canonical payload digests", () => {
    const d1 = computeCanonicalPayloadDigest("post", "/api/scan", { a: 1, b: { x: 2, y: 3 } });
    const d2 = computeCanonicalPayloadDigest("POST", "/api/scan", { b: { y: 3, x: 2 }, a: 1 });
    const d3 = computeCanonicalPayloadDigest("POST", "/api/scan", { b: { y: 3, x: 99 }, a: 1 });
    expect(d1).toBe(d2);
    expect(d1).not.toBe(d3);
  });

  it("enforces fencing tokens across expired lease takeover and rejects payload mismatch", () => {
    const guard = new LeaseFencedIdempotencyGuard<{ scanId: string }>({ leaseTtlMs: 1000 });
    const t0 = 1_700_000_000_000;

    const first = guard.acquire({
      method: "POST",
      path: "/api/scan",
      actorId: "u1",
      idempotencyKey: "k-1",
      body: { repo: "a/b" },
      nowMs: t0,
    });
    expect(first.outcome).toBe("EXECUTE");
    if (first.outcome !== "EXECUTE") return;

    // Concurrent duplicate while lease is active -> CONFLICT_IN_FLIGHT
    const concurrent = guard.acquire({
      method: "POST",
      path: "/api/scan",
      actorId: "u1",
      idempotencyKey: "k-1",
      body: { repo: "a/b" },
      nowMs: t0 + 200,
    });
    expect(concurrent.outcome).toBe("CONFLICT_IN_FLIGHT");

    // Different payload with same key -> PAYLOAD_MISMATCH
    const mismatch = guard.acquire({
      method: "POST",
      path: "/api/scan",
      actorId: "u1",
      idempotencyKey: "k-1",
      body: { repo: "a/evil" },
      nowMs: t0 + 200,
    });
    expect(mismatch.outcome).toBe("PAYLOAD_MISMATCH");

    // Lease expires -> second worker takes over with higher fencingToken
    const takeover = guard.acquire({
      method: "POST",
      path: "/api/scan",
      actorId: "u1",
      idempotencyKey: "k-1",
      body: { repo: "a/b" },
      nowMs: t0 + 1500,
    });
    expect(takeover.outcome).toBe("EXECUTE");
    if (takeover.outcome !== "EXECUTE") return;
    expect(takeover.fencingToken).toBeGreaterThan(first.fencingToken);

    // Stale first worker tries to commit -> rejected!
    expect(
      guard.complete(first.compositeKey, first.fencingToken, 200, { scanId: "stale" }),
    ).toEqual({
      committed: false,
      reason: "STALE_FENCING_TOKEN",
    });

    // Active takeover worker commits -> succeeds & replays!
    expect(
      guard.complete(takeover.compositeKey, takeover.fencingToken, 201, { scanId: "fresh" }),
    ).toEqual({ committed: true });

    const replay = guard.acquire({
      method: "POST",
      path: "/api/scan",
      actorId: "u1",
      idempotencyKey: "k-1",
      body: { repo: "a/b" },
      nowMs: t0 + 1600,
    });
    expect(replay).toMatchObject({ outcome: "REPLAY", status: 201, body: { scanId: "fresh" } });
  });

  it("wires acquireFencedRequest and classifyFencedIdempotencyOutcome", () => {
    const guard = new LeaseFencedIdempotencyGuard<{ ok: boolean }>({ leaseTtlMs: 5000 });
    const res = acquireFencedRequest(guard, {
      method: "POST",
      path: "/api/triage",
      actorId: "u2",
      idempotencyKey: "k-2",
      body: { status: "FIXED" },
      nowMs: 10_000,
    });
    expect(res.category).toBe("NEW_EXECUTION");
    expect(res.fencingToken).toBe(1);

    const inFlight = classifyFencedIdempotencyOutcome(
      guard.acquire({
        method: "POST",
        path: "/api/triage",
        actorId: "u2",
        idempotencyKey: "k-2",
        body: { status: "FIXED" },
        nowMs: 11_000,
      }),
    );
    expect(inFlight.category).toBe("IN_FLIGHT_CONFLICT");
    expect(inFlight.httpStatus).toBe(409);
    expect(inFlight.retryAfterSeconds).toBe(4);
  });
});
