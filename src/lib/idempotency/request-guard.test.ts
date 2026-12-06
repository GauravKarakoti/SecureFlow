import { describe, expect, it } from "vitest";
import { computeRequestFingerprint, IdempotencyRequestGuard } from "./request-guard";

describe("request-guard (#2475)", () => {
  it("produces identical payload hashes regardless of JSON key ordering", () => {
    const a = computeRequestFingerprint({
      route: "POST:/api/findings/bulk-remediate",
      actorId: "user-1",
      idempotencyKey: "key-1",
      payload: { action: "apply", findingIds: ["f1", "f2"], meta: { b: 2, a: 1 } },
    });
    const b = computeRequestFingerprint({
      route: "POST:/api/findings/bulk-remediate",
      actorId: "user-1",
      idempotencyKey: "key-1",
      payload: { meta: { a: 1, b: 2 }, findingIds: ["f1", "f2"], action: "apply" },
    });
    expect(a).toEqual(b);
  });

  it("enforces IN_PROGRESS, COMPLETED replay, FAILED recovery, and 409 payload conflict", () => {
    const guard = new IdempotencyRequestGuard<{ ok: boolean }>({ leaseMs: 1000 });
    const reqArgs = {
      route: "POST:/api/findings/bulk-remediate",
      actorId: "user-1",
      idempotencyKey: "idem-1",
      payload: { action: "apply", findingIds: ["f1"] },
    };

    const acq1 = guard.acquire({ ...reqArgs, nowMs: 100 });
    expect(acq1.outcome).toBe("ACQUIRED");

    // Concurrent in-flight request is rejected
    expect(guard.acquire({ ...reqArgs, nowMs: 500 }).outcome).toBe("IN_FLIGHT");

    // Different payload with same key triggers 409 CONFLICT
    expect(
      guard.acquire({
        ...reqArgs,
        payload: { action: "rollback", findingIds: ["f1"] },
        nowMs: 500,
      }).outcome,
    ).toBe("CONFLICT");

    // Lease expiry allows recovery
    const acq2 = guard.acquire({ ...reqArgs, nowMs: 1500 });
    expect(acq2.outcome).toBe("ACQUIRED");

    // Completing enables deterministic replay
    if (acq2.outcome === "ACQUIRED") {
      guard.complete(acq2.compositeKey, 200, { ok: true });
    }
    const replay = guard.acquire({ ...reqArgs, nowMs: 1600 });
    expect(replay).toEqual({ outcome: "REPLAY", status: 200, body: { ok: true } });
  });
});
