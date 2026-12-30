import { describe, expect, it } from "vitest";
import {
  canonicalizeHttpJsonEquivalent,
  IdempotencyPayloadError,
  reapExpiredIdempotencyEntries,
} from "./payload-equivalence-reaper";
import { computeRequestFingerprint, IdempotencyRequestGuard } from "./request-guard";
import {
  hashIdempotencyBody,
  InMemoryIdempotencyStorage,
} from "./idempotency-store";

describe("canonical JSON structural-equivalence normalizer & expired-lease zombie reaper (#3371)", () => {
  it("normalizes undefined properties, key order, BigInt, and Dates into identical digests", () => {
    const a = {
      z: 1,
      a: "ok",
      ignored: undefined,
      ts: new Date("2026-12-01T00:00:00.000Z"),
      big: BigInt("9007199254740995"),
    };
    const b = {
      big: "9007199254740995",
      ts: "2026-12-01T00:00:00.000Z",
      a: "ok",
      z: 1,
    };

    expect(canonicalizeHttpJsonEquivalent(a)).toBe(canonicalizeHttpJsonEquivalent(b));
    expect(
      computeRequestFingerprint({
        route: "/api/scans",
        actorId: "u1",
        idempotencyKey: "k1",
        payload: a,
      }).payloadHash,
    ).toBe(
      computeRequestFingerprint({
        route: "/api/scans",
        actorId: "u1",
        idempotencyKey: "k1",
        payload: b,
      }).payloadHash,
    );

    expect(hashIdempotencyBody(a)).toBe(hashIdempotencyBody(JSON.stringify(b)));
  });

  it("throws typed IdempotencyPayloadError on circular objects and excessive depth", () => {
    const cyclic: Record<string, unknown> = { ok: 1 };
    cyclic.self = cyclic;

    expect(() => canonicalizeHttpJsonEquivalent(cyclic)).toThrow(IdempotencyPayloadError);
    expect(() =>
      canonicalizeHttpJsonEquivalent({ a: { b: { c: { d: 1 } } } }, { maxDepth: 2 }),
    ).toThrow(IdempotencyPayloadError);
  });

  it("reaps stuck IN_PROGRESS zombies and expired records from IdempotencyRequestGuard and InMemoryIdempotencyStorage", async () => {
    const report = reapExpiredIdempotencyEntries(
      [
        { key: "active-flight", state: "IN_PROGRESS", expiresAtMs: 50_000 },
        { key: "zombie-flight", state: "IN_PROGRESS", expiresAtMs: 5_000 },
        { key: "expired-done", state: "COMPLETED", expiresAtMs: 8_000 },
      ],
      10_000,
      { stuckInProgressGraceMs: 1_000 },
    );

    expect(report.retainedKeys).toEqual(["active-flight"]);
    expect(report.stuckInProgressZombiesReaped).toEqual(["zombie-flight"]);
    expect(report.expiredCompletedOrFailedKeys).toEqual(["expired-done"]);

    const guard = new IdempotencyRequestGuard({ leaseMs: 1_000 });
    guard.acquire({ route: "/r", actorId: "a", idempotencyKey: "k-old", payload: { x: 1 }, nowMs: 100 });
    const guard2 = guard.acquire({
      route: "/r",
      actorId: "a",
      idempotencyKey: "k-new",
      payload: { x: 2 },
      nowMs: 2_000,
    });
    expect(guard2.outcome).toBe("ACQUIRED");

    const reap = guard.reapStaleEntries(2_500);
    expect(reap.stuckInProgressZombiesReaped).toHaveLength(1);
    expect(reap.retainedKeys).toHaveLength(1);

    const memStore = new InMemoryIdempotencyStorage();
    await memStore.set({
      userId: "u1",
      scope: "POST:/api/scans",
      key: "k-exp",
      requestHash: "h1",
      statusCode: 200,
      responseBody: { ok: true },
      createdAt: new Date(1000),
      expiresAt: new Date(2000),
    });
    const purged = await memStore.purgeExpiredRecords(5000);
    expect(purged.expiredCompletedOrFailedKeys).toHaveLength(1);
    expect(await memStore.get("u1", "POST:/api/scans", "k-exp")).toBeNull();
  });
});
