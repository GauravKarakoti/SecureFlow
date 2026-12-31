import { describe, expect, it } from "vitest";
import {
  enforcePerTenantStreamQuota,
  evaluateSseReconnectSequence,
  formatScopedSseEventId,
} from "./tenant-resync-multiplexer";
import { StreamManager, TenantStreamQuotaError } from "./streamManager";
import { SseReplayBuffer, replaySinceEventIdVerified } from "./replay-buffer";

describe("tenant-resync-multiplexer (#3387)", () => {
  it("enforces tenant-scoped Last-Event-ID tags, exact contiguous boundaries, and resync gap detection", () => {
    const validPrevId = formatScopedSseEventId({
      streamKey: "scan-123",
      tenantId: "org-a",
      seq: 59,
    });
    const contiguous = evaluateSseReconnectSequence({
      lastEventId: validPrevId,
      oldestSeq: 60,
      newestSeq: 120,
      expectedTenantId: "org-a",
      streamKey: "scan-123",
    });
    // Exact boundary lastSeq === oldestSeq - 1 must resume contiguously with NO resync!
    expect(contiguous.status).toBe("RESUME_FROM_NEXT");
    expect(contiguous.allowed).toBe(true);
    expect(contiguous.requiresResync).toBe(false);
    expect(contiguous.resumeFromSeq).toBe(60);

    // Rolled-off event gap triggers explicit RESYNC_REQUIRED
    const gapId = formatScopedSseEventId({
      streamKey: "scan-123",
      tenantId: "org-a",
      seq: 42,
    });
    const gap = evaluateSseReconnectSequence({
      lastEventId: gapId,
      oldestSeq: 60,
      newestSeq: 120,
      expectedTenantId: "org-a",
      streamKey: "scan-123",
    });
    expect(gap.status).toBe("RESYNC_REQUIRED");
    expect(gap.requiresResync).toBe(true);
    expect(gap.missedCountEstimate).toBe(17);

    // Cross-tenant replay and forged/path-traversal tokens fail closed
    const crossTenant = evaluateSseReconnectSequence({
      lastEventId: validPrevId,
      oldestSeq: 60,
      newestSeq: 120,
      expectedTenantId: "org-b",
      streamKey: "scan-123",
    });
    expect(crossTenant.status).toBe("TENANT_SCOPE_MISMATCH");
    expect(crossTenant.allowed).toBe(false);

    const forged = evaluateSseReconnectSequence({
      lastEventId: "../../etc/passwd",
      oldestSeq: 60,
      newestSeq: 120,
      expectedTenantId: "org-a",
      streamKey: "scan-123",
    });
    expect(forged.status).toBe("INVALID_CURSOR");
    expect(forged.allowed).toBe(false);
  });

  it("isolates per-tenant quotas inside StreamManager.registerScoped without evicting sibling tenants", () => {
    const quota = enforcePerTenantStreamQuota(
      [
        { id: "c1", tenantId: "noisy", registeredAt: 100 },
        { id: "c2", tenantId: "noisy", registeredAt: 200 },
        { id: "c3", tenantId: "quiet", registeredAt: 50 },
      ],
      "noisy",
      2,
      "evict_oldest",
    );
    expect(quota.evictConnectionIds).toEqual(["c1"]);

    const manager = new StreamManager({ maxConnections: 10 });
    const quietConn = manager.registerScoped(undefined, { tenantId: "quiet", maxPerTenant: 2 });
    const n1 = manager.registerScoped(undefined, { tenantId: "noisy", maxPerTenant: 2 });
    const n2 = manager.registerScoped(undefined, { tenantId: "noisy", maxPerTenant: 2 });
    const n3 = manager.registerScoped(undefined, { tenantId: "noisy", maxPerTenant: 2 });

    expect(manager.isActive(quietConn.id)).toBe(true);
    expect(manager.isActive(n1.id)).toBe(false);
    expect(manager.isActive(n2.id)).toBe(true);
    expect(manager.isActive(n3.id)).toBe(true);

    expect(() =>
      manager.registerScoped(undefined, {
        tenantId: "noisy",
        maxPerTenant: 2,
        policy: "reject",
      }),
    ).toThrow(TenantStreamQuotaError);
  });

  it("integrates verified scoped replay & resync frame generation into SseReplayBuffer", () => {
    const buf = new SseReplayBuffer<{ step: number }>(2);
    buf.push("tick", { step: 1 });
    buf.push("tick", { step: 2 });
    buf.push("tick", { step: 3 }); // oldest is seq 2, newest is seq 3

    const atBoundary = formatScopedSseEventId({ streamKey: "s1", tenantId: "t1", seq: 1 });
    const resumed = replaySinceEventIdVerified(buf, {
      lastEventId: atBoundary,
      expectedTenantId: "t1",
      streamKey: "s1",
    });
    expect(resumed.decision.status).toBe("RESUME_FROM_NEXT");
    expect(resumed.events.map((e) => e.data.step)).toEqual([2, 3]);

    // Push 4 so oldest is now seq 3; replaying seq 1 misses seq 2 -> RESYNC_REQUIRED
    buf.push("tick", { step: 4 });
    const missed = replaySinceEventIdVerified(buf, {
      lastEventId: atBoundary,
      expectedTenantId: "t1",
      streamKey: "s1",
    });
    expect(missed.decision.status).toBe("RESYNC_REQUIRED");
    expect(missed.events).toEqual([]);
    expect(missed.resyncFrame).toContain("event: resync");
    expect(missed.resyncFrame).toContain('"resetRequired":true');
  });
});
