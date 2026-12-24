import { describe, expect, it } from "vitest";
import { createWeightedTenantScheduler } from "./fair-scheduler";
import { evaluateDlqPoisonQuarantine } from "./dlq-auto-retry";
import { PoisonPillQuarantineRegistry } from "./fair-quarantine-scheduler";

describe("fair-quarantine-scheduler", () => {
  it("prevents noisy-neighbor starvation via weighted Deficit Round-Robin", () => {
    const drr = createWeightedTenantScheduler<{ seq: number }>(1);
    drr.setTenantWeight("tenant-noisy", 2);
    drr.setTenantWeight("tenant-quiet", 1);

    for (let i = 1; i <= 10; i++) {
      drr.enqueue({ id: `n-${i}`, tenantId: "tenant-noisy", payload: { seq: i } });
    }
    drr.enqueue({ id: "q-1", tenantId: "tenant-quiet", payload: { seq: 1 } });

    const first3 = [drr.dequeueNext(), drr.dequeueNext(), drr.dequeueNext()];
    expect(first3.some((j) => j?.tenantId === "tenant-quiet")).toBe(true);
    expect(drr.pendingCount()).toBe(8);
  });

  it("quarantines poison pills immediately while allowing transient retries under maxAttempts", () => {
    const registry = new PoisonPillQuarantineRegistry();

    const poison = evaluateDlqPoisonQuarantine("job-bad", "INVALID_PAYLOAD: malformed JSON", 1, {
      maxAttempts: 5,
      registry,
    });
    expect(poison.quarantined).toBe(true);
    expect(poison.retryable).toBe(false);
    expect(poison.classification).toBe("POISON_PILL");
    expect(registry.isQuarantined("job-bad")).toBe(true);

    const transient = evaluateDlqPoisonQuarantine("job-net", "ETIMEDOUT connecting to Redis", 1, {
      maxAttempts: 3,
      registry,
    });
    expect(transient.quarantined).toBe(false);
    expect(transient.retryable).toBe(true);

    const exhausted = evaluateDlqPoisonQuarantine("job-net", "ETIMEDOUT connecting to Redis", 3, {
      maxAttempts: 3,
      registry,
    });
    expect(exhausted.quarantined).toBe(true);
    expect(exhausted.classification).toBe("TRANSIENT_EXHAUSTED");
  });
});
