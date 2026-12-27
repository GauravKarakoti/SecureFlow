import { describe, expect, it, vi } from "vitest";
import { ProviderCircuitBreaker, executeWithHalfOpenProbe } from "./provider-circuit-breaker";
import { dispatchProviderTextWithGuard } from "./notification-dispatcher";

describe("circuit-payload-guard", () => {
  it("gates HALF_OPEN recovery to a single probe and resets on success", async () => {
    const cb = new ProviderCircuitBreaker({ failureThreshold: 2, cooldownMs: 1000 });
    cb.recordFailure("slack", 1000);
    cb.recordFailure("slack", 1100);

    // Still OPEN before cooldown elapses
    const blocked = await executeWithHalfOpenProbe(cb, "slack", async () => "ok", 1500);
    expect(blocked).toMatchObject({ executed: false, state: "OPEN" });

    // Cooldown elapsed -> HALF_OPEN single probe succeeds -> CLOSED
    const probe = await executeWithHalfOpenProbe(cb, "slack", async () => "recovered", 2200);
    expect(probe).toMatchObject({ executed: true, state: "CLOSED", result: "recovered" });
  });

  it("truncates oversized provider payloads cleanly without breaking code fences", async () => {
    const cb = new ProviderCircuitBreaker({ failureThreshold: 2, cooldownMs: 1000 });
    const sendFn = vi.fn().mockResolvedValue(true);
    const longMsg = `Alert:\n\`\`\`ts\n${"x".repeat(5000)}\n\`\`\``;

    const res = await dispatchProviderTextWithGuard({
      provider: "telegram",
      text: longMsg,
      breaker: cb,
      sendFn,
    });

    expect(res.dispatched).toBe(true);
    expect(res.truncated).toBe(true);
    const sentText = sendFn.mock.calls[0][0] as string;
    expect(sentText.length).toBeLessThanOrEqual(4096);
    expect((sentText.match(/```/g) ?? []).length % 2).toBe(0);
  });
});
