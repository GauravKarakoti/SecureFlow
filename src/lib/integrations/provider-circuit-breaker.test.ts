import { describe, expect, it } from "vitest";
import {
  ProviderCircuitBreaker,
  validateProviderPayload,
} from "./provider-circuit-breaker";

describe("provider-circuit-breaker", () => {
  it("transitions CLOSED -> OPEN -> HALF_OPEN -> CLOSED across failures and cooldown recovery", () => {
    const breaker = new ProviderCircuitBreaker({ failureThreshold: 2, cooldownMs: 5000 });
    expect(breaker.canAttempt("slack", 1000)).toEqual({
      allowed: true,
      state: "CLOSED",
      retryAfterMs: 0,
    });

    expect(breaker.recordFailure("slack", 1000)).toBe("CLOSED");
    expect(breaker.recordFailure("slack", 1100)).toBe("OPEN");

    const blocked = breaker.canAttempt("slack", 3000);
    expect(blocked.allowed).toBe(false);
    expect(blocked.state).toBe("OPEN");
    expect(blocked.retryAfterMs).toBe(3100);

    const halfOpen = breaker.canAttempt("slack", 6200);
    expect(halfOpen.allowed).toBe(true);
    expect(halfOpen.state).toBe("HALF_OPEN");

    // Second concurrent probe while half-open is rejected
    expect(breaker.canAttempt("slack", 6300).allowed).toBe(false);

    breaker.recordSuccess("slack");
    expect(breaker.canAttempt("slack", 6400)).toEqual({
      allowed: true,
      state: "CLOSED",
      retryAfterMs: 0,
    });
  });

  it("validates Slack, Teams, and Telegram payloads pre-flight", () => {
    expect(validateProviderPayload("slack", { text: "Blocked PR" }).valid).toBe(true);
    expect(validateProviderPayload("slack", {}).valid).toBe(false);
    expect(
      validateProviderPayload("slack", { text: "x".repeat(40_000) }).valid,
    ).toBe(false);

    expect(
      validateProviderPayload("teams", { "@type": "MessageCard", text: "Alert" }).valid,
    ).toBe(true);
    expect(validateProviderPayload("teams", {}).valid).toBe(false);

    expect(validateProviderPayload("telegram", { text: "Alert" }).valid).toBe(true);
    expect(
      validateProviderPayload("telegram", { text: "a".repeat(5000) }).valid,
    ).toBe(false);
  });
});
