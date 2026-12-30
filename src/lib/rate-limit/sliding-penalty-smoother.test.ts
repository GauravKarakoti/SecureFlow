import { describe, expect, it } from "vitest";
import { SlidingWindowBurstSmoother } from "./sliding-penalty-smoother";
import { TokenBucketRateLimiter, consumeWithPenaltySmoother } from "./token-bucket";
import { evaluateLocalSlidingWindowWithPenalty } from "../middleware/rate-limit";

describe("sliding-penalty-smoother", () => {
  it("smooths boundary bursts across sub-windows", () => {
    const smoother = new SlidingWindowBurstSmoother({
      limit: 6,
      windowMs: 6000,
      subWindowCount: 6,
    });

    // Consume full quota at t=5500ms (slot 5)
    for (let i = 0; i < 6; i++) {
      expect(smoother.consume("client-a", 1, 5500).allowed).toBe(true);
    }

    // Just 500ms later at t=6000ms (new window boundary, slot 6):
    // previous sub-window still carries weight, preventing boundary double-burst!
    const boundaryAttempt = smoother.consume("client-a", 1, 6000);
    expect(boundaryAttempt.allowed).toBe(false);
    expect(boundaryAttempt.penaltyMultiplier).toBe(1);
  });

  it("escalates penalty multiplier 1x -> 2x -> 4x on consecutive 429 violations and decays after clean windows", () => {
    const smoother = new SlidingWindowBurstSmoother({
      limit: 2,
      windowMs: 2000,
      subWindowCount: 2,
      maxPenaltyMultiplier: 8,
    });

    expect(smoother.consume("client-b", 1, 1000).allowed).toBe(true);
    expect(smoother.consume("client-b", 1, 1000).allowed).toBe(true);

    const v1 = smoother.consume("client-b", 1, 1000);
    expect(v1.allowed).toBe(false);
    expect(v1.penaltyMultiplier).toBe(1);

    const v2 = smoother.consume("client-b", 1, 1000);
    expect(v2.allowed).toBe(false);
    expect(v2.penaltyMultiplier).toBe(2);

    const v3 = smoother.consume("client-b", 1, 1000);
    expect(v3.allowed).toBe(false);
    expect(v3.penaltyMultiplier).toBe(4);
    expect(v3.retryAfterSeconds).toBeGreaterThanOrEqual(4);

    // Advance 1 clean window -> multiplier halves 4 -> 2
    expect(smoother.getPenaltyMultiplier("client-b", 3000)).toBe(2);
    // Advance another clean window -> multiplier halves 2 -> 1
    expect(smoother.getPenaltyMultiplier("client-b", 5000)).toBe(1);
  });

  it("wires consumeWithPenaltySmoother into TokenBucketRateLimiter", () => {
    const limiter = new TokenBucketRateLimiter();
    const smoother = new SlidingWindowBurstSmoother({
      limit: 2,
      windowMs: 2000,
      subWindowCount: 2,
    });

    expect(consumeWithPenaltySmoother(limiter, "k1", 2, 2, smoother, 1000).allowed).toBe(true);
    expect(consumeWithPenaltySmoother(limiter, "k1", 2, 2, smoother, 1000).allowed).toBe(true);

    const denied1 = consumeWithPenaltySmoother(limiter, "k1", 2, 2, smoother, 1000);
    expect(denied1.allowed).toBe(false);

    const denied2 = consumeWithPenaltySmoother(limiter, "k1", 2, 2, smoother, 1000);
    expect(denied2.allowed).toBe(false);
    expect(denied2.penaltyMultiplier).toBe(2);
  });

  it("wires evaluateLocalSlidingWindowWithPenalty into middleware/rate-limit", () => {
    const cfg = { limit: 2, windowSeconds: 2, keyPrefix: "test-route-3113" };
    expect(evaluateLocalSlidingWindowWithPenalty("ip-1", cfg, 1000).allowed).toBe(true);
    expect(evaluateLocalSlidingWindowWithPenalty("ip-1", cfg, 1000).allowed).toBe(true);
    const blocked = evaluateLocalSlidingWindowWithPenalty("ip-1", cfg, 1000);
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterSeconds).toBeGreaterThanOrEqual(1);
  });
});
