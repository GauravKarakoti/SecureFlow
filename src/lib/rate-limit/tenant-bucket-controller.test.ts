import { describe, expect, it } from "vitest";
import {
  AdaptiveTenantBucketController,
  buildTenantRouteBucketKey,
} from "./tenant-bucket-controller";
import { createTenantAdaptiveBucketController } from "@/lib/middleware/rate-limit";

describe("tenant-bucket-controller (#2870)", () => {
  it("isolates buckets per tenantId:routeKey and refills smoothly with Retry-After", () => {
    let nowMs = 1_000_000;
    const ctrl = new AdaptiveTenantBucketController({
      maxCapacity: 3,
      refillTokensPerSecond: 1,
      now: () => nowMs,
    });

    expect(buildTenantRouteBucketKey("org-a", "POST /api/scans")).toBe(
      "tenant:org-a:route:POST_/api/scans",
    );

    expect(ctrl.evaluate("org-a", "scans").decision.allowed).toBe(true);
    expect(ctrl.evaluate("org-a", "scans").decision.allowed).toBe(true);
    expect(ctrl.evaluate("org-a", "scans").decision.allowed).toBe(true);

    // Exhausted for org-a
    const blocked = ctrl.evaluate("org-a", "scans");
    expect(blocked.decision.allowed).toBe(false);
    expect(Number(blocked.headers["Retry-After"])).toBeGreaterThanOrEqual(1);

    // org-b remains unaffected
    expect(ctrl.evaluate("org-b", "scans").decision.allowed).toBe(true);

    // Advance 1.5s -> 1 token refilled
    nowMs += 1500;
    expect(ctrl.evaluate("org-a", "scans").decision.allowed).toBe(true);
  });

  it("integrates with middleware rate-limit via createTenantAdaptiveBucketController", () => {
    const ctrl = createTenantAdaptiveBucketController({
      maxCapacity: 2,
      refillTokensPerSecond: 0.5,
    });
    const first = ctrl.evaluate("t1", "webhooks");
    expect(first.decision.allowed).toBe(true);
    expect(first.headers["X-RateLimit-Limit"]).toBe("2");
  });
});
