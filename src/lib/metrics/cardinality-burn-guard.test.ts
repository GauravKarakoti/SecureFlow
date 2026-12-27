import { describe, expect, it } from "vitest";
import { BoundedLabelRegistry } from "./cardinality-drain-guard";
import { formatSliBurnRateMetric } from "./prometheus";

describe("cardinality-burn-guard", () => {
  it("caps dynamic label cardinality via BoundedLabelRegistry with __other__ fallback", () => {
    const reg = new BoundedLabelRegistry(2);
    expect(reg.normalizeValue("route", "/api/scan")).toBe("/api/scan");
    expect(reg.normalizeValue("route", "/api/triage")).toBe("/api/triage");
    expect(reg.normalizeValue("route", "/api/unbounded-1")).toBe("__other__");
    expect(reg.normalizeValue("route", "/api/scan")).toBe("/api/scan");
    expect(reg.getOverflowCount("route")).toBe(1);
  });

  it("evaluates FAST_BURN_PAGE, SLOW_BURN_WARN, and HEALTHY SLI burn rates via prometheus.ts", () => {
    const fast = formatSliBurnRateMetric("scan_api", {
      goodEvents: 980,
      totalEvents: 1000, // 2% error rate vs 0.1% budget = 20x burn rate
      sloTarget: 0.999,
      windowHours: 1,
    });
    expect(fast.evaluation.alertLevel).toBe("FAST_BURN_PAGE");
    expect(fast.evaluation.burnRate).toBe(20);
    expect(fast.prometheusLine).toContain('service="scan_api"');

    const slow = formatSliBurnRateMetric("scan_api", {
      goodEvents: 997,
      totalEvents: 1000, // 0.3% error rate vs 0.1% budget = 3x burn rate
      sloTarget: 0.999,
      windowHours: 6,
    });
    expect(slow.evaluation.alertLevel).toBe("SLOW_BURN_WARN");

    const healthy = formatSliBurnRateMetric("scan_api", {
      goodEvents: 1000,
      totalEvents: 1000,
      sloTarget: 0.999,
    });
    expect(healthy.evaluation.alertLevel).toBe("HEALTHY");
  });
});
