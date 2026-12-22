import { describe, expect, it } from "vitest";
import {
  MetricCardinalityLimiter,
  OVERFLOW_LABEL_VALUE,
  sanitizePrometheusLabelValue,
} from "./cardinality-drain-guard";
import { formatBoundedLabeledMetric } from "./prometheus";
import {
  beginServerShutdown,
  getDrainReadinessStatus,
  resetServerShutdownState,
} from "../server/shutdown";

describe("cardinality-drain-guard", () => {
  it("caps Prometheus label cardinality and routes excess combinations to __overflow__", () => {
    const limiter = new MetricCardinalityLimiter(2);

    expect(limiter.resolveLabels("http_req", { repo: "a/1" }).overflowed).toBe(false);
    expect(limiter.resolveLabels("http_req", { repo: "a/2" }).overflowed).toBe(false);
    // Existing key still resolves without overflow
    expect(limiter.resolveLabels("http_req", { repo: "a/1" }).overflowed).toBe(false);

    const excess = limiter.resolveLabels("http_req", { repo: "a/3" });
    expect(excess.overflowed).toBe(true);
    expect(excess.labels.repo).toBe(OVERFLOW_LABEL_VALUE);

    expect(sanitizePrometheusLabelValue('bad\n"quote"')).toBe('bad \\"quote\\"');
    const line = formatBoundedLabeledMetric("secureflow_scans_repo_total", { repo: "acme/api" }, 7);
    expect(line).toBe('secureflow_scans_repo_total{repo="acme/api"} 7');
  });

  it("transitions drain readiness probe from READY (200) to DRAINING (503) on shutdown", () => {
    resetServerShutdownState();
    expect(getDrainReadinessStatus()).toEqual({
      status: "READY",
      httpStatus: 200,
      remainingGraceSeconds: 0,
    });

    beginServerShutdown("SIGTERM");
    const draining = getDrainReadinessStatus();
    expect(draining.status).toBe("DRAINING");
    expect(draining.httpStatus).toBe(503);
    expect(draining.remainingGraceSeconds).toBeGreaterThan(0);

    resetServerShutdownState();
  });
});
