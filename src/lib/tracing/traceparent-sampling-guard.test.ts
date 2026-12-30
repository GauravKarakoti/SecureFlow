import { describe, expect, it } from "vitest";
import { extractOrMintChildTraceparent } from "./index";
import { correlateSpansWithSamplingBudget } from "./span-correlator";
import { parseW3cTraceparent, SpanSamplingBudgetGuard } from "./traceparent-sampling-guard";

describe("traceparent-sampling-guard", () => {
  it("parses valid W3C traceparent headers and rejects malformed or all-zero IDs", () => {
    const valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    expect(parseW3cTraceparent(valid)).toEqual({
      version: "00",
      traceId: "4bf92f3577b34da6a3ce929d0e0e4736",
      parentId: "00f067aa0ba902b7",
      traceFlags: "01",
      sampled: true,
    });

    expect(
      parseW3cTraceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01"),
    ).toBeNull();
    expect(
      parseW3cTraceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"),
    ).toBeNull();
    expect(
      parseW3cTraceparent("00-UPPERCASE000000000000000000000000-00f067aa0ba902b7-01"),
    ).toBeNull();
  });

  it("wires extractOrMintChildTraceparent into tracing/index", () => {
    const parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    const child = extractOrMintChildTraceparent(parent);
    expect(child.inheritedParent).toBe(true);
    expect(child.traceId).toBe("4bf92f3577b34da6a3ce929d0e0e4736");
    expect(child.spanId).not.toBe("00f067aa0ba902b7");

    const minted = extractOrMintChildTraceparent("invalid-header");
    expect(minted.inheritedParent).toBe(false);
    expect(parseW3cTraceparent(minted.traceparent)).not.toBeNull();
  });

  it("enforces per-window sampling budgets while force-sampling error spans", () => {
    const guard = new SpanSamplingBudgetGuard({ maxSpansPerWindow: 2, windowMs: 60_000 });
    const res = correlateSpansWithSamplingBudget(
      [
        { scanId: "s1", traceId: "t1", stage: "fetch-diff", durationMs: 100, status: "OK" },
        { scanId: "s2", traceId: "t2", stage: "fetch-diff", durationMs: 120, status: "OK" },
        { scanId: "s3", traceId: "t3", stage: "fetch-diff", durationMs: 140, status: "OK" }, // dropped
        { scanId: "s4", traceId: "t4", stage: "llm-review", durationMs: 500, status: "ERROR" }, // kept!
      ],
      guard,
      { nowMs: 100_000 },
    );

    expect(res.droppedNormalSpanCount).toBe(1);
    expect(res.forceSampledErrorSpanCount).toBe(1);
    expect(res.report.traces.map((t) => t.scanId)).toEqual(["s1", "s2", "s4"]);
  });
});
