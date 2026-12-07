import { describe, it, expect } from "vitest";
import { extractStageTimings, formatStageDuration } from "./stage-timings";

describe("scan stage timings helpers (#2550)", () => {
  it("extracts timings from top-level stageTimings or gateConfig.stageTimings", () => {
    expect(
      extractStageTimings({
        stageTimings: { diffFetchMs: 310, llmMs: 1450, postingMs: 95, totalMs: 1855 },
      }),
    ).toEqual({
      diffFetchMs: 310,
      llmMs: 1450,
      postingMs: 95,
      totalMs: 1855,
    });

    expect(
      extractStageTimings({
        gateConfig: {
          blockOn: ["CRITICAL"],
          stageTimings: { diffFetchMs: 120.4, llmMs: 980.6, postingMs: 44.2 },
        },
      }),
    ).toEqual({
      diffFetchMs: 120,
      llmMs: 981,
      postingMs: 44,
    });
  });

  it("returns null when timings are missing or invalid", () => {
    expect(extractStageTimings(null)).toBeNull();
    expect(extractStageTimings({})).toBeNull();
    expect(extractStageTimings({ gateConfig: { stageTimings: { diffFetchMs: -5 } } })).toBeNull();
  });

  it("formats durations cleanly across ms, seconds, and minutes", () => {
    expect(formatStageDuration(420)).toBe("420ms");
    expect(formatStageDuration(2460)).toBe("2.5s");
    expect(formatStageDuration(65400)).toBe("1m 5s");
    expect(formatStageDuration(null)).toBe("—");
  });
});
