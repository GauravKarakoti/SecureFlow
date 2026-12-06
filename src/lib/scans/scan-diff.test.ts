import { describe, expect, it } from "vitest";
import { computeDeterministicScanDiff, type DiffableFinding } from "./scan-diff";

function f(id: string, fp: string, severity: string): DiffableFinding {
  return {
    id,
    fingerprint: fp,
    type: "Vulnerability",
    severity,
    fileLocation: "src/app.ts",
  };
}

describe("scan-diff (#2478)", () => {
  it("classifies INTRODUCED, FIXED, PERSISTENT, and REGRESSED findings deterministically", () => {
    const base = [f("1", "fp-fixed", "HIGH"), f("2", "fp-keep", "MEDIUM")];
    const head = [
      f("3", "fp-new", "CRITICAL"),
      f("4", "fp-keep", "MEDIUM"),
      f("5", "fp-regressed", "HIGH"),
    ];

    const diffA = computeDeterministicScanDiff(base, head, {
      previouslyResolvedFingerprints: ["fp-regressed"],
    });
    const diffB = computeDeterministicScanDiff([...base].reverse(), [...head].reverse(), {
      previouslyResolvedFingerprints: ["fp-regressed"],
    });

    expect(diffA).toEqual(diffB);
    expect(diffA.counts).toEqual({
      introduced: 1,
      fixed: 1,
      persistent: 1,
      regressed: 1,
    });
    expect(diffA.hasRegressions).toBe(true);
    expect(diffA.regressed[0]?.fingerprint).toBe("fp-regressed");
    expect(diffA.introduced[0]?.fingerprint).toBe("fp-new");
    expect(diffA.fixed[0]?.fingerprint).toBe("fp-fixed");
    expect(diffA.riskDelta).toBeGreaterThan(0);
  });
});
