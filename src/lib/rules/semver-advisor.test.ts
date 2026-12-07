import { describe, expect, it } from "vitest";
import {
  adviseDependencyUpgrade,
  compareSemver,
  satisfiesSemverRange,
} from "./semver-advisor";

describe("semver-advisor (#2516)", () => {
  it("compares Semver versions including prereleases and evaluates ranges", () => {
    expect(compareSemver("1.2.3-alpha.1", "1.2.3")).toBe(-1);
    expect(compareSemver("2.0.0", "1.9.9")).toBe(1);

    expect(satisfiesSemverRange("1.4.2", "^1.2.0")).toBe(true);
    expect(satisfiesSemverRange("2.0.0", "^1.2.0")).toBe(false);
    expect(satisfiesSemverRange("1.2.9", "~1.2.3")).toBe(true);
    expect(satisfiesSemverRange("1.3.0", "~1.2.3")).toBe(false);
    expect(satisfiesSemverRange("1.5.0", "1.0.0 - 2.0.0 || >=3.0.0")).toBe(true);
    expect(satisfiesSemverRange("2.5.0", ">=1.0.0 <2.0.0 || >=3.0.0")).toBe(false);
  });

  it("recommends minimal safe upgrade target and classifies PATCH/MINOR/MAJOR risk", () => {
    expect(adviseDependencyUpgrade("4.17.20", ["5.0.0", "4.17.21"])).toEqual({
      currentVersion: "4.17.20",
      targetVersion: "4.17.21",
      riskTier: "PATCH",
      breakingChangeLikely: false,
    });

    expect(adviseDependencyUpgrade("4.17.20", ["4.18.0"])).toEqual({
      currentVersion: "4.17.20",
      targetVersion: "4.18.0",
      riskTier: "MINOR",
      breakingChangeLikely: false,
    });

    expect(adviseDependencyUpgrade("4.17.20", ["5.0.0"])).toEqual({
      currentVersion: "4.17.20",
      targetVersion: "5.0.0",
      riskTier: "MAJOR",
      breakingChangeLikely: true,
    });
  });
});
