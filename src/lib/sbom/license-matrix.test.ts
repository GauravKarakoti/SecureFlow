import { describe, expect, it } from "vitest";
import { evaluateLicenseCompatibility } from "./license-matrix";
import { evaluateSbomDistributionCompatibility } from "./spdx-license-policy";
import type { Dependency } from "@/types/sbom";

describe("SPDX License Compatibility Matrix & Copyleft Risk Evaluator (#2377)", () => {
  it("evaluates permissive, weak-copyleft, strong-copyleft, and AGPL across distribution models", () => {
    expect(evaluateLicenseCompatibility("MIT", "PROPRIETARY").verdict).toBe("COMPATIBLE");
    expect(evaluateLicenseCompatibility("Apache-2.0", "SAAS").verdict).toBe("COMPATIBLE");

    expect(evaluateLicenseCompatibility("MPL-2.0", "PROPRIETARY")).toMatchObject({
      verdict: "REVIEW_REQUIRED",
      copyleftRisk: "WEAK",
    });

    expect(evaluateLicenseCompatibility("GPL-3.0-only", "PROPRIETARY")).toMatchObject({
      verdict: "INCOMPATIBLE",
      copyleftRisk: "STRONG",
    });
    expect(evaluateLicenseCompatibility("GPL-3.0-only", "SAAS").verdict).toBe("REVIEW_REQUIRED");
    expect(evaluateLicenseCompatibility("GPL-3.0-only", "OPEN_SOURCE").verdict).toBe("COMPATIBLE");

    expect(evaluateLicenseCompatibility("AGPL-3.0-only", "SAAS")).toMatchObject({
      verdict: "INCOMPATIBLE",
      copyleftRisk: "NETWORK_STRONG",
    });
  });

  it("integrates with spdx-license-policy via evaluateSbomDistributionCompatibility", () => {
    const deps: Dependency[] = [
      {
        name: "lodash",
        version: "4.17.21",
        ecosystem: "npm",
        manifestFile: "package.json",
        license: "MIT",
      },
      {
        name: "agpl-lib",
        version: "1.0.0",
        ecosystem: "npm",
        manifestFile: "package.json",
        license: "AGPL-3.0-only",
      },
      {
        name: "mpl-lib",
        version: "2.0.0",
        ecosystem: "npm",
        manifestFile: "package.json",
        license: "MPL-2.0",
      },
    ];

    const summary = evaluateSbomDistributionCompatibility(deps, "PROPRIETARY");
    expect(summary.total).toBe(3);
    expect(summary.compatibleCount).toBe(1);
    expect(summary.reviewRequiredCount).toBe(1);
    expect(summary.incompatibleCount).toBe(1);
    expect(summary.findings).toHaveLength(2);
  });
});
