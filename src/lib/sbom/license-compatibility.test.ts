import { describe, expect, it } from "vitest";
import {
  classifyLicenseRisk,
  classifySpdxLicense,
  evaluateLicenseCompatibility,
  evaluateSbomDistributionCompatibility,
  normalizeSpdxLicenseAlias,
} from "./spdx-license-policy";

describe("license-compatibility (#2745)", () => {
  it("normalizes aliases and classifies permissive vs copyleft licenses", () => {
    expect(normalizeSpdxLicenseAlias("Apache 2.0")).toBe("Apache-2.0");
    expect(normalizeSpdxLicenseAlias("GPLv3")).toBe("GPL-3.0-only");
    expect(classifyLicenseRisk("MIT")).toBe("permissive");
    expect(classifyLicenseRisk("MPL-2.0")).toBe("weak-copyleft");
    expect(classifyLicenseRisk("GPL-3.0")).toBe("strong-copyleft");
    expect(classifyLicenseRisk("AGPL-3.0-only")).toBe("network-copyleft");
  });

  it("evaluates OR (favorable branch) and AND (strictest branch) expressions", () => {
    const dual = evaluateLicenseCompatibility("MIT OR GPL-3.0-only", "proprietary");
    expect(dual.verdict).toBe("allow");

    const conjunctive = evaluateLicenseCompatibility("Apache-2.0 AND GPL-3.0-only", "proprietary");
    expect(conjunctive.verdict).toBe("block");
    expect(conjunctive.riskClass).toBe("strong-copyleft");

    const withException = evaluateLicenseCompatibility(
      "Apache-2.0 WITH LLVM-exception",
      "permissive-oss",
    );
    expect(withException.verdict).toBe("allow");
  });

  it("warns on weak copyleft or unknown licenses under proprietary distribution", () => {
    expect(evaluateLicenseCompatibility("MPL-2.0", "proprietary").verdict).toBe("warn");
    expect(evaluateLicenseCompatibility("CUSTOM-PROPRIETARY", "proprietary").verdict).toBe("warn");
    expect(classifySpdxLicense("Apache 2.0")).toBe("permissive");
    const dist = evaluateSbomDistributionCompatibility(
      [
        {
          name: "foo",
          version: "1.0.0",
          manifestFile: "package.json",
          ecosystem: "npm",
          license: "GPL-3.0-only",
        },
      ],
      "PROPRIETARY",
    );
    expect(dist.compatibilityEvaluations[0].verdict).toBe("block");
  });
});
