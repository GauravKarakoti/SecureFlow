import { describe, expect, it } from "vitest";
import { validatePolicyPackGraph } from "./pack-validator";
import { validatePackActivationPlan } from "./dependency-graph";

describe("Policy Pack Dependency Validator & Cycle Detector (#2376)", () => {
  it("computes topological activation order for valid policy pack graphs", () => {
    const report = validatePolicyPackGraph([
      { id: "soc2-app", name: "SOC2 App", dependsOn: ["base-web"] },
      { id: "base-web", name: "Base Web", dependsOn: ["core-secrets"] },
      { id: "core-secrets", name: "Core Secrets" },
    ]);

    expect(report.valid).toBe(true);
    expect(report.activationOrder).toEqual(["core-secrets", "base-web", "soc2-app"]);
    expect(report.errors).toEqual([]);
  });

  it("detects cycles, missing prerequisites, duplicates, and disabled dependencies", () => {
    const cycleReport = validatePackActivationPlan([
      { id: "a", name: "A", dependsOn: ["b"] },
      { id: "b", name: "B", dependsOn: ["a"] },
    ]);
    expect(cycleReport.valid).toBe(false);
    expect(cycleReport.cyclePath).toEqual(["a", "b", "a"]);

    const badReport = validatePolicyPackGraph([
      { id: "app", name: "App", dependsOn: ["disabled-base", "missing-pack"] },
      { id: "disabled-base", name: "Disabled", enabled: false },
      { id: "app", name: "Duplicate App" },
    ]);
    expect(badReport.valid).toBe(false);
    expect(badReport.duplicateIds).toEqual(["app"]);
    expect(badReport.disabledPrerequisites).toEqual([
      { packId: "app", disabledDepId: "disabled-base" },
    ]);
    expect(badReport.missingPrerequisites).toEqual([
      { policyId: "app", missingId: "missing-pack" },
    ]);
  });
});
