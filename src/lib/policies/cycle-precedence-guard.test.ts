import { describe, expect, it } from "vitest";
import { validateAcyclicPolicyGraphWithOrder } from "./dependency-graph";
import { resolveScopedOverridePrecedence } from "./conflict-resolver";

describe("cycle-precedence-guard", () => {
  it("detects circular policy dependencies and computes topological order for acyclic graphs", () => {
    const cyclic = validateAcyclicPolicyGraphWithOrder([
      { id: "pack-a", dependsOn: ["pack-b"] },
      { id: "pack-b", dependsOn: ["pack-a"] },
    ]);
    expect(cyclic.acyclic).toBe(false);
    expect(cyclic.code).toBe("POLICY_CYCLE_DETECTED");
    expect(cyclic.cyclePath).toEqual(["pack-a", "pack-b", "pack-a"]);

    const acyclic = validateAcyclicPolicyGraphWithOrder([
      { id: "base", dependsOn: [] },
      { id: "soc2", dependsOn: ["base"] },
      { id: "strict", dependsOn: ["soc2"] },
    ]);
    expect(acyclic.acyclic).toBe(true);
    expect(acyclic.topologicalOrder).toEqual(["base", "soc2", "strict"]);
  });

  it("blocks repo/branch relaxation of ORG mandatory blocks unless explicitly allowed", () => {
    const blocked = resolveScopedOverridePrecedence(
      [
        { ruleId: "SQLI", tier: "ORG", action: "BLOCK", lockedByOrg: true },
        { ruleId: "SQLI", tier: "REPO", action: "WARN" },
        { ruleId: "SQLI", tier: "BRANCH", action: "OFF" },
      ],
      { allowRepoRelaxation: false },
    );
    expect(blocked).toMatchObject({
      ruleId: "SQLI",
      effectiveAction: "BLOCK",
      winningTier: "ORG",
      relaxationBlocked: true,
    });

    const allowed = resolveScopedOverridePrecedence(
      [
        { ruleId: "INFO_RULE", tier: "ORG", action: "WARN" },
        { ruleId: "INFO_RULE", tier: "BRANCH", action: "OFF" },
      ],
      { allowRepoRelaxation: true },
    );
    expect(allowed).toMatchObject({
      ruleId: "INFO_RULE",
      effectiveAction: "OFF",
      winningTier: "BRANCH",
      relaxationBlocked: false,
    });
  });
});
