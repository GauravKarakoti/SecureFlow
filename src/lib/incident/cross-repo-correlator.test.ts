import { describe, expect, it } from "vitest";
import { correlateCrossRepoIncidents } from "./cross-repo-correlator";
import { correlateOrganizationIncidentBlastRadius } from "./incident-logger";

describe("cross-repo-correlator", () => {
  it("keeps single-repo incident contained without triggering SEV1 upgrade", () => {
    const res = correlateCrossRepoIncidents([
      {
        repositoryId: "repo-1",
        type: "SAST",
        severity: "MEDIUM",
        fileLocation: "src/utils.ts",
        indicatorKey: "CWE-79",
      },
      {
        repositoryId: "repo-1",
        type: "SAST",
        severity: "MEDIUM",
        fileLocation: "src/view.ts",
        indicatorKey: "CWE-79",
      },
    ]);

    expect(res.upgradeTriggered).toBe(false);
    expect(res.indicatorClusters).toHaveLength(1);
    expect(res.indicatorClusters[0].affectedRepos).toEqual(["repo-1"]);
  });

  it("upgrades SEV3/SEV2 incident to SEV1 when shared indicator spans multiple production tiers across repos and wires into incident-logger", () => {
    const res = correlateOrganizationIncidentBlastRadius([
      {
        repositoryId: "repo-a",
        type: "SCA",
        severity: "LOW",
        fileLocation: "package-lock.json",
        indicatorKey: "CVE-2026-9999",
        productionTier: "tier0",
      },
      {
        repositoryId: "repo-b",
        type: "SCA",
        severity: "LOW",
        fileLocation: "package-lock.json",
        indicatorKey: "CVE-2026-9999",
        productionTier: "tier1",
      },
    ]);

    expect(res.baseAssessment.escalationLevel).not.toBe("SEV1");
    expect(res.upgradedEscalationLevel).toBe("SEV1");
    expect(res.upgradeTriggered).toBe(true);
    expect(res.upgradeReasons[0]).toContain("CVE-2026-9999");
  });
});
