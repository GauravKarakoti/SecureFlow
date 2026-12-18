import { describe, expect, it } from "vitest";
import {
  matchAdvisoryBlastRadius,
  matchesSemverRange,
  parseP0AdvisoryPayload,
} from "./advisory-matcher";
import { evaluateEmergencyAdvisoryBlastRadius } from "./orchestrator";

describe("emergency advisory-matcher (#2869)", () => {
  it("evaluates semver range constraints and parses valid P0 advisories", () => {
    expect(matchesSemverRange("4.17.20", "<4.17.21")).toBe(true);
    expect(matchesSemverRange("4.17.21", "<4.17.21")).toBe(false);
    expect(matchesSemverRange("1.1.0", ">=1.0.0 <1.2.5")).toBe(true);
    expect(matchesSemverRange("1.2.5", ">=1.0.0 <1.2.5")).toBe(false);

    expect(parseP0AdvisoryPayload({ advisoryId: "CVE-2026-1" })).toBeNull();
    const parsed = parseP0AdvisoryPayload({
      advisoryId: "CVE-2026-9999",
      ecosystem: "NPM",
      packageName: "Lodash",
      affectedRange: "<4.17.21",
      severity: "CRITICAL",
    });
    expect(parsed).toEqual({
      advisoryId: "CVE-2026-9999",
      ecosystem: "npm",
      packageName: "lodash",
      affectedRange: "<4.17.21",
      severity: "CRITICAL",
    });
  });

  it("matches affected repositories and ranks by exposureScore via orchestrator", () => {
    const snapshots = [
      {
        repositoryId: "r-low",
        repositoryName: "org/docs-site",
        criticalityWeight: 1,
        dependencies: [{ ecosystem: "npm", name: "lodash", version: "4.17.15" }],
      },
      {
        repositoryId: "r-safe",
        repositoryName: "org/safe-app",
        criticalityWeight: 3,
        dependencies: [{ ecosystem: "npm", name: "lodash", version: "4.17.21" }],
      },
      {
        repositoryId: "r-prod",
        repositoryName: "org/payments-api",
        criticalityWeight: 3,
        dependencies: [{ ecosystem: "npm", name: "lodash", version: "4.17.19" }],
      },
    ];

    const direct = matchAdvisoryBlastRadius(
      {
        advisoryId: "CVE-2026-9999",
        ecosystem: "npm",
        packageName: "lodash",
        affectedRange: "<4.17.21",
        severity: "CRITICAL",
      },
      snapshots,
    );
    expect(direct.map((i) => i.repositoryId)).toEqual(["r-prod", "r-low"]);

    const orchestrated = evaluateEmergencyAdvisoryBlastRadius(
      {
        advisoryId: "CVE-2026-9999",
        ecosystem: "npm",
        packageName: "lodash",
        affectedRange: "<4.17.21",
      },
      snapshots,
    );
    expect(orchestrated?.impacts[0].repositoryName).toBe("org/payments-api");
  });
});
