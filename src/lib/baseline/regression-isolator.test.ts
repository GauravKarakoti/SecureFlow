import { describe, expect, it } from "vitest";
import {
  evaluateBaselineDiff,
  isolateBaselineRegressions,
  resolveFindingIdentityKey,
  type SnapshotFinding,
} from "./baseline-diff";

describe("regression-isolator (#2763)", () => {
  it("resolves dynamicFingerprint with fingerprint and location fallbacks", () => {
    expect(
      resolveFindingIdentityKey({
        dynamicFingerprint: "dyn-1",
        fingerprint: "fp-1",
        type: "XSS",
        severity: "HIGH",
        fileLocation: "a.ts",
      }),
    ).toBe("dyn:dyn-1");

    expect(
      resolveFindingIdentityKey({
        fingerprint: "fp-2",
        type: "XSS",
        severity: "HIGH",
        fileLocation: "a.ts",
      }),
    ).toBe("fp:fp-2");
  });

  it("partitions newRegressions, persistingBaseline, and resolvedFindings and fails gate on new HIGH/CRITICAL", () => {
    const baseline: SnapshotFinding[] = [
      {
        dynamicFingerprint: "fp-persist",
        type: "SQLi",
        severity: "MEDIUM",
        fileLocation: "src/db.ts",
      },
      {
        dynamicFingerprint: "fp-resolved",
        type: "XSS",
        severity: "LOW",
        fileLocation: "src/ui.tsx",
      },
    ];

    const current: SnapshotFinding[] = [
      baseline[0],
      {
        dynamicFingerprint: "fp-new-high",
        type: "Command Injection",
        severity: "HIGH",
        fileLocation: "src/cli.ts",
      },
    ];

    const result = isolateBaselineRegressions(current, baseline);
    expect(result.persistingBaseline).toHaveLength(1);
    expect(result.resolvedFindings).toHaveLength(1);
    expect(result.newRegressions).toHaveLength(1);
    expect(result.netRiskDelta).toBe(5); // +6 HIGH -1 LOW
    expect(result.gatePassed).toBe(false);
    expect(result.blockReason).toContain("1 new CRITICAL/HIGH");
  });

  it("passes gate when new findings are LOW/MEDIUM or zero", () => {
    const res = isolateBaselineRegressions(
      [
        {
          fingerprint: "fp-low",
          type: "Info",
          severity: "LOW",
          fileLocation: "src/a.ts",
        },
      ],
      [],
    );
    expect(res.gatePassed).toBe(true);
    expect(res.blockReason).toBeNull();

    const diff = evaluateBaselineDiff(
      [],
      [
        {
          fingerprint: "fp-crit",
          type: "SQLi",
          severity: "CRITICAL",
          fileLocation: "src/db.ts",
        },
      ],
    );
    expect(diff.regressionIsolation?.gatePassed).toBe(false);
    expect(diff.regressionIsolation?.newRegressions).toHaveLength(1);
  });
});
