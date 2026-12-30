import { describe, expect, it } from "vitest";
import { sanitizeIntakeAndMatchAdvisory } from "./advisory-matcher";
import { calibrateAndApplyAdvisoryConfidence } from "./confidence";

describe("intake-confidence-guard", () => {
  it("redacts PII and secrets before matching emergency advisory blast radius", () => {
    const res = sanitizeIntakeAndMatchAdvisory(
      "Reported by alice@corp.test (+1 415-555-0199) with ghp_1234567890abcdef1234",
      {
        advisoryId: "CVE-2026-0001",
        ecosystem: "npm",
        packageName: "lodash",
        affectedRange: "<4.17.21",
        severity: "CRITICAL",
      },
      [
        {
          repositoryId: "repo-1",
          repositoryName: "acme/web",
          dependencies: [{ ecosystem: "npm", name: "lodash", version: "4.17.20" }],
        },
      ],
    );

    expect(res.redaction.redactedCount).toBe(3);
    expect(res.redaction.sanitizedText).not.toContain("alice@corp.test");
    expect(res.redaction.sanitizedText).not.toContain("415-555-0199");
    expect(res.redaction.sanitizedText).not.toContain("ghp_1234567890abcdef1234");
    expect(res.impacts).toHaveLength(1);
  });

  it("calibrates multi-signal confidence and downgrades low-confidence active actions", () => {
    const high = calibrateAndApplyAdvisoryConfidence(
      {
        action: "ISOLATE_SYSTEM",
        confidence: 0.9,
        rationale: "CVE matched",
        metadata: {},
      } as never,
      { cveExactMatch: true, packageEcosystemMatch: true, cweAligned: true },
    );
    expect(high.calibration.tier).toBe("AUTO_ESCALATE");
    expect(high.action.action).toBe("ISOLATE_SYSTEM");

    const low = calibrateAndApplyAdvisoryConfidence(
      {
        action: "ISOLATE_SYSTEM",
        confidence: 0.9,
        rationale: "Weak keyword match",
        metadata: {},
      } as never,
      { cveExactMatch: false, packageEcosystemMatch: false, cweAligned: true },
    );
    expect(low.calibration.tier).toBe("LOW_CONFIDENCE_ARCHIVE");
    expect(low.action.action).toBe("MONITOR");
  });
});
