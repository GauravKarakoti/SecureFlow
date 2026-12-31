import { describe, expect, it } from "vitest";
import { reapExpiredInlinePragmasAndRules } from "./collision-reaper";
import { evaluateSuppressionFileBlastCap } from "./scope-guard";

describe("expiry-blast-guard", () => {
  it("reaps expired or missing-expiry inline pragmas alongside stale rules", () => {
    const now = new Date("2026-12-25T00:00:00Z");
    const res = reapExpiredInlinePragmasAndRules(
      [],
      [
        { id: "p1", ruleId: "SQLI", untilIso: "2026-01-01T00:00:00Z" },
        { id: "p2", ruleId: "XSS", untilIso: "2027-06-01T00:00:00Z" },
        { id: "p3", ruleId: "SSRF" },
      ],
      { now, requirePragmaExpiry: true },
    );

    expect(res.pragmas.active.map((p) => p.id)).toEqual(["p2"]);
    expect(res.pragmas.expired.map((e) => e.reason)).toEqual(["EXPIRED", "MISSING_EXPIRY"]);
  });

  it("blocks wildcard and high-blast-ratio suppression patterns via scope-guard", () => {
    expect(evaluateSuppressionFileBlastCap("**/*", 5, 100, 0.2)).toMatchObject({
      allowed: false,
      code: "WILDCARD_BLOCKED",
    });
    expect(evaluateSuppressionFileBlastCap("src/**/*.ts", 40, 100, 0.25)).toMatchObject({
      allowed: false,
      matchedRatio: 0.4,
      code: "BLAST_CAP_EXCEEDED",
    });
    expect(evaluateSuppressionFileBlastCap("src/legacy/*.ts", 5, 100, 0.25)).toMatchObject({
      allowed: true,
      matchedRatio: 0.05,
      code: "OK",
    });
  });
});
