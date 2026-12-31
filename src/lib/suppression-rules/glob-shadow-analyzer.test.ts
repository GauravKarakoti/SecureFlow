import { describe, expect, it } from "vitest";
import { detectSuppressionRuleShadowing, validateSafePathGlob } from "./glob-shadow-analyzer";
import { validateSuppressionRuleInput } from "./suppression-validator";
import { auditSuppressionRulePrecedence } from "./service";

describe("glob-shadow-analyzer (#3388)", () => {
  it("rejects ReDoS globstars, brace bombs, traversal, and control characters within bounded time", () => {
    const start = performance.now();
    const redos = validateSafePathGlob("**/**/**/**/**/secret*.ts");
    const elapsedMs = performance.now() - start;

    expect(elapsedMs).toBeLessThan(20);
    expect(redos.valid).toBe(false);
    expect(redos.codes).toContain("GLOBSTAR_DEPTH_EXCEEDED");

    const braceBomb = validateSafePathGlob("{a,b,c}{d,e,f}{g,h,i}{j,k,l}.ts");
    expect(braceBomb.valid).toBe(false);
    expect(braceBomb.codes).toContain("BRACE_EXPLOSION");

    const traversal = validateSafePathGlob("src/../../etc/passwd");
    expect(traversal.valid).toBe(false);
    expect(traversal.codes).toContain("TRAVERSAL_DISALLOWED");

    const winSafe = validateSafePathGlob("src\\auth\\**\\*.ts");
    expect(winSafe.valid).toBe(true);
    expect(winSafe.normalizedGlob).toBe("src/auth/**/*.ts");
  });

  it("detects active rule shadowing while excluding expired broad rules from active shadowing", () => {
    const nowMs = Date.parse("2026-12-30T12:00:00.000Z");
    const audit = detectSuppressionRuleShadowing(
      [
        {
          id: "rule-expired-all",
          scope: "ALL",
          matchCategory: null,
          pathGlob: "**",
          expiresAt: "2026-12-01T00:00:00.000Z",
        },
        {
          id: "rule-active-dir",
          scope: "ALL",
          matchCategory: "SECRET",
          pathGlob: "src/legacy/**",
          expiresAt: null,
        },
        {
          id: "rule-narrow",
          scope: "SELECTED",
          repositoryIds: ["repo-1"],
          matchCategory: "SECRET",
          pathGlob: "src/legacy/auth/token.ts",
          expiresAt: "2027-06-01T00:00:00.000Z",
        },
      ],
      nowMs,
    );

    expect(audit.expiredRuleIds).toEqual(["rule-expired-all"]);
    expect(audit.shadowedPairs).toHaveLength(1);
    expect(audit.shadowedPairs[0]?.shadowingRuleId).toBe("rule-active-dir");
    expect(audit.shadowedPairs[0]?.shadowedRuleId).toBe("rule-narrow");
    expect(audit.expiredOverlaps.map((o) => o.expiredRuleId)).toContain("rule-expired-all");
  });

  it("wires ReDoS/traversal glob validation and precedence auditing into suppression-validator & service", () => {
    const bad = validateSuppressionRuleInput({
      filePattern: "src/../../etc/shadow",
      ruleId: "SEC_TEST",
      severity: "LOW",
    });
    expect(bad.valid).toBe(false);
    expect(bad.reasons).toContain("UNSAFE_GLOB");
    expect(bad.globValidation?.codes).toContain("TRAVERSAL_DISALLOWED");

    const svcAudit = auditSuppressionRulePrecedence(
      [
        { id: "r1", scope: "ALL", pathGlob: "**" },
        { id: "r2", scope: "SELECTED", repositoryIds: ["repo-9"], pathGlob: "src/app.ts" },
      ],
      Date.now(),
    );
    expect(svcAudit.shadowedPairs).toHaveLength(1);
    expect(svcAudit.broadWildcardRuleIds).toEqual(["r1"]);
  });
});
