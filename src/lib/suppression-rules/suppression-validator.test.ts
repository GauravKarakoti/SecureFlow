import { describe, expect, it } from "vitest";
import {
  evaluateSuppressionScope,
  validateSuppressionRule,
} from "./scope-guard";

describe("suppression-validator (#2762)", () => {
  const nowMs = Date.parse("2026-12-10T12:00:00.000Z");

  it("allows scoped, non-expired suppressions with justification", () => {
    const res = validateSuppressionRule({
      filePattern: "src/legacy/parser.ts",
      ruleId: "SEC_REGEX_DOS",
      severity: "HIGH",
      reason: "Input bounded to 128 chars upstream",
      expiresAt: "2027-01-15T00:00:00.000Z",
      nowMs,
    });
    expect(res.valid).toBe(true);
    expect(res.reasons).toEqual([]);
  });

  it("rejects EXPIRED, WILDCARD_ABUSE, and MISSING_JUSTIFICATION", () => {
    const res = validateSuppressionRule({
      filePattern: "**/*",
      ruleId: "*",
      severity: "CRITICAL",
      reason: "ok",
      expiresAt: "2026-12-01T00:00:00.000Z",
      nowMs,
    });
    expect(res.valid).toBe(false);
    expect(res.reasons).toEqual([
      "EXPIRED",
      "WILDCARD_ABUSE",
      "MISSING_JUSTIFICATION",
    ]);
  });

  it("allows LOW/MEDIUM suppressions without ticket when scoped and unexpired", () => {
    const res = validateSuppressionRule({
      filePattern: "src/utils/format.ts",
      ruleId: "SEC_INFO",
      severity: "LOW",
      nowMs,
    });
    expect(res.valid).toBe(true);

    const evalRes = evaluateSuppressionScope({
      fileGlob: "**/*",
      ruleId: "*",
      severity: "HIGH",
      reason: "short",
      expiresAt: new Date(nowMs - 1000),
      now: new Date(nowMs),
    });
    expect(evalRes.allowed).toBe(false);
    expect(evalRes.validationReasons).toContain("EXPIRED");
    expect(evalRes.validationReasons).toContain("WILDCARD_ABUSE");
  });
});
