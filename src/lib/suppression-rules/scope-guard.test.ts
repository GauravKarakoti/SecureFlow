import { describe, expect, it } from "vitest";
import {
  evaluateBulkDismissalBlastRadius,
  evaluateSuppressionScope,
} from "./scope-guard";

describe("scope-guard (#2474)", () => {
  const now = new Date("2026-12-01T00:00:00Z");

  it("blocks catch-all rules and excessive TTL for CRITICAL suppressions", () => {
    const catchAll = evaluateSuppressionScope({
      fileGlob: "**/*",
      severity: "CRITICAL",
      reason: "test",
      now,
    });
    expect(catchAll.allowed).toBe(false);
    expect(catchAll.blastRadius).toBe("BLOCKED");
    expect(catchAll.violations.length).toBeGreaterThanOrEqual(3);

    const longTtl = evaluateSuppressionScope({
      fileGlob: "src/legacy/*.ts",
      cwe: "CWE-89",
      severity: "CRITICAL",
      reason: "Legacy module scheduled for removal",
      expiresAt: new Date("2027-03-01T00:00:00Z"),
      now,
    });
    expect(longTtl.allowed).toBe(false);
    expect(longTtl.violations[0]).toContain("exceeds maximum allowed 30d");
  });

  it("allows scoped rules within TTL caps and computes blast-radius levels", () => {
    const scoped = evaluateSuppressionScope({
      fileGlob: "src/test/fixtures/*.ts",
      cwe: "CWE-798",
      severity: "HIGH",
      reason: "Intentional test fixture credentials",
      expiresAt: new Date("2027-01-15T00:00:00Z"),
      now,
    });
    expect(scoped.allowed).toBe(true);
    expect(scoped.blastRadius).toBe("LOW");

    const bulk = evaluateBulkDismissalBlastRadius({
      itemCount: 30,
      status: "DISMISSED",
      reason: "FALSE_POSITIVE",
    });
    expect(bulk.allowed).toBe(true);
    expect(bulk.blastRadius).toBe("MEDIUM");
  });
});
