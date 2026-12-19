import { describe, expect, it } from "vitest";
import {
  detectSuppressionRuleCollisions,
  reapStaleSuppressions,
  type SuppressionRuleAuditCandidate,
} from "./collision-reaper";
import { auditSuppressionRuleSet } from "./scope-guard";

describe("collision-reaper", () => {
  it("detects glob shadowing and overly permissive catch-all wildcards", () => {
    const rules: SuppressionRuleAuditCandidate[] = [
      {
        id: "r-broad",
        name: "Broad Src Suppress",
        scope: "ALL",
        repositoryIds: [],
        pathGlob: "src/**",
        matchCategory: "XSS",
        reason: "Legacy templates",
      },
      {
        id: "r-narrow",
        name: "Specific File Suppress",
        scope: "SELECTED",
        repositoryIds: ["repo-1"],
        pathGlob: "src/components/legacy.tsx",
        matchCategory: "XSS",
        reason: "Specific file",
      },
      {
        id: "r-catchall",
        name: "CatchAll",
        scope: "ALL",
        repositoryIds: [],
        pathGlob: "**/*",
        reason: "Too broad",
      },
    ];

    const collisions = detectSuppressionRuleCollisions(rules);
    expect(
      collisions.some(
        (c) =>
          c.type === "SHADOWED_BY_BROADER_GLOB" &&
          c.ruleId === "r-narrow" &&
          c.shadowedByRuleId === "r-broad",
      ),
    ).toBe(true);
    expect(
      collisions.some(
        (c) => c.type === "OVERLY_PERMISSIVE_WILDCARD" && c.ruleId === "r-catchall",
      ),
    ).toBe(true);
  });

  it("flags expired and zero-hit stale suppressions and wires into auditSuppressionRuleSet", () => {
    const now = new Date("2026-12-18T00:00:00Z");
    const rules: SuppressionRuleAuditCandidate[] = [
      {
        id: "r-expired",
        name: "Expired Rule",
        scope: "ALL",
        repositoryIds: [],
        pathGlob: "src/a.ts",
        reason: "Temp",
        expiresAt: "2026-12-01T00:00:00Z",
      },
      {
        id: "r-stale",
        name: "Stale Zero-Hit Rule",
        scope: "ALL",
        repositoryIds: [],
        pathGlob: "src/b.ts",
        reason: "Fixed bug",
        hitCount: 0,
        createdAt: "2026-10-01T00:00:00Z",
      },
      {
        id: "r-active",
        name: "Active Rule",
        scope: "ALL",
        repositoryIds: [],
        pathGlob: "src/c.ts",
        matchCategory: "INFO",
        reason: "Accepted risk",
        hitCount: 4,
        expiresAt: "2027-03-01T00:00:00Z",
      },
    ];

    const report = reapStaleSuppressions(rules, { now, staleZeroHitDays: 30 });
    expect(report.expiredRuleIds).toEqual(["r-expired"]);
    expect(report.staleRuleIds).toEqual(["r-stale"]);
    expect(report.activeRuleIds).toEqual(["r-active"]);

    const wired = auditSuppressionRuleSet(rules, { now, staleZeroHitDays: 30 });
    expect(wired.expiredRuleIds).toEqual(["r-expired"]);
    expect(wired.staleRuleIds).toEqual(["r-stale"]);
  });
});
