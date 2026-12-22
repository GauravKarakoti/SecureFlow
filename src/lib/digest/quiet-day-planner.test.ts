import { describe, expect, it } from "vitest";
import { deduplicateAcrossBranchesAndPlanDigest } from "./quiet-day-planner";
import { planDigestDispatch } from "./digest-service";

describe("quiet-day-planner", () => {
  const now = new Date("2026-12-22T00:00:00Z");

  it("collapses identical fingerprints across branches and ranks by severity", () => {
    const plan = planDigestDispatch([
      {
        id: "f1",
        repositoryId: "repo-1",
        fingerprint: "fp-sqli",
        type: "SAST",
        severity: "CRITICAL",
        fileLocation: "src/db.ts",
        createdAt: now,
        branch: "main",
        isNewSinceLastDigest: true,
      },
      {
        id: "f2",
        repositoryId: "repo-1",
        fingerprint: "fp-sqli",
        type: "SAST",
        severity: "CRITICAL",
        fileLocation: "src/db.ts",
        createdAt: now,
        branch: "release/v2",
        isNewSinceLastDigest: false,
      },
      {
        id: "f3",
        repositoryId: "repo-1",
        fingerprint: "fp-info",
        type: "SAST",
        severity: "INFO",
        fileLocation: "src/log.ts",
        createdAt: now,
        branch: "main",
        isNewSinceLastDigest: true,
      },
    ]);

    expect(plan.shouldSend).toBe(true);
    expect(plan.prioritized.items).toHaveLength(2);
    expect(plan.prioritized.items[0].severity).toBe("CRITICAL");
    const firstKey = plan.prioritized.items[0].dedupeKey;
    expect(plan.branchMetadata[firstKey].affectedBranches).toEqual(["main", "release/v2"]);
    expect(plan.branchMetadata[firstKey].branchCount).toBe(2);
  });

  it("suppresses zero-delta quiet-day digests unless slaBreached or includeZeroDelta is set", () => {
    const quiet = deduplicateAcrossBranchesAndPlanDigest([
      {
        id: "f1",
        repositoryId: "repo-1",
        fingerprint: "fp-old",
        type: "SAST",
        severity: "MEDIUM",
        fileLocation: "src/a.ts",
        createdAt: now,
        isNewSinceLastDigest: false,
        slaBreached: false,
      },
    ]);
    expect(quiet.shouldSend).toBe(false);
    expect(quiet.skipReason).toBe("ZERO_DELTA_QUIET_DAY");

    const slaReminder = deduplicateAcrossBranchesAndPlanDigest([
      {
        id: "f1",
        repositoryId: "repo-1",
        fingerprint: "fp-old",
        type: "SAST",
        severity: "HIGH",
        fileLocation: "src/a.ts",
        createdAt: now,
        isNewSinceLastDigest: false,
        slaBreached: true,
      },
    ]);
    expect(slaReminder.shouldSend).toBe(true);
    expect(slaReminder.skipReason).toBeNull();
  });
});
