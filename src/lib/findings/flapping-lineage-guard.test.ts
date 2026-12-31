import { describe, expect, it } from "vitest";
import {
  detectFindingFlappingState,
  resolveTransitiveRenamePath,
} from "./flapping-lineage-guard";
import {
  filterAutoResolveWithFlapDamping,
  resolveCommitChainRenames,
} from "./auto-resolve";
import { reconcileFlappingSecretExposure } from "./rotation-urgency";

describe("commit-rename lineage tracker & flapping-finding oscillation damper (#3370)", () => {
  it("resolves transitive multi-hop commit renames and terminates safely on cyclic renames", () => {
    const chain = resolveTransitiveRenamePath(
      [
        { from: "src/legacy.ts", to: "src/v2/auth.ts" },
        { from: "./src\\v2\\auth.ts", to: "src/core/session.ts" },
      ],
      "src/legacy.ts",
    );
    expect(chain.finalPath).toBe("src/core/session.ts");
    expect(chain.hops).toBe(2);
    expect(chain.cycleDetected).toBe(false);

    const cyclic = resolveTransitiveRenamePath(
      [
        { from: "src/a.ts", to: "src/b.ts" },
        { from: "src/b.ts", to: "src/a.ts" },
        { from: "src/a.ts", to: "src/c.ts" },
      ],
      "src/a.ts",
    );
    expect(cyclic.cycleDetected).toBe(true);
    expect(cyclic.finalPath).toBe("src/a.ts");
  });

  it("holds auto-resolve on flapping findings until minConsecutiveCleanScans and preserves firstDetectedAt", () => {
    const baseMs = 1_760_000_000_000;
    const flappingOnlyOneClean = detectFindingFlappingState(
      [
        { commitSha: "c1", present: true, timestampMs: baseMs },
        { commitSha: "c2", present: false, timestampMs: baseMs + 10_000 },
        { commitSha: "c3", present: true, timestampMs: baseMs + 20_000 },
        { commitSha: "c4", present: false, timestampMs: baseMs + 30_000 },
      ],
      { flapThreshold: 2, minConsecutiveCleanScans: 2 },
    );
    expect(flappingOnlyOneClean.isFlapping).toBe(true);
    expect(flappingOnlyOneClean.consecutiveCleanScans).toBe(1);
    expect(flappingOnlyOneClean.eligibleForAutoResolve).toBe(false);
    expect(flappingOnlyOneClean.preservedFirstDetectedAtMs).toBe(baseMs);

    const stabilized = detectFindingFlappingState(
      [
        { commitSha: "c1", present: true, timestampMs: baseMs },
        { commitSha: "c2", present: false, timestampMs: baseMs + 10_000 },
        { commitSha: "c3", present: true, timestampMs: baseMs + 20_000 },
        { commitSha: "c4", present: false, timestampMs: baseMs + 30_000 },
        { commitSha: "c5", present: false, timestampMs: baseMs + 40_000 },
      ],
      { flapThreshold: 2, minConsecutiveCleanScans: 2 },
    );
    expect(stabilized.consecutiveCleanScans).toBe(2);
    expect(stabilized.eligibleForAutoResolve).toBe(true);
  });

  it("integrates into auto-resolve.ts and rotation-urgency.ts runtime workflows", () => {
    const resolvedPath = resolveCommitChainRenames(
      [
        { from: "old.ts", to: "mid.ts" },
        { from: "mid.ts", to: "final.ts" },
      ],
      "old.ts",
    );
    expect(resolvedPath.finalPath).toBe("final.ts");

    const baseMs = 1_760_000_000_000;
    const filtered = filterAutoResolveWithFlapDamping(
      [
        { fingerprint: "fp-stable", fileLocation: "src/a.ts" },
        { fingerprint: "fp-flap", fileLocation: "src/b.ts" },
      ],
      [],
      {
        "fp-stable": [
          { commitSha: "c1", present: true, timestampMs: baseMs },
          { commitSha: "c2", present: false, timestampMs: baseMs + 1_000 },
        ],
        "fp-flap": [
          { commitSha: "c1", present: true, timestampMs: baseMs },
          { commitSha: "c2", present: false, timestampMs: baseMs + 1_000 },
          { commitSha: "c3", present: true, timestampMs: baseMs + 2_000 },
          { commitSha: "c4", present: false, timestampMs: baseMs + 3_000 },
        ],
      },
    );
    expect(filtered.eligibleForAutoResolve.map((c) => c.fingerprint)).toEqual(["fp-stable"]);
    expect(filtered.heldForFlapping.map((c) => c.fingerprint)).toEqual(["fp-flap"]);

    const secretAudit = reconcileFlappingSecretExposure({
      id: "sec-1",
      providerCategory: "CLOUD_IAM",
      transitions: [
        { commitSha: "c1", present: true, timestampMs: Date.UTC(2026, 11, 1, 0, 0, 0) },
        { commitSha: "c2", present: false, timestampMs: Date.UTC(2026, 11, 2, 0, 0, 0) },
        { commitSha: "c3", present: true, timestampMs: Date.UTC(2026, 11, 5, 0, 0, 0) },
      ],
      now: new Date(Date.UTC(2026, 11, 6, 0, 0, 0)),
    });
    expect(secretAudit.flapping.isFlapping).toBe(true);
    // Exposure age preserves earliest seen timestamp (5 days = 120h), not Day 5!
    expect(secretAudit.urgency.exposureHours).toBe(120);
  });
});
