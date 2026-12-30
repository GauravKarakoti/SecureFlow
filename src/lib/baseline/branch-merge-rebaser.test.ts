import { describe, expect, it } from "vitest";
import {
  buildRenameNormalizedIdentityKey,
  rebaseStaleBaselineEntries,
  reconcileThreeWayBaselines,
  resolveMappedFilePath,
} from "./branch-merge-rebaser";
import {
  evaluateBaselineDiffWithRebase,
  mergeBranchBaselines,
} from "./baseline-diff";
import {
  isolateBaselineRegressionsWithRenames,
  resolveRenamedFindingIdentityKey,
} from "./regression-isolator";

describe("multi-branch baseline snapshot merge reconciler & stale-fingerprint rebaser (#3366)", () => {
  it("resolves transitive rename chains and performs three-way conflict detection", () => {
    const renameMap = {
      "src/legacy/a.ts": "src/mid/a.ts",
      "src/mid/a.ts": "src/core/a.ts",
    };

    expect(resolveMappedFilePath("./src\\legacy\\a.ts", renameMap)).toBe("src/core/a.ts");
    expect(
      buildRenameNormalizedIdentityKey(
        { type: "VULN", severity: "HIGH", fileLocation: "src/legacy/a.ts", lineStart: 12 },
        renameMap,
      ),
    ).toBe("loc:VULN|src/core/a.ts|12");

    const ancestor = [
      { fingerprint: "fp-1", type: "VULN", severity: "MEDIUM", fileLocation: "src/a.ts", lineStart: 5 },
      { fingerprint: "fp-2", type: "SECRET", severity: "HIGH", fileLocation: "src/b.ts", lineStart: 9 },
    ];
    // Ours resolves fp-1 cleanly and keeps fp-2
    const ours = [
      { fingerprint: "fp-2", type: "SECRET", severity: "HIGH", fileLocation: "src/b.ts", lineStart: 9 },
    ];
    // Theirs escalates fp-1 to CRITICAL while resolving fp-2
    const theirs = [
      { fingerprint: "fp-1", type: "VULN", severity: "CRITICAL", fileLocation: "src/a.ts", lineStart: 5 },
    ];

    const merge = reconcileThreeWayBaselines({ ancestor, ours, theirs, renameMap });
    expect(merge.clean).toBe(false);
    expect(merge.conflicts).toHaveLength(1);
    expect(merge.conflicts[0]?.key).toBe("fp:fp-1");
    expect(merge.conflicts[0]?.reason).toBe("RESOLUTION_VS_ESCALATION");
    expect(merge.summary.resolvedBothCount).toBe(1);
    expect(merge.mergedBaseline.map((f) => f.fingerprint)).toEqual(["fp-1"]);
  });

  it("rebases line-shifted and renamed legacy baseline findings instead of failing as NEW regressions", () => {
    const renameMap = { "src/old.ts": "src/new.ts" };
    const baseline = [
      { type: "XSS", severity: "CRITICAL", fileLocation: "src/old.ts", lineStart: 20 },
      { type: "SQLI", severity: "LOW", fileLocation: "src/gone.ts", lineStart: 10 },
    ];
    const current = [
      { type: "XSS", severity: "CRITICAL", fileLocation: "src/new.ts", lineStart: 38 },
    ];

    const rebased = rebaseStaleBaselineEntries(baseline, current, {
      renameMap,
      maxLineShiftDelta: 30,
    });
    expect(rebased.relocatedCount).toBe(1);
    expect(rebased.staleOrphans).toHaveLength(1);

    const diff = evaluateBaselineDiffWithRebase(baseline, current, {
      renameMap,
      maxLineShiftDelta: 30,
      failOnNewCritical: true,
    });
    expect(diff.verdict).toBe("PASS");
    expect(diff.summary.persistentCount).toBe(1);
    expect(diff.summary.newCount).toBe(0);
    expect(diff.rebased.relocatedCount).toBe(1);
  });

  it("integrates into mergeBranchBaselines and isolateBaselineRegressionsWithRenames", () => {
    const merged = mergeBranchBaselines({
      ancestor: [],
      ours: [{ fingerprint: "a", type: "BUG", severity: "HIGH", fileLocation: "a.ts" }],
      theirs: [{ fingerprint: "b", type: "BUG", severity: "MEDIUM", fileLocation: "b.ts" }],
    });
    expect(merged.clean).toBe(true);
    expect(merged.mergedBaseline).toHaveLength(2);

    const key = resolveRenamedFindingIdentityKey(
      { type: "SQLI", severity: "HIGH", fileLocation: "old/db.ts", lineStart: 14 },
      { "old/db.ts": "new/db.ts" },
    );
    expect(key).toBe("loc:SQLI|new/db.ts|14");

    const iso = isolateBaselineRegressionsWithRenames(
      [{ type: "SQLI", severity: "HIGH", fileLocation: "new/db.ts", lineStart: 14 }],
      [{ type: "SQLI", severity: "HIGH", fileLocation: "old/db.ts", lineStart: 14 }],
      { "old/db.ts": "new/db.ts" },
    );
    expect(iso.gatePassed).toBe(true);
    expect(iso.persistingBaseline).toHaveLength(1);
    expect(iso.newRegressions).toHaveLength(0);
  });
});
