import { describe, expect, it } from "vitest";
import {
  analyzeDiffTaintFlows,
  rankTaintFindings,
  scoreTaintFinding,
} from "./taint-precheck";

describe("taint-flow-scorer (#2744)", () => {
  it("scores direct source-to-sink flows in sensitive routes higher than generic sinks", () => {
    const findings = analyzeDiffTaintFlows(
      [
        {
          filename: "src/app/api/admin/route.ts",
          status: "modified",
          additions: 1,
          deletions: 0,
          patch: [
            "@@ -1,1 +1,2 @@",
            " export async function POST(req: Request) {",
            "+  eval(req.body.code);",
            " }",
          ].join("\n"),
        },
        {
          filename: "src/utils/helper.ts",
          status: "modified",
          additions: 1,
          deletions: 0,
          patch: [
            "@@ -1,1 +1,2 @@",
            " export function run(code: string) {",
            "+  eval(code);",
            " }",
          ].join("\n"),
        },
      ],
      "repo-2744",
    );

    const ranked = rankTaintFindings(findings);
    expect(ranked.length).toBeGreaterThanOrEqual(2);
    expect(ranked[0].fileLocation).toBe("src/app/api/admin/route.ts");
    expect(ranked[0].taintScore.priorityTier).toBe("P0_CRITICAL");
    expect(ranked[0].taintScore.hasDirectSource).toBe(true);
    expect(ranked[0].taintScore.isSensitivePath).toBe(true);
    expect(ranked[0].taintScore.score).toBeGreaterThan(ranked[1].taintScore.score);
  });

  it("returns bounded 0..100 scores for arbitrary ScanFinding inputs", () => {
    const low = scoreTaintFinding({
      type: "Vulnerability",
      severity: "LOW",
      confidence: "LOW",
      description: "Low",
      fileLocation: "src/misc/foo.ts",
    });
    expect(low.score).toBeGreaterThanOrEqual(0);
    expect(low.score).toBeLessThanOrEqual(100);
    expect(low.priorityTier).toBe("P3_LOW");
  });
});
