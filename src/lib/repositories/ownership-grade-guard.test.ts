import { describe, expect, it } from "vitest";
import { resolveDeduplicatedCodeownersForFiles } from "./codeowners-router";
import { evaluateGradeRegressionWithOwnerAlert } from "./grade-regression-alerter";

describe("ownership-grade-guard", () => {
  const codeowners = `
* @default-team
/src/auth/** @sec-team @auth-lead
*.sql @dba-team
`;

  it("resolves last-match-wins CODEOWNERS and deduplicates owners across changed files", () => {
    const res = resolveDeduplicatedCodeownersForFiles(codeowners, [
      "src/auth/login.ts",
      "src/auth/tokens.ts",
      "db/init.sql",
    ]);

    expect(res.routes[0].owners).toEqual(["@sec-team", "@auth-lead"]);
    expect(res.routes[2].owners).toEqual(["@dba-team"]);
    expect(res.uniqueOwners).toEqual(["@auth-lead", "@dba-team", "@sec-team"]);
  });

  it("triggers CRITICAL grade regression alert with routed CODEOWNERS on multi-tier drop", () => {
    const res = evaluateGradeRegressionWithOwnerAlert(
      [
        { weekLabel: "W1", score: 95, grade: "A" },
        { weekLabel: "W2", score: 62, grade: "C" },
      ],
      codeowners,
      ["src/auth/session.ts"],
      { minimumAcceptableGrade: "B" },
    );

    expect(res.analysis.alertTriggered).toBe(true);
    expect(res.ownerAlert.alertTriggered).toBe(true);
    expect(res.ownerAlert.severity).toBe("CRITICAL");
    expect(res.ownerAlert.gradeDropSteps).toBe(2);
    expect(res.ownerAlert.targetOwners).toEqual(["@auth-lead", "@sec-team"]);
  });
});
