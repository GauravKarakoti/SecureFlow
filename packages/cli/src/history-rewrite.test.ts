import { describe, expect, it } from "vitest";
import {
  collectSecretFilePaths,
  formatCliHistoryRewriteGuidance,
  sanitizeCliHistoryPath,
} from "./history-rewrite.js";

describe("CLI secret history rewrite guidance (#3003)", () => {
  it("normalizes target paths and masks embedded secret values", () => {
    const awsKey = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
    expect(sanitizeCliHistoryPath("src/config/keys.ts:14")).toBe("src/config/keys.ts");
    const masked = sanitizeCliHistoryPath(`configs/${awsKey}/.env`);
    expect(masked).not.toContain(awsKey);
  });

  it("outputs rotation first, exposure warning, cache clearing, force-push, and tailored filter-repo + BFG commands", () => {
    const output = formatCliHistoryRewriteGuidance(["src/billing/stripe.ts:9"]);

    expect(output).toContain("Rotate and revoke the exposed secret(s) FIRST");
    expect(output).toContain("does NOT undo exposure");
    expect(output).toContain(
      "git filter-repo --invert-paths --path 'src/billing/stripe.ts' --force",
    );
    expect(output).toContain("bfg --delete-files 'stripe.ts' repo.git");
    expect(output).toContain("git push --force-with-lease --all");
    expect(output).toContain("Clear CI/CD");
    expect(output.indexOf("Rotate and revoke the exposed secret(s) FIRST")).toBeLessThan(
      output.indexOf("git filter-repo"),
    );
  });

  it("collects paths for secret violations and secret AI findings without non-secret files", () => {
    const paths = collectSecretFilePaths(
      [
        {
          path: "src/app.ts",
          violations: [{ ruleId: "console-secret-logging", reason: "secret identifier" }],
        },
        {
          path: "src/query.ts",
          violations: [{ custom: true, ruleId: "sql-concat", reason: "SQL injection risk" }],
        },
      ],
      [{ type: "SECRET", fileLocation: "config/auth.env:2" }],
    );

    expect(paths).toEqual(["src/app.ts", "config/auth.env"]);
  });
});
