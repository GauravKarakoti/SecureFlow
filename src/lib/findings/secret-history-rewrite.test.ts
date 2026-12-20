import { describe, expect, it } from "vitest";
import {
  buildSecretHistoryRewriteGuidance,
  isSecretFindingType,
  renderSecretHistoryRewriteMarkdown,
  sanitizeHistoryTargetPath,
} from "./secret-history-rewrite";

describe("secret history rewrite guidance (#3003)", () => {
  it("identifies secret finding types case-insensitively", () => {
    expect(isSecretFindingType("SECRET")).toBe(true);
    expect(isSecretFindingType("Secret")).toBe(true);
    expect(isSecretFindingType("VULNERABILITY")).toBe(false);
    expect(isSecretFindingType("SQL Injection")).toBe(false);
  });

  it("strips line numbers and normalizes file paths without embedding secrets", () => {
    expect(sanitizeHistoryTargetPath("src/config/stripe.ts:42")).toBe("src/config/stripe.ts");
    expect(sanitizeHistoryTargetPath("./keys\\prod.env:10-12")).toBe("keys/prod.env");
  });

  it("places rotation first, includes actual file path in filter-repo & BFG commands, and warns about exposure", () => {
    const g = buildSecretHistoryRewriteGuidance({
      fileLocation: "services/payments/config.ts:18",
    });

    expect(g.steps[0]!.stepNumber).toBe(1);
    expect(g.steps[0]!.title.toLowerCase()).toContain("rotate");
    expect(g.gitFilterRepoFileCommand).toContain("git filter-repo --invert-paths");
    expect(g.gitFilterRepoFileCommand).toContain("services/payments/config.ts");
    expect(g.bfgFileCommand).toContain("bfg --delete-files 'config.ts'");
    expect(g.forcePushCommand).toContain("git push --force-with-lease");
    expect(g.warning.toLowerCase()).toContain("does not undo exposure");
    expect(g.steps[3]!.description.toLowerCase()).toContain("cache");
  });

  it("renders markdown guidance with rotation first and redacts secret literals", () => {
    const fakeSecret = ["ghp_", "9876543210abcdefghijklmnopqrstuvwxyz"].join("");
    const md = renderSecretHistoryRewriteMarkdown(`src/${fakeSecret}/prod.env:5`);

    expect(md).not.toContain(fakeSecret);
    expect(md).toContain("Rotate and revoke the secret first");
    expect(md).toContain("git filter-repo");
    expect(md).toContain("bfg --delete-files");
    expect(md).toContain("does NOT undo exposure");
    expect(md.indexOf("Rotate and revoke the secret first")).toBeLessThan(
      md.indexOf("git filter-repo"),
    );
  });
});
