import { describe, expect, it } from "vitest";
import {
  DEFAULT_CONFIG_PATH,
  formatPrTitleValidationError,
  loadConventionalCommitsConfig,
  validatePrTitle,
} from "./validate-pr-title.mjs";

describe("PR title Conventional Commits validation (#2592)", () => {
  const config = loadConventionalCommitsConfig(DEFAULT_CONFIG_PATH);

  it("loads types, scopes, and Dependabot settings from one config file", () => {
    expect(config.types).toContain("feat");
    expect(config.types).toContain("fix");
    expect(config.types).toContain("docs");
    expect(config.scopes).toContain("scanner");
    expect(config.scopes).toContain("webhooks");
    expect(config.scopes).toContain("cli");
    expect(config.allowDependabot).toBe(true);
  });

  it("accepts valid Conventional Commit PR titles with and without scopes", () => {
    const validTitles = [
      "feat(scanner): paginate PR files up to GitHub API limit (#2596)",
      "fix(webhooks): verify HMAC signature cleanly",
      "docs: document PR title validation in CONTRIBUTING.md",
      "feat(settings,pr): support compact comment mode (#2540)",
      "feat(api)!: enforce strict Zod validation schemas",
      "ops(db): add backup and restore scripts (#2536)",
      "ci: validate PR titles against Conventional Commits (#2592)",
    ];

    for (const title of validTitles) {
      const result = validatePrTitle(title, { config });
      expect(result.valid).toBe(true);
    }
  });

  it("accepts Dependabot PR titles by author or Dependabot title format", () => {
    expect(validatePrTitle("Bump lodash from 4.17.20 to 4.17.21", { config }).valid).toBe(true);
    expect(
      validatePrTitle("Bump the actions group across 1 directory with 3 updates", { config }).valid,
    ).toBe(true);
    expect(validatePrTitle("chore(deps): bump next from 15.0.0 to 15.1.0", { config }).valid).toBe(
      true,
    );
    expect(
      validatePrTitle("build(deps-dev): bump vitest from 2.0.0 to 2.1.0", { config }).valid,
    ).toBe(true);
    expect(
      validatePrTitle("Update express dependency", { author: "dependabot[bot]", config }).valid,
    ).toBe(true);
  });

  it("rejects invalid formats, unknown types, unknown scopes, and empty scopes with helpful errors", () => {
    const empty = validatePrTitle("", { config });
    expect(empty.valid).toBe(false);
    expect(formatPrTitleValidationError(empty)).toContain("Allowed types");

    const nonConventional = validatePrTitle("Fix bug in scanner", { config });
    expect(nonConventional.valid).toBe(false);
    const nonConvMsg = formatPrTitleValidationError(nonConventional);
    expect(nonConvMsg).toContain("<type>(<optional-scope>): <description>");
    expect(nonConvMsg).toContain("Allowed scopes");

    const badType = validatePrTitle("feature(scanner): add something", { config });
    expect(badType.valid).toBe(false);
    expect(badType.reason).toContain('Unsupported type "feature"');

    const badScope = validatePrTitle("feat(unknown-module): add something", { config });
    expect(badScope.valid).toBe(false);
    expect(badScope.reason).toContain('"unknown-module"');

    const emptyParens = validatePrTitle("feat(): missing scope name", { config });
    expect(emptyParens.valid).toBe(false);

    const noSpaceAfterColon = validatePrTitle("feat:missing space", { config });
    expect(noSpaceAfterColon.valid).toBe(false);

    const shortDesc = validatePrTitle("fix: ok", { config });
    expect(shortDesc.valid).toBe(false);
  });
});
