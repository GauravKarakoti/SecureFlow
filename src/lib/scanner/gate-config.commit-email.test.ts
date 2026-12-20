import { describe, expect, it } from "vitest";
import { parseSecureFlowConfig, resolveCommitEmailConfig } from "./gate-config";

describe("Commit email privacy gate config (#3001)", () => {
  it("defaults to disabled with empty allowlist and private repos skipped", () => {
    expect(resolveCommitEmailConfig(null)).toEqual({
      enabled: false,
      allowedDomains: [],
      includePrivateRepos: false,
    });
    expect(resolveCommitEmailConfig(undefined, { commitEmailCheckEnabled: false })).toEqual({
      enabled: false,
      allowedDomains: [],
      includePrivateRepos: false,
    });
  });

  it("enables from per-repository database setting and normalizes allowed domains", () => {
    expect(
      resolveCommitEmailConfig(null, {
        commitEmailCheckEnabled: true,
        commitEmailAllowedDomains: ["@Acme.com", "corp.example.org"],
      }),
    ).toEqual({
      enabled: true,
      allowedDomains: ["acme.com", "corp.example.org"],
      includePrivateRepos: false,
    });
  });

  it("parses rules.commitEmail and merges allowlisted domains with repo settings", () => {
    const parsed = parseSecureFlowConfig(
      JSON.stringify({
        rules: {
          commitEmail: {
            enabled: true,
            allowedDomains: ["partner.io", "@ACME.COM"],
            severity: "HIGH",
          },
        },
      }),
    );

    expect(
      resolveCommitEmailConfig(parsed, {
        commitEmailCheckEnabled: false,
        commitEmailAllowedDomains: ["acme.com", "team.dev"],
      }),
    ).toEqual({
      enabled: true,
      allowedDomains: ["acme.com", "team.dev", "partner.io"],
      includePrivateRepos: false,
      severity: "HIGH",
    });
  });

  it("lets explicit .secureflow.json commitEmail: false override repo opt-in", () => {
    const parsed = parseSecureFlowConfig(
      JSON.stringify({
        commitEmail: false,
      }),
    );

    expect(
      resolveCommitEmailConfig(parsed, {
        commitEmailCheckEnabled: true,
      }),
    ).toEqual({
      enabled: false,
      allowedDomains: [],
      includePrivateRepos: false,
    });
  });
});
