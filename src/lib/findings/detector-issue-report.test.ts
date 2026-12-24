import { describe, expect, it } from "vitest";
import {
  anonymizeDetectorContext,
  anonymizeFileType,
  buildDetectorIssueReport,
  buildPrefilledGitHubIssueUrl,
  detectPotentialSecretInDraft,
  MAX_PREFILLED_URL_LENGTH,
  SECUREFLOW_UPSTREAM_NEW_ISSUE_URL,
} from "./detector-issue-report";
import { REDACTION_PLACEHOLDER } from "@/lib/armor/secret-masking";

describe("detector-issue-report (#3079)", () => {
  it("includes rule ID, language, and masked context while stripping secret values and file paths", () => {
    const rawSecret = "ghp_ExampleSecretToken1234567890abcd";
    const dbPassword = "SuperSecretDbPassword99!";
    const report = buildDetectorIssueReport({
      type: "SECRET",
      severity: "HIGH",
      cwe: "CWE-798",
      complianceTags: ["RULE:SEC_GIT_GITHUB_TOKEN"],
      fileLocation: "services/billing-private/internal/auth/client.ts",
      codeSnippet: `const token = "${rawSecret}";\nconst db = "postgresql://admin:${dbPassword}@db.internal.corp:5432/prod";\n// contact dev@secretcorp.io`,
      explanation: `Detected credential ${rawSecret} in /home/alice/repos/secret-repo/auth.ts`,
      isPrivateRepo: false,
    });

    expect(report.ruleId).toBe("SEC_GIT_GITHUB_TOKEN");
    expect(report.language).toBe("typescript");
    expect(report.fileType).toBe(".ts");

    expect(report.title).toContain("SEC_GIT_GITHUB_TOKEN");
    expect(report.title).toContain("typescript");

    expect(report.body).toContain("SEC_GIT_GITHUB_TOKEN");
    expect(report.body).toContain("typescript");
    expect(report.body).toContain(REDACTION_PLACEHOLDER);

    // Must never contain secret values, DB passwords, email, or private internal path segments
    expect(report.body).not.toContain(rawSecret);
    expect(report.body).not.toContain(dbPassword);
    expect(report.body).not.toContain("dev@secretcorp.io");
    expect(report.body).not.toContain("billing-private");
    expect(report.body).not.toContain("/home/alice");
  });

  it("extracts rule ID cleanly across tag and CWE fallbacks", () => {
    const fromTag = buildDetectorIssueReport({
      type: "VULNERABILITY",
      tag: "SEC_GRAPHQL_INTROSPECTION_ENABLED",
      fileLocation: "src/server.go",
    });
    expect(fromTag.ruleId).toBe("SEC_GRAPHQL_INTROSPECTION_ENABLED");
    expect(fromTag.language).toBe("go");

    const fromAi = buildDetectorIssueReport({
      type: "VULNERABILITY",
      cwe: "CWE-89",
      fileLocation: "app/models.py",
    });
    expect(fromAi.ruleId).toBe("VULNERABILITY (CWE-89)");
    expect(fromAi.language).toBe("python");
  });

  it("constructs a valid prefilled GitHub new-issue URL bounded below GitHub URL limits", () => {
    const hugeBody = "Line of anonymized context\n".repeat(600);
    const url = buildPrefilledGitHubIssueUrl({
      title: "[Detector Issue] SEC_TEST_RULE in typescript",
      body: hugeBody,
    });

    expect(url.startsWith(SECUREFLOW_UPSTREAM_NEW_ISSUE_URL)).toBe(true);
    expect(url.length).toBeLessThanOrEqual(MAX_PREFILLED_URL_LENGTH);

    const parsed = new URL(url);
    expect(parsed.searchParams.get("labels")).toBe("detector-feedback");
    expect(parsed.searchParams.get("title")).toBe("[Detector Issue] SEC_TEST_RULE in typescript");
    expect(parsed.searchParams.get("body")).toContain("... [truncated for URL length]");
  });

  it("detects accidental secret values in user-edited text and redacts via anonymizeDetectorContext", () => {
    const leakedKey = "sk-proj-TestSecretKeyValue1234567890abcdef";
    expect(detectPotentialSecretInDraft(`Example: ${leakedKey}`)).toBe(true);
    expect(detectPotentialSecretInDraft("False positive on test mock helper")).toBe(false);

    const scrubbed = anonymizeDetectorContext(`Example: ${leakedKey}`);
    expect(scrubbed).not.toContain(leakedKey);
    expect(scrubbed).toContain(REDACTION_PLACEHOLDER);
  });

  it("reduces file locations to anonymized file extensions", () => {
    expect(anonymizeFileType("org/secret-repo/src/index.tsx")).toBe(".tsx");
    expect(anonymizeFileType("infra/Dockerfile")).toBe("dockerfile");
    expect(anonymizeFileType(".env.production")).toBe(".env");
    expect(anonymizeFileType(null)).toBe("unknown");
  });
});
