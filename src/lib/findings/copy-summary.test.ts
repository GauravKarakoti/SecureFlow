import { describe, it, expect } from "vitest";
import {
  buildFindingSummaryText,
  DEFAULT_SUMMARY_REMEDIATION,
  resolveFindingPolicyLabel,
} from "./copy-summary";

describe("copy-summary helpers (#2589)", () => {
  const sampleFinding = {
    type: "VULNERABILITY",
    severity: "high",
    fileLocation: "src/api/users.ts",
    lineStart: 42,
    lineEnd: 45,
    cwe: "CWE-89",
    presetName: "Next.js Security",
    remediation: "Use parameterized SQL queries instead of string interpolation.",
    codeSnippet: "const rows = await db.query(`SELECT * FROM users WHERE id = ${id}`);",
  };

  it("formats policy, file, severity, and remediation as plain text without code snippet by default", () => {
    const summary = buildFindingSummaryText(sampleFinding);

    expect(summary).toBe(
      [
        "Policy: Next.js Security (VULNERABILITY, CWE-89)",
        "File: src/api/users.ts:42-45",
        "Severity: HIGH",
        "Remediation: Use parameterized SQL queries instead of string interpolation.",
      ].join("\n"),
    );
    expect(summary).not.toContain("SELECT * FROM users");
    expect(summary).not.toContain("Code Snippet:");
  });

  it("includes masked code snippet only when includeSnippet is explicitly true", () => {
    const rawSecret = "sk-ant-api03-abcdef1234567890abcdef12345678901234";
    const summary = buildFindingSummaryText(
      {
        ...sampleFinding,
        remediation: `Rotate ${rawSecret} and move it to an env var.`,
        codeSnippet: `const key = "${rawSecret}";`,
      },
      { includeSnippet: true },
    );

    expect(summary).toContain("Code Snippet:");
    expect(summary).toContain("REDACTED");
    expect(summary).not.toContain(rawSecret);
  });

  it("handles missing optional fields and resolves policy from complianceTags", () => {
    const summary = buildFindingSummaryText({
      type: "SECRET",
      severity: "critical",
      fileLocation: "src/config.ts",
      remediation: null,
      codeSnippet: null,
      complianceTags: ["preset:nextjs"],
    });

    expect(summary).toContain("Policy: Next.js Security Preset (SECRET)");
    expect(summary).toContain("File: src/config.ts");
    expect(summary).toContain("Severity: CRITICAL");
    expect(summary).toContain(`Remediation: ${DEFAULT_SUMMARY_REMEDIATION}`);
  });

  it("does not append a Code Snippet section when includeSnippet is true but codeSnippet is empty", () => {
    const summary = buildFindingSummaryText(
      {
        type: "MISCONFIG",
        severity: "medium",
        fileLocation: "Dockerfile",
        lineStart: 8,
        lineEnd: 8,
        remediation: "Run container as non-root user.",
        codeSnippet: "   \n  ",
      },
      { includeSnippet: true },
    );

    expect(summary).toContain("File: Dockerfile:8");
    expect(summary).not.toContain("Code Snippet:");
    expect(resolveFindingPolicyLabel({ type: "MISCONFIG" })).toBe("MISCONFIG");
  });
});
