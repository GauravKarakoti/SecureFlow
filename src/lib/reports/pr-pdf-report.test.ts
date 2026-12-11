import { describe, it, expect, vi, afterEach } from "vitest";
import { REDACTION_PLACEHOLDER } from "@/lib/armor/secret-masking";
import { buildPrPdfReport, sanitizePrReportFilename } from "./pr-pdf-report";

describe("PR PDF Report Generator (#2654)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("builds a complete server-side PDF report with zero external network calls", () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const rawSecret = ["ghp", "1234567890abcdef1234567890abcdef1234"].join("_");
    const dbPassword = "superSecretProdPassword99";

    const result = buildPrPdfReport({
      pullRequest: {
        id: "pr-42",
        prNumber: 42,
        title: "Harden auth & database layer",
        state: "OPEN",
        status: "BLOCKED",
        authorLogin: "alice",
        repositoryFullName: "acme/payments-api",
        createdAt: new Date("2026-12-01T10:00:00Z"),
      },
      scans: [
        {
          id: "scan-2",
          headSha: "abc1234def5678",
          riskScore: 45,
          policyDecision: "BLOCK",
          createdAt: new Date("2026-12-02T12:00:00Z"),
          findingsCount: 2,
        },
        {
          id: "scan-1",
          headSha: "111222333444",
          riskScore: 10,
          policyDecision: "REVIEW",
          createdAt: new Date("2026-12-01T11:00:00Z"),
          findingsCount: 1,
        },
      ],
      findings: [
        {
          id: "f-low",
          type: "MISCONFIG",
          severity: "LOW",
          fileLocation: "Dockerfile",
          lineStart: 5,
          explanation: "Container uses unpinned base tag.",
          remediation: "Pin base image digest.",
          codeSnippet: "FROM node:22",
          fingerprint: "fp-low",
          triageStatus: "FALSE_POSITIVE",
          triageReason: "Base image pinned in release pipeline",
          triageNote: `Verified no secret ${rawSecret} exposed`,
        },
        {
          id: "f-crit",
          type: "SECRET",
          severity: "CRITICAL",
          fileLocation: "src/config/github.ts",
          lineStart: 12,
          lineEnd: 14,
          cwe: "CWE-798",
          explanation: `Hardcoded GitHub token found: ${rawSecret}`,
          remediation: `Rotate token and remove postgres://admin:${dbPassword}@db.internal:5432/prod from logs.`,
          codeSnippet: `const GITHUB_TOKEN = "${rawSecret}";`,
          fingerprint: "fp-crit",
          triageStatus: "OPEN",
        },
      ],
      generatedAt: new Date("2026-12-10T15:00:00Z"),
      generatedBy: "auditor@acme.dev",
    });

    // Zero external network calls
    expect(fetchSpy).not.toHaveBeenCalled();

    // Valid PDF binary headers & structure
    const rawPdf = result.pdf.toString("latin1");
    expect(rawPdf.startsWith("%PDF-1.4\n")).toBe(true);
    expect(rawPdf.endsWith("%%EOF\n")).toBe(true);

    // Expected sections
    expect(result.plainText).toContain("SecureFlow Pull Request Security Report");
    expect(result.plainText).toContain("Summary");
    expect(result.plainText).toContain("Decisions (Policy Gates & Triage)");
    expect(result.plainText).toContain("Findings by Severity & Remediation");

    // Summary & severity counts
    expect(result.severityCounts).toEqual({
      CRITICAL: 1,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 1,
      INFO: 0,
    });
    expect(result.plainText).toContain("Latest Gate Decision: BLOCK");
    expect(result.plainText).toContain("CRITICAL Severity (1)");
    expect(result.plainText).toContain("LOW Severity (1)");
    expect(result.plainText).toContain("FALSE_POSITIVE");

    // Critical finding appears before Low finding in Findings section
    const critIdx = result.plainText.indexOf("1. [CRITICAL] SECRET");
    const lowIdx = result.plainText.indexOf("2. [LOW] MISCONFIG");
    expect(critIdx).toBeGreaterThan(-1);
    expect(lowIdx).toBeGreaterThan(critIdx);

    // Raw secrets never appear anywhere in the PDF text or binary stream
    expect(result.plainText).not.toContain(rawSecret);
    expect(result.plainText).not.toContain(dbPassword);
    expect(rawPdf).not.toContain(rawSecret);
    expect(rawPdf).not.toContain(dbPassword);
    expect(result.plainText).toContain(REDACTION_PLACEHOLDER);
  });

  it("handles PRs with zero findings and zero scans gracefully", () => {
    const result = buildPrPdfReport({
      pullRequest: {
        id: "pr-empty",
        prNumber: 7,
        title: "Docs tweak",
        state: "MERGED",
        status: "PASS",
        repositoryFullName: "acme/docs",
        createdAt: new Date("2026-12-01T00:00:00Z"),
      },
      scans: [],
      findings: [],
    });

    expect(result.pdf.toString("latin1").startsWith("%PDF-1.4\n")).toBe(true);
    expect(result.plainText).toContain("No scan results recorded");
    expect(result.plainText).toContain(
      "No security findings were detected in the latest scan of this pull request.",
    );
  });

  it("sanitizes generated PDF attachment filenames", () => {
    const name = sanitizePrReportFilename(
      "acme/Payments_API",
      42,
      new Date("2026-12-11T00:00:00Z"),
    );
    expect(name).toBe("secureflow-acme-payments-api-pr-42-report-2026-12-11.pdf");
  });
});
