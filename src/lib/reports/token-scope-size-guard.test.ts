import { describe, expect, it } from "vitest";
import { signReportToken, verifyReportTokenStrict } from "./report-token";
import { buildBoundedPrPdfReport, renderBoundedPrHtmlSummary } from "./pr-pdf-report";
import {
  boundExportFindings,
  escapeReportHtml,
  guardReportHtmlSize,
} from "./token-scope-size-guard";

const SECRET = "super-secret-signing-key-3114";

describe("token-scope-size-guard", () => {
  it("verifies strict scope, reportId, and repositoryId bindings and rejects mismatches", () => {
    const now = 1_700_000_000_000;
    const token = signReportToken(
      {
        reportId: "rep-100",
        scope: "READ_REPORT",
        repositoryId: "repo-abc",
        ttlSeconds: 300,
        nowMs: now,
      },
      SECRET,
    );

    expect(
      verifyReportTokenStrict(token, SECRET, {
        requiredScope: "READ_REPORT",
        requiredReportId: "rep-100",
        requiredRepositoryId: "repo-abc",
        nowMs: now + 10_000,
      }).valid,
    ).toBe(true);

    expect(
      verifyReportTokenStrict(token, SECRET, {
        requiredScope: "AUDITOR_DOSSIER",
        nowMs: now + 10_000,
      }),
    ).toEqual({ valid: false, reason: "SCOPE_MISMATCH" });

    expect(
      verifyReportTokenStrict(token, SECRET, {
        requiredReportId: "rep-999",
        nowMs: now + 10_000,
      }),
    ).toEqual({ valid: false, reason: "RESOURCE_MISMATCH" });

    expect(
      verifyReportTokenStrict(token, SECRET, {
        requiredRepositoryId: "repo-other",
        nowMs: now + 10_000,
      }),
    ).toEqual({ valid: false, reason: "REPOSITORY_MISMATCH" });

    expect(
      verifyReportTokenStrict(token, SECRET, {
        nowMs: now + 400_000,
      }),
    ).toEqual({ valid: false, reason: "EXPIRED" });

    expect(
      verifyReportTokenStrict(`${token}tamper`, SECRET, {
        nowMs: now + 10_000,
      }),
    ).toEqual({ valid: false, reason: "INVALID_SIGNATURE" });
  });

  it("prioritizes CRITICAL/HIGH findings when bounding export size", () => {
    const findings = [
      { id: "1", severity: "LOW" },
      { id: "2", severity: "CRITICAL" },
      { id: "3", severity: "INFO" },
      { id: "4", severity: "HIGH" },
    ];
    const bounded = boundExportFindings(findings, 2);
    expect(bounded.findings.map((f) => f.severity)).toEqual(["CRITICAL", "HIGH"]);
    expect(bounded.truncatedCount).toBe(2);
    expect(bounded.totalCount).toBe(4);
  });

  it("escapes HTML entities and enforces byte budget in guardReportHtmlSize", () => {
    expect(escapeReportHtml(`<script>alert("xss")</script>`)).toBe(
      "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;",
    );

    const longHtml = `<div>${"A".repeat(400)}</div>`;
    const guarded = guardReportHtmlSize(longHtml, 160);
    expect(guarded.truncated).toBe(true);
    expect(guarded.byteLength).toBeLessThanOrEqual(160);
    expect(guarded.html).toContain("truncated");
  });

  it("wires buildBoundedPrPdfReport and renderBoundedPrHtmlSummary into pr-pdf-report", () => {
    const input = {
      pullRequest: {
        id: "pr-1",
        prNumber: 42,
        title: `<img src=x onerror=alert(1)> Security Fix`,
        status: "OPEN",
        repositoryFullName: "GauravKarakoti/SecureFlow",
        createdAt: new Date("2026-01-01T00:00:00Z"),
      },
      scans: [],
      findings: [
        {
          id: "f1",
          type: "LOW_RULE",
          severity: "LOW",
          fileLocation: "src/a.ts",
          fingerprint: "fp1",
        },
        {
          id: "f2",
          type: "SQLI",
          severity: "CRITICAL",
          fileLocation: "src/b.ts",
          fingerprint: "fp2",
        },
      ],
    };

    const pdfBounded = buildBoundedPrPdfReport(input, { maxFindings: 1 });
    expect(pdfBounded.truncatedCount).toBe(1);
    expect(pdfBounded.totalCount).toBe(2);
    expect(pdfBounded.pdf.byteLength).toBeGreaterThan(0);

    const htmlSummary = renderBoundedPrHtmlSummary(input, { maxFindings: 1, maxBytes: 4096 });
    expect(htmlSummary.html).toContain("&lt;img src=x onerror=alert(1)&gt;");
    expect(htmlSummary.html).toContain("SQLI");
    expect(htmlSummary.html).not.toContain("LOW_RULE");
  });
});
