import { describe, expect, it } from "vitest";
import {
  buildExecutivePostureSummary,
  escapeReportHtml,
  renderExecutivePostureHtml,
} from "./executive-posture";
import { generateExecutivePostureReport } from "./shareable-report";

describe("executive-posture (#2866)", () => {
  it("escapes untrusted HTML/XSS payloads in repo names and CWE labels", () => {
    expect(escapeReportHtml(`<script>alert("xss")</script>`)).toBe(
      "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;",
    );

    const { summary, html } = renderExecutivePostureHtml({
      repositoryName: `org/<img src=x onerror=alert(1)>`,
      findings: [
        { type: "SQLi", severity: "CRITICAL", cwe: "CWE-89" },
        { type: "SQLi", severity: "HIGH", cwe: "CWE-89" },
        { type: "XSS", severity: "MEDIUM", cwe: "CWE-79" },
      ],
    });

    expect(summary.grade).toBe("F");
    expect(summary.topCweHotspots[0]).toEqual({
      cwe: "CWE-89",
      count: 2,
      highestSeverity: "CRITICAL",
    });
    expect(html).not.toContain("<img");
    expect(html).toContain("&lt;img src=x onerror=alert(1)&gt;");
  });

  it("handles zero-finding repositories cleanly and integrates with shareable-report", () => {
    const empty = buildExecutivePostureSummary({
      repositoryName: "org/clean-repo",
      findings: [],
    });
    expect(empty.grade).toBe("A+");
    expect(empty.totalFindings).toBe(0);

    const report = generateExecutivePostureReport({
      repositoryName: "org/clean-repo",
      findings: [],
    });
    expect(report.summary.grade).toBe("A+");
    expect(report.executiveHtml).toContain("Grade A+");
    expect(report.executiveHtml).toContain("org/clean-repo");
    expect(report.html).toContain("<!DOCTYPE html>");
  });

  it("defaults missing repositoryName when generating an executive posture report", () => {
    const report = generateExecutivePostureReport({
      findings: [],
    });
    expect(report.summary.repositoryName).toBe("Unknown Repository");
    expect(report.executiveHtml).toContain("Unknown Repository");
  });
});
