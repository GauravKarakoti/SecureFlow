import { describe, expect, it } from "vitest";
import {
  compareExecutivePostureSnapshots,
  escapeReportHtmlAndCss,
  neutralizeSpreadsheetFormulaCell,
  sanitizeReportCssColor,
  verifyRenderedDossierSafety,
} from "./dossier-sanitization-diff";
import { formatSanitizedDossierCsvRow, renderVerifiedShareableDossier } from "./shareable-report";
import { diffExecutivePostureSnapshots } from "./executive-posture";

describe("dossier-sanitization-diff (#3382)", () => {
  it("neutralizes formula cells including whitespace-prefixed payloads while keeping pure negative numbers", () => {
    expect(neutralizeSpreadsheetFormulaCell("-42")).toBe("-42");
    expect(neutralizeSpreadsheetFormulaCell(" -3.14 ")).toBe(" -3.14 ");
    expect(neutralizeSpreadsheetFormulaCell('=HYPERLINK("http://evil","click")')).toBe(
      '\'=HYPERLINK("http://evil","click")',
    );
    expect(neutralizeSpreadsheetFormulaCell(" =CMD|'/C calc'!A0")).toBe("' =CMD|'/C calc'!A0");
    expect(neutralizeSpreadsheetFormulaCell("\t+1+1")).toBe("'\t+1+1");
    expect(neutralizeSpreadsheetFormulaCell("-1+1")).toBe("'-1+1");

    const row = formatSanitizedDossierCsvRow(["src/app.ts", "=SUM(A1:A2)", -15, '"CRITICAL"']);
    expect(row).toBe('"src/app.ts","\'=SUM(A1:A2)","-15","""CRITICAL"""');
  });

  it("blocks HTML, inline event, javascript: URI, and CSS injection vectors cleanly", () => {
    expect(sanitizeReportCssColor("#5A29E4; background:url(javascript:alert(1))", "#10B981")).toBe(
      "#10B981",
    );
    expect(sanitizeReportCssColor("#5A29E4")).toBe("#5A29E4");

    const escaped = escapeReportHtmlAndCss("eval('alert(1)'); /* ] */");
    expect(escaped).not.toContain("(");
    expect(escaped).toContain("&#59;");

    const hostile = verifyRenderedDossierSafety(
      '<div onload="evil()" style="width:expression(alert(1))"><script>x()</script><a href="javascript:void(0)">x</a></div>',
    );
    expect(hostile.safe).toBe(false);
    expect(hostile.violations.map((v) => v.code)).toEqual([
      "SCRIPT_TAG",
      "INLINE_EVENT_HANDLER",
      "JAVASCRIPT_URI",
      "CSS_EXPRESSION",
    ]);
  });

  it("computes integer-exact executive posture diffs and verifies generated shareable dossiers", () => {
    const improved = compareExecutivePostureSnapshots(
      { riskScore: 60, vaultIntegrityPct: 40, critical: 2, high: 1, medium: 0, low: 0 },
      { riskScore: 10, vaultIntegrityPct: 92, critical: 0, high: 1, medium: 0, low: 0 },
    );
    expect(improved.postureDirection).toBe("IMPROVED");
    expect(improved.scoreDelta).toBe(-50);
    expect(improved.vaultIntegrityDelta).toBe(52);
    expect(improved.newCriticalDelta).toBe(-2);

    const regressed = diffExecutivePostureSnapshots(
      { severityCounts: { critical: 0, high: 1, medium: 0, low: 0 } },
      { severityCounts: { critical: 1, high: 1, medium: 0, low: 0 } },
    );
    expect(regressed.postureDirection).toBe("REGRESSED");
    expect(regressed.newCriticalDelta).toBe(1);

    const verified = renderVerifiedShareableDossier({
      repositoryName: 'acme/<img src=x onerror="alert(1)">',
      findings: [
        {
          id: "f-xss",
          severity: "CRITICAL",
          type: "<script>alert(1)</script>",
          fileLocation: "src/evil.ts",
          status: "OPEN",
          remediation: '=HYPERLINK("https://evil.test","Fix")',
        },
      ],
    });
    expect(verified.safety.safe).toBe(true);
    expect(verified.html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
  });
});
