import { describe, expect, it } from "vitest";
import { buildCliSarifReport, evaluateCliGate } from "./cli-sarif-gate";

describe("cli-sarif-gate (#2788)", () => {
  it("negotiates exit code 0 vs 1 against fail-on thresholds and baseline suppressions", () => {
    const findings = [
      { type: "XSS", severity: "HIGH", fingerprint: "fp-suppressed" },
      { type: "Info", severity: "MEDIUM", fingerprint: "fp-medium" },
    ];

    const failHigh = evaluateCliGate({ findings, failOn: "high" });
    expect(failHigh.exitCode).toBe(1);
    expect(failHigh.violationCount).toBe(1);

    const passSuppressed = evaluateCliGate({
      findings,
      failOn: "high",
      suppressedFingerprints: new Set(["fp-suppressed"]),
    });
    expect(passSuppressed.exitCode).toBe(0);
    expect(passSuppressed.passed).toBe(true);
    expect(passSuppressed.unsuppressedFindings).toHaveLength(1);
  });

  it("emits valid SARIF 2.1.0 structure with physicalLocation and partialFingerprints", () => {
    const sarif = buildCliSarifReport({
      findings: [
        {
          type: "SQL Injection",
          severity: "CRITICAL",
          cwe: "CWE-89",
          description: "Unsanitized SQL query",
          fileLocation: "src\\db\\users.ts",
          lineStart: 42,
          dynamicFingerprint: "dyn-89",
        },
      ],
    });

    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0].tool.driver.rules).toHaveLength(1);
    expect(sarif.runs[0].results[0]).toMatchObject({
      ruleId: "CWE-89",
      level: "error",
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: "src/db/users.ts" },
            region: { startLine: 42 },
          },
        },
      ],
      partialFingerprints: { primaryLocationLineHash: "dyn-89" },
    });
  });
});
