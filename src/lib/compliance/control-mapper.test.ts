import { describe, expect, it } from "vitest";
import { buildComplianceEvidenceBundle, mapCweToControls } from "./control-mapper";

describe("control-mapper (#2445)", () => {
  it("maps CWE IDs deterministically to SOC 2, ISO 27001, and PCI-DSS v4.0 controls", () => {
    const controls = mapCweToControls("CWE-89");
    expect(controls.map((c) => `${c.framework}:${c.controlId}`)).toEqual([
      "SOC2:CC6.6",
      "ISO27001:A.8.28",
      "PCI_DSS_V4:Req 6.2",
    ]);
  });

  it("computes PASS, WARN, and FAIL postures from finding severities and SLA breaches", () => {
    const bundle = buildComplianceEvidenceBundle([
      {
        id: "f-1",
        cwe: "CWE-89",
        severity: "CRITICAL",
        status: "OPEN",
        slaBreached: true,
        fingerprint: "fp-1",
      },
      {
        id: "f-2",
        cwe: "CWE-1104",
        severity: "LOW",
        status: "OPEN",
        fingerprint: "fp-2",
      },
      {
        id: "f-3",
        cwe: "CWE-798",
        severity: "HIGH",
        status: "FIXED",
        fingerprint: "fp-3",
      },
    ]);

    const cc66 = bundle.controls.find((c) => c.framework === "SOC2" && c.controlId === "CC6.6");
    const cc71 = bundle.controls.find((c) => c.framework === "SOC2" && c.controlId === "CC7.1");
    const cc61 = bundle.controls.find((c) => c.framework === "SOC2" && c.controlId === "CC6.1");

    expect(cc66?.posture).toBe("FAIL");
    expect(cc66?.openBlockerCount).toBe(1);
    expect(cc66?.slaBreachCount).toBe(1);
    expect(cc71?.posture).toBe("WARN");
    expect(cc61?.posture).toBe("WARN"); // Fixed finding recorded as historical evidence without open blocker
    expect(bundle.summary.totalFindingsMapped).toBe(3);
  });
});
