import { describe, expect, it } from "vitest";
import { assessComplianceControlFreshness } from "./control-mapper";
import { auditDossierEvidenceAndProvenance } from "./auditor-exporter";

describe("evidence-freshness-linker", () => {
  const now = 1_700_000_000_000;

  it("classifies FRESH, STALE, and MISSING_EVIDENCE controls via control-mapper", () => {
    const bundle = assessComplianceControlFreshness(
      [{ id: "f1", cwe: "CWE-89", severity: "HIGH", fingerprint: "fp-1" }],
      [
        { controlId: "CC6.6", collectedAtMs: now - 5 * 24 * 60 * 60 * 1000 },
        { controlId: "CC6.1", collectedAtMs: now - 45 * 24 * 60 * 60 * 1000 },
      ],
      { frameworks: ["SOC2"], maxAgeMs: 30 * 24 * 60 * 60 * 1000, nowMs: now },
    );

    const byId = new Map(bundle.freshness.map((a) => [a.controlId, a.status]));
    expect(byId.get("CC6.6")).toBe("FRESH");
    expect(byId.get("CC6.1")).toBe("STALE");
    expect(byId.get("CC7.1")).toBe("MISSING_EVIDENCE");
  });

  it("links SARIF findings with VEX statements and flags orphaned/unjustified entries", () => {
    const report = auditDossierEvidenceAndProvenance(
      [
        { id: "f1", fingerprint: "fp-1", severity: "CRITICAL" },
        { id: "f2", fingerprint: "fp-2", severity: "HIGH" },
      ],
      [
        { id: "vex-1", findingFingerprint: "fp-1", status: "not_affected" },
        { id: "vex-orphan", findingFingerprint: "fp-missing", status: "fixed" },
      ],
      ["CC6.1"],
      [{ controlId: "CC6.1", collectedAtMs: now - 1000 }],
      { nowMs: now },
    );

    expect(report.provenance.linkedPairs).toHaveLength(1);
    expect(report.provenance.orphanedVexIds).toEqual(["vex-orphan"]);
    expect(report.provenance.unjustifiedHighFindingIds).toEqual(["f2"]);
    expect(report.freshness[0].status).toBe("FRESH");
  });
});
