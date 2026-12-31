import { describe, expect, it } from "vitest";
import { deduplicateCrossPassWithSeverityPreservation } from "./cross-pass-dedup";
import { auditBreakglassOverrideRequest } from "./breakglass-override";

describe("dedup-breakglass-guard", () => {
  it("preserves highest severity and merged sources across cross-pass findings", () => {
    const res = deduplicateCrossPassWithSeverityPreservation([
      {
        fileLocation: "src/db.ts",
        lineNumber: 10,
        severity: "MEDIUM",
        cweId: "CWE-89",
        source: "llm",
        complianceTags: ["SOC2"],
      },
      {
        fileLocation: "src/db.ts",
        lineNumber: 11,
        severity: "CRITICAL",
        cweId: "CWE-89",
        source: "deterministic",
        complianceTags: ["PCI_DSS"],
      },
    ]);

    expect(res.findings).toHaveLength(1);
    const first = res.findings[0] as (typeof res.findings)[number] & {
      crossPassMeta?: { mergedSources: string[] };
    };
    expect(first.severity).toBe("CRITICAL");
    expect(first.crossPassMeta?.mergedSources).toEqual(["deterministic", "llm"]);
    expect(first.complianceTags?.sort()).toEqual(["PCI_DSS", "SOC2"]);
  });

  it("enforces ticket ID, minimum justification, bounded TTL, and expiry on breakglass overrides", () => {
    const t0 = 1_700_000_000_000;

    expect(
      auditBreakglassOverrideRequest({
        ticketId: "",
        reason: "Urgent hotfix for production outage",
        grantedAtMs: t0,
        expiresAtMs: t0 + 3600_000,
        nowMs: t0 + 1000,
      }).code,
    ).toBe("MISSING_TICKET_ID");

    expect(
      auditBreakglassOverrideRequest({
        ticketId: "INC-101",
        reason: "short",
        grantedAtMs: t0,
        expiresAtMs: t0 + 3600_000,
        nowMs: t0 + 1000,
      }).code,
    ).toBe("INSUFFICIENT_REASON");

    expect(
      auditBreakglassOverrideRequest({
        ticketId: "INC-101",
        reason: "Production rollback window approved by SecOps",
        grantedAtMs: t0,
        expiresAtMs: t0 + 10 * 3600_000,
        nowMs: t0 + 1000,
      }).code,
    ).toBe("TTL_EXCEEDS_MAX");

    expect(
      auditBreakglassOverrideRequest({
        ticketId: "INC-101",
        reason: "Production rollback window approved by SecOps",
        grantedAtMs: t0,
        expiresAtMs: t0 + 3600_000,
        nowMs: t0 + 3600_001,
      }).code,
    ).toBe("EXPIRED");

    expect(
      auditBreakglassOverrideRequest({
        ticketId: "INC-101",
        reason: "Production rollback window approved by SecOps",
        grantedAtMs: t0,
        expiresAtMs: t0 + 3600_000,
        nowMs: t0 + 60_000,
      }),
    ).toEqual({ valid: true, code: "VALID", remainingMs: 3540_000 });
  });
});
