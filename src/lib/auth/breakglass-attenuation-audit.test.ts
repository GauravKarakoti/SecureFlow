import { describe, expect, it } from "vitest";
import {
  auditTokenScopeAttenuation,
  evaluateBreakGlassRoleElevation,
} from "./breakglass-attenuation-audit";
import { validateDelegatedGrantWithDiff } from "./delegation-validator";
import {
  authorizeBreakGlassTokenElevation,
  issueAttenuatedDelegatedTokenScopesWithAudit,
} from "./api-token";

describe("breakglass-attenuation-audit (#3394)", () => {
  it("fails closed on case/whitespace self-approvals, empty tickets, excessive TTLs, and reverts on expiry", () => {
    const t0 = 1_000_000;
    const selfAttempt = evaluateBreakGlassRoleElevation({
      requesterId: " Alice ",
      approverId: "alice",
      baselineRole: "TRIAGER",
      targetRole: "SECURITY_LEAD",
      ticketRef: "",
      justification: "ok",
      requestedTtlMs: 10 * 3600 * 1000,
      maxAllowedTtlMs: 4 * 3600 * 1000,
      nowMs: t0,
    });

    expect(selfAttempt.approved).toBe(false);
    expect(selfAttempt.active).toBe(false);
    expect(selfAttempt.effectiveRole).toBe("TRIAGER");
    expect(selfAttempt.rejectionReasons).toEqual(
      expect.arrayContaining([
        "SELF_APPROVAL_DENIED",
        "MISSING_TICKET_REF",
        "INSUFFICIENT_JUSTIFICATION",
        "TTL_EXCEEDS_CEILING",
      ]),
    );

    const active = evaluateBreakGlassRoleElevation({
      requesterId: "alice",
      approverId: "sec-lead-bob",
      baselineRole: "TRIAGER",
      targetRole: "SECURITY_LEAD",
      ticketRef: "INC-2026-991",
      justification: "Emergency customer secret exposure triage",
      requestedTtlMs: 30 * 60 * 1000,
      grantedAtMs: t0,
      nowMs: t0 + 10 * 60 * 1000,
    });
    expect(active.approved).toBe(true);
    expect(active.active).toBe(true);
    expect(active.effectiveRole).toBe("SECURITY_LEAD");

    // Once past expiresAtMs, effectiveRole cleanly reverts to baselineRole
    const expired = evaluateBreakGlassRoleElevation({
      requesterId: "alice",
      approverId: "sec-lead-bob",
      baselineRole: "TRIAGER",
      targetRole: "SECURITY_LEAD",
      ticketRef: "INC-2026-991",
      justification: "Emergency customer secret exposure triage",
      requestedTtlMs: 30 * 60 * 1000,
      grantedAtMs: t0,
      nowMs: t0 + 40 * 60 * 1000,
    });
    expect(expired.active).toBe(false);
    expect(expired.revertedToBaseline).toBe(true);
    expect(expired.effectiveRole).toBe("TRIAGER");
    expect(expired.rejectionReasons).toContain("GRANT_EXPIRED");
  });

  it("audits parent-vs-child scope attenuation isolating granted, dropped, escalated, and wildcard scopes", () => {
    const audit = auditTokenScopeAttenuation({
      parentScopes: ["scans:read", "findings:read"],
      requestedScopes: ["repo:acme/web:scans:read", "scans:write", "*", "admin:root"],
      validScopeCatalog: ["scans:read", "scans:write", "findings:read", "admin:root"],
    });

    expect(audit.clean).toBe(false);
    expect(audit.grantedScopes).toEqual(["repo:acme/web:scans:read"]);
    expect(audit.droppedFromParentScopes).toEqual(["findings:read"]);
    expect(audit.deniedEscalationScopes).toEqual(["scans:write", "admin:root"]);
    expect(audit.unrecognizedScopes).toEqual(["*"]);
  });

  it("integrates runtime audits into delegation-validator and api-token", () => {
    const now = new Date("2026-12-30T10:00:00.000Z");
    const delegated = validateDelegatedGrantWithDiff(
      {
        parentRole: "ADMIN",
        parentScopes: ["scans:read", "findings:read"],
        parentExpiresAt: new Date("2026-12-31T10:00:00.000Z"),
        requestedRole: "TRIAGER",
        requestedScopes: ["scans:read", "admin:write"],
        requestedExpiresAt: new Date("2026-12-30T18:00:00.000Z"),
        now,
      },
      { validScopeCatalog: ["scans:read", "findings:read", "admin:write"] },
    );
    expect(delegated.valid).toBe(false);
    expect(delegated.scopeAudit.grantedScopes).toEqual(["scans:read"]);
    expect(delegated.scopeAudit.deniedEscalationScopes).toEqual(["admin:write"]);

    const issuedWithAudit = issueAttenuatedDelegatedTokenScopesWithAudit({
      parentRole: "ADMIN",
      parentScopes: ["scans:read", "findings:read"],
      parentExpiresAt: new Date("2026-12-31T10:00:00.000Z"),
      requestedRole: "TRIAGER",
      requestedScopes: ["scans:read"],
      requestedExpiresAt: new Date("2026-12-30T12:00:00.000Z"),
      now,
    });
    expect(issuedWithAudit.valid).toBe(true);
    expect(issuedWithAudit.scopeAudit.droppedFromParentScopes).toEqual(["findings:read"]);

    const emergency = authorizeBreakGlassTokenElevation({
      requesterId: "alice",
      approverId: "bob-lead",
      baselineRole: "TRIAGER",
      targetRole: "SECURITY_LEAD",
      ticketRef: "INC-404",
      justification: "Mitigating active P0 credential leak on repo-prod",
      requestedTtlMs: 3600_000,
    });
    expect(emergency.active).toBe(true);
    expect(emergency.effectiveRole).toBe("SECURITY_LEAD");
  });
});
