import { describe, expect, it } from "vitest";
import { signReportToken, verifyReportToken } from "./report-token";
import { signReportToken as signViaShareableReport } from "./shareable-report";

const TEST_SECRET = "super-secret-signing-key-32bytes!!";

describe("HMAC-Signed Shareable Report Token (#2325)", () => {
  it("signs and verifies a valid report token with scope and repositoryId", () => {
    const nowMs = 1_700_000_000_000;
    const token = signViaShareableReport(
      {
        reportId: "rpt-123",
        scope: "AUDITOR_DOSSIER",
        repositoryId: "repo-9",
        ttlSeconds: 600,
        nowMs,
      },
      TEST_SECRET,
    );

    const verified = verifyReportToken(token, TEST_SECRET, {
      requiredScope: "AUDITOR_DOSSIER",
      nowMs: nowMs + 60_000,
    });
    expect(verified.valid).toBe(true);
    expect(verified.payload).toMatchObject({
      reportId: "rpt-123",
      scope: "AUDITOR_DOSSIER",
      repositoryId: "repo-9",
    });
  });

  it("rejects tampered signatures, expired tokens, and scope mismatches", () => {
    const nowMs = 1_700_000_000_000;
    const token = signReportToken(
      { reportId: "rpt-456", scope: "READ_REPORT", ttlSeconds: 120, nowMs },
      TEST_SECRET,
    );

    // Tamper signature
    const [payloadPart, sigPart] = token.split(".");
    const tampered = `${payloadPart}.${sigPart.slice(0, -1)}${sigPart.endsWith("A") ? "B" : "A"}`;
    expect(verifyReportToken(tampered, TEST_SECRET, { nowMs })).toEqual({
      valid: false,
      reason: "invalid_signature",
    });

    // Expired token
    expect(verifyReportToken(token, TEST_SECRET, { nowMs: nowMs + 121_000 })).toEqual({
      valid: false,
      reason: "expired_token",
    });

    // Scope mismatch
    expect(
      verifyReportToken(token, TEST_SECRET, {
        requiredScope: "EXPORT_JSON",
        nowMs,
      }),
    ).toEqual({
      valid: false,
      reason: "scope_mismatch",
    });
  });
});
