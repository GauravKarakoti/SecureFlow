import { describe, expect, it } from "vitest";
import { NextRequest } from "next/server";
import { evaluateStepUpClearancePolicy, resolveTrustedProxyOrigin } from "./proxy-clearance-guard";
import { ClearanceLevel, requireFreshStepUpClearance } from "./clearance";
import { validateTrustedRequestOrigin } from "./validate";

describe("proxy-clearance-guard (#3376)", () => {
  it("extracts trusted right-boundary proxy origin and rejects host smuggling & invalid schemes", () => {
    const trusted = resolveTrustedProxyOrigin({
      headers: {
        "x-forwarded-host": "spoofed.attacker.com, app.secureflow.dev",
        "x-forwarded-proto": "http, https",
      },
      allowedHosts: ["app.secureflow.dev"],
      trustProxyHops: 1,
    });
    expect(trusted.trusted).toBe(true);
    expect(trusted.origin).toBe("https://app.secureflow.dev");

    const smuggled = resolveTrustedProxyOrigin({
      headers: {
        "x-forwarded-host": "app.secureflow.dev@evil.com",
        "x-forwarded-proto": "https",
      },
      allowedHosts: ["app.secureflow.dev"],
    });
    expect(smuggled.trusted).toBe(false);
    expect(smuggled.rejectionReason).toBe("INVALID_HOST");

    const javascriptScheme = resolveTrustedProxyOrigin({
      headers: {
        "x-forwarded-host": "app.secureflow.dev",
        "x-forwarded-proto": "javascript",
      },
      allowedHosts: ["app.secureflow.dev"],
    });
    expect(javascriptScheme.trusted).toBe(false);
    expect(javascriptScheme.rejectionReason).toBe("INVALID_PROTOCOL");

    const crlf = resolveTrustedProxyOrigin({
      headers: {
        "x-forwarded-host": "app.secureflow.dev\r\nX-Evil: 1",
      },
      allowedHosts: ["app.secureflow.dev"],
    });
    expect(crlf.trusted).toBe(false);
    expect(crlf.rejectionReason).toBe("HEADER_INJECTION");
  });

  it("denies stale downgraded ADMIN JWT claims and enforces MFA step-up recency", () => {
    const nowMs = 10_000_000;
    const stale = evaluateStepUpClearancePolicy({
      sessionClearance: ClearanceLevel.ADMIN,
      requiredClearance: ClearanceLevel.ADMIN,
      sessionIssuedAtMs: nowMs - 60_000,
      roleUpdatedAtMs: nowMs - 10_000,
      lastMfaAtMs: nowMs - 5_000,
      nowMs,
    });
    expect(stale.allowed).toBe(false);
    expect(stale.code).toBe("STALE_SESSION_CLAIMS");

    const expiredStepUp = evaluateStepUpClearancePolicy({
      sessionClearance: ClearanceLevel.SECURITY_LEAD,
      requiredClearance: ClearanceLevel.SECURITY_LEAD,
      sessionIssuedAtMs: nowMs - 5_000,
      roleUpdatedAtMs: nowMs - 500_000,
      lastMfaAtMs: nowMs - 20 * 60_000,
      maxStepUpAgeMs: 15 * 60_000,
      nowMs,
    });
    expect(expiredStepUp.allowed).toBe(false);
    expect(expiredStepUp.code).toBe("STEP_UP_REQUIRED");

    const valid = evaluateStepUpClearancePolicy({
      sessionClearance: ClearanceLevel.ADMIN,
      requiredClearance: ClearanceLevel.SECURITY_LEAD,
      sessionIssuedAtMs: nowMs - 5_000,
      roleUpdatedAtMs: nowMs - 100_000,
      lastMfaAtMs: nowMs - 60_000,
      maxStepUpAgeMs: 15 * 60_000,
      nowMs,
    });
    expect(valid.allowed).toBe(true);
    expect(valid.code).toBe("ALLOWED");
  });

  it("integrates runtime guards in clearance and validate middleware", async () => {
    const nowMs = 5_000_000;
    const okClearance = requireFreshStepUpClearance(
      { user: { id: "sec-lead", roles: ["SECURITY_LEAD"] } },
      {
        requiredClearance: ClearanceLevel.SECURITY_LEAD,
        sessionIssuedAtMs: nowMs - 2_000,
        roleUpdatedAtMs: nowMs - 100_000,
        lastMfaAtMs: nowMs - 10_000,
        nowMs,
      },
    );
    expect(okClearance.allowed).toBe(true);

    const untrustedReq = new NextRequest("https://app.secureflow.dev/api/admin", {
      headers: {
        "x-forwarded-host": "evil.attacker.example",
        "x-forwarded-proto": "https",
      },
    });
    const blocked = validateTrustedRequestOrigin(untrustedReq, {
      allowedHosts: ["app.secureflow.dev"],
    });
    expect(blocked.ok).toBe(false);
    if (!blocked.ok) {
      expect(blocked.response.status).toBe(403);
    }

    const trustedReq = new NextRequest("https://app.secureflow.dev/api/admin", {
      headers: {
        host: "app.secureflow.dev",
        "x-forwarded-proto": "https",
      },
    });
    const allowed = validateTrustedRequestOrigin(trustedReq, {
      allowedHosts: ["app.secureflow.dev"],
    });
    expect(allowed.ok).toBe(true);
    if (allowed.ok) {
      expect(allowed.origin).toBe("https://app.secureflow.dev");
    }
  });
});
