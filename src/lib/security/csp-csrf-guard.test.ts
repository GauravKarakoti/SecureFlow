import { describe, expect, it } from "vitest";
import { validateAndBuildStrictCspHeader } from "./csp-headers";
import { verifyOriginBoundCsrf } from "./csrf";
import { buildSessionBoundCsrfToken } from "./csp-csrf-guard";

describe("csp-csrf-guard", () => {
  it("validates CSP nonce entropy and rejects unsafe directives", () => {
    const weakNonce = validateAndBuildStrictCspHeader({ nonce: "short" });
    expect(weakNonce.valid).toBe(false);
    expect(weakNonce.reason).toBe("NONCE_TOO_SHORT");

    const unsafeSrc = validateAndBuildStrictCspHeader({
      nonce: "ABCDEFGHIJKLMNOPQRSTUV",
      connectSrc: ["'unsafe-eval'"],
    });
    expect(unsafeSrc.valid).toBe(false);
    expect(unsafeSrc.reason).toBe("UNSAFE_SOURCE_BLOCKED");

    const ok = validateAndBuildStrictCspHeader({
      nonce: "ABCDEFGHIJKLMNOPQRSTUV",
      connectSrc: ["https://api.example.com"],
    });
    expect(ok.valid).toBe(true);
    expect(ok.csp).toContain("object-src 'none'");
    expect(ok.csp).toContain("frame-ancestors 'none'");
    expect(ok.csp).toContain("'strict-dynamic'");
  });

  it("verifies Origin-bound double-submit CSRF tokens in constant time", () => {
    const secret = "csrf-hmac-signing-secret-3295";
    const token = buildSessionBoundCsrfToken("randNonce123", "sess-1", secret);

    expect(
      verifyOriginBoundCsrf({
        cookieToken: token,
        headerToken: token,
        origin: "https://app.secureflow.dev",
        expectedOrigin: "https://app.secureflow.dev",
        sessionId: "sess-1",
        secret,
      }),
    ).toEqual({ valid: true, reason: "VALID" });

    expect(
      verifyOriginBoundCsrf({
        cookieToken: token,
        headerToken: token,
        origin: "https://evil.example.com",
        expectedOrigin: "https://app.secureflow.dev",
        sessionId: "sess-1",
        secret,
      }),
    ).toEqual({ valid: false, reason: "ORIGIN_MISMATCH" });

    expect(
      verifyOriginBoundCsrf({
        cookieToken: token,
        headerToken: token,
        origin: "https://app.secureflow.dev",
        expectedOrigin: "https://app.secureflow.dev",
        sessionId: "sess-OTHER",
        secret,
      }),
    ).toEqual({ valid: false, reason: "INVALID_SESSION_BINDING" });
  });
});
