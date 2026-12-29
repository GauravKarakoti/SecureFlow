import crypto from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  evaluateIdleSlidingSessionWindow,
  verifyOidcTokenTemporalClaims,
  verifySamlAssertionWindow,
} from "./sso-session-ceiling";
import { evaluateSessionSlidingWindow } from "./idle-timeout";
import { createSignedSamlResponseForTest, verifySamlAssertion } from "./sso";

describe("SAML/OIDC SSO assertion clock-skew verifier & idle-session sliding-window guard", () => {
  it("validates SAML NotBefore/NotOnOrAfter windows with skew bounds and rejects inverted windows", () => {
    const now = Date.UTC(2026, 5, 1, 12, 0, 0);

    expect(
      verifySamlAssertionWindow({
        notBeforeRaw: new Date(now - 60_000).toISOString(),
        notOnOrAfterRaw: new Date(now + 120_000).toISOString(),
        nowMs: now,
      }).valid,
    ).toBe(true);

    expect(
      verifySamlAssertionWindow({
        notBeforeRaw: new Date(now + 120_000).toISOString(),
        notOnOrAfterRaw: new Date(now + 60_000).toISOString(),
        nowMs: now,
      }).reasonCode,
    ).toBe("INVERTED_WINDOW");

    expect(
      verifySamlAssertionWindow({
        notBeforeRaw: "not-a-timestamp",
        nowMs: now,
      }).reasonCode,
    ).toBe("MALFORMED_TIMESTAMP");

    expect(
      verifySamlAssertionWindow({
        notBeforeRaw: new Date(now - 600_000).toISOString(),
        notOnOrAfterRaw: new Date(now - 400_000).toISOString(),
        nowMs: now,
        maxSkewMs: 60_000,
      }).reasonCode,
    ).toBe("EXPIRED");
  });

  it("validates OIDC exp, nbf, future iat skew, and maxTokenLifetimeSeconds", () => {
    const nowSec = 1_760_000_000;

    expect(
      verifyOidcTokenTemporalClaims({
        exp: nowSec + 300,
        nbf: nowSec - 10,
        iat: nowSec - 10,
        nowSeconds: nowSec,
      }).valid,
    ).toBe(true);

    expect(
      verifyOidcTokenTemporalClaims({
        exp: nowSec + 300,
        nbf: nowSec + 120,
        nowSeconds: nowSec,
        maxSkewSeconds: 30,
      }).reasonCode,
    ).toBe("NOT_YET_VALID");

    expect(
      verifyOidcTokenTemporalClaims({
        exp: nowSec + 300,
        iat: nowSec + 200,
        nowSeconds: nowSec,
        maxSkewSeconds: 30,
      }).reasonCode,
    ).toBe("FUTURE_IAT");

    expect(
      verifyOidcTokenTemporalClaims({
        exp: nowSec + 86_400,
        iat: nowSec,
        nowSeconds: nowSec,
        maxTokenLifetimeSeconds: 3600,
      }).reasonCode,
    ).toBe("EXCESSIVE_TTL");
  });

  it("enforces sliding idle timeout and immutable absolute session ceiling via idle-timeout integration", () => {
    const start = 1_000_000;
    const active = evaluateIdleSlidingSessionWindow({
      sessionCreatedAtMs: start,
      lastActivityAtMs: start + 100_000,
      nowMs: start + 120_000,
      idleTimeoutMs: 60_000,
      warningDurationMs: 15_000,
      absoluteSessionCeilingMs: 300_000,
    });
    expect(active.active).toBe(true);
    expect(active.status).toBe("ACTIVE");

    const ceiling = evaluateSessionSlidingWindow(
      {
        sessionCreatedAtMs: start,
        lastActivityAtMs: start + 25_000,
        nowMs: start + 35_000,
      },
      {
        SESSION_IDLE_TIMEOUT_SECONDS: "60",
        SESSION_IDLE_WARNING_SECONDS: "10",
        SESSION_ABSOLUTE_CEILING_SECONDS: "30",
      },
    );
    expect(ceiling.active).toBe(false);
    expect(ceiling.status).toBe("ABSOLUTE_CEILING_EXCEEDED");
  });

  it("rejects expired or inverted SAML assertions through verifySamlAssertion", () => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });

    const now = new Date("2026-06-01T12:00:00.000Z");
    const samlXml = createSignedSamlResponseForTest({
      issuer: "https://idp.example.com",
      audience: "https://secureflow.example.com",
      email: "alice@example.com",
      privateKeyPem: privateKey,
      notBefore: new Date(now.getTime() + 60_000).toISOString(),
      notOnOrAfter: new Date(now.getTime() + 30_000).toISOString(),
    });

    const result = verifySamlAssertion({
      samlResponse: samlXml,
      certificatePem: publicKey,
      expectedIssuer: "https://idp.example.com",
      expectedAudience: "https://secureflow.example.com",
      now,
    });

    expect(result.ok).toBe(false);
    expect(result.errorCode).toBe("EXPIRED_ASSERTION");
  });
});
