import { describe, expect, it } from "vitest";
import { NextResponse } from "next/server";
import {
  applySecurityHeaders,
  buildContentSecurityPolicy,
  buildStrictSecurityHeaders,
  generateCspNonce,
} from "./csp-headers";
import { withErrorHandler } from "../middleware/error-handler";

describe("csp-headers", () => {
  it("generates unique base64url nonces with >=128 bits of entropy", () => {
    const seen = new Set<string>();
    for (let i = 0; i < 50; i++) {
      const nonce = generateCspNonce();
      expect(nonce).toMatch(/^[A-Za-z0-9_-]{22,}$/);
      expect(seen.has(nonce)).toBe(false);
      seen.add(nonce);
    }

    // Even if a caller passes a smaller byteLength, enforce >=16 bytes
    const clamped = generateCspNonce(4);
    expect(Buffer.from(clamped, "base64url").byteLength).toBeGreaterThanOrEqual(16);
  });

  it("builds strict default-src 'none' CSP for API routes", () => {
    const csp = buildContentSecurityPolicy({ profile: "api" });
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).not.toContain("'unsafe-inline'");
  });

  it("builds nonce-gated script-src CSP for UI routes", () => {
    const nonce = generateCspNonce();
    const csp = buildContentSecurityPolicy({
      profile: "ui",
      nonce,
      connectSrc: ["https://api.github.com"],
      allowUpgradeInsecureRequests: true,
    });
    expect(csp).toContain(`script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`);
    expect(csp).toContain("connect-src 'self' https://api.github.com");
    expect(csp).toContain("upgrade-insecure-requests");
  });

  it("returns complete strict security headers including HSTS, Permissions-Policy, and nosniff", () => {
    const built = buildStrictSecurityHeaders({
      profile: "ui",
      preloadHsts: true,
      exposeNonceHeader: true,
    });
    expect(built.headers["Content-Security-Policy"]).toContain(`'nonce-${built.nonce}'`);
    expect(built.headers["Strict-Transport-Security"]).toBe(
      "max-age=63072000; includeSubDomains; preload",
    );
    expect(built.headers["Permissions-Policy"]).toContain("camera=()");
    expect(built.headers["X-Content-Type-Options"]).toBe("nosniff");
    expect(built.headers["X-Frame-Options"]).toBe("DENY");
    expect(built.headers["X-CSP-Nonce"]).toBe(built.nonce);
  });

  it("applies security headers onto NextResponse without overwriting existing custom CSP", () => {
    const res = NextResponse.json({ ok: true });
    res.headers.set("Content-Security-Policy", "default-src 'self'");
    applySecurityHeaders(res, { profile: "api" });
    expect(res.headers.get("Content-Security-Policy")).toBe("default-src 'self'");
    expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(res.headers.get("Strict-Transport-Security")).toContain("max-age=63072000");
  });

  it("attaches API strict security headers on responses wrapped by withErrorHandler", async () => {
    const handler = withErrorHandler(async () => {
      throw new Error("Unexpected internal failure");
    });
    const res = (await handler()) as NextResponse;
    expect(res.status).toBe(500);
    expect(res.headers.get("Content-Security-Policy")).toContain("default-src 'none'");
    expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(res.headers.get("Permissions-Policy")).toContain("geolocation=()");
  });
});
