import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { Auth } from "@auth/core";
import { encode } from "@auth/core/jwt";
import {
  AUTH_COOKIE_DEFAULTS,
  buildAuthCookieConfigFromEnv,
  buildAuthCookiesConfig,
  shouldUseSecureAuthCookies,
} from "./auth-cookies";

describe("Authentication Cookie Production Security Attributes (#2604)", () => {
  const ORIGINAL_ENV = process.env;

  beforeEach(() => {
    vi.clearAllMocks();
    process.env = { ...ORIGINAL_ENV };
  });

  afterEach(() => {
    process.env = ORIGINAL_ENV;
  });

  it("enables Secure cookies for production HTTPS and bare NODE_ENV=production deployments", () => {
    expect(
      shouldUseSecureAuthCookies({
        NODE_ENV: "production",
        AUTH_URL: "https://app.secureflow.dev",
      }),
    ).toBe(true);

    expect(
      shouldUseSecureAuthCookies({
        NODE_ENV: "production",
        NEXTAUTH_URL: "https://security.example.com",
      }),
    ).toBe(true);

    expect(
      shouldUseSecureAuthCookies({
        NODE_ENV: "production",
      }),
    ).toBe(true);
  });

  it("disables Secure prefix only for local HTTP development and localhost E2E runs", () => {
    expect(
      shouldUseSecureAuthCookies({
        NODE_ENV: "development",
        AUTH_URL: "http://localhost:3000",
      }),
    ).toBe(false);

    expect(
      shouldUseSecureAuthCookies({
        NODE_ENV: "production",
        AUTH_URL: "http://localhost:9002",
      }),
    ).toBe(false);

    expect(
      shouldUseSecureAuthCookies({
        NODE_ENV: "test",
      }),
    ).toBe(false);
  });

  it("sets HttpOnly, SameSite=Lax, Path=/, Secure=true, and __Secure-/__Host- prefixes in production config", () => {
    const prodConfig = buildAuthCookieConfigFromEnv({
      NODE_ENV: "production",
      AUTH_URL: "https://app.secureflow.dev",
    });

    expect(prodConfig.useSecureCookies).toBe(true);

    expect(prodConfig.cookies.sessionToken.name).toBe("__Secure-authjs.session-token");
    expect(prodConfig.cookies.sessionToken.options).toEqual({
      ...AUTH_COOKIE_DEFAULTS,
      httpOnly: true,
      sameSite: "lax",
      path: "/",
      secure: true,
    });

    expect(prodConfig.cookies.csrfToken.name).toBe("__Host-authjs.csrf-token");
    expect(prodConfig.cookies.csrfToken.options).toEqual({
      httpOnly: true,
      sameSite: "lax",
      path: "/",
      secure: true,
    });

    for (const key of [
      "sessionToken",
      "callbackUrl",
      "csrfToken",
      "pkceCodeVerifier",
      "state",
      "nonce",
    ] as const) {
      expect(prodConfig.cookies[key].options.httpOnly).toBe(true);
      expect(prodConfig.cookies[key].options.sameSite).toBe("lax");
      expect(prodConfig.cookies[key].options.path).toBe("/");
      expect(prodConfig.cookies[key].options.secure).toBe(true);
    }
  });

  it("wires production cookie attributes directly into auth.config.ts", async () => {
    const prodCookies = buildAuthCookiesConfig(
      shouldUseSecureAuthCookies({
        NODE_ENV: "production",
        AUTH_URL: "https://app.secureflow.dev",
        GITHUB_CLIENT_ID: "test-client-id",
        GITHUB_CLIENT_SECRET: "test-client-secret",
      }),
    );

    vi.resetModules();
    process.env = {
      ...ORIGINAL_ENV,
      NODE_ENV: "production",
      AUTH_URL: "https://app.secureflow.dev",
      GITHUB_CLIENT_ID: "test-client-id",
      GITHUB_CLIENT_SECRET: "test-client-secret",
    };

    const { default: authConfig } = await import("@/auth.config");

    expect(authConfig.useSecureCookies).toBe(true);
    expect(authConfig.cookies).toEqual(prodCookies);
    expect(authConfig.cookies?.sessionToken?.name).toBe("__Secure-authjs.session-token");
    expect(authConfig.cookies?.sessionToken?.options).toMatchObject({
      httpOnly: true,
      sameSite: "lax",
      path: "/",
      secure: true,
    });
    expect(authConfig.cookies?.csrfToken?.name).toBe("__Host-authjs.csrf-token");
    expect(authConfig.cookies?.csrfToken?.options).toMatchObject({
      httpOnly: true,
      sameSite: "lax",
      path: "/",
      secure: true,
    });
  });

  it("emits Secure, HttpOnly, and SameSite=Lax directives on real Auth.js Set-Cookie headers in production", async () => {
    vi.resetModules();
    process.env = {
      ...ORIGINAL_ENV,
      NODE_ENV: "production",
      AUTH_URL: "https://app.secureflow.dev",
      AUTH_SECRET: "prod-test-secret-32-chars-minimum-ok",
      GITHUB_CLIENT_ID: "test-client-id",
      GITHUB_CLIENT_SECRET: "test-client-secret",
    };

    const { default: authConfig } = await import("@/auth.config");

    const authCoreConfig = {
      trustHost: authConfig.trustHost,
      useSecureCookies: authConfig.useSecureCookies,
      cookies: authConfig.cookies,
      session: authConfig.session,
      providers: [
        {
          id: "github",
          name: "GitHub",
          type: "oauth" as const,
          authorization: "https://github.com/login/oauth/authorize",
          token: "https://github.com/login/oauth/access_token",
          userinfo: "https://api.github.com/user",
          clientId: "test-client-id",
          clientSecret: "test-client-secret",
        },
      ],
      basePath: "/api/auth",
      secret: "prod-test-secret-32-chars-minimum-ok",
    };

    const csrfResponse = await Auth(
      new Request("https://app.secureflow.dev/api/auth/csrf"),
      authCoreConfig,
    );

    expect(csrfResponse.status).toBe(200);
    const csrfCookieHeader = csrfResponse.headers.get("set-cookie") ?? "";
    expect(csrfCookieHeader).toContain("__Host-authjs.csrf-token=");
    expect(csrfCookieHeader).toMatch(/HttpOnly/i);
    expect(csrfCookieHeader).toMatch(/SameSite=Lax/i);
    expect(csrfCookieHeader).toMatch(/Path=\//i);
    expect(csrfCookieHeader).toMatch(/Secure/i);

    const { csrfToken } = (await csrfResponse.json()) as { csrfToken: string };
    const csrfCookiePair = csrfCookieHeader.split(";")[0];

    const sessionToken = await encode({
      token: { sub: "user-1", userId: "user-1" },
      secret: "prod-test-secret-32-chars-minimum-ok",
      salt: "__Secure-authjs.session-token",
    });

    // Session refresh on GET /api/auth/session rotates the sessionToken cookie
    const sessionRes = await Auth(
      new Request("https://app.secureflow.dev/api/auth/session", {
        method: "GET",
        headers: {
          cookie: `__Secure-authjs.session-token=${sessionToken}`,
        },
      }),
      authCoreConfig,
    );
    expect(sessionRes.status).toBe(200);
    const sessionSetCookie = sessionRes.headers.get("set-cookie") ?? "";
    expect(sessionSetCookie).toContain("__Secure-authjs.session-token=");
    expect(sessionSetCookie).toMatch(/HttpOnly/i);
    expect(sessionSetCookie).toMatch(/SameSite=Lax/i);
    expect(sessionSetCookie).toMatch(/Secure/i);

    // Performing a same-origin sign-out clears sessionToken with the same flags
    const signOutRes = await Auth(
      new Request("https://app.secureflow.dev/api/auth/signout", {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          cookie: `${csrfCookiePair}; __Secure-authjs.session-token=${sessionToken}`,
        },
        body: new URLSearchParams({ csrfToken }).toString(),
      }),
      authCoreConfig,
    );
    expect(signOutRes.status).toBe(302);
    const signOutCookies = signOutRes.headers.get("set-cookie") ?? "";
    expect(signOutCookies).toContain("__Secure-authjs.session-token=");
    expect(signOutCookies).toMatch(/HttpOnly/i);
    expect(signOutCookies).toMatch(/SameSite=Lax/i);
    expect(signOutCookies).toMatch(/Secure/i);
  });
});
