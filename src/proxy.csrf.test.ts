import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { NextRequest, NextResponse } from "next/server";

type MockAuthRequest = NextRequest & {
  auth?: {
    user?: { id?: string; codename?: string | null; roles?: string[] };
    roles?: string[];
  } | null;
};

vi.mock("next-auth", () => ({
  default: vi.fn(() => ({
    auth:
      (handler: (req: MockAuthRequest) => Promise<NextResponse>) => async (req: MockAuthRequest) =>
        handler(req),
  })),
}));

vi.mock("@/lib/rate-limit", () => ({
  getApiRateLimiter: vi.fn(() => null),
}));

vi.mock("@/lib/client-ip", () => ({
  getClientIp: () => "127.0.0.1",
}));

vi.mock("@/lib/prisma", () => ({
  default: { $queryRaw: vi.fn().mockResolvedValue([{ "?column?": 1 }]) },
}));

import rawMiddleware from "./proxy";
import { GET as healthGet } from "@/app/api/health/route";
import { buildAuthCookieConfigFromEnv } from "@/lib/security/auth-cookies";

const middleware = rawMiddleware as unknown as (
  req: MockAuthRequest,
  ctx?: unknown,
) => Promise<NextResponse | undefined>;

describe("Middleware Cross-Origin & Cookie Security Regression Suite (#2604)", () => {
  const ORIGINAL_ENV = process.env;

  beforeEach(() => {
    vi.clearAllMocks();
    process.env = {
      ...ORIGINAL_ENV,
      NODE_ENV: "production",
      NEXT_PUBLIC_MOCK_AUTH: "false",
      AUTH_URL: "https://app.secureflow.dev",
    };
  });

  afterEach(() => {
    process.env = ORIGINAL_ENV;
  });

  it.each([
    ["POST", "/api/repositories/sync"],
    ["POST", "/api/policies/test"],
    ["POST", "/api/preferences/locale"],
    ["POST", "/api/baseline/rerun"],
    ["POST", "/api/findings/bulk-dismiss"],
    ["PUT", "/api/admin/settings"],
    ["PATCH", "/api/findings/finding-1"],
    ["DELETE", "/api/privacy/account"],
  ])(
    "rejects cross-origin %s requests to mutating route %s with 403 and security headers",
    async (method, pathname) => {
      const req = new NextRequest(`https://app.secureflow.dev${pathname}`, {
        method,
        headers: {
          host: "app.secureflow.dev",
          origin: "https://evil-attacker.example",
          "sec-fetch-site": "cross-site",
        },
      }) as MockAuthRequest;
      req.auth = { user: { id: "user-1", codename: "Tokyo", roles: ["ADMIN", "USER"] } };

      const res = await middleware(req);

      expect(res).toBeDefined();
      expect(res?.status).toBe(403);
      const body = await res?.json();
      expect(body).toEqual({
        error: "Forbidden",
        message: "Cross-origin state-changing requests are not allowed",
      });
      expect(res?.headers.get("X-Content-Type-Options")).toBe("nosniff");
      expect(res?.headers.get("X-Frame-Options")).toBe("DENY");
    },
  );

  it.each(["/dashboard/findings", "/dashboard/settings", "/admin/settings"])(
    "rejects cross-origin Next.js Server Action POST requests to %s",
    async (pathname) => {
      const req = new NextRequest(`https://app.secureflow.dev${pathname}`, {
        method: "POST",
        headers: {
          host: "app.secureflow.dev",
          origin: "https://evil-attacker.example",
          "sec-fetch-site": "cross-site",
          "next-action": "7f9c12ab34de",
        },
      }) as MockAuthRequest;
      req.auth = { user: { id: "user-1", codename: "Tokyo", roles: ["ADMIN", "USER"] } };

      const res = await middleware(req);

      expect(res?.status).toBe(403);
    },
  );

  it("allows same-origin POST requests to mutating routes and Server Actions", async () => {
    const apiReq = new NextRequest("https://app.secureflow.dev/api/repositories/sync", {
      method: "POST",
      headers: {
        host: "app.secureflow.dev",
        origin: "https://app.secureflow.dev",
        "sec-fetch-site": "same-origin",
      },
    }) as MockAuthRequest;
    apiReq.auth = { user: { id: "user-1", codename: "Tokyo", roles: ["USER"] } };

    const apiRes = await middleware(apiReq);
    expect(apiRes?.status).toBe(200);

    const actionReq = new NextRequest("https://app.secureflow.dev/dashboard/settings", {
      method: "POST",
      headers: {
        host: "app.secureflow.dev",
        origin: "https://app.secureflow.dev",
        "sec-fetch-site": "same-origin",
        "next-action": "7f9c12ab34de",
      },
    }) as MockAuthRequest;
    actionReq.auth = { user: { id: "user-1", codename: "Tokyo", roles: ["USER"] } };

    const actionRes = await middleware(actionReq);
    expect(actionRes?.status).toBe(200);
  });

  it.each(["GET", "HEAD", "OPTIONS"])(
    "keeps safe method %s unaffected even when Origin and Sec-Fetch-Site are cross-site",
    async (method) => {
      const req = new NextRequest("https://app.secureflow.dev/api/findings", {
        method,
        headers: {
          host: "app.secureflow.dev",
          origin: "https://docs-referrer.example",
          "sec-fetch-site": "cross-site",
        },
      }) as MockAuthRequest;
      req.auth = { user: { id: "user-1", codename: "Tokyo", roles: ["USER"] } };

      const res = await middleware(req);
      expect(res?.status).toBe(200);

      if (method === "GET") {
        const healthRes = await healthGet();
        expect(healthRes.status).toBe(200);
      }
    },
  );

  it("enforces Secure, HttpOnly, SameSite=Lax on production auth cookie configuration", () => {
    const config = buildAuthCookieConfigFromEnv(process.env);
    expect(config.useSecureCookies).toBe(true);
    expect(config.cookies.sessionToken.options).toEqual({
      httpOnly: true,
      sameSite: "lax",
      path: "/",
      secure: true,
    });
  });
});
