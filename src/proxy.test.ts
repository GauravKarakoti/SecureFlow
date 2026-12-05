import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { NextRequest, NextResponse } from "next/server";

type MockAuthRequest = NextRequest & {
  auth?: {
    user?: { id?: string; name?: string; roles?: string[] };
    roles?: string[];
  } | null;
};

// Mock NextAuth to return an auth wrapper that passes request to handler
vi.mock("next-auth", () => ({
  default: vi.fn(() => ({
    auth:
      (handler: (req: MockAuthRequest) => Promise<NextResponse>) => async (req: MockAuthRequest) =>
        handler(req),
  })),
}));

// Mock ratelimit modules to prevent side effects
vi.mock("@/lib/ratelimit", () => ({
  ratelimit: null,
}));

vi.mock("@/lib/client-ip", () => ({
  getClientIp: () => "127.0.0.1",
}));

import rawMiddleware, { config } from "./proxy";
const middleware = rawMiddleware as unknown as (
  req: MockAuthRequest,
  ctx?: unknown,
) => Promise<NextResponse | undefined>;

describe("Next.js RBAC Middleware Guarding", () => {
  const ORIGINAL_ENV = process.env;

  beforeEach(() => {
    vi.clearAllMocks();
    process.env = { ...ORIGINAL_ENV, NEXT_PUBLIC_MOCK_AUTH: "false" };
  });

  afterEach(() => {
    process.env = ORIGINAL_ENV;
  });

  it("allows access to non-admin routes for any request", async () => {
    const req = new NextRequest("http://localhost/dashboard") as MockAuthRequest;
    req.auth = null;

    const res = await middleware(req);

    expect(res).toBeDefined();
    expect(res?.status).toBe(200); // NextResponse.next()
  });

  it("does not guard routes that merely share a prefix with /admin or /dashboard", async () => {
    // Segment-boundary matching: /adminhelp, /api/administered-reports and
    // /dashboards are NOT admin/dashboard routes and must pass through.
    for (const path of ["/adminhelp", "/api/administered-reports", "/dashboards"]) {
      const req = new NextRequest(`http://localhost${path}`) as MockAuthRequest;
      req.auth = null;

      const res = await middleware(req);
      expect(res?.status).toBe(200);
    }
  });

  it("redirects unauthenticated users attempting to access /admin/* to /login", async () => {
    const req = new NextRequest("http://localhost/admin/users") as MockAuthRequest;
    req.auth = null;

    const res = await middleware(req);

    expect(res).toBeDefined();
    expect(res?.status).toBe(307);
    expect(res?.headers.get("location")).toBe("http://localhost/login");
  });

  it("redirects non-admin users attempting to access /admin/* to /dashboard", async () => {
    const req = new NextRequest("http://localhost/admin/queue") as MockAuthRequest;
    req.auth = {
      user: {
        id: "user-123",
        name: "Standard User",
        roles: ["USER"],
      },
    };

    const res = await middleware(req);

    expect(res).toBeDefined();
    expect(res?.status).toBe(307);
    expect(res?.headers.get("location")).toBe("http://localhost/dashboard");
  });

  it("allows admin users with ADMIN role to access /admin/*", async () => {
    const req = new NextRequest("http://localhost/admin/logs") as MockAuthRequest;
    req.auth = {
      user: {
        id: "admin-123",
        name: "Admin User",
        roles: ["ADMIN", "USER"],
      },
    };

    const res = await middleware(req);

    expect(res).toBeDefined();
    expect(res?.status).toBe(200); // NextResponse.next()
  });

  it("supports roles directly on auth token if not under user property", async () => {
    const req = new NextRequest("http://localhost/admin/users") as MockAuthRequest;
    req.auth = {
      roles: ["ADMIN"],
    };

    const res = await middleware(req);

    expect(res).toBeDefined();
    expect(res?.status).toBe(200); // NextResponse.next()
  });

  it("returns 401 for unauthenticated requests to /api/admin/*", async () => {
    const req = new NextRequest("http://localhost/api/admin/export") as MockAuthRequest;
    req.auth = null;

    const res = await middleware(req);

    expect(res).toBeDefined();
    expect(res?.status).toBe(401);
  });

  it("returns 403 for non-admin requests to /api/admin/*", async () => {
    const req = new NextRequest("http://localhost/api/admin/export") as MockAuthRequest;
    req.auth = {
      user: {
        id: "user-123",
        name: "Standard User",
        roles: ["USER"],
      },
    };

    const res = await middleware(req);

    expect(res).toBeDefined();
    expect(res?.status).toBe(403);
  });

  describe("Mock Auth Environment (NEXT_PUBLIC_MOCK_AUTH=true)", () => {
    beforeEach(() => {
      process.env.NEXT_PUBLIC_MOCK_AUTH = "true";
      // The seam requires a second, server-only opt-in so that leaking the
      // public flag alone cannot enable it. See src/lib/mock-auth.ts.
      process.env.ALLOW_MOCK_AUTH = "true";
    });

    it('allows access to /admin/* when mock-session cookie is "admin"', async () => {
      const req = new NextRequest("http://localhost/admin/queue", {
        headers: { cookie: "mock-session=admin" },
      }) as MockAuthRequest;
      req.auth = null;

      const res = await middleware(req);

      expect(res).toBeDefined();
      expect(res?.status).toBe(200);
    });

    it('redirects to /dashboard when mock-session cookie is "user"', async () => {
      const req = new NextRequest("http://localhost/admin/users", {
        headers: { cookie: "mock-session=user" },
      }) as MockAuthRequest;
      req.auth = null;

      const res = await middleware(req);

      expect(res).toBeDefined();
      expect(res?.status).toBe(307);
      expect(res?.headers.get("location")).toBe("http://localhost/dashboard");
    });

    it("redirects to /login when mock-session cookie is missing or invalid", async () => {
      const req = new NextRequest("http://localhost/admin/logs", {
        headers: { cookie: "mock-session=none" },
      }) as MockAuthRequest;
      req.auth = null;

      const res = await middleware(req);

      expect(res).toBeDefined();
      expect(res?.status).toBe(307);
      expect(res?.headers.get("location")).toBe("http://localhost/login");
    });

    it('redirects to /setup/codename when mock-session cookie is "recruit" on /dashboard', async () => {
      const req = new NextRequest("http://localhost/dashboard", {
        headers: { cookie: "mock-session=recruit" },
      }) as MockAuthRequest;
      req.auth = null;

      const res = await middleware(req);

      expect(res).toBeDefined();
      expect(res?.status).toBe(307);
      expect(res?.headers.get("location")).toBe("http://localhost/setup/codename");
    });

    it('redirects to /dashboard from /setup/codename when mock-session is already "user" or "admin"', async () => {
      const req = new NextRequest("http://localhost/setup/codename", {
        headers: { cookie: "mock-session=user" },
      }) as MockAuthRequest;
      req.auth = null;

      const res = await middleware(req);

      expect(res).toBeDefined();
      expect(res?.status).toBe(307);
      expect(res?.headers.get("location")).toBe("http://localhost/dashboard");
    });
  });

  describe("Mock Auth backdoor is closed without the server-only opt-in", () => {
    beforeEach(() => {
      // Simulate the dangerous misconfiguration: the public flag has leaked
      // into the environment, but the server-only ALLOW_MOCK_AUTH is not set.
      process.env.NEXT_PUBLIC_MOCK_AUTH = "true";
      delete process.env.ALLOW_MOCK_AUTH;
    });

    it("does NOT grant /admin access from a mock-session=admin cookie", async () => {
      const req = new NextRequest("http://localhost/admin/queue", {
        headers: { cookie: "mock-session=admin" },
      }) as MockAuthRequest;
      // No real session — the mock cookie is the only thing the caller supplied.
      req.auth = null;

      const res = await middleware(req);

      // Falls through to the real RBAC guard, which redirects the
      // unauthenticated caller to /login instead of honouring the cookie.
      expect(res).toBeDefined();
      expect(res?.status).toBe(307);
      expect(res?.headers.get("location")).toBe("http://localhost/login");
    });

    it("does NOT grant /api/admin access from a mock-session=admin cookie", async () => {
      const req = new NextRequest("http://localhost/api/admin/export", {
        headers: { cookie: "mock-session=admin" },
      }) as MockAuthRequest;
      req.auth = null;

      const res = await middleware(req);

      expect(res).toBeDefined();
      expect(res?.status).toBe(401);
    });
  });

  describe("Codename Onboarding Interception (#185)", () => {
    it("redirects authenticated user without codename attempting to access /dashboard to /setup/codename", async () => {
      const req = new NextRequest("http://localhost/dashboard") as MockAuthRequest;
      req.auth = {
        user: {
          id: "user-recruit",
          name: "New Recruit",
          roles: ["USER"],
        },
      };

      const res = await middleware(req);

      expect(res).toBeDefined();
      expect(res?.status).toBe(307);
      expect(res?.headers.get("location")).toBe("http://localhost/setup/codename");
    });

    it("allows authenticated user with codename to access /dashboard", async () => {
      const req = new NextRequest("http://localhost/dashboard") as MockAuthRequest;
      req.auth = {
        user: {
          id: "user-recruit",
          name: "New Recruit",
          roles: ["USER"],
          codename: "Tokyo",
        } as any,
      };

      const res = await middleware(req);

      expect(res).toBeDefined();
      expect(res?.status).toBe(200);
    });

    it("redirects unauthenticated user attempting to access /setup/codename to /login", async () => {
      const req = new NextRequest("http://localhost/setup/codename") as MockAuthRequest;
      req.auth = null;

      const res = await middleware(req);

      expect(res).toBeDefined();
      expect(res?.status).toBe(307);
      expect(res?.headers.get("location")).toBe("http://localhost/login");
    });

    it("redirects authenticated user who already has a codename from /setup/codename to /dashboard", async () => {
      const req = new NextRequest("http://localhost/setup/codename") as MockAuthRequest;
      req.auth = {
        user: {
          id: "user-recruit",
          name: "New Recruit",
          roles: ["USER"],
          codename: "Berlin",
        } as any,
      };

      const res = await middleware(req);

      expect(res).toBeDefined();
      expect(res?.status).toBe(307);
      expect(res?.headers.get("location")).toBe("http://localhost/dashboard");
    });

    it("allows authenticated user without codename to access /setup/codename", async () => {
      const req = new NextRequest("http://localhost/setup/codename") as MockAuthRequest;
      req.auth = {
        user: {
          id: "user-recruit",
          name: "New Recruit",
          roles: ["USER"],
        },
      };

      const res = await middleware(req);

      expect(res).toBeDefined();
      expect(res?.status).toBe(200);
    });
  });

  describe("matcher (#2427)", () => {
    const pattern = new RegExp(`^${config.matcher[0]}$`);

    it.each([
      "/api/health",
      "/api/ready",
      "/api/webhooks/github",
      "/api/webhooks/gitlab",
      "/api/webhooks/bitbucket",
      "/api/webhooks/generic",
    ])("skips %s", (path) => {
      expect(pattern.test(path)).toBe(false);
    });

    it.each([
      "/",
      "/dashboard",
      "/admin/users",
      "/api/findings",
      "/api/auth/session",
      "/api/webhooks",
      "/api/webhooks/dlq",
      "/api/health/extra",
    ])("still runs for %s", (path) => {
      expect(pattern.test(path)).toBe(true);
    });
  });
});
