import NextAuth from "next-auth";
import authConfig from "./auth.config";
import { NextRequest, NextResponse } from "next/server";
import { getApiRateLimiter } from "@/lib/rate-limit";
import { getClientIp } from "@/lib/client-ip";
import { classifyApiPath, rateLimitHeaders } from "@/lib/api-rate-limit-policy";
import { applySecurityHeaders, securityHeaderOptionsFromEnv } from "@/lib/security-headers";
import { verifySameOriginRequest } from "@/lib/security/csrf";
import { isMockAuthEnabled } from "@/lib/mock-auth";

const { auth } = NextAuth(authConfig);

/**
 * Middleware entrypoint (src/proxy.ts):
 * Enforces edge security, authentication routing, and Redis-backed IP/user rate limiting (#1243).
 *
 * Rate limiting uses `getApiRateLimiter(rateLimitClass)` backed by the stack's Redis infrastructure
 * (`src/lib/redis.ts` & `src/lib/rate-limit.ts`) with route-specific classification (`src/lib/api-rate-limit-policy.ts`)
 * to protect AI streaming endpoints, auth routes, and standard APIs.
 */

/**
 * Attach the security headers to a response middleware builds itself (#559).
 *
 * `next.config.ts` `headers()` covers everything that reaches the routing
 * layer, but a middleware short-circuit — the admin guard's 401/403/redirects,
 * the rate limiter's 429 — returns before that layer runs, and would otherwise
 * be the only responses in the application served bare.
 *
 * Deliberately *not* applied to `NextResponse.next()`: that response carries on
 * to the routing layer and would end up with two `Content-Security-Policy`
 * headers. A browser intersects multiple CSP headers, so the duplicate is not
 * merely redundant — it silently yields a policy stricter than either alone.
 */
function secured(response: NextResponse): NextResponse {
  return applySecurityHeaders(response, securityHeaderOptionsFromEnv());
}

export default auth(async function middleware(
  request: NextRequest & {
    auth?: {
      // Add `| null` to the codename property
      user?: { id?: string; codename?: string | null; roles?: string[] };
      roles?: string[];
    } | null;
  },
) {
  const token = request.auth;

  // 0. Cross-origin CSRF protection for mutating API routes and Server Actions (#2604).
  // Safe methods (`GET`, `HEAD`, `OPTIONS`) pass through unaffected.
  const csrfCheck = verifySameOriginRequest(request);
  if (!csrfCheck.allowed) {
    return secured(
      NextResponse.json(
        {
          error: "Forbidden",
          message: "Cross-origin state-changing requests are not allowed",
        },
        { status: 403 },
      ),
    );
  }

  // 1. DoS protection on /api, by class rather than one global bucket (#644).
  //
  // `classifyApiPath` decides which budget applies. `/api/webhooks/github` and
  // the health probes are exempt: they carry their own authentication and their
  // own controls, and putting GitHub's delivery IPs in a shared 20/min bucket
  // meant a busy minute silently lost scans to a 429 GitHub never retries.
  const rateLimitClass = classifyApiPath(request.nextUrl.pathname);

  if (rateLimitClass !== "exempt") {
    const limiter = getApiRateLimiter(rateLimitClass);

    if (limiter) {
      // Derived from the trusted portion of X-Forwarded-For — see getClientIp
      // and the TRUSTED_PROXY_HOP_COUNT setting. Reading a client-supplied
      // header here would let a caller mint a fresh bucket on every request.
      const ip = getClientIp(request.headers);
      const decision = await limiter.limit(ip);

      if (!decision.success) {
        return secured(
          NextResponse.json(
            { error: "Too Many Requests", message: "Rate limit exceeded" },
            {
              status: 429,
              // The route-level `withRateLimit` has always emitted these; the
              // middleware emitted none of them, so the two paths disagreed
              // about whether a caller could learn when to retry.
              headers: rateLimitHeaders(decision),
            },
          ),
        );
      }

      // 1b. User-based rate limiting on /api/* routes for authenticated callers (#644)
      const userId = token?.user?.id || (token as any)?.id || (token as any)?.sub;
      if (userId) {
        const userLimiter = getApiRateLimiter(rateLimitClass, "user");
        if (userLimiter) {
          const userDecision = await userLimiter.limit(userId);

          if (!userDecision.success) {
            return secured(
              NextResponse.json(
                { error: "Too Many Requests", message: "Rate limit exceeded" },
                {
                  status: 429,
                  headers: rateLimitHeaders(userDecision),
                },
              ),
            );
          }
        }
      }
    }
  }

  // 2. RBAC Admin Route Guarding (/admin/* and /api/admin/*)
  // Match on segment boundaries: bare startsWith also captured unrelated
  // paths like /adminhelp or /api/administered-reports.
  const pathname = request.nextUrl.pathname;
  const isAdminWebRoute = pathname === "/admin" || pathname.startsWith("/admin/");
  const isAdminApiRoute = pathname === "/api/admin" || pathname.startsWith("/api/admin/");

  if (isAdminWebRoute || isAdminApiRoute) {
    if (isMockAuthEnabled()) {
      const mockSession = request.cookies.get("mock-session")?.value;
      if (mockSession === "admin") {
        return NextResponse.next();
      }
      if (isAdminApiRoute) {
        return secured(
          NextResponse.json(
            { error: "Unauthorized", message: "Forbidden" },
            { status: mockSession === "user" ? 403 : 401 },
          ),
        );
      }
      if (mockSession === "user") {
        return secured(NextResponse.redirect(new URL("/dashboard", request.nextUrl)));
      }
      return secured(NextResponse.redirect(new URL("/login", request.nextUrl)));
    }

    const roles: string[] = (token?.user?.roles as string[]) || (token?.roles as string[]) || [];

    if (!token) {
      if (isAdminApiRoute) {
        return secured(
          NextResponse.json(
            { error: "Unauthorized", message: "Authentication required" },
            { status: 401 },
          ),
        );
      }
      return secured(NextResponse.redirect(new URL("/login", request.nextUrl)));
    }

    if (!roles.includes("ADMIN")) {
      if (isAdminApiRoute) {
        return secured(
          NextResponse.json(
            { error: "Forbidden", message: "Admin role required" },
            { status: 403 },
          ),
        );
      }
      return secured(NextResponse.redirect(new URL("/dashboard", request.nextUrl)));
    }
  }

  // 3. Codename Onboarding Interception ("The Naming Ceremony") (#185)
  const isCodenameSetupRoute = pathname === "/setup/codename";
  const isDashboardRoute = pathname === "/dashboard" || pathname.startsWith("/dashboard/");

  if (isMockAuthEnabled()) {
    const mockSession = request.cookies.get("mock-session")?.value;
    if (isCodenameSetupRoute) {
      if (!mockSession || mockSession === "none") {
        return secured(NextResponse.redirect(new URL("/login", request.nextUrl)));
      }
      if (mockSession === "admin" || mockSession === "user") {
        return secured(NextResponse.redirect(new URL("/dashboard", request.nextUrl)));
      }
      return NextResponse.next();
    }
    if (isDashboardRoute && (mockSession === "no-codename" || mockSession === "recruit")) {
      return secured(NextResponse.redirect(new URL("/setup/codename", request.nextUrl)));
    }
  } else {
    const userCodename = (token?.user as any)?.codename || (token as any)?.codename;

    if (isCodenameSetupRoute) {
      if (!token) {
        return secured(NextResponse.redirect(new URL("/login", request.nextUrl)));
      }
      if (userCodename) {
        return secured(NextResponse.redirect(new URL("/dashboard", request.nextUrl)));
      }
      return NextResponse.next();
    }

    if (isDashboardRoute && token && !userCodename) {
      return secured(NextResponse.redirect(new URL("/setup/codename", request.nextUrl)));
    }
  }

  return NextResponse.next();
});

export const config = {
  // 3. Matcher Update: Removed 'api|' from the negative lookahead
  // This ensures the middleware actually triggers on all /api/ requests,
  // while excluding static assets and metadata files to avoid unnecessary CPU usage.
  //
  // The health/readiness probes and the webhook receivers are skipped as well
  // (#2427). `classifyApiPath` already exempts them from rate limiting and none
  // is an admin or dashboard route, so the proxy only ran the NextAuth wrapper
  // and called `next()`. On Vercel that is an extra invocation per probe and
  // per delivery.
  matcher: [
    "/((?!_next/static|_next/image|api/health$|api/ready$|api/webhooks/(?:github|gitlab|bitbucket|generic)$|favicon\\.ico|icon\\.svg|apple-touch-icon\\.png|logo\\.png|robots\\.txt|sitemap\\.xml|opengraph-image|twitter-image|.*\\.(?:svg|png|jpg|jpeg|gif|webp|ico|css|js|woff|woff2|ttf|eot|map)$).*)",
  ],
};
