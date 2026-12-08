import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import nextConfig from "../../../next.config";
import {
  MUTATING_HTTP_METHODS,
  SAFE_HTTP_METHODS,
  assertSameOriginServerAction,
  verifySameOriginHeaders,
  verifySameOriginRequest,
} from "./csrf";

const { mockHeaders } = vi.hoisted(() => ({
  mockHeaders: vi.fn(),
}));

vi.mock("next/headers", () => ({
  headers: mockHeaders,
}));

describe("Cross-Origin & Server Action CSRF Protection (#2604)", () => {
  const ORIGINAL_ENV = process.env;

  beforeEach(() => {
    vi.clearAllMocks();
    process.env = { ...ORIGINAL_ENV };
  });

  afterEach(() => {
    process.env = ORIGINAL_ENV;
  });

  describe("safe vs mutating HTTP methods", () => {
    it.each(Array.from(SAFE_HTTP_METHODS))(
      "leaves safe method %s unaffected even with cross-origin headers",
      (method) => {
        const result = verifySameOriginRequest({
          method,
          url: "https://app.secureflow.dev/api/findings",
          headers: new Headers({
            host: "app.secureflow.dev",
            origin: "https://attacker.example",
            "sec-fetch-site": "cross-site",
          }),
        });

        expect(result).toEqual({ allowed: true, reason: "safe_method" });
      },
    );

    it.each(Array.from(MUTATING_HTTP_METHODS))(
      "rejects cross-origin %s requests when Origin mismatches Host",
      (method) => {
        const result = verifySameOriginRequest({
          method,
          url: "https://app.secureflow.dev/api/policies/test",
          headers: new Headers({
            host: "app.secureflow.dev",
            origin: "https://evil.example",
            "sec-fetch-site": "cross-site",
          }),
        });

        expect(result.allowed).toBe(false);
        expect(result.status).toBe(403);
        expect(result.reason).toBe("cross_origin");
      },
    );
  });

  describe("Origin and Sec-Fetch-Site edge cases", () => {
    it("rejects POST with Origin: null (sandboxed iframe / data URL)", () => {
      const result = verifySameOriginRequest({
        method: "POST",
        url: "https://app.secureflow.dev/api/repositories/sync",
        headers: new Headers({
          host: "app.secureflow.dev",
          origin: "null",
        }),
      });

      expect(result).toEqual({
        allowed: false,
        reason: "null_origin",
        status: 403,
        origin: "null",
      });
    });

    it("rejects POST with Sec-Fetch-Site: cross-site even when Origin header is omitted", () => {
      const result = verifySameOriginRequest({
        method: "POST",
        url: "https://app.secureflow.dev/api/baseline/rerun",
        headers: new Headers({
          host: "app.secureflow.dev",
          "sec-fetch-site": "cross-site",
        }),
      });

      expect(result).toEqual({
        allowed: false,
        reason: "cross_site_fetch_metadata",
        status: 403,
      });
    });

    it("does not allow X-Forwarded-Host spoofing to authorize a cross-origin POST", () => {
      const result = verifySameOriginRequest({
        method: "POST",
        url: "https://app.secureflow.dev/api/findings/bulk-dismiss",
        headers: new Headers({
          host: "app.secureflow.dev",
          "x-forwarded-host": "evil.example",
          origin: "https://evil.example",
        }),
      });

      expect(result.allowed).toBe(false);
      expect(result.status).toBe(403);
      expect(result.reason).toBe("cross_origin");
    });

    it("accepts same-origin mutating requests including behind TLS-terminating reverse proxies", () => {
      const directResult = verifySameOriginRequest({
        method: "POST",
        url: "https://app.secureflow.dev/api/preferences/locale",
        headers: new Headers({
          host: "app.secureflow.dev",
          origin: "https://app.secureflow.dev",
          "sec-fetch-site": "same-origin",
        }),
      });
      expect(directResult).toEqual({ allowed: true, reason: "same_origin" });

      const proxiedResult = verifySameOriginRequest(
        {
          method: "DELETE",
          url: "http://127.0.0.1:3000/api/privacy/account",
          headers: new Headers({
            host: "app.secureflow.dev",
            "x-forwarded-proto": "https",
            origin: "https://app.secureflow.dev",
            "sec-fetch-site": "same-origin",
          }),
        },
        { env: { AUTH_URL: "https://app.secureflow.dev" } },
      );
      expect(proxiedResult).toEqual({ allowed: true, reason: "same_origin" });
    });

    it("allows non-browser server-to-server requests that carry neither Origin nor cross-site metadata", () => {
      const result = verifySameOriginRequest({
        method: "POST",
        url: "https://app.secureflow.dev/api/cli/scan",
        headers: new Headers({
          host: "app.secureflow.dev",
          authorization: "Bearer sf_test_token",
        }),
      });

      expect(result).toEqual({ allowed: true, reason: "no_browser_origin" });
    });
  });

  describe("Server Actions & Next.js configuration", () => {
    it("rejects cross-origin invocations via assertSameOriginServerAction()", async () => {
      mockHeaders.mockResolvedValue(
        new Headers({
          host: "app.secureflow.dev",
          origin: "https://attacker.example",
          "sec-fetch-site": "cross-site",
          "next-action": "abc123actionhash",
        }),
      );

      await expect(assertSameOriginServerAction()).rejects.toThrow(/cross-origin server action/i);
    });

    it("allows same-origin Server Action invocations", async () => {
      mockHeaders.mockResolvedValue(
        new Headers({
          host: "app.secureflow.dev",
          "x-forwarded-proto": "https",
          origin: "https://app.secureflow.dev",
          "sec-fetch-site": "same-origin",
          "next-action": "abc123actionhash",
        }),
      );

      await expect(assertSameOriginServerAction()).resolves.toBeUndefined();
    });

    it("validates headers directly via verifySameOriginHeaders", () => {
      const bad = verifySameOriginHeaders(
        new Headers({
          host: "app.secureflow.dev",
          origin: "http://app.secureflow.dev",
        }),
      );
      // Scheme downgrade http:// vs https:// host origin is treated as cross-origin
      expect(bad.allowed).toBe(false);
    });

    it("does not configure wildcard or unsafe experimental.serverActions.allowedOrigins in next.config.ts", () => {
      const serverActionsConfig = (
        nextConfig as { experimental?: { serverActions?: { allowedOrigins?: string[] } } }
      )?.experimental?.serverActions;

      const allowedOrigins = serverActionsConfig?.allowedOrigins ?? [];
      expect(allowedOrigins).not.toContain("*");
      expect(allowedOrigins).toEqual([]);
    });
  });
});
