import { describe, expect, it } from "vitest";
import {
  evaluateSecondaryRateLimitGovernor,
  isWebhookSourceIpInCidrs,
  validateCidrAllowlistEntries,
} from "./cidr-throttle-guard";
import { verifyStaticWebhookSourceIp } from "./webhook-ip-allowlist";
import {
  createThrottleConfig,
  extractGitHubRetryAfterMs,
  GitHubRateLimitError,
  resetGitHubThrottleMetrics,
} from "./throttling";

describe("CIDR-aware webhook IP allowlist verifier & secondary rate-limit governor", () => {
  it("audits CIDR lists, flags wildcard /0 ranges, and matches IPv4/IPv6 + IPv4-mapped addresses", () => {
    const audit = validateCidrAllowlistEntries([
      "192.30.252.0/22",
      "2a0a:a440::/29",
      "0.0.0.0/0",
      "invalid-cidr",
    ]);
    expect(audit.safe).toBe(false);
    expect(audit.ipv4Count).toBe(2);
    expect(audit.ipv6Count).toBe(1);
    expect(audit.overlyBroadEntries).toEqual(["0.0.0.0/0"]);
    expect(audit.invalidEntries).toEqual(["invalid-cidr"]);

    // Overly broad 0.0.0.0/0 is rejected unless explicitly allowed
    expect(isWebhookSourceIpInCidrs("8.8.8.8", ["0.0.0.0/0"]).allowed).toBe(false);
    expect(isWebhookSourceIpInCidrs("192.30.252.15", ["192.30.252.0/22"]).allowed).toBe(true);
    expect(isWebhookSourceIpInCidrs("::ffff:192.30.252.15", ["192.30.252.0/22"]).allowed).toBe(
      true,
    );
    expect(isWebhookSourceIpInCidrs("2a0a:a440:1::1", ["2a0a:a440::/29"]).allowed).toBe(true);
  });

  it("governs Retry-After numeric seconds, HTTP-dates, x-ratelimit-reset, and queue deferral", () => {
    const now = Date.UTC(2026, 6, 1, 12, 0, 0);

    const numeric = evaluateSecondaryRateLimitGovernor({
      retryAfterHeader: "120",
      nowMs: now,
      maxWaitMs: 300_000,
      maxInRequestWaitMs: 60_000,
    });
    expect(numeric.source).toBe("retry-after-seconds");
    expect(numeric.delayMs).toBe(120_000);
    expect(numeric.deferToQueue).toBe(true);

    const httpDate = evaluateSecondaryRateLimitGovernor({
      retryAfterHeader: new Date(now + 45_000).toUTCString(),
      nowMs: now,
      maxInRequestWaitMs: 60_000,
    });
    expect(httpDate.source).toBe("retry-after-date");
    expect(httpDate.delayMs).toBe(45_000);
    expect(httpDate.deferToQueue).toBe(false);

    const resetHdr = evaluateSecondaryRateLimitGovernor({
      rateLimitResetHeader: Math.floor(now / 1000) + 100,
      nowMs: now,
      maxWaitMs: 90_000,
    });
    expect(resetHdr.source).toBe("x-ratelimit-reset");
    expect(resetHdr.clamped).toBe(true);
    expect(resetHdr.delayMs).toBe(90_000);
  });

  it("integrates into verifyStaticWebhookSourceIp and GitHub throttling helpers", () => {
    const check = verifyStaticWebhookSourceIp("140.82.115.42", [
      "192.30.252.0/22",
      "140.82.112.0/20",
      "0.0.0.0/0",
    ]);
    expect(check.allowed).toBe(true);
    expect(check.matchedCidr).toBe("140.82.112.0/20");
    expect(check.audit.overlyBroadEntries).toEqual(["0.0.0.0/0"]);

    expect(
      extractGitHubRetryAfterMs({
        status: 403,
        response: { headers: { "retry-after": "75" } },
      }),
    ).toBe(75_000);

    expect(extractGitHubRetryAfterMs(new GitHubRateLimitError("Secondary", 30, true))).toBe(30_000);

    resetGitHubThrottleMetrics();
    const cfg = createThrottleConfig({ maxRetries: 3, maxRetryAfterSeconds: 60 });
    expect(cfg.onSecondaryRateLimit(45, { method: "POST", url: "/repos/x/y" }, {}, 0)).toBe(true);
    expect(cfg.onSecondaryRateLimit(120, { method: "POST", url: "/repos/x/y" }, {}, 0)).toBe(false);
  });
});
