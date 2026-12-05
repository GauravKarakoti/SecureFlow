import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import {
  _resetWebhookIpAllowlistForTest,
  getWebhookIpAllowlist,
  isIpInAllowlist,
  isWebhookIpAllowlistEnabled,
  isWebhookIpAllowlistSchedulerRunning,
  parseCidr,
  parseGithubMetaHooks,
  parseIpv6ToBigInt,
  refreshWebhookIpAllowlist,
  resolveWebhookClientIp,
  startWebhookIpAllowlistScheduler,
  stopWebhookIpAllowlistScheduler,
  verifyGithubWebhookSourceIp,
} from "./webhook-ip-allowlist";
import { UNKNOWN_CLIENT_IP } from "@/lib/client-ip";

const SAMPLE_GITHUB_META = {
  hooks: [
    "192.30.252.0/22",
    "185.199.108.0/22",
    "140.82.112.0/20",
    "143.55.64.0/20",
    "2a0a:a440::/29",
    "2606:50c0::/32",
  ],
};

function makeHeaders(entries: Record<string, string>): Headers {
  const h = new Headers();
  for (const [k, v] of Object.entries(entries)) {
    h.set(k, v);
  }
  return h;
}

describe("GitHub webhook IP allowlist (#2136)", () => {
  beforeEach(() => {
    _resetWebhookIpAllowlistForTest();
    delete process.env.GITHUB_WEBHOOK_IP_ALLOWLIST_ENABLED;
    delete process.env.TRUSTED_PROXY_HOP_COUNT;
    delete process.env.TRUSTED_PROXY_IPS;
  });

  afterEach(() => {
    _resetWebhookIpAllowlistForTest();
    vi.useRealTimers();
    delete process.env.GITHUB_WEBHOOK_IP_ALLOWLIST_ENABLED;
    delete process.env.TRUSTED_PROXY_HOP_COUNT;
    delete process.env.TRUSTED_PROXY_IPS;
  });

  describe("opt-in toggle", () => {
    it("is disabled by default and enables only for truthy values", () => {
      expect(isWebhookIpAllowlistEnabled()).toBe(false);
      expect(isWebhookIpAllowlistEnabled("false")).toBe(false);
      expect(isWebhookIpAllowlistEnabled("0")).toBe(false);
      expect(isWebhookIpAllowlistEnabled("true")).toBe(true);
      expect(isWebhookIpAllowlistEnabled("TRUE")).toBe(true);
      expect(isWebhookIpAllowlistEnabled("1")).toBe(true);
    });

    it("short-circuits immediately when disabled without fetching meta", async () => {
      const fetchFn = vi.fn();
      const result = await verifyGithubWebhookSourceIp(
        { headers: makeHeaders({ "x-forwarded-for": "203.0.113.50" }) },
        { fetchFn: fetchFn as unknown as typeof fetch },
      );

      expect(result).toEqual({
        allowed: true,
        enabled: false,
        clientIp: null,
        source: "disabled",
        reason: "disabled",
      });
      expect(fetchFn).not.toHaveBeenCalled();
    });
  });

  describe("IPv4 and IPv6 CIDR matching", () => {
    it("parses and matches IPv4 CIDRs and exact addresses cleanly", () => {
      const parsed = parseGithubMetaHooks(SAMPLE_GITHUB_META).parsed;

      expect(isIpInAllowlist("192.30.252.1", parsed)).toBe(true);
      expect(isIpInAllowlist("192.30.255.254", parsed)).toBe(true);
      expect(isIpInAllowlist("192.30.251.255", parsed)).toBe(false);
      expect(isIpInAllowlist("140.82.115.42", parsed)).toBe(true);
      expect(isIpInAllowlist("203.0.113.10", parsed)).toBe(false);

      expect(parseCidr("999.0.0.1/24")).toBeNull();
      expect(parseCidr("192.30.252.0/33")).toBeNull();
    });

    it("parses compressed/full IPv6 CIDRs and matches IPv6 and IPv4-mapped addresses", () => {
      expect(parseIpv6ToBigInt("::1")).toBe(BigInt(1));
      expect(parseIpv6ToBigInt("2a0a:a440::1")).not.toBeNull();
      expect(parseIpv6ToBigInt("2001:db8::1::2")).toBeNull();

      const parsed = parseGithubMetaHooks({
        hooks: ["2a0a:a440::/29", "2606:50c0::/32", "192.30.252.0/22"],
      }).parsed;

      expect(isIpInAllowlist("2a0a:a440:1234::abcd", parsed)).toBe(true);
      expect(isIpInAllowlist("2a0a:a447:ffff:ffff:ffff:ffff:ffff:ffff", parsed)).toBe(true);
      expect(isIpInAllowlist("2a0a:a448::1", parsed)).toBe(false);
      expect(isIpInAllowlist("2606:50c0:8000::63", parsed)).toBe(true);
      expect(isIpInAllowlist("[2606:50c0::1]:443", parsed)).toBe(true);
      // IPv4-mapped IPv6 forms (dotted and hex) match the IPv4 GitHub hook block
      expect(isIpInAllowlist("::ffff:192.30.252.42", parsed)).toBe(true);
      expect(isIpInAllowlist("0:0:0:0:0:ffff:c01e:fc2a", parsed)).toBe(true);
      expect(isIpInAllowlist("::ffff:203.0.113.5", parsed)).toBe(false);
    });
  });

  describe("trusted proxy hop resolution", () => {
    it("respects TRUSTED_PROXY_HOP_COUNT and ignores spoofed left-most X-Forwarded-For values", async () => {
      process.env.GITHUB_WEBHOOK_IP_ALLOWLIST_ENABLED = "true";
      process.env.TRUSTED_PROXY_HOP_COUNT = "1";

      const fetchFn = vi.fn(
        async () =>
          new Response(JSON.stringify(SAMPLE_GITHUB_META), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
      );

      // Attacker spoofs a GitHub IP on the left, but the trusted proxy observed 203.0.113.99
      const spoofed = await verifyGithubWebhookSourceIp(
        {
          headers: makeHeaders({
            "x-forwarded-for": "192.30.252.10, 203.0.113.99",
          }),
        },
        { fetchFn: fetchFn as unknown as typeof fetch },
      );
      expect(spoofed.allowed).toBe(false);
      expect(spoofed.clientIp).toBe("203.0.113.99");
      expect(spoofed.reason).toBe("ip_not_in_allowlist");

      // Multi-hop proxy chain (TRUSTED_PROXY_HOP_COUNT=2): Cloudflare -> nginx -> app
      process.env.TRUSTED_PROXY_HOP_COUNT = "2";
      const legitimate = await verifyGithubWebhookSourceIp(
        {
          headers: makeHeaders({
            "x-forwarded-for": "1.2.3.4, 2a0a:a440::42, 10.0.0.5",
          }),
        },
        { fetchFn: fetchFn as unknown as typeof fetch },
      );
      expect(legitimate.allowed).toBe(true);
      expect(legitimate.clientIp).toBe("2a0a:a440::42");
      expect(legitimate.matchedCidr).toBe("2a0a:a440::/29");
    });

    it("rejects requests with unknown client IP when proxy hop count is 0 and forwarding headers cannot be trusted", async () => {
      process.env.GITHUB_WEBHOOK_IP_ALLOWLIST_ENABLED = "true";
      process.env.TRUSTED_PROXY_HOP_COUNT = "0";

      const fetchFn = vi.fn(
        async () =>
          new Response(JSON.stringify(SAMPLE_GITHUB_META), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
      );

      const res = await verifyGithubWebhookSourceIp(
        {
          headers: makeHeaders({ "x-forwarded-for": "192.30.252.10" }),
        },
        { fetchFn: fetchFn as unknown as typeof fetch },
      );

      expect(res.allowed).toBe(false);
      expect(res.clientIp).toBe(UNKNOWN_CLIENT_IP);
      expect(res.reason).toBe("untrusted_or_unknown_client_ip");

      // Direct peer IP works when hopCount === 0 and forwarding headers are not relied on
      expect(
        resolveWebhookClientIp(makeHeaders({ "x-forwarded-for": "192.30.252.10" }), {
          directIp: "140.82.112.15",
        }),
      ).toBe("140.82.112.15");
    });
  });

  describe("caching, scheduled refresh, failure fallback, and fail-open", () => {
    it("never blocks when the meta endpoint fails and no cache exists", async () => {
      process.env.GITHUB_WEBHOOK_IP_ALLOWLIST_ENABLED = "true";
      process.env.TRUSTED_PROXY_HOP_COUNT = "1";

      const fetchFn = vi.fn(async () => {
        throw new Error("ECONNREFUSED");
      });

      const res = await verifyGithubWebhookSourceIp(
        { headers: makeHeaders({ "x-forwarded-for": "203.0.113.77" }) },
        { fetchFn: fetchFn as unknown as typeof fetch },
      );

      expect(res.allowed).toBe(true);
      expect(res.source).toBe("unavailable");
      expect(res.reason).toBe("fail_open_no_cache");
    });

    it("falls back to the last good cached list when a scheduled refresh fails", async () => {
      process.env.GITHUB_WEBHOOK_IP_ALLOWLIST_ENABLED = "true";
      process.env.TRUSTED_PROXY_HOP_COUNT = "1";

      let currentTime = 1_000_000;
      const now = () => currentTime;
      let shouldFail = false;

      const fetchFn = vi.fn(async () => {
        if (shouldFail) {
          return new Response("Service Unavailable", { status: 503 });
        }
        return new Response(JSON.stringify({ hooks: ["192.30.252.0/22"] }), { status: 200 });
      });

      const first = await getWebhookIpAllowlist({
        fetchFn: fetchFn as unknown as typeof fetch,
        refreshIntervalMs: 60_000,
        now,
      });
      expect(first.source).toBe("fresh");
      expect(first.cidrs).toEqual(["192.30.252.0/22"]);

      // Within TTL: served directly from memory cache
      const cached = await getWebhookIpAllowlist({
        fetchFn: fetchFn as unknown as typeof fetch,
        refreshIntervalMs: 60_000,
        now,
      });
      expect(cached.source).toBe("memory");
      expect(fetchFn).toHaveBeenCalledTimes(1);

      // Advance past TTL and simulate upstream failure -> retains last good list
      currentTime += 65_000;
      shouldFail = true;

      const fallback = await getWebhookIpAllowlist({
        fetchFn: fetchFn as unknown as typeof fetch,
        refreshIntervalMs: 60_000,
        now,
      });
      expect(fallback.source).toBe("stale-cache");
      expect(fallback.cidrs).toEqual(["192.30.252.0/22"]);
      expect(fetchFn).toHaveBeenCalledTimes(2);
    });

    it("refreshes the allowlist on the configured schedule interval", async () => {
      vi.useFakeTimers();

      let callCount = 0;
      const fetchFn = vi.fn(async () => {
        callCount += 1;
        const cidr = callCount === 1 ? "192.30.252.0/22" : "140.82.112.0/20";
        return new Response(JSON.stringify({ hooks: [cidr] }), { status: 200 });
      });

      const stop = startWebhookIpAllowlistScheduler({
        fetchFn: fetchFn as unknown as typeof fetch,
        refreshIntervalMs: 60_000,
      });
      expect(isWebhookIpAllowlistSchedulerRunning()).toBe(true);

      await vi.advanceTimersByTimeAsync(0);
      expect(fetchFn).toHaveBeenCalledTimes(1);
      expect(
        (await getWebhookIpAllowlist({ fetchFn: fetchFn as unknown as typeof fetch })).cidrs,
      ).toEqual(["192.30.252.0/22"]);

      await vi.advanceTimersByTimeAsync(60_000);
      expect(fetchFn).toHaveBeenCalledTimes(2);

      const refreshed = await refreshWebhookIpAllowlist({
        fetchFn: fetchFn as unknown as typeof fetch,
      });
      expect(refreshed?.cidrs).toContain("140.82.112.0/20");

      stop();
      stopWebhookIpAllowlistScheduler();
      expect(isWebhookIpAllowlistSchedulerRunning()).toBe(false);
    });
  });
});
