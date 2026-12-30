import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  ALLOWLISTED_PROVIDER_ENDPOINTS,
  computeSecretLivenessHash,
  enrichFindingsWithSecretLiveness,
  identifyLivenessProviderForSecret,
  resetSecretLivenessMemoryState,
  SECRET_LIVENESS_PROVIDERS,
  validateLivenessAcknowledgement,
  verifySecretLiveness,
  SecretLivenessAcknowledgementError,
  type SecretLivenessInstallationConfig,
} from "./secret-liveness";
import { findingCreateInput } from "@/lib/scanner/scan-persistence";
import { logger } from "@/lib/logger";

const ENABLED_SETTINGS: SecretLivenessInstallationConfig = {
  installationId: "inst-101",
  secretLivenessVerificationEnabled: true,
  secretLivenessAcknowledgedBy: "admin-1",
  secretLivenessAcknowledgedAt: new Date("2026-12-29T10:00:00.000Z"),
  secretLivenessAcknowledgedText: "ENABLE ACTIVE KEY VERIFICATION",
};

describe("Opt-in read-only secret liveness verifier (#3267)", () => {
  beforeEach(() => {
    resetSecretLivenessMemoryState();
    vi.restoreAllMocks();
  });

  it("stays disabled by default and requires explicit acknowledgement to enable", async () => {
    const fetchMock = vi.fn();
    const auditMock = vi.fn();
    const rawSecret = ["ghp", "1234567890abcdefghijklmnopqrstuvwx99"].join("_");

    const disabledRes = await verifySecretLiveness(
      { provider: "github", secret: rawSecret, installationId: "inst-1", settings: null },
      { fetchFn: fetchMock as unknown as typeof fetch, auditLogCreate: auditMock },
    );
    expect(disabledRes.status).toBe("unknown");
    expect(disabledRes.reason).toBe("opt_in_disabled");
    expect(fetchMock).not.toHaveBeenCalled();

    const unackedRes = await verifySecretLiveness(
      {
        provider: "github",
        secret: rawSecret,
        installationId: "inst-1",
        settings: {
          installationId: "inst-1",
          secretLivenessVerificationEnabled: true,
          secretLivenessAcknowledgedAt: null,
        },
      },
      { fetchFn: fetchMock as unknown as typeof fetch, auditLogCreate: auditMock },
    );
    expect(unackedRes.status).toBe("unknown");
    expect(unackedRes.reason).toBe("missing_acknowledgement");
    expect(fetchMock).not.toHaveBeenCalled();

    expect(() => validateLivenessAcknowledgement("")).toThrow(SecretLivenessAcknowledgementError);
    expect(() => validateLivenessAcknowledgement("yes")).toThrow(
      SecretLivenessAcknowledgementError,
    );
    expect(validateLivenessAcknowledgement("ENABLE ACTIVE KEY VERIFICATION")).toBe(
      "ENABLE ACTIVE KEY VERIFICATION",
    );
  });

  it("identifies supported provider keys and verifies active, inactive, and error states across all providers", async () => {
    const sampleKeys: Record<(typeof SECRET_LIVENESS_PROVIDERS)[number], string> = {
      github: ["ghp", "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"].join("_"),
      stripe: ["sk", "live", "51H1234567890abcdefghij"].join("_"),
      slack: ["xoxb", "123456789012", "1234567890123", "abcdef"].join("-"),
      npm: ["npm", "1234567890abcdefghijklmnopqrstuvwx"].join("_"),
      openai: ["sk", "proj", "1234567890abcdefghijklmnopqrstuvwxyz12"].join("-"),
      huggingface: ["hf", "1234567890abcdefghijklmnopqrstuvwx"].join("_"),
    };

    for (const provider of SECRET_LIVENESS_PROVIDERS) {
      resetSecretLivenessMemoryState();
      const rawKey = sampleKeys[provider];
      expect(identifyLivenessProviderForSecret(rawKey)).toBe(provider);

      // 1. Active
      const activeFetch = vi
        .fn()
        .mockResolvedValue(
          new Response(provider === "slack" ? JSON.stringify({ ok: true }) : "{}", { status: 200 }),
        );
      const activeAudit = vi.fn().mockResolvedValue({});
      const activeRes = await verifySecretLiveness(
        { provider, secret: rawKey, settings: ENABLED_SETTINGS },
        { fetchFn: activeFetch as unknown as typeof fetch, auditLogCreate: activeAudit },
      );
      expect(activeRes.status).toBe("active");
      expect(activeFetch).toHaveBeenCalledWith(
        ALLOWLISTED_PROVIDER_ENDPOINTS[provider].url,
        expect.objectContaining({ method: "GET", redirect: "error" }),
      );
      expect(JSON.stringify(activeRes)).not.toContain(rawKey);
      expect(JSON.stringify(activeAudit.mock.calls)).not.toContain(rawKey);

      // 2. Inactive (distinct token so cache misses)
      resetSecretLivenessMemoryState();
      const inactiveKey = `${rawKey}Z`;
      const inactiveFetch = vi
        .fn()
        .mockResolvedValue(
          provider === "slack"
            ? new Response(JSON.stringify({ ok: false, error: "token_revoked" }), { status: 200 })
            : new Response("unauthorized", { status: 401 }),
        );
      const inactiveRes = await verifySecretLiveness(
        { provider, secret: inactiveKey, settings: ENABLED_SETTINGS },
        { fetchFn: inactiveFetch as unknown as typeof fetch, auditLogCreate: vi.fn() },
      );
      expect(inactiveRes.status).toBe("inactive");

      // 3. Server 500 & Network errors -> unknown
      resetSecretLivenessMemoryState();
      const errorFetch = vi.fn().mockResolvedValue(new Response("server err", { status: 503 }));
      const errRes = await verifySecretLiveness(
        { provider, secret: `${rawKey}Y`, settings: ENABLED_SETTINGS },
        { fetchFn: errorFetch as unknown as typeof fetch, auditLogCreate: vi.fn() },
      );
      expect(errRes.status).toBe("unknown");

      resetSecretLivenessMemoryState();
      const rejectFetch = vi.fn().mockRejectedValue(new Error(`ECONNRESET ${rawKey}`));
      const rejectRes = await verifySecretLiveness(
        { provider, secret: `${rawKey}X`, settings: ENABLED_SETTINGS },
        { fetchFn: rejectFetch as unknown as typeof fetch, auditLogCreate: vi.fn() },
      );
      expect(rejectRes.status).toBe("unknown");
      expect(rejectRes.reason).toBe("provider_unavailable");
      expect(JSON.stringify(rejectRes)).not.toContain(rawKey);
    }
  });

  it("enforces strict timeouts and host allowlist without calling non-allowlisted hosts", async () => {
    const blockedFetch = vi.fn();
    const blockedRes = await verifySecretLiveness(
      {
        provider: "github",
        secret: ["ghp", "1234567890abcdefghijklmnopqrstuvwx99"].join("_"),
        settings: ENABLED_SETTINGS,
      },
      {
        fetchFn: blockedFetch as unknown as typeof fetch,
        endpointOverrideUrl: "https://internal.corp.local/steal-key",
        auditLogCreate: vi.fn(),
      },
    );
    expect(blockedRes.status).toBe("unknown");
    expect(blockedRes.reason).toBe("host_not_allowlisted");
    expect(blockedFetch).not.toHaveBeenCalled();

    const slowFetch = vi.fn(
      (_url: string, init?: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            const err = new Error("Aborted");
            err.name = "AbortError";
            reject(err);
          });
        }),
    );

    const timeoutRes = await verifySecretLiveness(
      {
        provider: "github",
        secret: ["ghp", "1234567890abcdefghijklmnopqrstuvwx99"].join("_"),
        settings: ENABLED_SETTINGS,
      },
      {
        fetchFn: slowFetch as unknown as typeof fetch,
        timeoutMs: 500,
        auditLogCreate: vi.fn(),
      },
    );
    expect(timeoutRes.status).toBe("unknown");
    expect(timeoutRes.reason).toBe("timeout");
  });

  it("enforces per-installation rate limits, caches by hash for a short TTL, and never logs secrets", async () => {
    const infoSpy = vi.spyOn(logger, "info");
    const warnSpy = vi.spyOn(logger, "warn");
    const redisStore = new Map<string, { val: string; ttl: number }>();
    const redisCounters = new Map<string, number>();

    const mockRedis = {
      async get(key: string) {
        return redisStore.get(key)?.val ?? null;
      },
      async set(key: string, val: string, _mode: "EX", ttl: number) {
        redisStore.set(key, { val, ttl });
        return "OK";
      },
      async incr(key: string) {
        const next = (redisCounters.get(key) ?? 0) + 1;
        redisCounters.set(key, next);
        return next;
      },
      async expire() {
        return 1;
      },
    };

    const rawSecret = ["ghp", "cacheSecretToken1234567890abcdefgh"].join("_");
    const fetchMock = vi.fn().mockResolvedValue(new Response("{}", { status: 200 }));
    const auditMock = vi.fn().mockResolvedValue({});

    const clockMs = 1_700_000_000_000;
    const first = await verifySecretLiveness(
      { provider: "github", secret: rawSecret, settings: ENABLED_SETTINGS },
      {
        fetchFn: fetchMock as unknown as typeof fetch,
        redisClient: mockRedis,
        auditLogCreate: auditMock,
        cacheTtlSeconds: 60,
        rateLimitMax: 1,
        now: () => new Date(clockMs),
      },
    );
    expect(first.status).toBe("active");
    expect(first.cached).toBe(false);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    // Verify Redis cache stores ONLY hash key and redacted status JSON
    const expectedHash = computeSecretLivenessHash("github", rawSecret);
    const cacheKeys = [...redisStore.keys()];
    expect(cacheKeys[0]).toContain(expectedHash);
    expect(cacheKeys[0]).not.toContain(rawSecret);
    expect(redisStore.get(cacheKeys[0])?.val).not.toContain(rawSecret);
    expect(redisStore.get(cacheKeys[0])?.ttl).toBe(60);

    // Second lookup within TTL hits hash cache (does not consume rate limit or call fetch)
    const second = await verifySecretLiveness(
      { provider: "github", secret: rawSecret, settings: ENABLED_SETTINGS },
      {
        fetchFn: fetchMock as unknown as typeof fetch,
        redisClient: mockRedis,
        auditLogCreate: auditMock,
        cacheTtlSeconds: 60,
        rateLimitMax: 1,
        now: () => new Date(clockMs + 10_000),
      },
    );
    expect(second.status).toBe("active");
    expect(second.cached).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    // Different secret in same installation hits per-installation rateLimitMax: 1
    const third = await verifySecretLiveness(
      {
        provider: "github",
        secret: ["ghp", "secondDistinctSecret1234567890abcd"].join("_"),
        settings: ENABLED_SETTINGS,
      },
      {
        fetchFn: fetchMock as unknown as typeof fetch,
        redisClient: mockRedis,
        auditLogCreate: auditMock,
        cacheTtlSeconds: 60,
        rateLimitMax: 1,
        now: () => new Date(clockMs + 11_000),
      },
    );
    expect(third.status).toBe("unknown");
    expect(third.reason).toBe("rate_limited");
    expect(fetchMock).toHaveBeenCalledTimes(1);

    // Never logged raw secret
    expect(JSON.stringify(infoSpy.mock.calls)).not.toContain(rawSecret);
    expect(JSON.stringify(warnSpy.mock.calls)).not.toContain(rawSecret);
    expect(JSON.stringify(auditMock.mock.calls)).not.toContain(rawSecret);
    expect(auditMock).toHaveBeenCalledTimes(3);
  });

  it("adjusts finding urgency and persists livenessStatus cleanly when opt-in verification succeeds", async () => {
    const activeSecret = ["ghp", "ActiveSecret1234567890abcdefghijkl"].join("_");
    const inactiveSecret = ["sk", "live", "InactiveKey1234567890abcdef"].join("_");
    const fileChanges = [
      {
        filename: "src/config.ts",
        patch: [
          "@@ -0,0 +1,2 @@",
          `+const gh = "${activeSecret}";`,
          `+const stripe = "${inactiveSecret}";`,
        ].join("\n"),
      },
    ];
    const baseFindings = [
      {
        type: "Secret",
        severity: "HIGH" as const,
        description: "Leaked GitHub token",
        fileLocation: "src/config.ts",
        codeSnippet: "const gh = ghp_...[REDACTED]",
        lineStart: 1,
        fingerprint: "fp-1",
      },
      {
        type: "Secret",
        severity: "CRITICAL" as const,
        description: "Leaked Stripe key",
        fileLocation: "src/config.ts",
        codeSnippet: "const stripe = sk_l...[REDACTED]",
        lineStart: 2,
        fingerprint: "fp-2",
      },
    ];

    const fetchMock = vi.fn(async (url: string) => {
      if (url.includes("api.github.com")) return new Response("{}", { status: 200 });
      if (url.includes("api.stripe.com")) return new Response("invalid", { status: 401 });
      return new Response("unknown", { status: 500 });
    });

    const outcome = await enrichFindingsWithSecretLiveness(baseFindings, fileChanges, {
      installationId: "inst-101",
      settings: ENABLED_SETTINGS,
      repositoryId: "repo-1",
      deps: {
        fetchFn: fetchMock as unknown as typeof fetch,
        auditLogCreate: vi.fn().mockResolvedValue({}),
      },
    });

    expect(outcome.checkedCount).toBe(2);
    const enriched = outcome.findings as Array<
      (typeof outcome.findings)[number] & {
        livenessStatus?: string;
      }
    >;
    expect(enriched[0].livenessStatus).toBe("active");
    expect(enriched[0].severity).toBe("CRITICAL");
    expect(enriched[1].livenessStatus).toBe("inactive");
    expect(enriched[1].severity).toBe("LOW");

    const persisted = findingCreateInput(outcome.findings[1]);
    expect(persisted.livenessStatus).toBe("inactive");
    expect(persisted.livenessCheckedAt).toBeInstanceOf(Date);
    expect(JSON.stringify(outcome)).not.toContain(activeSecret);
    expect(JSON.stringify(outcome)).not.toContain(inactiveSecret);
  });
});
