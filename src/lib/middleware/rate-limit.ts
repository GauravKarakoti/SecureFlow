import { NextRequest, NextResponse } from "next/server";
import { createHash } from "crypto";
import { checkRateLimitDetailed, FallbackStrategy, RateLimitResult } from "../redis";
import { getClientIp } from "../client-ip";
import {
  SlidingWindowRateLimiter,
  TenantQuotaBurstLimiter,
  formatRateLimitPolicyHeader,
  type TenantTierQuota,
} from "@/lib/rate-limit/sliding-window";
import {
  AdaptiveTenantBucketController,
  type TenantBucketConfig,
} from "@/lib/rate-limit/tenant-bucket-controller";
import {
  SlidingWindowBurstSmoother,
  type SmootherDecision,
} from "@/lib/rate-limit/sliding-penalty-smoother";

export interface RateLimitConfig {
  limit: number;
  windowSeconds: number;
  keyPrefix: string;
  fallbackStrategy?: FallbackStrategy;
  timeoutMs?: number;
}

/**
 * Tiered rate-limit presets.
 *
 * AUTH        — login/OAuth endpoints: tight window, fail-closed to block credential stuffing.
 * AI_STREAM   — resource-heavy LLM streaming: low quota, fail-closed to protect Groq spend.
 * AI_STREAM_USER — per-user inner guard for AI streaming (used alongside IP tier).
 * STANDARD    — normal data-fetching routes: generous quota, fail-open for resilience.
 * ADMIN       — admin-only routes: moderate quota, fail-closed.
 * REPO_SYNC   — GitHub repository sync: the heaviest authenticated endpoint we have
 *               (an installation walk plus a chunked upsert), so a tight quota and
 *               fail-closed. Applied per user as well as per IP by the route, since
 *               the cost is per account rather than per connection (#690).
 */
export const TIERS = {
  AUTH: {
    limit: 10,
    windowSeconds: 60,
    fallbackStrategy: "fail-closed" as FallbackStrategy,
    timeoutMs: 1000,
  },
  AI_STREAM: {
    limit: 20,
    windowSeconds: 60,
    fallbackStrategy: "fail-closed" as FallbackStrategy,
    timeoutMs: 1000,
  },
  AI_STREAM_USER: {
    limit: 10,
    windowSeconds: 60,
    fallbackStrategy: "fail-closed" as FallbackStrategy,
    timeoutMs: 1000,
  },
  STANDARD: { limit: 120, windowSeconds: 60, fallbackStrategy: "fail-open" as FallbackStrategy },
  ADMIN: {
    limit: 30,
    windowSeconds: 60,
    fallbackStrategy: "fail-closed" as FallbackStrategy,
    timeoutMs: 1000,
  },
  REPO_SYNC: {
    limit: 6,
    windowSeconds: 60,
    fallbackStrategy: "fail-closed" as FallbackStrategy,
    timeoutMs: 1000,
  },

  SCAN: {
    limit: 20,
    windowSeconds: 60,
    fallbackStrategy: "fail-closed" as FallbackStrategy,
    timeoutMs: 1000,
  },
  SCAN_USER: {
    limit: 10,
    windowSeconds: 60,
    fallbackStrategy: "fail-closed" as FallbackStrategy,
    timeoutMs: 1000,
  },
  POLICY_TEST: {
    limit: 15,
    windowSeconds: 60,
    fallbackStrategy: "fail-closed" as FallbackStrategy,
    timeoutMs: 1000,
  },
} as const;

/** Seconds remaining until the window rolls over, floored at 1 so we never say "retry in 0s". */
export function secondsUntilReset(resetAt: number, now: number = Date.now()): number {
  return Math.max(1, Math.ceil((resetAt - now) / 1000));
}

/**
 * Standard rate-limit headers for a decision.
 *
 * `X-RateLimit-Reset` is expressed in epoch seconds, matching the convention used
 * by the GitHub API that this project already talks to.
 */
export function buildRateLimitHeaders(result: RateLimitResult): Record<string, string> {
  return {
    "X-RateLimit-Limit": String(result.limit),
    "X-RateLimit-Remaining": String(result.remaining),
    "X-RateLimit-Reset": String(Math.ceil(result.resetAt / 1000)),
  };
}

export function buildRateLimitPolicyHeader(quota: TenantTierQuota): string {
  return formatRateLimitPolicyHeader(quota);
}

export function createTenantBurstLimiter(
  defaultQuota: TenantTierQuota,
  tenantQuotas?: Record<string, TenantTierQuota>,
): TenantQuotaBurstLimiter {
  return new TenantQuotaBurstLimiter({ defaultQuota, tenantQuotas });
}

export function createTenantAdaptiveBucketController(
  config: TenantBucketConfig,
): AdaptiveTenantBucketController {
  return new AdaptiveTenantBucketController(config);
}

export function buildRateLimit429Headers(result: RateLimitResult): Record<string, string> {
  return {
    // Degraded decisions (fallback strategy after a Redis outage) must
    // not advertise invented X-RateLimit-* values — Retry-After is still sent.
    ...(result.degraded ? {} : buildRateLimitHeaders(result)),
    "Retry-After": String(secondsUntilReset(result.resetAt)),
  };
}

export function attachRateLimitHeaders<T extends Response>(
  response: T,
  result: RateLimitResult,
): T | Response {
  if (result.degraded || !response) {
    return response;
  }

  // Preserve rate-limit headers already emitted by a stricter inner 429 guard.
  if (
    response.status === 429 &&
    typeof response.headers?.get === "function" &&
    response.headers.get("X-RateLimit-Limit") !== null
  ) {
    return response;
  }

  const rateHeaders = buildRateLimitHeaders(result);
  if (typeof response.headers?.set === "function") {
    try {
      for (const [header, value] of Object.entries(rateHeaders)) {
        response.headers.set(header, value);
      }
      return response;
    } catch {
      // Headers may be immutable (e.g. Response.redirect or fetch Response); clone below.
    }
  }

  const isResponseLike =
    (typeof Response === "function" && response instanceof Response) ||
    typeof (response.headers as Headers | undefined)?.forEach === "function";

  if (typeof Response === "function" && isResponseLike) {
    const clonedHeaders = new Headers();
    if (typeof (response.headers as Headers)?.forEach === "function") {
      (response.headers as Headers).forEach((value, key) => {
        clonedHeaders.set(key, value);
      });
    }
    for (const [header, value] of Object.entries(rateHeaders)) {
      clonedHeaders.set(header, value);
    }
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers: clonedHeaders,
    });
  }

  return response;
}

export function withRateLimit(
  handler: (req: NextRequest, ...args: any[]) => Promise<NextResponse>,
  config: RateLimitConfig,
) {
  return async (req: NextRequest, ...args: any[]) => {
    // If an API token is provided via Authorization: Bearer sft_..., rate limit per token (#1867)
    // Otherwise resolve the client IP from the trusted portion of the forwarding chain (see getClientIp).
    const authHeader =
      req?.headers && typeof req.headers.get === "function"
        ? req.headers.get("authorization") || req.headers.get("Authorization")
        : null;

    let identifier: string;
    if (authHeader && authHeader.toLowerCase().startsWith("bearer sft_")) {
      const rawToken = authHeader.slice(7).trim();
      const tokenHash = createHash("sha256").update(rawToken).digest("hex");
      identifier = `token:${tokenHash.slice(0, 16)}`;
    } else {
      identifier = getClientIp(req?.headers);
    }

    const key = `rate-limit:${config.keyPrefix}:${identifier}`;

    let result: RateLimitResult;
    try {
      result = await checkRateLimitDetailed(key, config.limit, config.windowSeconds, {
        fallbackStrategy: config.fallbackStrategy ?? "fail-open",
        timeoutMs: config.timeoutMs,
      });
    } catch (err) {
      console.error("Rate limiting middleware error:", err);
      // Fail open by default if an unexpected exception escapes
      const allowed = config.fallbackStrategy !== "fail-closed";
      result = {
        allowed,
        limit: config.limit,
        remaining: allowed ? config.limit : 0,
        resetAt: Date.now() + config.windowSeconds * 1000,
        degraded: true,
      };
    }

    if (!result.allowed) {
      return NextResponse.json(
        {
          error: "Too Many Requests",
          message: "You have exceeded the rate limit. Please try again later.",
        },
        {
          status: 429,
          headers: buildRateLimit429Headers(result),
        },
      );
    }

    const response = await handler(req, ...args);

    // Advertise the budget on successful responses so clients can back off before
    // being blocked. Skipped when the decision came from the fallback strategy,
    // since the numbers would be invented rather than measured.
    return attachRateLimitHeaders(response, result) as NextResponse;
  };
}

const localSlidingLimiters = new Map<string, SlidingWindowRateLimiter>();

/**
 * Evaluates a local sliding-window rate limit for a tenant/IP key and config.
 */
export function evaluateLocalSlidingWindow(
  key: string,
  config: Pick<RateLimitConfig, "limit" | "windowSeconds" | "keyPrefix">,
) {
  const bucketKey = `${config.keyPrefix}:${config.limit}:${config.windowSeconds}`;
  let limiter = localSlidingLimiters.get(bucketKey);
  if (!limiter) {
    limiter = new SlidingWindowRateLimiter({
      limit: config.limit,
      windowMs: config.windowSeconds * 1000,
    });
    localSlidingLimiters.set(bucketKey, limiter);
  }
  return limiter.consume(key);
}

const localPenaltySmoothers = new Map<string, SlidingWindowBurstSmoother>();

/**
 * Evaluates a sub-window smoothed sliding rate limit with progressive per-route penalty multipliers.
 */
export function evaluateLocalSlidingWindowWithPenalty(
  key: string,
  config: Pick<RateLimitConfig, "limit" | "windowSeconds" | "keyPrefix">,
  now = Date.now(),
): SmootherDecision {
  const bucketKey = `${config.keyPrefix}:${config.limit}:${config.windowSeconds}`;
  let smoother = localPenaltySmoothers.get(bucketKey);
  if (!smoother) {
    smoother = new SlidingWindowBurstSmoother({
      limit: config.limit,
      windowMs: config.windowSeconds * 1000,
    });
    localPenaltySmoothers.set(bucketKey, smoother);
  }
  return smoother.consume(key, 1, now);
}
