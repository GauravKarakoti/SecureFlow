/**
 * Adaptive token-bucket burst controller with tenant isolation (#2870).
 */
import {
  TokenBucketRateLimiter,
  buildTokenBucketHeaders,
  type TokenBucketDecision,
} from "./token-bucket";

export interface TenantBucketConfig {
  maxCapacity: number;
  refillTokensPerSecond: number;
  now?: () => number;
}

export function buildTenantRouteBucketKey(
  tenantId: string,
  routeKey: string,
): string {
  const safeTenant = tenantId.trim().replace(/[:\s]+/g, "_") || "anonymous";
  const safeRoute = routeKey.trim().replace(/[:\s]+/g, "_") || "default";
  return `tenant:${safeTenant}:route:${safeRoute}`;
}

export class AdaptiveTenantBucketController {
  private readonly limiter: TokenBucketRateLimiter;
  private readonly maxCapacity: number;
  private readonly windowSeconds: number;
  private readonly nowFn: () => number;

  constructor(config: TenantBucketConfig) {
    this.maxCapacity = Math.max(1, Math.floor(config.maxCapacity));
    const rate = Math.max(0.01, config.refillTokensPerSecond);
    this.windowSeconds = this.maxCapacity / rate;
    this.nowFn = config.now ?? (() => Date.now());
    this.limiter = new TokenBucketRateLimiter();
  }

  evaluate(
    tenantId: string,
    routeKey: string,
    cost = 1,
    nowMs?: number,
  ): {
    key: string;
    decision: TokenBucketDecision;
    headers: Record<string, string>;
  } {
    const key = buildTenantRouteBucketKey(tenantId, routeKey);
    const decision = this.limiter.consume(
      key,
      this.maxCapacity,
      this.windowSeconds,
      cost,
      nowMs ?? this.nowFn(),
    );
    return {
      key,
      decision,
      headers: buildTokenBucketHeaders(decision),
    };
  }
}
