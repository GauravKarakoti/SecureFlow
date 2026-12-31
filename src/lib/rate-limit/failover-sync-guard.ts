export type RateLimitBackendMode = "redis" | "memory";

export interface BeginFailoverToMemoryInput {
  key: string;
  nominalLimit: number;
  estimatedInstances?: number;
  primaryUsedCount?: number;
  carryOverRatio?: number;
  nowMs?: number;
}

export interface FailoverFallbackState {
  canonicalKey: string;
  mode: "memory";
  estimatedInstances: number;
  nominalLimit: number;
  effectiveFallbackLimit: number;
  carriedUsed: number;
  fallbackConsumed: number;
  remainingInFallback: number;
  startedAtMs: number;
}

export interface FailoverFallbackConsumeDecision {
  canonicalKey: string;
  allowed: boolean;
  effectiveLimit: number;
  usedTotal: number;
  remaining: number;
  fallbackConsumed: number;
}

export interface ReconcileRecoveryInput {
  key: string;
  primaryLimit: number;
  priorPrimaryUsed: number;
  fallbackConsumedDelta?: number;
}

export interface FailoverRecoveryResult {
  canonicalKey: string;
  mode: "redis";
  outageDeltaConsumed: number;
  reconciledPrimaryUsed: number;
  remainingPrimary: number;
  overLimit: boolean;
}

export interface TokenBucketFailoverCarryOverInput {
  key: string;
  capacity: number;
  remainingTokensInPrimary: number;
  estimatedInstances?: number;
  outageDeltaConsumed?: number;
  cost?: number;
}

export interface TokenBucketFailoverCarryOverResult {
  canonicalKey: string;
  scaledCapacity: number;
  availableAfterCarryOver: number;
  allowed: boolean;
  remainingTokens: number;
}

function clampRatio(value: number | undefined, fallback: number): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return fallback;
  }
  return Math.min(1, Math.max(0, value));
}

/**
 * Canonicalizes raw subject identifiers (IPv4, IPv6, IPv4-mapped IPv6,
 * `ip:port` tuples, or multi-hop `X-Forwarded-For` lists) into one normalized
 * bucket key so encoding tricks cannot split rate-limit counters.
 */
export function canonicalizeRateLimitSubjectKey(rawSubject: string, scopePrefix?: string): string {
  const firstSegment = String(rawSubject ?? "")
    .split(",")[0]
    ?.replace(/[\r\n\t\0]/g, "")
    .trim()
    .toLowerCase();

  let normalized = firstSegment || "unknown";

  if (normalized.startsWith("[")) {
    const closeIdx = normalized.indexOf("]");
    if (closeIdx > 1) {
      normalized = normalized.slice(1, closeIdx);
    }
  } else {
    // Strip IPv4/hostname trailing `:port` without stripping bare IPv6 colons.
    const singleColonPort = /^([^:]+):(\d{1,5})$/.exec(normalized);
    if (singleColonPort) {
      normalized = singleColonPort[1]!;
    }
  }

  // Strip IPv4-mapped IPv6 prefixes (`::ffff:203.0.113.5` or expanded `0:0:0:0:0:ffff:`)
  if (normalized.startsWith("::ffff:")) {
    const candidateV4 = normalized.slice("::ffff:".length);
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(candidateV4)) {
      normalized = candidateV4;
    }
  } else if (normalized.startsWith("0:0:0:0:0:ffff:")) {
    const candidateV4 = normalized.slice("0:0:0:0:0:ffff:".length);
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(candidateV4)) {
      normalized = candidateV4;
    }
  }

  normalized = normalized.replace(/\s+/g, "");
  const cleanPrefix = scopePrefix?.trim().toLowerCase();
  return cleanPrefix ? `${cleanPrefix}:${normalized}` : normalized;
}

/**
 * Coordinates rate-limit state transitions across distributed primary (`redis`)
 * and local fallback (`memory`) stores so failovers neither grant extra 2x burst
 * windows nor leak negative balances back on recovery.
 */
export class FailoverRateLimitReconciler {
  private readonly fallbackStates = new Map<string, FailoverFallbackState>();

  beginFallbackToMemory(input: BeginFailoverToMemoryInput): FailoverFallbackState {
    const canonicalKey = canonicalizeRateLimitSubjectKey(input.key);
    const instances = Math.max(
      1,
      Math.floor(
        typeof input.estimatedInstances === "number" && Number.isFinite(input.estimatedInstances)
          ? input.estimatedInstances
          : 1,
      ),
    );
    const nominalLimit = Math.max(1, Math.floor(input.nominalLimit));
    const effectiveFallbackLimit = Math.max(1, Math.floor(nominalLimit / instances));
    const carryOverRatio = clampRatio(input.carryOverRatio, 1);
    const primaryUsed = Math.max(0, Math.floor(input.primaryUsedCount ?? 0));

    const scaledCarried = Math.floor((primaryUsed * carryOverRatio) / instances);
    const carriedUsed = Math.min(effectiveFallbackLimit, Math.max(0, scaledCarried));
    const remainingInFallback = Math.max(0, effectiveFallbackLimit - carriedUsed);

    const state: FailoverFallbackState = {
      canonicalKey,
      mode: "memory",
      estimatedInstances: instances,
      nominalLimit,
      effectiveFallbackLimit,
      carriedUsed,
      fallbackConsumed: 0,
      remainingInFallback,
      startedAtMs:
        typeof input.nowMs === "number" && Number.isFinite(input.nowMs) ? input.nowMs : Date.now(),
    };
    this.fallbackStates.set(canonicalKey, state);
    return { ...state };
  }

  recordFallbackConsumption(rawKey: string, cost = 1): FailoverFallbackConsumeDecision {
    const canonicalKey = canonicalizeRateLimitSubjectKey(rawKey);
    const state = this.fallbackStates.get(canonicalKey);
    if (!state) {
      return {
        canonicalKey,
        allowed: false,
        effectiveLimit: 0,
        usedTotal: 0,
        remaining: 0,
        fallbackConsumed: 0,
      };
    }

    const units = Math.max(1, Math.floor(cost));
    const usedBefore = state.carriedUsed + state.fallbackConsumed;
    if (usedBefore + units > state.effectiveFallbackLimit) {
      return {
        canonicalKey,
        allowed: false,
        effectiveLimit: state.effectiveFallbackLimit,
        usedTotal: usedBefore,
        remaining: Math.max(0, state.effectiveFallbackLimit - usedBefore),
        fallbackConsumed: state.fallbackConsumed,
      };
    }

    state.fallbackConsumed += units;
    const usedTotal = state.carriedUsed + state.fallbackConsumed;
    state.remainingInFallback = Math.max(0, state.effectiveFallbackLimit - usedTotal);

    return {
      canonicalKey,
      allowed: true,
      effectiveLimit: state.effectiveFallbackLimit,
      usedTotal,
      remaining: state.remainingInFallback,
      fallbackConsumed: state.fallbackConsumed,
    };
  }

  reconcileRecoveryToPrimary(input: ReconcileRecoveryInput): FailoverRecoveryResult {
    const canonicalKey = canonicalizeRateLimitSubjectKey(input.key);
    const state = this.fallbackStates.get(canonicalKey);
    const outageDeltaConsumed = Math.max(
      0,
      Math.floor(input.fallbackConsumedDelta ?? state?.fallbackConsumed ?? 0),
    );
    const priorPrimaryUsed = Math.max(0, Math.floor(input.priorPrimaryUsed));
    const primaryLimit = Math.max(1, Math.floor(input.primaryLimit));
    const reconciledPrimaryUsed = priorPrimaryUsed + outageDeltaConsumed;
    const remainingPrimary = Math.max(0, primaryLimit - reconciledPrimaryUsed);

    this.fallbackStates.delete(canonicalKey);

    return {
      canonicalKey,
      mode: "redis",
      outageDeltaConsumed,
      reconciledPrimaryUsed,
      remainingPrimary,
      overLimit: reconciledPrimaryUsed >= primaryLimit,
    };
  }

  getFallbackState(rawKey: string): FailoverFallbackState | undefined {
    const canonicalKey = canonicalizeRateLimitSubjectKey(rawKey);
    const state = this.fallbackStates.get(canonicalKey);
    return state ? { ...state } : undefined;
  }

  clear(): void {
    this.fallbackStates.clear();
  }
}

/**
 * Computes failover carry-over capacity and post-outage balance for token
 * bucket limiters while guaranteeing non-negative remaining token counts.
 */
export function reconcileTokenBucketFailoverCarryOver(
  input: TokenBucketFailoverCarryOverInput,
): TokenBucketFailoverCarryOverResult {
  const canonicalKey = canonicalizeRateLimitSubjectKey(input.key);
  const capacity = Math.max(1, Math.floor(input.capacity));
  const instances = Math.max(1, Math.floor(input.estimatedInstances ?? 1));
  const scaledCapacity = Math.max(1, Math.floor(capacity / instances));
  const remainingPrimary = Math.max(0, Math.floor(input.remainingTokensInPrimary));
  const scaledPrimaryRemaining = Math.min(scaledCapacity, Math.floor(remainingPrimary / instances));
  const outageDelta = Math.max(0, Math.floor(input.outageDeltaConsumed ?? 0));
  const availableAfterCarryOver = Math.max(0, scaledPrimaryRemaining - outageDelta);
  const cost = Math.max(1, Math.floor(input.cost ?? 1));

  if (availableAfterCarryOver < cost) {
    return {
      canonicalKey,
      scaledCapacity,
      availableAfterCarryOver,
      allowed: false,
      remainingTokens: availableAfterCarryOver,
    };
  }

  return {
    canonicalKey,
    scaledCapacity,
    availableAfterCarryOver,
    allowed: true,
    remainingTokens: availableAfterCarryOver - cost,
  };
}
