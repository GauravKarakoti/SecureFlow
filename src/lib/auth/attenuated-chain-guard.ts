export type ChainFailureReason =
  | "EMPTY_CHAIN"
  | "DEPTH_EXCEEDED"
  | "CYCLE_DETECTED"
  | "ANCESTOR_REVOKED"
  | "EXPIRED"
  | "EXPIRY_ESCALATION"
  | "SCOPE_ESCALATION";

export interface DelegationHop {
  tokenId: string;
  scopes: readonly string[];
  expiresAt: number;
}

export interface ChainVerificationOptions {
  maxDepth?: number;
  revokedTokenIds?: Iterable<string>;
  nowMs?: number;
  clockSkewMs?: number;
}

export interface ChainVerificationResult {
  valid: boolean;
  reason?: ChainFailureReason;
  effectiveScopes: string[];
  effectiveExpiresAt: number | null;
  depth: number;
  failedHopIndex?: number;
}

export type ScopeAttenuatorFn = (
  parentScopes: readonly string[],
  requestedScopes: readonly string[],
) => string[];

export function verifyDelegationChain(
  chain: readonly DelegationHop[],
  attenuateFn: ScopeAttenuatorFn,
  options: ChainVerificationOptions = {},
): ChainVerificationResult {
  if (!chain || chain.length === 0) {
    return {
      valid: false,
      reason: "EMPTY_CHAIN",
      effectiveScopes: [],
      effectiveExpiresAt: null,
      depth: 0,
    };
  }

  const maxDepth = Math.max(1, options.maxDepth ?? 4);
  if (chain.length > maxDepth) {
    return {
      valid: false,
      reason: "DEPTH_EXCEEDED",
      effectiveScopes: [],
      effectiveExpiresAt: null,
      depth: chain.length,
      failedHopIndex: maxDepth,
    };
  }

  const nowMs = options.nowMs ?? Date.now();
  const clockSkewMs = Math.max(0, options.clockSkewMs ?? 5_000);
  const revoked = new Set(options.revokedTokenIds ?? []);
  const seenTokenIds = new Set<string>();

  let currentScopes = Array.from(new Set(chain[0].scopes));
  let currentExpiresAt = chain[0].expiresAt;

  for (let i = 0; i < chain.length; i++) {
    const hop = chain[i];

    if (seenTokenIds.has(hop.tokenId)) {
      return {
        valid: false,
        reason: "CYCLE_DETECTED",
        effectiveScopes: [],
        effectiveExpiresAt: null,
        depth: chain.length,
        failedHopIndex: i,
      };
    }
    seenTokenIds.add(hop.tokenId);

    if (revoked.has(hop.tokenId)) {
      return {
        valid: false,
        reason: "ANCESTOR_REVOKED",
        effectiveScopes: [],
        effectiveExpiresAt: null,
        depth: chain.length,
        failedHopIndex: i,
      };
    }

    if (!Number.isFinite(hop.expiresAt) || hop.expiresAt + clockSkewMs <= nowMs) {
      return {
        valid: false,
        reason: "EXPIRED",
        effectiveScopes: [],
        effectiveExpiresAt: null,
        depth: chain.length,
        failedHopIndex: i,
      };
    }

    if (i > 0) {
      if (hop.expiresAt > currentExpiresAt) {
        return {
          valid: false,
          reason: "EXPIRY_ESCALATION",
          effectiveScopes: [],
          effectiveExpiresAt: null,
          depth: chain.length,
          failedHopIndex: i,
        };
      }
      currentExpiresAt = hop.expiresAt;

      const requestedUnique = Array.from(new Set(hop.scopes));
      const attenuated = attenuateFn(currentScopes, requestedUnique);
      if (attenuated.length !== requestedUnique.length) {
        return {
          valid: false,
          reason: "SCOPE_ESCALATION",
          effectiveScopes: [],
          effectiveExpiresAt: null,
          depth: chain.length,
          failedHopIndex: i,
        };
      }
      currentScopes = attenuated;
    }
  }

  return {
    valid: true,
    effectiveScopes: currentScopes,
    effectiveExpiresAt: currentExpiresAt,
    depth: chain.length,
  };
}
