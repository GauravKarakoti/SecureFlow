import crypto from "node:crypto";

export type SseReconnectDecisionStatus =
  | "FRESH_CONNECT"
  | "RESUME_FROM_NEXT"
  | "RESYNC_REQUIRED"
  | "TENANT_SCOPE_MISMATCH"
  | "INVALID_CURSOR";

export interface EvaluateSseReconnectInput {
  lastEventId: string | null | undefined;
  oldestSeq: number;
  newestSeq: number;
  expectedTenantId: string;
  streamKey: string;
  allowBareNumericSeq?: boolean;
}

export interface SseReconnectDecision {
  status: SseReconnectDecisionStatus;
  allowed: boolean;
  requiresResync: boolean;
  resumeFromSeq: number;
  missedCountEstimate: number;
  reason: string;
}

export interface ActiveTenantStreamRef {
  id: string;
  tenantId: string;
  registeredAt?: number;
}

export interface TenantStreamQuotaDecision {
  allowed: boolean;
  reason?: "TENANT_SSE_QUOTA_EXCEEDED" | "INVALID_TENANT";
  activeForTenant: number;
  maxPerTenant: number;
  evictConnectionIds: string[];
}

export function computeTenantScopeTag(tenantId: string): string {
  return crypto.createHash("sha256").update(tenantId.trim(), "utf8").digest("hex").slice(0, 12);
}

/**
 * Formats a tenant-bound SSE `Last-Event-ID` token `<streamKey>:<tenantHash>:<seq>`.
 */
export function formatScopedSseEventId(input: {
  streamKey: string;
  tenantId: string;
  seq: number;
}): string {
  const safeStreamKey = input.streamKey.replace(/[:\s]/g, "_");
  const tag = computeTenantScopeTag(input.tenantId);
  const seq = Math.max(0, Math.floor(input.seq));
  return `${safeStreamKey}:${tag}:${seq}`;
}

export function formatSseResyncControlFrame(input: {
  reason: string;
  resumeFromSeq: number;
  newestSeq: number;
}): string {
  return `event: resync\ndata: ${JSON.stringify({
    resetRequired: true,
    reason: input.reason,
    resumeFromSeq: input.resumeFromSeq,
    newestSeq: input.newestSeq,
  })}\n\n`;
}

function timingSafeTagMatch(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Evaluates a reconnecting SSE client's `Last-Event-ID` against tenant scope,
 * stream binding, and ring-buffer sequence bounds (`[oldestSeq .. newestSeq]`).
 */
export function evaluateSseReconnectSequence(
  input: EvaluateSseReconnectInput,
): SseReconnectDecision {
  const expectedTenantId = input.expectedTenantId.trim();
  const streamKey = input.streamKey.trim();
  if (!expectedTenantId || !streamKey) {
    return {
      status: "INVALID_CURSOR",
      allowed: false,
      requiresResync: false,
      resumeFromSeq: 0,
      missedCountEstimate: 0,
      reason: "Expected tenantId and streamKey must be non-empty",
    };
  }

  const newestSeq = Math.max(0, Math.floor(input.newestSeq));
  const oldestSeq = newestSeq === 0 ? 0 : Math.max(1, Math.floor(input.oldestSeq));

  if (input.lastEventId === null || input.lastEventId === undefined || !input.lastEventId.trim()) {
    return {
      status: "FRESH_CONNECT",
      allowed: true,
      requiresResync: false,
      resumeFromSeq: oldestSeq > 0 ? oldestSeq : 1,
      missedCountEstimate: 0,
      reason: "No Last-Event-ID provided; starting clean stream",
    };
  }

  const raw = input.lastEventId.trim();
  if (/[/\\.\s]/.test(raw) && !/^[A-Za-z0-9_-]+:[0-9a-f]{12}:\d+$/.test(raw)) {
    return {
      status: "INVALID_CURSOR",
      allowed: false,
      requiresResync: false,
      resumeFromSeq: 0,
      missedCountEstimate: 0,
      reason: `Rejected malformed Last-Event-ID syntax`,
    };
  }

  let parsedSeq: number;
  if (raw.includes(":")) {
    const parts = raw.split(":");
    if (parts.length !== 3) {
      return {
        status: "INVALID_CURSOR",
        allowed: false,
        requiresResync: false,
        resumeFromSeq: 0,
        missedCountEstimate: 0,
        reason: "Malformed scoped Last-Event-ID token structure",
      };
    }
    const [tokenStream, tokenTenantTag, tokenSeqStr] = parts;
    const expectedTag = computeTenantScopeTag(expectedTenantId);
    const safeExpectedStreamKey = streamKey.replace(/[:\s]/g, "_");
    if (
      tokenStream !== safeExpectedStreamKey ||
      !tokenTenantTag ||
      !timingSafeTagMatch(tokenTenantTag, expectedTag)
    ) {
      return {
        status: "TENANT_SCOPE_MISMATCH",
        allowed: false,
        requiresResync: false,
        resumeFromSeq: 0,
        missedCountEstimate: 0,
        reason: "Last-Event-ID scope tag does not match authorized tenant stream",
      };
    }
    if (!/^\d+$/.test(tokenSeqStr!)) {
      return {
        status: "INVALID_CURSOR",
        allowed: false,
        requiresResync: false,
        resumeFromSeq: 0,
        missedCountEstimate: 0,
        reason: "Last-Event-ID sequence component must be a non-negative integer",
      };
    }
    parsedSeq = Number(tokenSeqStr);
  } else {
    if (!input.allowBareNumericSeq) {
      return {
        status: "TENANT_SCOPE_MISMATCH",
        allowed: false,
        requiresResync: false,
        resumeFromSeq: 0,
        missedCountEstimate: 0,
        reason: "Bare numeric Last-Event-ID disallowed on tenant-scoped streams",
      };
    }
    if (!/^\d+$/.test(raw)) {
      return {
        status: "INVALID_CURSOR",
        allowed: false,
        requiresResync: false,
        resumeFromSeq: 0,
        missedCountEstimate: 0,
        reason: "Last-Event-ID must be a valid non-negative integer",
      };
    }
    parsedSeq = Number(raw);
  }

  if (!Number.isSafeInteger(parsedSeq) || parsedSeq < 0) {
    return {
      status: "INVALID_CURSOR",
      allowed: false,
      requiresResync: false,
      resumeFromSeq: 0,
      missedCountEstimate: 0,
      reason: "Last-Event-ID sequence out of safe integer bounds",
    };
  }

  if (parsedSeq > newestSeq) {
    return {
      status: "INVALID_CURSOR",
      allowed: false,
      requiresResync: false,
      resumeFromSeq: 0,
      missedCountEstimate: 0,
      reason: `Client sequence (${parsedSeq}) exceeds latest emitted stream sequence (${newestSeq})`,
    };
  }

  if (newestSeq === 0) {
    return {
      status: "FRESH_CONNECT",
      allowed: true,
      requiresResync: false,
      resumeFromSeq: 1,
      missedCountEstimate: 0,
      reason: "Replay buffer empty at seq=0; waiting for initial events",
    };
  }

  if (parsedSeq < oldestSeq - 1) {
    return {
      status: "RESYNC_REQUIRED",
      allowed: false,
      requiresResync: true,
      resumeFromSeq: oldestSeq,
      missedCountEstimate: oldestSeq - 1 - parsedSeq,
      reason: `Sequence gap detected: client last saw seq ${parsedSeq}, oldest retained seq is ${oldestSeq}`,
    };
  }

  return {
    status: "RESUME_FROM_NEXT",
    allowed: true,
    requiresResync: false,
    resumeFromSeq: parsedSeq + 1,
    missedCountEstimate: 0,
    reason:
      parsedSeq === newestSeq
        ? "Client is already caught up at head sequence"
        : `Contiguous replay available starting at seq ${parsedSeq + 1}`,
  };
}

/**
 * Enforces a per-tenant active SSE connection ceiling so one noisy tenant cannot
 * evict sibling tenants from global stream capacity.
 */
export function enforcePerTenantStreamQuota(
  activeConnections: readonly ActiveTenantStreamRef[],
  incomingTenantId: string,
  maxPerTenant: number,
  policy: "reject" | "evict_oldest" = "evict_oldest",
): TenantStreamQuotaDecision {
  const tenantId = incomingTenantId.trim();
  if (!tenantId) {
    return {
      allowed: false,
      reason: "INVALID_TENANT",
      activeForTenant: 0,
      maxPerTenant,
      evictConnectionIds: [],
    };
  }

  const cap = Math.max(0, Math.floor(maxPerTenant));
  const tenantConns = activeConnections
    .filter((c) => c.tenantId === tenantId)
    .sort((a, b) => (a.registeredAt ?? 0) - (b.registeredAt ?? 0));

  if (cap <= 0) {
    return {
      allowed: false,
      reason: "TENANT_SSE_QUOTA_EXCEEDED",
      activeForTenant: tenantConns.length,
      maxPerTenant: cap,
      evictConnectionIds: [],
    };
  }

  if (tenantConns.length < cap) {
    return {
      allowed: true,
      activeForTenant: tenantConns.length,
      maxPerTenant: cap,
      evictConnectionIds: [],
    };
  }

  if (policy === "reject") {
    return {
      allowed: false,
      reason: "TENANT_SSE_QUOTA_EXCEEDED",
      activeForTenant: tenantConns.length,
      maxPerTenant: cap,
      evictConnectionIds: [],
    };
  }

  const excess = tenantConns.length - cap + 1;
  const evictConnectionIds = tenantConns.slice(0, excess).map((c) => c.id);
  return {
    allowed: true,
    activeForTenant: tenantConns.length,
    maxPerTenant: cap,
    evictConnectionIds,
  };
}
