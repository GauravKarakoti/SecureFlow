import type { ExecutionPlan, SignedIntent } from "./intent-signing";
import { buildReplayCompositeKey, isValidEnvelopeNonce } from "./intent-nonce-guard";

export interface IntentReplayCache {
  checkAndRecord: (intentId: string, nowMs?: number) => { ok: boolean; reason?: "REPLAYED_INTENT" };
  size: () => number;
}

export function createIntentReplayCache(options?: {
  maxEntries?: number;
  ttlMs?: number;
}): IntentReplayCache {
  const maxEntries = Math.max(1, Math.floor(options?.maxEntries ?? 1000));
  const ttlMs = Math.max(100, Math.floor(options?.ttlMs ?? 300_000));
  const seen = new Map<string, number>();

  function prune(nowMs: number) {
    for (const [k, exp] of seen.entries()) {
      if (exp <= nowMs) seen.delete(k);
    }
    while (seen.size >= maxEntries) {
      const oldest = seen.keys().next().value;
      if (oldest === undefined) break;
      seen.delete(oldest);
    }
  }

  return {
    checkAndRecord(intentId: string, nowMs: number = Date.now()) {
      prune(nowMs);
      if (seen.has(intentId)) {
        return { ok: false, reason: "REPLAYED_INTENT" };
      }
      seen.set(intentId, nowMs + ttlMs);
      return { ok: true };
    },
    size() {
      return seen.size;
    },
  };
}

function normalizePath(p: string): string {
  return p
    .replace(/\\/g, "/")
    .replace(/^(?:\.\/|\/)+/, "")
    .trim();
}

export function verifyScopeAttenuation(
  parentPlan: ExecutionPlan,
  childPlan: ExecutionPlan,
): { allowed: boolean; reason?: string } {
  const parentTools = new Set(parentPlan.proposedTools.map((t) => t.trim()));
  for (const tool of childPlan.proposedTools) {
    if (!parentTools.has(tool.trim())) {
      return {
        allowed: false,
        reason: `Scope escalation: child intent requests tool "${tool}" not present in parent intent`,
      };
    }
  }

  if (parentPlan.targetPaths && parentPlan.targetPaths.length > 0) {
    const parentPrefixes = parentPlan.targetPaths.map(normalizePath);
    const childPaths = childPlan.targetPaths ?? [];
    if (childPaths.length === 0) {
      return {
        allowed: false,
        reason: "Scope escalation: child intent omits targetPaths constrained by parent intent",
      };
    }
    for (const rawChild of childPaths) {
      const childPath = normalizePath(rawChild);
      const covered = parentPrefixes.some(
        (p) => childPath === p || childPath.startsWith(p.endsWith("/") ? p : `${p}/`),
      );
      if (!covered) {
        return {
          allowed: false,
          reason: `Scope escalation: path "${childPath}" is outside parent targetPaths`,
        };
      }
    }
  }

  return { allowed: true };
}

export function evaluateIntentPolicyGuards(
  signedIntent: SignedIntent,
  options: {
    nowMs?: number;
    maxAgeMs?: number;
    parentPlan?: ExecutionPlan;
    replayCache?: IntentReplayCache;
  } = {},
): {
  valid: boolean;
  reasonCode?: "EXPIRED" | "REPLAYED_INTENT" | "SCOPE_ESCALATION";
  reason?: string;
} {
  const nowMs = options.nowMs ?? Date.now();
  const maxAgeMs = options.maxAgeMs ?? 300_000;

  if (Math.abs(nowMs - signedIntent.timestamp) > maxAgeMs) {
    return {
      valid: false,
      reasonCode: "EXPIRED",
      reason: `Intent timestamp ${signedIntent.timestamp} outside ${maxAgeMs}ms window`,
    };
  }

  if (options.parentPlan) {
    const scopeCheck = verifyScopeAttenuation(options.parentPlan, signedIntent.plan);
    if (!scopeCheck.allowed) {
      return {
        valid: false,
        reasonCode: "SCOPE_ESCALATION",
        reason: scopeCheck.reason,
      };
    }
  }

  if (options.replayCache) {
    const envelopeNonce = signedIntent.envelope?.claims?.nonce;
    if (signedIntent.envelope && !isValidEnvelopeNonce(envelopeNonce)) {
      return {
        valid: false,
        reasonCode: "REPLAYED_INTENT",
        reason: `Intent "${signedIntent.intentId}" carries a malformed envelope nonce`,
      };
    }
    const replayKey = buildReplayCompositeKey(signedIntent.intentId, envelopeNonce);
    const replay = options.replayCache.checkAndRecord(replayKey, nowMs);
    if (!replay.ok) {
      return {
        valid: false,
        reasonCode: "REPLAYED_INTENT",
        reason: `Intent "${signedIntent.intentId}" has already been replayed/consumed`,
      };
    }
  }

  return { valid: true };
}
