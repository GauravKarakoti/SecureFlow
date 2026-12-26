import crypto from "node:crypto";

export type HoldScope = "TENANT" | "REPO" | "RECORD";

export interface ScopedLegalHold {
  holdId: string;
  scope: HoldScope;
  targetId: string;
  expiresAtMs?: number | null;
}

export function isHoldActiveAt(hold: ScopedLegalHold, nowMs: number): boolean {
  if (hold.expiresAtMs === null || hold.expiresAtMs === undefined) return true;
  return hold.expiresAtMs > nowMs;
}

export function resolveActiveHoldTargets(
  holds: readonly ScopedLegalHold[],
  nowMs = Date.now(),
): {
  heldTenantIds: Set<string>;
  heldRepositoryIds: Set<string>;
  heldRecordIds: Set<string>;
} {
  const heldTenantIds = new Set<string>();
  const heldRepositoryIds = new Set<string>();
  const heldRecordIds = new Set<string>();

  for (const hold of holds) {
    if (!isHoldActiveAt(hold, nowMs)) continue;
    if (hold.scope === "TENANT") heldTenantIds.add(hold.targetId);
    else if (hold.scope === "REPO") heldRepositoryIds.add(hold.targetId);
    else if (hold.scope === "RECORD") heldRecordIds.add(hold.targetId);
  }

  return { heldTenantIds, heldRepositoryIds, heldRecordIds };
}

export function signPurgeReceiptHmac(receiptHash: string, signingSecret: string): string {
  if (!signingSecret || signingSecret.length < 16) {
    throw new Error("Purge receipt signing secret must be at least 16 characters.");
  }
  return crypto.createHmac("sha256", signingSecret).update(receiptHash, "utf8").digest("hex");
}

export function verifyPurgeReceiptHmac(
  receiptHash: string,
  signature: string,
  signingSecret: string,
): boolean {
  if (!signature || !signingSecret || signingSecret.length < 16) return false;
  const expected = signPurgeReceiptHmac(receiptHash, signingSecret);
  const bufA = Buffer.from(signature, "utf8");
  const bufB = Buffer.from(expected, "utf8");
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}
