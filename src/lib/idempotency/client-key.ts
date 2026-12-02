export const IDEMPOTENCY_HEADER = "Idempotency-Key";

export interface PendingIdempotencyState {
  signature: string;
  key: string;
}

function generateClientKey(): string {
  if (
    typeof globalThis.crypto !== "undefined" &&
    typeof globalThis.crypto.randomUUID === "function"
  ) {
    return globalThis.crypto.randomUUID();
  }
  return `idem-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`;
}

/**
 * Reuses the same client Idempotency-Key across retries of an identical serialized payload,
 * and rotates automatically whenever the payload changes.
 */
export function resolveClientIdempotencyKey(
  ref: { current: PendingIdempotencyState | null },
  serializedPayload: string,
): string {
  if (ref.current && ref.current.signature === serializedPayload) {
    return ref.current.key;
  }
  const key = generateClientKey();
  ref.current = { signature: serializedPayload, key };
  return key;
}
