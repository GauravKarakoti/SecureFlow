import { createHash } from "node:crypto";

export interface FencedLeaseRecord<T = unknown> {
  compositeKey: string;
  payloadDigest: string;
  fencingToken: number;
  state: "IN_FLIGHT" | "COMPLETED" | "FAILED";
  leaseExpiresAtMs: number;
  responseStatus?: number;
  responseBody?: T;
}

export type FencedAcquireOutcome<T = unknown> =
  | { outcome: "EXECUTE"; compositeKey: string; payloadDigest: string; fencingToken: number }
  | { outcome: "REPLAY"; status: number; body: T; fencingToken: number }
  | { outcome: "CONFLICT_IN_FLIGHT"; retryAfterSeconds: number; reason: string }
  | { outcome: "PAYLOAD_MISMATCH"; reason: string };

function canonicalizeJson(value: unknown): string {
  if (value === null || value === undefined || typeof value !== "object") {
    return JSON.stringify(value ?? null);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalizeJson).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(obj[k])}`).join(",")}}`;
}

export function computeCanonicalPayloadDigest(method: string, path: string, body: unknown): string {
  const normalizedMethod = method.trim().toUpperCase();
  const normalizedPath = path.trim();
  return createHash("sha256")
    .update(`${normalizedMethod}\0${normalizedPath}\0${canonicalizeJson(body)}`)
    .digest("hex");
}

export class LeaseFencedIdempotencyGuard<T = unknown> {
  private readonly records = new Map<string, FencedLeaseRecord<T>>();
  private readonly leaseTtlMs: number;
  private readonly maxRecords: number;
  private nextFenceSeq = 0;

  constructor(options: { leaseTtlMs?: number; maxRecords?: number } = {}) {
    this.leaseTtlMs = Math.max(100, options.leaseTtlMs ?? 30_000);
    this.maxRecords = Math.max(10, options.maxRecords ?? 2000);
  }

  private evictOldestIfNeeded(nowMs: number): void {
    while (this.records.size >= this.maxRecords) {
      const oldestKey = this.records.keys().next().value;
      if (oldestKey === undefined) break;
      const rec = this.records.get(oldestKey);
      if (rec && rec.state === "IN_FLIGHT" && rec.leaseExpiresAtMs > nowMs) {
        break;
      }
      this.records.delete(oldestKey);
    }
  }

  acquire(input: {
    method: string;
    path: string;
    actorId: string;
    idempotencyKey: string;
    body: unknown;
    nowMs?: number;
  }): FencedAcquireOutcome<T> {
    const nowMs = input.nowMs ?? Date.now();
    const compositeKey = createHash("sha256")
      .update(
        `${input.method.toUpperCase()}\0${input.path}\0${input.actorId}\0${input.idempotencyKey}`,
      )
      .digest("hex");
    const payloadDigest = computeCanonicalPayloadDigest(input.method, input.path, input.body);

    const existing = this.records.get(compositeKey);
    if (existing) {
      if (existing.payloadDigest !== payloadDigest) {
        return {
          outcome: "PAYLOAD_MISMATCH",
          reason: "IDEMPOTENCY_KEY_REUSE_MISMATCH",
        };
      }
      if (existing.state === "COMPLETED") {
        return {
          outcome: "REPLAY",
          status: existing.responseStatus ?? 200,
          body: existing.responseBody as T,
          fencingToken: existing.fencingToken,
        };
      }
      if (existing.state === "IN_FLIGHT" && existing.leaseExpiresAtMs > nowMs) {
        const retryAfterSeconds = Math.max(
          1,
          Math.ceil((existing.leaseExpiresAtMs - nowMs) / 1000),
        );
        return {
          outcome: "CONFLICT_IN_FLIGHT",
          retryAfterSeconds,
          reason: "Request with matching Idempotency-Key is currently executing",
        };
      }
    }

    this.evictOldestIfNeeded(nowMs);
    this.nextFenceSeq += 1;
    const fencingToken = this.nextFenceSeq;
    this.records.set(compositeKey, {
      compositeKey,
      payloadDigest,
      fencingToken,
      state: "IN_FLIGHT",
      leaseExpiresAtMs: nowMs + this.leaseTtlMs,
    });

    return {
      outcome: "EXECUTE",
      compositeKey,
      payloadDigest,
      fencingToken,
    };
  }

  complete(
    compositeKey: string,
    fencingToken: number,
    status: number,
    body: T,
  ): { committed: boolean; reason?: "NOT_FOUND" | "STALE_FENCING_TOKEN" } {
    const rec = this.records.get(compositeKey);
    if (!rec) return { committed: false, reason: "NOT_FOUND" };
    if (rec.fencingToken !== fencingToken) {
      return { committed: false, reason: "STALE_FENCING_TOKEN" };
    }
    this.records.set(compositeKey, {
      ...rec,
      state: "COMPLETED",
      responseStatus: status,
      responseBody: body,
    });
    return { committed: true };
  }
}
