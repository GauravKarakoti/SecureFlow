import { createHash } from "node:crypto";
import {
  classifyFencedIdempotencyOutcome,
  classifyIdempotencyOutcome,
  type FencedClassificationResult,
  type IdempotencyClassificationResult,
} from "./replay-classifier";
import type { LeaseFencedIdempotencyGuard } from "./lease-fenced-guard";

export type IdempotencyState = "IN_PROGRESS" | "COMPLETED" | "FAILED";

export interface IdempotencyRecord<T = unknown> {
  compositeKey: string;
  payloadHash: string;
  state: IdempotencyState;
  leaseExpiresAtMs: number;
  responseStatus?: number;
  responseBody?: T;
}

export type AcquireResult<T = unknown> =
  | { outcome: "ACQUIRED"; compositeKey: string; payloadHash: string }
  | { outcome: "REPLAY"; status: number; body: T }
  | { outcome: "IN_FLIGHT"; reason: string }
  | { outcome: "CONFLICT"; reason: string };

function canonicalize(value: unknown): string {
  if (value === null || value === undefined || typeof value !== "object") {
    return JSON.stringify(value ?? null);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalize).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(obj[k])}`).join(",")}}`;
}

export function computeRequestFingerprint(args: {
  route: string;
  actorId: string;
  idempotencyKey: string;
  payload: unknown;
}): { compositeKey: string; payloadHash: string } {
  const compositeKey = createHash("sha256")
    .update(`${args.route}\0${args.actorId}\0${args.idempotencyKey}`)
    .digest("hex");
  const payloadHash = createHash("sha256").update(canonicalize(args.payload)).digest("hex");
  return { compositeKey, payloadHash };
}

export class IdempotencyRequestGuard<T = unknown> {
  private readonly store = new Map<string, IdempotencyRecord<T>>();
  private readonly leaseMs: number;
  private readonly maxEntries: number;

  constructor(options?: { leaseMs?: number; maxEntries?: number }) {
    this.leaseMs = Math.max(100, Math.floor(options?.leaseMs ?? 30_000));
    this.maxEntries = Math.max(10, Math.floor(options?.maxEntries ?? 1000));
  }

  private prune(nowMs: number) {
    while (this.store.size >= this.maxEntries) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey === undefined) break;
      const rec = this.store.get(oldestKey);
      if (rec && rec.state === "IN_PROGRESS" && rec.leaseExpiresAtMs > nowMs) {
        break;
      }
      this.store.delete(oldestKey);
    }
  }

  acquire(args: {
    route: string;
    actorId: string;
    idempotencyKey: string;
    payload: unknown;
    nowMs?: number;
  }): AcquireResult<T> {
    const nowMs = args.nowMs ?? Date.now();
    const { compositeKey, payloadHash } = computeRequestFingerprint(args);
    const existing = this.store.get(compositeKey);

    if (existing) {
      if (existing.payloadHash !== payloadHash) {
        return {
          outcome: "CONFLICT",
          reason: "Idempotency-Key reused with a different request payload",
        };
      }
      if (existing.state === "COMPLETED") {
        return {
          outcome: "REPLAY",
          status: existing.responseStatus ?? 200,
          body: existing.responseBody as T,
        };
      }
      if (existing.state === "IN_PROGRESS" && existing.leaseExpiresAtMs > nowMs) {
        return {
          outcome: "IN_FLIGHT",
          reason: "A matching request with this Idempotency-Key is currently in progress",
        };
      }
      // Expired IN_PROGRESS lease or previous FAILED state -> allow re-acquire
    }

    this.prune(nowMs);
    this.store.set(compositeKey, {
      compositeKey,
      payloadHash,
      state: "IN_PROGRESS",
      leaseExpiresAtMs: nowMs + this.leaseMs,
    });
    return { outcome: "ACQUIRED", compositeKey, payloadHash };
  }

  complete(compositeKey: string, status: number, body: T): void {
    const rec = this.store.get(compositeKey);
    if (!rec) return;
    this.store.set(compositeKey, {
      ...rec,
      state: "COMPLETED",
      responseStatus: status,
      responseBody: body,
    });
  }

  fail(compositeKey: string): void {
    const rec = this.store.get(compositeKey);
    if (!rec) return;
    this.store.set(compositeKey, {
      ...rec,
      state: "FAILED",
    });
  }

  acquireClassified(args: {
    route: string;
    actorId: string;
    idempotencyKey: string;
    payload: unknown;
    leaseMs?: number;
  }): IdempotencyClassificationResult<T> {
    return classifyIdempotencyOutcome(this.acquire(args));
  }
}

export function acquireFencedRequest<T = unknown>(
  guard: LeaseFencedIdempotencyGuard<T>,
  args: {
    method: string;
    path: string;
    actorId: string;
    idempotencyKey: string;
    body: unknown;
    nowMs?: number;
  },
): FencedClassificationResult<T> {
  return classifyFencedIdempotencyOutcome(guard.acquire(args));
}
