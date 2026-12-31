import crypto from "node:crypto";
import { NextRequest, NextResponse } from "next/server";
import prisma from "@/lib/prisma";
import {
  canonicalizeHttpJsonEquivalent,
  reapExpiredIdempotencyEntries,
  type IdempotencyReapReport,
} from "./payload-equivalence-reaper";

export const IDEMPOTENCY_KEY_HEADER = "Idempotency-Key";
export const IDEMPOTENCY_REPLAYED_HEADER = "Idempotency-Replayed";

/** Default retention window for stored idempotency records: 24 hours (#2138). */
export const IDEMPOTENCY_TTL_MS = 24 * 60 * 60 * 1000;

export const MAX_IDEMPOTENCY_KEY_LENGTH = 255;

export interface StoredIdempotencyRecord {
  userId: string;
  scope: string;
  key: string;
  requestHash: string;
  statusCode: number;
  responseBody: unknown;
  expiresAt: Date;
  createdAt: Date;
}

export interface IdempotencyStorageAdapter {
  get(userId: string, scope: string, key: string): Promise<StoredIdempotencyRecord | null>;
  set(record: StoredIdempotencyRecord): Promise<void>;
  delete(userId: string, scope: string, key: string): Promise<void>;
}

/**
 * Recursively canonicalizes JSON-compatible values so equivalent objects with
 * differing key order produce identical hashes.
 */
export function canonicalizeValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalizeValue);
  }
  if (value && typeof value === "object" && !(value instanceof Date)) {
    const sorted: Record<string, unknown> = {};
    for (const k of Object.keys(value as Record<string, unknown>).sort()) {
      const v = (value as Record<string, unknown>)[k];
      if (v !== undefined) {
        sorted[k] = canonicalizeValue(v);
      }
    }
    return sorted;
  }
  return value;
}

/**
 * Computes a deterministic SHA-256 hash over a request body payload.
 */
export function hashIdempotencyBody(body: unknown): string {
  let serialized: string;
  if (body === undefined || body === null) {
    serialized = "";
  } else if (typeof body === "string") {
    const trimmed = body.trim();
    if (!trimmed) {
      serialized = "";
    } else {
      try {
        serialized = canonicalizeHttpJsonEquivalent(JSON.parse(trimmed));
      } catch {
        serialized = trimmed;
      }
    }
  } else {
    serialized = canonicalizeHttpJsonEquivalent(body);
  }
  return crypto.createHash("sha256").update(serialized).digest("hex");
}

/** Maximum entries kept in the in-memory fallback store before oldest eviction. */
const MAX_MEMORY_IDEMPOTENCY_ENTRIES = 10_000;

/**
 * In-memory storage adapter with bounded capacity (used in tests and fallback mode).
 */
export class InMemoryIdempotencyStorage implements IdempotencyStorageAdapter {
  private readonly store = new Map<string, StoredIdempotencyRecord>();

  private compositeKey(userId: string, scope: string, key: string): string {
    return `${userId}\0${scope}\0${key}`;
  }

  async get(userId: string, scope: string, key: string): Promise<StoredIdempotencyRecord | null> {
    return this.store.get(this.compositeKey(userId, scope, key)) ?? null;
  }

  async set(record: StoredIdempotencyRecord): Promise<void> {
    const composite = this.compositeKey(record.userId, record.scope, record.key);
    if (!this.store.has(composite) && this.store.size >= MAX_MEMORY_IDEMPOTENCY_ENTRIES) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey !== undefined) {
        this.store.delete(oldestKey);
      }
    }
    this.store.set(composite, record);
  }

  /**
   * Purges expired idempotency entries using the centralized lease reaper and
   * returns counts of purged entries.
   */
  async purgeExpiredRecords(nowMs: number = Date.now()): Promise<IdempotencyReapReport> {
    const candidates = Array.from(this.store.entries()).map(([key, rec]) => ({
      key,
      state: "COMPLETED" as const,
      expiresAtMs: rec.expiresAt.getTime(),
    }));
    const report = reapExpiredIdempotencyEntries(candidates, nowMs);
    for (const k of report.allReapedKeys) {
      this.store.delete(k);
    }
    return report;
  }

  async delete(userId: string, scope: string, key: string): Promise<void> {
    this.store.delete(this.compositeKey(userId, scope, key));
  }

  clear(): void {
    this.store.clear();
  }

  get size(): number {
    return this.store.size;
  }
}

const defaultMemoryFallback = new InMemoryIdempotencyStorage();

/**
 * Prisma-backed idempotency storage adapter with graceful fallback when running
 * under partial Prisma mocks without `prisma.idempotencyKey`.
 */
export class PrismaIdempotencyStorage implements IdempotencyStorageAdapter {
  async get(userId: string, scope: string, key: string): Promise<StoredIdempotencyRecord | null> {
    const delegate = (prisma as unknown as { idempotencyKey?: any }).idempotencyKey;
    if (!delegate || typeof delegate.findUnique !== "function") {
      return defaultMemoryFallback.get(userId, scope, key);
    }
    const row = await delegate.findUnique({
      where: { userId_scope_key: { userId, scope, key } },
    });
    if (!row) return null;
    return {
      userId: row.userId,
      scope: row.scope,
      key: row.key,
      requestHash: row.requestHash,
      statusCode: row.statusCode,
      responseBody: row.responseBody,
      expiresAt: row.expiresAt instanceof Date ? row.expiresAt : new Date(row.expiresAt),
      createdAt: row.createdAt instanceof Date ? row.createdAt : new Date(row.createdAt),
    };
  }

  async set(record: StoredIdempotencyRecord): Promise<void> {
    const delegate = (prisma as unknown as { idempotencyKey?: any }).idempotencyKey;
    if (!delegate || typeof delegate.upsert !== "function") {
      await defaultMemoryFallback.set(record);
      return;
    }
    await delegate.upsert({
      where: {
        userId_scope_key: { userId: record.userId, scope: record.scope, key: record.key },
      },
      update: {
        requestHash: record.requestHash,
        statusCode: record.statusCode,
        responseBody: record.responseBody,
        expiresAt: record.expiresAt,
      },
      create: {
        userId: record.userId,
        scope: record.scope,
        key: record.key,
        requestHash: record.requestHash,
        statusCode: record.statusCode,
        responseBody: record.responseBody,
        expiresAt: record.expiresAt,
      },
    });
  }

  async delete(userId: string, scope: string, key: string): Promise<void> {
    const delegate = (prisma as unknown as { idempotencyKey?: any }).idempotencyKey;
    if (!delegate || typeof delegate.deleteMany !== "function") {
      await defaultMemoryFallback.delete(userId, scope, key);
      return;
    }
    await delegate.deleteMany({
      where: { userId, scope, key },
    });
  }
}

export const defaultIdempotencyStorage = new PrismaIdempotencyStorage();

export function clearIdempotencyMemoryStore(): void {
  defaultMemoryFallback.clear();
}

export interface ExecuteIdempotentOptions<T = unknown> {
  userId: string;
  scope: string;
  idempotencyKey: string | null | undefined;
  body: unknown;
  storage?: IdempotencyStorageAdapter;
  ttlMs?: number;
  now?: () => number;
  execute: () => Promise<{ status: number; body: T }>;
}

export interface ExecuteIdempotentResult<T = unknown> {
  status: number;
  body: T;
  replayed: boolean;
  mismatch?: boolean;
  idempotencyKey?: string;
}

/**
 * Validates an incoming `Idempotency-Key` header value.
 * Returns `null` when absent (since the header is optional), `{ key }` when valid,
 * or `{ error }` when malformed.
 */
export function parseIdempotencyKeyHeader(
  rawHeader: string | null | undefined,
): { key: string } | { error: string } | null {
  if (rawHeader === null || rawHeader === undefined) {
    return null;
  }
  const trimmed = rawHeader.trim();
  if (!trimmed) {
    return { error: "Idempotency-Key header must not be blank." };
  }
  if (trimmed.length > MAX_IDEMPOTENCY_KEY_LENGTH) {
    return {
      error: `Idempotency-Key header exceeds maximum length of ${MAX_IDEMPOTENCY_KEY_LENGTH} characters.`,
    };
  }
  return { key: trimmed };
}

/**
 * Executes an operation with idempotency protection keyed per `(userId, scope, key)`.
 *
 * - Same key + same request body within TTL -> returns cached response with `replayed: true`.
 * - Same key + different request body within TTL -> returns 422 Unprocessable Entity (`mismatch: true`).
 * - Expired keys (`expiresAt <= now`) are evicted and executed cleanly as fresh requests.
 */
export async function executeWithIdempotency<T = unknown>(
  options: ExecuteIdempotentOptions<T>,
): Promise<ExecuteIdempotentResult<T | { ok: false; error: string }>> {
  const parsedKey = parseIdempotencyKeyHeader(options.idempotencyKey);
  if (parsedKey === null) {
    const fresh = await options.execute();
    return { status: fresh.status, body: fresh.body, replayed: false };
  }
  if ("error" in parsedKey) {
    return {
      status: 400,
      body: { ok: false, error: parsedKey.error },
      replayed: false,
    };
  }

  const key = parsedKey.key;
  const storage = options.storage ?? defaultIdempotencyStorage;
  const nowMs = (options.now ?? Date.now)();
  const ttlMs = options.ttlMs ?? IDEMPOTENCY_TTL_MS;
  const requestHash = hashIdempotencyBody(options.body);

  const existing = await storage.get(options.userId, options.scope, key);
  if (existing) {
    if (existing.expiresAt.getTime() <= nowMs) {
      // Retention window elapsed: remove expired record and process as a fresh request.
      await storage.delete(options.userId, options.scope, key);
    } else if (existing.requestHash !== requestHash) {
      return {
        status: 422,
        body: {
          ok: false,
          error: "Idempotency-Key was already used with a different request payload.",
        },
        replayed: false,
        mismatch: true,
        idempotencyKey: key,
      };
    } else {
      return {
        status: existing.statusCode,
        body: existing.responseBody as T,
        replayed: true,
        idempotencyKey: key,
      };
    }
  }

  const fresh = await options.execute();
  if (fresh.status < 500) {
    await storage.set({
      userId: options.userId,
      scope: options.scope,
      key,
      requestHash,
      statusCode: fresh.status,
      responseBody: fresh.body,
      createdAt: new Date(nowMs),
      expiresAt: new Date(nowMs + ttlMs),
    });
  }

  return {
    status: fresh.status,
    body: fresh.body,
    replayed: false,
    idempotencyKey: key,
  };
}

/**
 * Convenience wrapper for Next.js App Router POST handlers (#2138).
 */
export async function withIdempotencyResponse(
  req: NextRequest,
  options: {
    userId: string;
    scope: string;
    body: unknown;
    storage?: IdempotencyStorageAdapter;
    ttlMs?: number;
    now?: () => number;
    headers?: HeadersInit;
  },
  handler: () => Promise<{ status: number; body: unknown }>,
): Promise<NextResponse> {
  const result = await executeWithIdempotency({
    userId: options.userId,
    scope: options.scope,
    idempotencyKey: req.headers.get(IDEMPOTENCY_KEY_HEADER),
    body: options.body,
    storage: options.storage,
    ttlMs: options.ttlMs,
    now: options.now,
    execute: handler,
  });

  const headers: Record<string, string> = {};
  if (options.headers) {
    new Headers(options.headers).forEach((value, key) => {
      headers[key] = value;
    });
  }
  if (result.idempotencyKey) {
    headers[IDEMPOTENCY_KEY_HEADER] = result.idempotencyKey;
  }
  if (result.replayed) {
    headers[IDEMPOTENCY_REPLAYED_HEADER] = "true";
  }

  return NextResponse.json(result.body, { status: result.status, headers });
}
