import { NextResponse } from "next/server";
import {
  assertSafeCanonicalPayload,
  serializeCanonicalJson,
  type CanonicalJsonGuardOptions,
} from "./safe-canonical-json";

/**
 * Type helper replacing every `bigint` property (recursively) with `string`
 * while preserving `Date` and primitive types.
 */
export type SerializedBigInts<T> = T extends bigint
  ? string
  : T extends Date
    ? Date
    : T extends Array<infer U>
      ? Array<SerializedBigInts<U>>
      : T extends ReadonlyArray<infer U>
        ? ReadonlyArray<SerializedBigInts<U>>
        : T extends Record<string, unknown>
          ? { [K in keyof T]: SerializedBigInts<T[K]> }
          : T;

export type BigIntLike = bigint | number | string;

export interface WithGithubId {
  githubId: BigIntLike;
}

export interface PullRequestWithOptionalRepo extends WithGithubId {
  repository?: WithGithubId | null;
}

/**
 * Converts a single BigInt identifier (such as `Repository.githubId` or
 * `PullRequest.githubId`) to its canonical decimal string representation.
 *
 * Returns `null` when passed `null` or `undefined` so nullable fields stay
 * explicit rather than silently coalescing.
 */
export function serializeBigIntId(value: BigIntLike | null | undefined): string | null {
  if (value === null || value === undefined) {
    return null;
  }
  return typeof value === "bigint" ? value.toString() : String(value);
}

/**
 * Recursively converts any `bigint` values inside plain objects and arrays to
 * strings while leaving `Date` instances and primitives untouched.
 *
 * Use this helper in API route handlers and server components instead of
 * relying on a global prototype patch.
 */
export function serializeBigInts<T>(
  value: T,
  seen: WeakSet<object> = new WeakSet(),
): SerializedBigInts<T> {
  if (typeof value === "bigint") {
    return value.toString() as SerializedBigInts<T>;
  }

  if (value === null || value === undefined || typeof value !== "object") {
    return value as SerializedBigInts<T>;
  }

  if (value instanceof Date) {
    return value as SerializedBigInts<T>;
  }

  if (seen.has(value)) {
    throw new TypeError("Cannot serialize circular structure containing objects");
  }
  seen.add(value);

  try {
    if (Array.isArray(value)) {
      return value.map((item) => serializeBigInts(item, seen)) as SerializedBigInts<T>;
    }

    const result: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      result[key] = serializeBigInts(entry, seen);
    }
    return result as SerializedBigInts<T>;
  } finally {
    seen.delete(value);
  }
}

/**
 * Maps a `Repository` record (or subset containing `githubId`) into a
 * JSON-safe DTO with `githubId` converted to a string.
 */
export function serializeRepositoryDto<T extends WithGithubId>(
  repository: T,
): Omit<T, "githubId"> & { githubId: string } {
  return {
    ...repository,
    githubId: serializeBigIntId(repository.githubId) ?? "",
  };
}

/**
 * Maps a `PullRequest` record (and optional nested `repository`) into a
 * JSON-safe DTO with `githubId` fields converted to strings.
 */
export function serializePullRequestDto<T extends PullRequestWithOptionalRepo>(
  pullRequest: T,
): Omit<T, "githubId" | "repository"> & {
  githubId: string;
} & (T extends { repository: infer R }
    ? R extends WithGithubId
      ? { repository: Omit<R, "githubId"> & { githubId: string } }
      : R extends WithGithubId | null
        ? { repository: (Omit<NonNullable<R>, "githubId"> & { githubId: string }) | null }
        : unknown
    : unknown) {
  const mapped: Record<string, unknown> = {
    ...(pullRequest as unknown as Record<string, unknown>),
    githubId: serializeBigIntId(pullRequest.githubId) ?? "",
  };

  if ("repository" in pullRequest && pullRequest.repository) {
    mapped.repository = serializeRepositoryDto(pullRequest.repository);
  }

  return mapped as Omit<T, "githubId" | "repository"> & {
    githubId: string;
  } & (T extends { repository: infer R }
      ? R extends WithGithubId
        ? { repository: Omit<R, "githubId"> & { githubId: string } }
        : R extends WithGithubId | null
          ? { repository: (Omit<NonNullable<R>, "githubId"> & { githubId: string }) | null }
          : unknown
      : unknown);
}

/**
 * Walks an arbitrary value and returns the dot/bracket path of the first raw
 * `bigint` found, or `null` if the payload is free of raw `BigInt` values.
 */
export function findRawBigIntPath(
  value: unknown,
  path = "$",
  seen: WeakSet<object> = new WeakSet(),
): string | null {
  if (typeof value === "bigint") {
    return path;
  }

  if (value === null || value === undefined || typeof value !== "object" || value instanceof Date) {
    return null;
  }

  if (seen.has(value)) {
    return null;
  }
  seen.add(value);

  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      const hit = findRawBigIntPath(value[i], `${path}[${i}]`, seen);
      if (hit) {
        return hit;
      }
    }
    return null;
  }

  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    const hit = findRawBigIntPath(entry, `${path}.${key}`, seen);
    if (hit) {
      return hit;
    }
  }
  return null;
}

/**
 * Returns `true` when `value` contains any unserialized `bigint` at any nesting depth.
 */
export function containsRawBigInt(value: unknown): boolean {
  return findRawBigIntPath(value) !== null;
}

/**
 * Throws a descriptive `TypeError` if `value` contains any raw `bigint`,
 * identifying the offending field path.
 */
export function assertNoRawBigInt(value: unknown, label = "$"): void {
  const path = findRawBigIntPath(value, label);
  if (path !== null) {
    throw new TypeError(
      `Raw BigInt detected at "${path}". Convert BigInt IDs explicitly via serializeBigInts / serializeBigIntId before JSON serialization.`,
    );
  }
}

/**
 * Explicit replacement for `NextResponse.json()` for endpoints that may serialize
 * database records containing `BigInt` fields (such as `githubId`).
 */
export function jsonWithBigInt<T>(
  data: T,
  init?: ResponseInit,
): NextResponse<SerializedBigInts<T>> {
  assertSafeCanonicalPayload(data);
  return NextResponse.json(serializeBigInts(data), init);
}

/**
 * Emits a deterministic canonical JSON `NextResponse` with loss-free BigInt strings,
 * UTC ISO-8601 Dates, sorted object keys, and depth/cycle/prototype guards.
 */
export function canonicalJsonWithBigInt(
  data: unknown,
  init?: ResponseInit,
  options?: CanonicalJsonGuardOptions,
): NextResponse {
  const body = serializeCanonicalJson(data, options);
  const headers = new Headers(init?.headers);
  if (!headers.has("content-type")) {
    headers.set("content-type", "application/json; charset=utf-8");
  }
  return new NextResponse(body, {
    ...init,
    headers,
  });
}
