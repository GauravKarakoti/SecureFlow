export const DEFAULT_IDEMPOTENCY_MAX_DEPTH = 32;

export class IdempotencyPayloadError extends TypeError {
  readonly code: "CYCLE_DETECTED" | "DEPTH_EXCEEDED" | "INVALID_DATE" | "NON_FINITE_NUMBER";

  constructor(
    code: "CYCLE_DETECTED" | "DEPTH_EXCEEDED" | "INVALID_DATE" | "NON_FINITE_NUMBER",
    message: string,
  ) {
    super(message);
    this.name = "IdempotencyPayloadError";
    this.code = code;
  }
}

export interface ExpiredIdempotencyCandidate {
  key: string;
  state: "IN_PROGRESS" | "COMPLETED" | "FAILED";
  expiresAtMs: number;
}

export interface IdempotencyReapReport {
  totalScanned: number;
  retainedKeys: string[];
  expiredCompletedOrFailedKeys: string[];
  stuckInProgressZombiesReaped: string[];
  allReapedKeys: string[];
}

function codeUnitCompare(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

/**
 * Serializes any payload into structurally equivalent HTTP JSON strings:
 * - omits `undefined` object properties (matching `JSON.stringify` / HTTP JSON)
 * - encodes `BigInt` cleanly as decimal strings and `Date` as ISO-8601 strings
 * - guards against circular references and unbounded nesting depth
 */
export function canonicalizeHttpJsonEquivalent(
  value: unknown,
  options: { maxDepth?: number } = {},
): string {
  const maxDepth = Math.max(1, Math.floor(options.maxDepth ?? DEFAULT_IDEMPOTENCY_MAX_DEPTH));
  const ancestors = new Set<object>();

  function visit(node: unknown, depth: number): string {
    if (depth > maxDepth) {
      throw new IdempotencyPayloadError(
        "DEPTH_EXCEEDED",
        `Idempotency payload depth ${depth} exceeds maxDepth ${maxDepth}.`,
      );
    }

    if (node === null || node === undefined) {
      return "null";
    }

    if (typeof node === "bigint") {
      return JSON.stringify(node.toString());
    }

    if (typeof node === "number") {
      if (!Number.isFinite(node)) {
        throw new IdempotencyPayloadError(
          "NON_FINITE_NUMBER",
          `Non-finite number (${String(node)}) cannot be canonically hashed.`,
        );
      }
      return JSON.stringify(node);
    }

    if (typeof node !== "object") {
      return JSON.stringify(node);
    }

    if (node instanceof Date) {
      if (Number.isNaN(node.getTime())) {
        throw new IdempotencyPayloadError("INVALID_DATE", "Invalid Date instance in payload.");
      }
      return JSON.stringify(node.toISOString());
    }

    if (ancestors.has(node)) {
      throw new IdempotencyPayloadError(
        "CYCLE_DETECTED",
        "Circular reference detected in idempotency payload.",
      );
    }

    ancestors.add(node);
    try {
      if (Array.isArray(node)) {
        const items = node.map((item) => (item === undefined ? "null" : visit(item, depth + 1)));
        return `[${items.join(",")}]`;
      }

      const obj = node as Record<string, unknown>;
      const keys = Object.keys(obj).sort(codeUnitCompare);
      const parts: string[] = [];
      for (const k of keys) {
        const v = obj[k];
        if (v === undefined) continue;
        parts.push(`${JSON.stringify(k)}:${visit(v, depth + 1)}`);
      }
      return `{${parts.join(",")}}`;
    } finally {
      ancestors.delete(node);
    }
  }

  return visit(value, 0);
}

/**
 * Classifies stored idempotency leases into active vs expired/stuck-zombie buckets.
 */
export function reapExpiredIdempotencyEntries(
  entries: readonly ExpiredIdempotencyCandidate[],
  nowMs: number = Date.now(),
  options: { stuckInProgressGraceMs?: number } = {},
): IdempotencyReapReport {
  const graceMs = Math.max(0, Math.floor(options.stuckInProgressGraceMs ?? 0));
  const retainedKeys: string[] = [];
  const expiredCompletedOrFailedKeys: string[] = [];
  const stuckInProgressZombiesReaped: string[] = [];
  const allReapedKeys: string[] = [];

  for (const entry of entries) {
    if (entry.state === "IN_PROGRESS") {
      if (nowMs >= entry.expiresAtMs + graceMs) {
        stuckInProgressZombiesReaped.push(entry.key);
        allReapedKeys.push(entry.key);
      } else {
        retainedKeys.push(entry.key);
      }
    } else if (nowMs >= entry.expiresAtMs) {
      expiredCompletedOrFailedKeys.push(entry.key);
      allReapedKeys.push(entry.key);
    } else {
      retainedKeys.push(entry.key);
    }
  }

  return {
    totalScanned: entries.length,
    retainedKeys,
    expiredCompletedOrFailedKeys,
    stuckInProgressZombiesReaped,
    allReapedKeys,
  };
}
