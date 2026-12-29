export const DEFAULT_CANONICAL_MAX_DEPTH = 16;
export const DEFAULT_CANONICAL_MAX_KEYS = 5000;

const DANGEROUS_PROTOTYPE_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export type PayloadSafetyIssueCode =
  | "DEPTH_EXCEEDED"
  | "CYCLE_DETECTED"
  | "PROTOTYPE_POLLUTION_KEY"
  | "KEY_LIMIT_EXCEEDED"
  | "INVALID_DATE"
  | "NON_FINITE_NUMBER";

export interface PayloadSafetyIssue {
  code: PayloadSafetyIssueCode;
  path: string;
  detail: string;
}

export interface CanonicalJsonGuardOptions {
  /** Maximum nested container depth (root = 0). Defaults to 16. */
  maxDepth?: number;
  /** Maximum total object keys / array items traversed. Defaults to 5000. */
  maxKeys?: number;
  /** Reject circular object graphs with CYCLE_DETECTED. Defaults to true. */
  rejectCycles?: boolean;
  /** Reject __proto__, constructor, prototype own keys. Defaults to true. */
  rejectPrototypeKeys?: boolean;
  /** Reject NaN / Infinity numbers. Defaults to true. */
  rejectNonFiniteNumbers?: boolean;
  /** Reject invalid Date instances (NaN timestamp). Defaults to true. */
  rejectInvalidDates?: boolean;
}

export interface PayloadSafetyReport {
  safe: boolean;
  issues: PayloadSafetyIssue[];
  maxObservedDepth: number;
  visitedEntries: number;
}

export class CanonicalJsonGuardError extends TypeError {
  readonly issues: readonly PayloadSafetyIssue[];

  constructor(message: string, issues: readonly PayloadSafetyIssue[]) {
    super(message);
    this.name = "CanonicalJsonGuardError";
    this.issues = issues;
  }
}

interface ResolvedGuardOptions {
  maxDepth: number;
  maxKeys: number;
  rejectCycles: boolean;
  rejectPrototypeKeys: boolean;
  rejectNonFiniteNumbers: boolean;
  rejectInvalidDates: boolean;
}

function resolveOptions(options: CanonicalJsonGuardOptions = {}): ResolvedGuardOptions {
  return {
    maxDepth:
      typeof options.maxDepth === "number" && options.maxDepth >= 0
        ? Math.floor(options.maxDepth)
        : DEFAULT_CANONICAL_MAX_DEPTH,
    maxKeys:
      typeof options.maxKeys === "number" && options.maxKeys >= 1
        ? Math.floor(options.maxKeys)
        : DEFAULT_CANONICAL_MAX_KEYS,
    rejectCycles: options.rejectCycles ?? true,
    rejectPrototypeKeys: options.rejectPrototypeKeys ?? true,
    rejectNonFiniteNumbers: options.rejectNonFiniteNumbers ?? true,
    rejectInvalidDates: options.rejectInvalidDates ?? true,
  };
}

function compareKeysCodeUnit(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function getOwnEnumerableAndProtoKeys(record: object): string[] {
  const keys = new Set<string>(Object.keys(record));
  for (const dangerous of DANGEROUS_PROTOTYPE_KEYS) {
    if (Object.prototype.hasOwnProperty.call(record, dangerous)) {
      keys.add(dangerous);
    }
  }
  return Array.from(keys).sort(compareKeysCodeUnit);
}

/**
 * Inspects a payload for circular references, excessive nesting depth, key-count
 * amplification, prototype-pollution keys, invalid Dates, and non-finite numbers.
 */
export function inspectCanonicalPayloadSafety(
  value: unknown,
  options: CanonicalJsonGuardOptions = {},
): PayloadSafetyReport {
  const resolved = resolveOptions(options);
  const issues: PayloadSafetyIssue[] = [];
  const activeAncestors = new Set<object>();
  let maxObservedDepth = 0;
  let visitedEntries = 0;

  function visit(node: unknown, path: string, depth: number): void {
    if (depth > maxObservedDepth) {
      maxObservedDepth = depth;
    }

    if (depth > resolved.maxDepth) {
      issues.push({
        code: "DEPTH_EXCEEDED",
        path,
        detail: `Payload nesting depth ${depth} exceeds maxDepth ${resolved.maxDepth}.`,
      });
      return;
    }

    if (typeof node === "number") {
      if (resolved.rejectNonFiniteNumbers && !Number.isFinite(node)) {
        issues.push({
          code: "NON_FINITE_NUMBER",
          path,
          detail: `Non-finite number (${String(node)}) cannot be represented safely in canonical JSON.`,
        });
      }
      return;
    }

    if (node === null || node === undefined || typeof node !== "object") {
      return;
    }

    if (node instanceof Date) {
      if (resolved.rejectInvalidDates && Number.isNaN(node.getTime())) {
        issues.push({
          code: "INVALID_DATE",
          path,
          detail: "Invalid Date instance encountered.",
        });
      }
      return;
    }

    if (activeAncestors.has(node)) {
      if (resolved.rejectCycles) {
        issues.push({
          code: "CYCLE_DETECTED",
          path,
          detail: "Circular reference detected in payload.",
        });
      }
      return;
    }

    activeAncestors.add(node);

    try {
      if (Array.isArray(node)) {
        for (let i = 0; i < node.length; i++) {
          visitedEntries++;
          if (visitedEntries > resolved.maxKeys) {
            issues.push({
              code: "KEY_LIMIT_EXCEEDED",
              path: `${path}[${i}]`,
              detail: `Payload traversal exceeded maxKeys limit of ${resolved.maxKeys}.`,
            });
            return;
          }
          visit(node[i], `${path}[${i}]`, depth + 1);
        }
        return;
      }

      const record = node as Record<string, unknown>;
      const keys = getOwnEnumerableAndProtoKeys(record);
      for (const key of keys) {
        if (resolved.rejectPrototypeKeys && DANGEROUS_PROTOTYPE_KEYS.has(key)) {
          issues.push({
            code: "PROTOTYPE_POLLUTION_KEY",
            path: `${path}.${key}`,
            detail: `Forbidden property key "${key}" rejected.`,
          });
          continue;
        }
        visitedEntries++;
        if (visitedEntries > resolved.maxKeys) {
          issues.push({
            code: "KEY_LIMIT_EXCEEDED",
            path: `${path}.${key}`,
            detail: `Payload traversal exceeded maxKeys limit of ${resolved.maxKeys}.`,
          });
          return;
        }
        visit(record[key], `${path}.${key}`, depth + 1);
      }
    } finally {
      activeAncestors.delete(node);
    }
  }

  visit(value, "$", 0);

  return {
    safe: issues.length === 0,
    issues,
    maxObservedDepth,
    visitedEntries,
  };
}

/**
 * Throws a CanonicalJsonGuardError if `value` violates depth, cycle, key-limit,
 * prototype-key, or Date/number safety invariants.
 */
export function assertSafeCanonicalPayload(
  value: unknown,
  options: CanonicalJsonGuardOptions = {},
): PayloadSafetyReport {
  const report = inspectCanonicalPayloadSafety(value, options);
  if (!report.safe) {
    const first = report.issues[0];
    throw new CanonicalJsonGuardError(
      `Unsafe JSON payload (${first.code} at ${first.path}): ${first.detail}`,
      report.issues,
    );
  }
  return report;
}

/**
 * Normalizes an arbitrary payload into a deterministic, loss-free JSON-compatible
 * structure with sorted object keys, stringified BigInts, and ISO-8601 Dates.
 */
export function canonicalizeLossFreeValue(
  value: unknown,
  options: CanonicalJsonGuardOptions = {},
): unknown {
  assertSafeCanonicalPayload(value, options);

  function normalize(node: unknown): unknown {
    if (typeof node === "bigint") {
      return node.toString();
    }
    if (node instanceof Date) {
      return node.toISOString();
    }
    if (node === null || node === undefined || typeof node !== "object") {
      return node;
    }
    if (Array.isArray(node)) {
      return node.map((item) => (item === undefined ? null : normalize(item)));
    }
    const record = node as Record<string, unknown>;
    const sortedKeys = Object.keys(record).sort(compareKeysCodeUnit);
    const out: Record<string, unknown> = Object.create(null);
    for (const key of sortedKeys) {
      const entry = record[key];
      if (entry === undefined) {
        continue;
      }
      out[key] = normalize(entry);
    }
    return { ...out };
  }

  return normalize(value);
}

/**
 * Produces deterministic canonical JSON with loss-free BigInt strings and
 * UTC ISO-8601 Dates while enforcing depth, cycle, and prototype-key guards.
 */
export function serializeCanonicalJson(
  value: unknown,
  options: CanonicalJsonGuardOptions = {},
): string {
  const normalized = canonicalizeLossFreeValue(value, options);
  return JSON.stringify(normalized);
}
