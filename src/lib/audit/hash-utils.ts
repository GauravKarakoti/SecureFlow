import crypto from "crypto";

/**
 * Genesis hash for the start of the chained AuditLog.
 * SHA-256 digest of 'SECUREFLOW_AUDIT_LOG_GENESIS'.
 */
export const AUDIT_LOG_GENESIS_HASH = crypto
  .createHash("sha256")
  .update("SECUREFLOW_AUDIT_LOG_GENESIS")
  .digest("hex");

/**
 * Parameters required to compute an entry's cryptographic hash.
 */
export interface AuditEntryHashInput {
  previousHash: string;
  timestamp: Date | string;
  action: string;
  resource?: string | null;
  decision?: string | null;
  userId?: string | null;
  metadata?: unknown;
}

/**
 * Deterministically sorts object keys for canonical JSON serialization.
 */
export function canonicalizeAuditJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalizeAuditJson(v)).join(",")}]`;
  }
  const keys = Object.keys(value as Record<string, unknown>).sort();
  const entries = keys.map(
    (k) => `${JSON.stringify(k)}:${canonicalizeAuditJson((value as Record<string, unknown>)[k])}`,
  );
  return `{${entries.join(",")}}`;
}

/**
 * Computes a deterministic SHA-256 entry hash for an AuditLog row.
 * Covers previousHash, timestamp (ISO), action, resource, decision, userId, and metadata.
 */
export function computeAuditEntryHash(input: AuditEntryHashInput): string {
  const ts =
    input.timestamp instanceof Date
      ? input.timestamp.toISOString()
      : new Date(input.timestamp).toISOString();
  const parts = [
    input.previousHash,
    ts,
    input.action,
    input.resource ?? "",
    input.decision ?? "",
    input.userId ?? "",
    canonicalizeAuditJson(input.metadata ?? null),
  ];
  return crypto.createHash("sha256").update(parts.join("|")).digest("hex");
}

/**
 * Enriches raw `auditLog.create` input with `previousHash` and `entryHash`
 * if `entryHash` is not already populated.
 */
export function buildChainedAuditCreateData(
  data: Record<string, any>,
  previousHash: string,
): Record<string, any> {
  if (data?.entryHash) {
    return data;
  }

  const timestamp =
    data?.timestamp instanceof Date ? data.timestamp : new Date(data?.timestamp ?? Date.now());
  const effectivePrev = data?.previousHash || previousHash;
  const entryHash = computeAuditEntryHash({
    previousHash: effectivePrev,
    timestamp,
    action: data?.action ?? "",
    resource: data?.resource ?? "",
    decision: data?.decision ?? null,
    userId: data?.userId ?? null,
    metadata: data?.metadata ?? null,
  });

  return {
    ...data,
    timestamp,
    previousHash: effectivePrev,
    entryHash,
  };
}

/**
 * Looks up the most recent chained AuditLog `entryHash`, falling back cleanly
 * to `AUDIT_LOG_GENESIS_HASH` when no chained entries exist yet.
 */
export async function resolveLatestAuditChainHash(dbClient: any): Promise<string> {
  try {
    if (typeof dbClient?.auditLog?.findFirst !== "function") {
      return AUDIT_LOG_GENESIS_HASH;
    }
    const lastChained = await dbClient.auditLog.findFirst({
      where: { entryHash: { not: null } },
      orderBy: [{ timestamp: "desc" }, { id: "desc" }],
      select: { entryHash: true },
    });
    return lastChained?.entryHash || AUDIT_LOG_GENESIS_HASH;
  } catch {
    return AUDIT_LOG_GENESIS_HASH;
  }
}

/**
 * Chains a single or batch AuditLog write (`create` / `createMany`) using the
 * latest existing chain hash in `dbClient`.
 */
export async function prepareChainedAuditCreate(
  dbClient: any,
  data: Record<string, any>,
): Promise<Record<string, any>> {
  if (!data || data.entryHash) return data;
  const prevHash = await resolveLatestAuditChainHash(dbClient);
  return buildChainedAuditCreateData(data, prevHash);
}

export async function prepareChainedAuditCreateMany(
  dbClient: any,
  rows: Record<string, any>[],
): Promise<Record<string, any>[]> {
  if (!Array.isArray(rows) || rows.length === 0) return rows;
  if (rows.every((r) => Boolean(r?.entryHash))) return rows;

  let prevHash = await resolveLatestAuditChainHash(dbClient);
  const chained: Record<string, any>[] = [];
  for (const row of rows) {
    const next = buildChainedAuditCreateData(row, prevHash);
    chained.push(next);
    if (typeof next.entryHash === "string" && next.entryHash.length > 0) {
      prevHash = next.entryHash;
    }
  }
  return chained;
}
