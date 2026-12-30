import crypto from "node:crypto";
import type { PrivacyExportManifest } from "./export-manifest";

export const DEFAULT_ERASURE_CACHE_PREFIXES = [
  "scan-cache:file:",
  "scan-cache:",
  "scan-hunk:",
  "webhook:delivery:",
] as const;

export interface ErasureTombstoneEntry {
  installationId: string;
  repositoryIds: string[];
  erasedAtMs: number;
  expiresAtMs: number;
}

export interface TombstoneWriteCheckResult {
  allowed: boolean;
  code?: "ERASED_TENANT_WRITE_BLOCKED";
  matchedScope?: "installation" | "repository";
  matchedId?: string;
  reason?: string;
}

export interface ErasureTombstoneRegistry {
  recordErasureTombstone(params: {
    installationId: string;
    repositoryIds?: readonly string[];
    erasedAtMs?: number;
  }): ErasureTombstoneEntry;
  assertTenantWritePermitted(
    tenantRef: { installationId?: string | null; repositoryId?: string | null },
    nowMs?: number,
  ): TombstoneWriteCheckResult;
  isInstallationTombstoned(installationId: string, nowMs?: number): boolean;
  isRepositoryTombstoned(repositoryId: string, nowMs?: number): boolean;
  listActiveTombstones(nowMs?: number): ErasureTombstoneEntry[];
  clear(): void;
}

export interface AuditErasureCompletenessInput {
  installationId: string;
  repositoryIds?: readonly string[];
  postgresRemainingCounts: Readonly<Record<string, number>>;
  residualRedisKeys: readonly string[];
  cachePrefixes?: readonly string[];
  redisCheckFailed?: boolean;
}

export interface ErasureCompletenessAudit {
  status: "COMPLETE" | "INCOMPLETE";
  complete: boolean;
  installationId: string;
  offendingStores: string[];
  remainingPostgresEntities: Record<string, number>;
  matchingRedisKeys: string[];
  redisCheckFailed: boolean;
  reason: string;
}

export interface VerifyExportManifestPolicyResult {
  allowed: boolean;
  code?: "ERASED_TENANT_EXPORT_BLOCKED" | "INVALID_MANIFEST_DIGEST";
  reason?: string;
}

const DEFAULT_TOMBSTONE_TTL_MS = 24 * 60 * 60 * 1000;
const DEFAULT_MAX_TOMBSTONES = 10_000;

/**
 * Checks whether a Redis cache key belongs to the target installation or repository
 * using strict delimiter-bounded matching so `inst:1` never falsely collides with `inst:10`.
 */
export function doesRedisKeyBelongToErasedTenant(
  redisKey: string,
  installationId: string,
  repositoryIds: readonly string[],
  prefixes: readonly string[],
): boolean {
  const key = redisKey.trim();
  if (!key) return false;

  const prefixMatched = prefixes.length === 0 || prefixes.some((prefix) => key.startsWith(prefix));
  if (!prefixMatched) {
    return false;
  }

  const segments = new Set(key.split(/[:/]/));
  const inst = installationId.trim();
  if (
    inst &&
    (segments.has(inst) || key.includes(`inst:${inst}:`) || key.endsWith(`inst:${inst}`))
  ) {
    return true;
  }

  for (const repoId of repositoryIds) {
    const trimmedRepo = repoId.trim();
    if (trimmedRepo && segments.has(trimmedRepo)) {
      return true;
    }
  }

  return false;
}

/**
 * Creates a bounded TTL registry of erased installations and repositories so
 * concurrent scan workers or webhook jobs fail closed instead of resurrecting data.
 */
export function createErasureTombstoneRegistry(options?: {
  ttlMs?: number;
  maxEntries?: number;
}): ErasureTombstoneRegistry {
  const ttlMs = Math.max(1_000, Math.floor(options?.ttlMs ?? DEFAULT_TOMBSTONE_TTL_MS));
  const maxEntries = Math.max(10, Math.floor(options?.maxEntries ?? DEFAULT_MAX_TOMBSTONES));
  const installations = new Map<string, ErasureTombstoneEntry>();
  const repoToInstallation = new Map<string, string>();

  const evictExpired = (nowMs: number) => {
    for (const [instId, entry] of installations.entries()) {
      if (nowMs >= entry.expiresAtMs) {
        installations.delete(instId);
        for (const repoId of entry.repositoryIds) {
          if (repoToInstallation.get(repoId) === instId) {
            repoToInstallation.delete(repoId);
          }
        }
      }
    }
  };

  return {
    recordErasureTombstone(params) {
      const nowMs =
        typeof params.erasedAtMs === "number" && Number.isFinite(params.erasedAtMs)
          ? params.erasedAtMs
          : Date.now();
      evictExpired(nowMs);

      const installationId = params.installationId.trim();
      const repoIds = Array.from(
        new Set((params.repositoryIds ?? []).map((r) => r.trim()).filter(Boolean)),
      );

      if (!installations.has(installationId) && installations.size >= maxEntries) {
        const oldestKey = installations.keys().next().value;
        if (oldestKey !== undefined) {
          const evicted = installations.get(oldestKey);
          installations.delete(oldestKey);
          for (const repoId of evicted?.repositoryIds ?? []) {
            if (repoToInstallation.get(repoId) === oldestKey) {
              repoToInstallation.delete(repoId);
            }
          }
        }
      }

      const entry: ErasureTombstoneEntry = {
        installationId,
        repositoryIds: repoIds,
        erasedAtMs: nowMs,
        expiresAtMs: nowMs + ttlMs,
      };
      installations.delete(installationId);
      installations.set(installationId, entry);
      for (const repoId of repoIds) {
        repoToInstallation.set(repoId, installationId);
      }
      return { ...entry, repositoryIds: [...entry.repositoryIds] };
    },

    assertTenantWritePermitted(tenantRef, nowMs = Date.now()) {
      evictExpired(nowMs);
      const inst = tenantRef.installationId?.trim();
      if (inst && installations.has(inst)) {
        return {
          allowed: false,
          code: "ERASED_TENANT_WRITE_BLOCKED",
          matchedScope: "installation",
          matchedId: inst,
          reason: `Write rejected because installation '${inst}' has an active erasure tombstone`,
        };
      }
      const repo = tenantRef.repositoryId?.trim();
      if (repo && repoToInstallation.has(repo)) {
        return {
          allowed: false,
          code: "ERASED_TENANT_WRITE_BLOCKED",
          matchedScope: "repository",
          matchedId: repo,
          reason: `Write rejected because repository '${repo}' belongs to an erased installation`,
        };
      }
      return { allowed: true };
    },

    isInstallationTombstoned(installationId, nowMs = Date.now()) {
      evictExpired(nowMs);
      return installations.has(installationId.trim());
    },

    isRepositoryTombstoned(repositoryId, nowMs = Date.now()) {
      evictExpired(nowMs);
      return repoToInstallation.has(repositoryId.trim());
    },

    listActiveTombstones(nowMs = Date.now()) {
      evictExpired(nowMs);
      return Array.from(installations.values()).map((entry) => ({
        ...entry,
        repositoryIds: [...entry.repositoryIds],
      }));
    },

    clear() {
      installations.clear();
      repoToInstallation.clear();
    },
  };
}

/**
 * Verifies post-erasure completeness across both Postgres target entity counts
 * and Redis cache keys before attesting a COMPLETE erasure receipt.
 */
export function auditMultiStoreErasureCompleteness(
  input: AuditErasureCompletenessInput,
): ErasureCompletenessAudit {
  const installationId = input.installationId.trim();
  const repositoryIds = (input.repositoryIds ?? []).map((r) => r.trim()).filter(Boolean);
  const prefixes = input.cachePrefixes ?? DEFAULT_ERASURE_CACHE_PREFIXES;
  const redisCheckFailed = Boolean(input.redisCheckFailed);

  const remainingPostgresEntities: Record<string, number> = {};
  for (const [entity, rawCount] of Object.entries(input.postgresRemainingCounts)) {
    const count =
      typeof rawCount === "number" && Number.isFinite(rawCount) ? Math.max(0, rawCount) : 0;
    if (count > 0) {
      remainingPostgresEntities[entity] = count;
    }
  }

  const matchingRedisKeys = input.residualRedisKeys.filter((k) =>
    doesRedisKeyBelongToErasedTenant(k, installationId, repositoryIds, prefixes),
  );

  const offendingStores: string[] = [];
  if (Object.keys(remainingPostgresEntities).length > 0) {
    offendingStores.push("postgres");
  }
  if (redisCheckFailed || matchingRedisKeys.length > 0) {
    offendingStores.push("redis");
  }

  const complete = offendingStores.length === 0;
  const reasonParts: string[] = [];
  if (Object.keys(remainingPostgresEntities).length > 0) {
    reasonParts.push(
      `Residual Postgres rows remain in: ${Object.keys(remainingPostgresEntities).join(", ")}`,
    );
  }
  if (redisCheckFailed) {
    reasonParts.push("Redis residual key verification failed due to store outage");
  } else if (matchingRedisKeys.length > 0) {
    reasonParts.push(`${matchingRedisKeys.length} residual Redis cache key(s) matched`);
  }

  return {
    status: complete ? "COMPLETE" : "INCOMPLETE",
    complete,
    installationId,
    offendingStores,
    remainingPostgresEntities,
    matchingRedisKeys,
    redisCheckFailed,
    reason: complete
      ? "All Postgres entities and Redis derived caches confirmed empty for erased tenant."
      : reasonParts.join("; "),
  };
}

/**
 * Cross-checks an export manifest against its section digests and active
 * post-erasure tombstones so erased tenants cannot release stale exports.
 */
export function verifyExportManifestAgainstErasurePolicy(
  manifest: PrivacyExportManifest,
  options: {
    installationId?: string;
    repositoryIds?: readonly string[];
    tombstoneRegistry?: ErasureTombstoneRegistry;
    nowMs?: number;
  } = {},
): VerifyExportManifestPolicyResult {
  const expectedArchiveDigest = crypto
    .createHash("sha256")
    .update(manifest.sections.map((s) => `${s.section}:${s.sha256}`).join("|"), "utf8")
    .digest("hex");

  if (manifest.archiveSha256 !== expectedArchiveDigest) {
    return {
      allowed: false,
      code: "INVALID_MANIFEST_DIGEST",
      reason: "Archive SHA-256 digest does not match section manifest entries",
    };
  }

  const registry = options.tombstoneRegistry;
  if (registry) {
    const check = registry.assertTenantWritePermitted(
      {
        installationId: options.installationId,
        repositoryId: options.repositoryIds?.[0],
      },
      options.nowMs,
    );
    if (!check.allowed) {
      return {
        allowed: false,
        code: "ERASED_TENANT_EXPORT_BLOCKED",
        reason: check.reason,
      };
    }
    for (const repoId of options.repositoryIds ?? []) {
      if (registry.isRepositoryTombstoned(repoId, options.nowMs)) {
        return {
          allowed: false,
          code: "ERASED_TENANT_EXPORT_BLOCKED",
          reason: `Repository '${repoId}' has been erased under an active tombstone`,
        };
      }
    }
  }

  return { allowed: true };
}
