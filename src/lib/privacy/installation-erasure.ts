import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import prisma from "@/lib/prisma";
import { redis as rateLimitRedis } from "@/lib/redis";
import { maskFindingText } from "@/lib/armor/secret-masking";
import { scrubSensitiveData } from "@/lib/redaction";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import {
  buildPrivacyExportManifest,
  stripSensitiveExportFields,
  type PrivacyExportManifest,
} from "./export-manifest";
import { serializeBigIntId } from "@/lib/serialization/bigint";
import { signPurgeReceiptHmac, verifyPurgeReceiptHmac } from "@/lib/retention/hold-purge-guard";
import { defaultTenantAuditFilterCache } from "@/lib/admin/tenant-audit-filter-cache";
import { FILE_SCAN_CACHE_PREFIX } from "@/lib/scanner/file-scan-cache";
import { SCAN_CACHE_PREFIX, SCAN_HUNK_CACHE_PREFIX } from "@/lib/scanner/scan-cache";
import { WEBHOOK_DELIVERY_KEY_PREFIX } from "@/lib/github/webhook-dedup";

export const INSTALLATION_EXPORT_SCHEMA_VERSION = "1.0.0";
export const INSTALLATION_ERASURE_RECEIPT_SCHEMA_VERSION = "1.0.0";

export class InstallationConfirmationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InstallationConfirmationError";
  }
}

export class InstallationConfigurationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InstallationConfigurationError";
  }
}

export function normalizeInstallationTargetId(installationId: string): string {
  const trimmed = (installationId ?? "").trim();
  if (!trimmed || trimmed.includes("*") || trimmed.length > 128) {
    throw new InstallationConfirmationError(
      "A valid non-empty installationId is required (wildcards are not permitted).",
    );
  }
  return trimmed;
}

export function getExpectedInstallationExportConfirmation(installationId: string): string {
  const normalized = normalizeInstallationTargetId(installationId);
  return `EXPORT ${normalized}`;
}

export function getExpectedInstallationErasureConfirmation(installationId: string): string {
  const normalized = normalizeInstallationTargetId(installationId);
  return `ERASE ${normalized}`;
}

export function assertInstallationExportConfirmed(
  installationId: string,
  confirmation: string,
): string {
  const normalized = normalizeInstallationTargetId(installationId);
  const expected = getExpectedInstallationExportConfirmation(normalized);
  if ((confirmation ?? "").trim() !== expected) {
    throw new InstallationConfirmationError(
      `Export confirmation mismatch. Type "${expected}" to confirm installation archive export.`,
    );
  }
  return normalized;
}

export function assertInstallationErasureConfirmed(
  installationId: string,
  confirmation: string,
): string {
  const normalized = normalizeInstallationTargetId(installationId);
  const expected = getExpectedInstallationErasureConfirmation(normalized);
  if ((confirmation ?? "").trim() !== expected) {
    throw new InstallationConfirmationError(
      `Erasure confirmation mismatch. Type "${expected}" to confirm permanent installation erasure.`,
    );
  }
  return normalized;
}

export function resolveErasureReceiptSigningSecret(
  explicitSecret?: string,
  env: Readonly<Record<string, string | undefined>> = process.env,
): string {
  const candidate =
    explicitSecret ??
    env.ERASURE_RECEIPT_SECRET ??
    env.AUDIT_RECEIPT_SIGNING_SECRET ??
    env.AUTH_SECRET ??
    env.NEXTAUTH_SECRET;
  const trimmed = typeof candidate === "string" ? candidate.trim() : "";
  if (trimmed.length < 16) {
    throw new InstallationConfigurationError(
      "Installation erasure receipt signing secret must be configured and at least 16 characters (set ERASURE_RECEIPT_SECRET or AUTH_SECRET).",
    );
  }
  return trimmed;
}

export interface NonErasableCategoryNotice {
  category:
    | "auditLog"
    | "auditEventLedger"
    | "armorIQEnforcementLog"
    | "securityEvent"
    | "offlineBackupSnapshots";
  preservedOrUnlinkedCount?: number;
  reason: string;
}

export const NON_ERASABLE_CATEGORY_REASONS: readonly NonErasableCategoryNotice[] = [
  {
    category: "auditLog",
    reason:
      "Hash-chained tamper-evident audit logs (previousHash -> entryHash) are immutable so deletion verification and global chain continuity remain intact; source code and secrets are never stored.",
  },
  {
    category: "auditEventLedger",
    reason:
      "Append-only Merkle-linked audit ledger entries cannot be altered or removed after sealing without invalidating cryptographic checkpoints.",
  },
  {
    category: "armorIQEnforcementLog",
    reason:
      "Compliance enforcement proofs retain proofHash and redacted decision metadata with tenant foreign keys (scanJobId, findingId) unlinked via SetNull.",
  },
  {
    category: "securityEvent",
    reason:
      "System-wide webhook security telemetry uses irreversible source hashes without repository source code or credentials and is retained for abuse prevention.",
  },
  {
    category: "offlineBackupSnapshots",
    reason:
      "Offline point-in-time pg_dump files are immutable backup media artifacts awaiting scheduled expiration; tenant backup index records are deleted immediately.",
  },
];

export interface QueueJobLike {
  id?: string | number;
  name?: string;
  data?: Record<string, unknown>;
  remove: () => Promise<void>;
}

export interface QueueLike {
  name?: string;
  getJobs: (
    types: readonly string[],
    start?: number,
    end?: number,
    asc?: boolean,
  ) => Promise<QueueJobLike[]>;
}

export interface RedisClientLike {
  scan?: (cursor: string | number, ...args: Array<string | number>) => Promise<[string, string[]]>;
  keys?: (pattern: string) => Promise<string[]>;
  del?: (...keys: string[]) => Promise<number>;
}

export interface BackupIndexStoreAdapter {
  eraseInstallationIndexEntries: (params: {
    installationId: string;
    repositoryIds: readonly string[];
  }) => Promise<number>;
}

export interface InstallationScope {
  installationId: string;
  repositoryIds: string[];
  repositoryFullNames: string[];
  pullRequestIds: string[];
  scanResultIds: string[];
  findingIds: string[];
  scanJobIds: string[];
  webhookDeliveryIds: string[];
  scanCacheTenantIds: string[];
  audioContentHashes: string[];
  scanCacheKeys: string[];
}

export interface InstallationExportArchive {
  schemaVersion: string;
  exportedAt: string;
  installationId: string;
  exportedByUserId: string;
  summaryCounts: Record<string, number>;
  installationSettings: Record<string, unknown>[];
  tokenUsage: Record<string, unknown>[];
  repositories: Record<string, unknown>[];
  pullRequests: Record<string, unknown>[];
  scanResults: Record<string, unknown>[];
  findings: Record<string, unknown>[];
  findingTriages: Record<string, unknown>[];
  findingNotes: Record<string, unknown>[];
  remediationPatches: Record<string, unknown>[];
  dismissalApprovalRequests: Record<string, unknown>[];
  policyOverrides: {
    repositoryOverrides: Record<string, unknown>[];
    ruleOverrides: Record<string, unknown>[];
  };
  suppressionRules: {
    rules: Record<string, unknown>[];
    events: Record<string, unknown>[];
  };
  storedScanInputs: Record<string, unknown>[];
  scanJobs: Record<string, unknown>[];
  webhookDeliveries: Record<string, unknown>[];
  webhookEvents: Record<string, unknown>[];
  backupIndexRecords: Record<string, unknown>[];
  nonErasableNotice: readonly NonErasableCategoryNotice[];
  manifest: PrivacyExportManifest;
}

export interface TableDelegate {
  // eslint-disable-next-line @typescript-eslint/no-unnecessary-type-constraint
  findMany?: <T extends unknown = Record<string, unknown>>(
    args?: Record<string, unknown>,
  ) => Promise<T[]>;
  deleteMany?: (args?: Record<string, unknown>) => Promise<{ count: number }>;
  delete?: (args: Record<string, unknown>) => Promise<unknown>;
  update?: (args: Record<string, unknown>) => Promise<unknown>;
  updateMany?: (args?: Record<string, unknown>) => Promise<{ count: number }>;
  create?: (args: Record<string, unknown>) => Promise<unknown>;
}

export interface TenantDbClient {
  $transaction?: <T>(fn: (tx: TenantDbClient) => Promise<T>) => Promise<T>;
  repository?: TableDelegate;
  pullRequest?: TableDelegate;
  scanResult?: TableDelegate;
  finding?: TableDelegate;
  findingNote?: TableDelegate;
  remediationPatch?: TableDelegate;
  findingTriage?: TableDelegate;
  dismissalApprovalRequest?: TableDelegate;
  storedScanInput?: TableDelegate;
  suppressionRuleEvent?: TableDelegate;
  suppressionRule?: TableDelegate;
  repositoryGroupMember?: TableDelegate;
  repositoryPolicyOverride?: TableDelegate;
  repositoryPolicyRuleOverride?: TableDelegate;
  webhookEvent?: TableDelegate;
  webhookDelivery?: TableDelegate;
  scanJob?: TableDelegate;
  notification?: TableDelegate;
  audioDebriefCache?: TableDelegate;
  scanCache?: TableDelegate;
  installationSettings?: TableDelegate;
  installationTokenUsage?: TableDelegate;
  idempotencyKey?: TableDelegate;
  backupIndexRecord?: TableDelegate;
  armorIQEnforcementLog?: TableDelegate;
  auditLog?: TableDelegate;
}

export interface ExportInstallationArchiveOptions {
  installationId: string;
  actorUserId: string;
  confirmation: string;
  repositoryIds?: readonly string[];
  db?: typeof prisma | TenantDbClient;
  now?: () => Date;
}

export interface ErasureCategoryCounts {
  repositories: number;
  pullRequests: number;
  scanResults: number;
  findings: number;
  findingNotes: number;
  remediationPatches: number;
  findingTriages: number;
  dismissalApprovalRequests: number;
  storedScanInputs: number;
  suppressionRuleEvents: number;
  suppressionRulesCleaned: number;
  repositoryGroupMembers: number;
  repositoryPolicyOverrides: number;
  repositoryPolicyRuleOverrides: number;
  webhookEvents: number;
  webhookDeliveries: number;
  scanJobs: number;
  notifications: number;
  audioDebriefCache: number;
  scanCache: number;
  installationSettings: number;
  installationTokenUsage: number;
  idempotencyKeys: number;
  backupIndexRecords: number;
  cachedEntries: number;
  queuedJobs: number;
  backupIndexFileEntries: number;
}

export interface SignedInstallationErasureReceipt {
  schemaVersion: "1.0.0";
  receiptId: string;
  installationId: string;
  deletedAt: string;
  countsByCategory: ErasureCategoryCounts;
  totalErased: number;
  nonErasableCategories: NonErasableCategoryNotice[];
  contentSha256: string;
  signatureAlgorithm: "hmac-sha256";
  keyId: string;
  signature: string;
}

export interface EraseInstallationDataOptions {
  installationId: string;
  actorUserId: string;
  confirmation: string;
  repositoryIds?: readonly string[];
  db?: typeof prisma | TenantDbClient;
  redisClient?: RedisClientLike | null;
  queues?: readonly QueueLike[];
  backupIndexStore?: BackupIndexStoreAdapter;
  backupIndexFilePath?: string | null;
  signingSecret?: string;
  keyId?: string;
  now?: () => Date;
  env?: Readonly<Record<string, string | undefined>>;
  tombstoneRegistry?: ErasureTombstoneRegistry;
}

function sanitizeJsonText(value: string | null | undefined): string | null {
  if (typeof value !== "string") return null;
  return maskFindingText(value);
}

function scrubRecordDeep(value: unknown): unknown {
  if (value === null || value === undefined) return value;
  if (value instanceof Date) return value.toISOString();
  if (typeof value === "bigint") return serializeBigIntId(value);
  if (typeof value === "string") return scrubSensitiveData(maskFindingText(value));
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (Array.isArray(value)) return value.map((v) => scrubRecordDeep(v));
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (
        /^(secret|access_token|refresh_token|privateKey|encryptedUrl|tokenHash|passwordHash)$/i.test(
          k,
        )
      ) {
        continue;
      }
      out[k] = scrubRecordDeep(v);
    }
    return stripSensitiveExportFields(out);
  }
  return String(value);
}

/**
 * Discovers all repository, scan, finding, job, webhook, and cache identifiers
 * belonging to an installation across Postgres models.
 */
export async function resolveInstallationScope(
  db: TenantDbClient,
  installationId: string,
  explicitRepositoryIds: readonly string[] = [],
): Promise<InstallationScope> {
  const normalizedId = normalizeInstallationTargetId(installationId);

  const [usageRows, deliveryRows, directRepoRows] = await Promise.all([
    db.installationTokenUsage?.findMany?.({
      where: { installationId: normalizedId },
      select: { repositoryId: true },
    }) ?? Promise.resolve([]),
    db.webhookDelivery?.findMany?.({
      where: { installationId: normalizedId },
      select: { repository: true, deliveryId: true },
    }) ?? Promise.resolve([]),
    db.repository?.findMany?.({
      where: { installationId: normalizedId },
      select: { id: true, fullName: true },
    }) ?? Promise.resolve([]),
  ]);

  const discoveredRepoIds = new Set<string>(
    explicitRepositoryIds.map((id) => id.trim()).filter(Boolean),
  );
  for (const row of directRepoRows as Array<{ id?: string }>) {
    if (row?.id) discoveredRepoIds.add(row.id);
  }
  for (const row of usageRows as Array<{ repositoryId?: string | null }>) {
    if (row?.repositoryId) discoveredRepoIds.add(row.repositoryId);
  }

  const discoveredFullNames = new Set<string>();
  for (const row of directRepoRows as Array<{ fullName?: string | null }>) {
    if (row?.fullName) discoveredFullNames.add(row.fullName);
  }
  for (const row of deliveryRows as Array<{ repository?: string | null }>) {
    if (row?.repository) discoveredFullNames.add(row.repository);
  }

  const repoOrClauses: Array<Record<string, unknown>> = [{ installationId: normalizedId }];
  if (discoveredRepoIds.size > 0) {
    repoOrClauses.push({ id: { in: [...discoveredRepoIds] } });
  }
  if (discoveredFullNames.size > 0) {
    repoOrClauses.push({ fullName: { in: [...discoveredFullNames] } });
  }

  const matchedRepos: Array<{ id: string; fullName: string }> =
    (await db.repository?.findMany?.({
      where: repoOrClauses.length === 1 ? repoOrClauses[0] : { OR: repoOrClauses },
      select: { id: true, fullName: true },
    })) ?? [];

  for (const r of matchedRepos) {
    if (r?.id) discoveredRepoIds.add(r.id);
    if (r?.fullName) discoveredFullNames.add(r.fullName);
  }

  const repoIds = [...discoveredRepoIds].sort();
  const repoFullNames = [...discoveredFullNames].sort();

  const prRows: Array<{ id: string }> =
    repoIds.length > 0
      ? ((await db.pullRequest?.findMany?.({
          where: { repositoryId: { in: repoIds } },
          select: { id: true },
        })) ?? [])
      : [];
  const prIds = [...new Set(prRows.map((p) => p.id).filter(Boolean))].sort();

  const scanRows: Array<{ id: string }> =
    prIds.length > 0
      ? ((await db.scanResult?.findMany?.({
          where: { pullRequestId: { in: prIds } },
          select: { id: true },
        })) ?? [])
      : [];
  const scanResultIds = [...new Set(scanRows.map((s) => s.id).filter(Boolean))].sort();

  const findingRows: Array<{ id: string }> =
    scanResultIds.length > 0
      ? ((await db.finding?.findMany?.({
          where: { scanResultId: { in: scanResultIds } },
          select: { id: true },
        })) ?? [])
      : [];
  const findingIds = [...new Set(findingRows.map((f) => f.id).filter(Boolean))].sort();

  const scanJobOr: Array<Record<string, unknown>> = [];
  if (repoIds.length > 0) scanJobOr.push({ repositoryId: { in: repoIds } });
  if (prIds.length > 0) scanJobOr.push({ pullRequestId: { in: prIds } });
  if (repoFullNames.length > 0) scanJobOr.push({ repositoryFullName: { in: repoFullNames } });

  const scanJobRows: Array<{ id: string; deliveryId?: string | null }> =
    scanJobOr.length > 0
      ? ((await db.scanJob?.findMany?.({
          where: scanJobOr.length === 1 ? scanJobOr[0] : { OR: scanJobOr },
          select: { id: true, deliveryId: true },
        })) ?? [])
      : [];
  const scanJobIds = [...new Set(scanJobRows.map((j) => j.id).filter(Boolean))].sort();

  const webhookEventOr: Array<Record<string, unknown>> = [];
  if (repoIds.length > 0) webhookEventOr.push({ repositoryId: { in: repoIds } });
  if (prIds.length > 0) webhookEventOr.push({ pullRequestId: { in: prIds } });
  const webhookEventRows: Array<{ deliveryId?: string | null }> =
    webhookEventOr.length > 0
      ? ((await db.webhookEvent?.findMany?.({
          where: webhookEventOr.length === 1 ? webhookEventOr[0] : { OR: webhookEventOr },
          select: { deliveryId: true },
        })) ?? [])
      : [];

  const deliveryIdSet = new Set<string>();
  for (const row of deliveryRows as Array<{ deliveryId?: string | null }>) {
    if (row?.deliveryId) deliveryIdSet.add(row.deliveryId);
  }
  for (const row of webhookEventRows) {
    if (row?.deliveryId) deliveryIdSet.add(row.deliveryId);
  }
  for (const row of scanJobRows) {
    if (row?.deliveryId) deliveryIdSet.add(row.deliveryId);
  }

  const scanCacheTenantIds = [
    `inst:${normalizedId}`,
    ...repoIds.map((id) => `repo:${id}`),
    ...(normalizedId === "default" ? ["default"] : []),
  ];

  const [scanCacheRows, audioCacheRows] = await Promise.all([
    db.scanCache?.findMany?.({
      where: { tenantId: { in: scanCacheTenantIds } },
      select: { cacheKey: true },
    }) ?? Promise.resolve([]),
    findingIds.length > 0
      ? (db.audioDebriefCache?.findMany?.({
          where: { findingId: { in: findingIds } },
          select: { contentHash: true },
        }) ?? Promise.resolve([]))
      : Promise.resolve([]),
  ]);

  return {
    installationId: normalizedId,
    repositoryIds: repoIds,
    repositoryFullNames: repoFullNames,
    pullRequestIds: prIds,
    scanResultIds,
    findingIds,
    scanJobIds,
    webhookDeliveryIds: [...deliveryIdSet].sort(),
    scanCacheTenantIds,
    audioContentHashes: (audioCacheRows as Array<{ contentHash?: string }>)
      .map((a) => a.contentHash || "")
      .filter(Boolean),
    scanCacheKeys: (scanCacheRows as Array<{ cacheKey?: string }>)
      .map((c) => c.cacheKey || "")
      .filter(Boolean),
  };
}

/**
 * Exports all tenant-scoped records for an installation into a masked, manifest-hashed archive.
 * Requires explicit `EXPORT <installationId>` confirmation and writes an audited `AuditLog` event.
 */
export async function exportInstallationArchive(
  options: ExportInstallationArchiveOptions,
): Promise<InstallationExportArchive> {
  const installationId = assertInstallationExportConfirmed(
    options.installationId,
    options.confirmation,
  );
  const db = (options.db ?? prisma) as TenantDbClient;
  const now = options.now ?? (() => new Date());
  const exportedAt = now().toISOString();

  const scope = await resolveInstallationScope(db, installationId, options.repositoryIds);

  const [
    installationSettings,
    tokenUsage,
    repositories,
    pullRequests,
    scanResults,
    findings,
    findingTriages,
    findingNotes,
    remediationPatches,
    dismissalApprovalRequests,
    repositoryOverrides,
    ruleOverrides,
    suppressionRulesAll,
    suppressionEvents,
    storedScanInputs,
    scanJobs,
    webhookDeliveries,
    webhookEvents,
    backupIndexRecords,
  ] = await Promise.all([
    db.installationSettings?.findMany?.({ where: { installationId } }) ?? Promise.resolve([]),
    db.installationTokenUsage?.findMany?.({
      where:
        scope.repositoryIds.length > 0
          ? { OR: [{ installationId }, { repositoryId: { in: scope.repositoryIds } }] }
          : { installationId },
    }) ?? Promise.resolve([]),
    scope.repositoryIds.length > 0
      ? (db.repository?.findMany?.({ where: { id: { in: scope.repositoryIds } } }) ??
        Promise.resolve([]))
      : Promise.resolve([]),
    scope.pullRequestIds.length > 0
      ? (db.pullRequest?.findMany?.({ where: { id: { in: scope.pullRequestIds } } }) ??
        Promise.resolve([]))
      : Promise.resolve([]),
    scope.scanResultIds.length > 0
      ? (db.scanResult?.findMany?.({ where: { id: { in: scope.scanResultIds } } }) ??
        Promise.resolve([]))
      : Promise.resolve([]),
    scope.findingIds.length > 0
      ? (db.finding?.findMany?.({ where: { id: { in: scope.findingIds } } }) ?? Promise.resolve([]))
      : Promise.resolve([]),
    scope.repositoryIds.length > 0
      ? (db.findingTriage?.findMany?.({ where: { repositoryId: { in: scope.repositoryIds } } }) ??
        Promise.resolve([]))
      : Promise.resolve([]),
    scope.findingIds.length > 0
      ? (db.findingNote?.findMany?.({ where: { findingId: { in: scope.findingIds } } }) ??
        Promise.resolve([]))
      : Promise.resolve([]),
    scope.findingIds.length > 0
      ? (db.remediationPatch?.findMany?.({ where: { findingId: { in: scope.findingIds } } }) ??
        Promise.resolve([]))
      : Promise.resolve([]),
    scope.repositoryIds.length > 0
      ? (db.dismissalApprovalRequest?.findMany?.({
          where: { repositoryId: { in: scope.repositoryIds } },
        }) ?? Promise.resolve([]))
      : Promise.resolve([]),
    scope.repositoryIds.length > 0
      ? (db.repositoryPolicyOverride?.findMany?.({
          where: { repositoryId: { in: scope.repositoryIds } },
        }) ?? Promise.resolve([]))
      : Promise.resolve([]),
    scope.repositoryIds.length > 0
      ? (db.repositoryPolicyRuleOverride?.findMany?.({
          where: { repositoryId: { in: scope.repositoryIds } },
        }) ?? Promise.resolve([]))
      : Promise.resolve([]),
    scope.repositoryIds.length > 0
      ? (db.suppressionRule?.findMany?.({
          where: { repositoryIds: { hasSome: scope.repositoryIds } },
        }) ?? Promise.resolve([]))
      : Promise.resolve([]),
    scope.repositoryIds.length > 0
      ? (db.suppressionRuleEvent?.findMany?.({
          where: { repositoryId: { in: scope.repositoryIds } },
        }) ?? Promise.resolve([]))
      : Promise.resolve([]),
    scope.repositoryIds.length > 0
      ? (db.storedScanInput?.findMany?.({ where: { repositoryId: { in: scope.repositoryIds } } }) ??
        Promise.resolve([]))
      : Promise.resolve([]),
    scope.scanJobIds.length > 0
      ? (db.scanJob?.findMany?.({ where: { id: { in: scope.scanJobIds } } }) ?? Promise.resolve([]))
      : Promise.resolve([]),
    db.webhookDelivery?.findMany?.({
      where:
        scope.repositoryFullNames.length > 0
          ? { OR: [{ installationId }, { repository: { in: scope.repositoryFullNames } }] }
          : { installationId },
    }) ?? Promise.resolve([]),
    scope.repositoryIds.length > 0 || scope.pullRequestIds.length > 0
      ? (db.webhookEvent?.findMany?.({
          where: {
            OR: [
              ...(scope.repositoryIds.length > 0
                ? [{ repositoryId: { in: scope.repositoryIds } }]
                : []),
              ...(scope.pullRequestIds.length > 0
                ? [{ pullRequestId: { in: scope.pullRequestIds } }]
                : []),
            ],
          },
        }) ?? Promise.resolve([]))
      : Promise.resolve([]),
    db.backupIndexRecord?.findMany?.({
      where:
        scope.repositoryIds.length > 0
          ? { OR: [{ installationId }, { repositoryId: { in: scope.repositoryIds } }] }
          : { installationId },
    }) ?? Promise.resolve([]),
  ]);

  const sanitizedFindings = (findings as Array<Record<string, unknown>>).map((f) => ({
    ...(scrubRecordDeep(f) as Record<string, unknown>),
    codeSnippet: sanitizeJsonText(f.codeSnippet as string | null | undefined),
    explanation: sanitizeJsonText(f.explanation as string | null | undefined),
    remediation: sanitizeJsonText(f.remediation as string | null | undefined),
  }));

  const sanitizedPatches = (remediationPatches as Array<Record<string, unknown>>).map((p) => ({
    ...(scrubRecordDeep(p) as Record<string, unknown>),
    patchDiff: sanitizeJsonText(p.patchDiff as string | null | undefined),
  }));

  const sanitizedInputs = (storedScanInputs as Array<Record<string, unknown>>).map((s) => ({
    ...(scrubRecordDeep(s) as Record<string, unknown>),
    filesJson: sanitizeJsonText(s.filesJson as string | null | undefined),
  }));

  const sections: Omit<InstallationExportArchive, "manifest" | "summaryCounts"> = {
    schemaVersion: INSTALLATION_EXPORT_SCHEMA_VERSION,
    exportedAt,
    installationId,
    exportedByUserId: options.actorUserId,
    installationSettings: (installationSettings as unknown[]).map(
      (r) => scrubRecordDeep(r) as Record<string, unknown>,
    ),
    tokenUsage: (tokenUsage as unknown[]).map((r) => scrubRecordDeep(r) as Record<string, unknown>),
    repositories: (repositories as unknown[]).map(
      (r) => scrubRecordDeep(r) as Record<string, unknown>,
    ),
    pullRequests: (pullRequests as unknown[]).map(
      (r) => scrubRecordDeep(r) as Record<string, unknown>,
    ),
    scanResults: (scanResults as unknown[]).map(
      (r) => scrubRecordDeep(r) as Record<string, unknown>,
    ),
    findings: sanitizedFindings,
    findingTriages: (findingTriages as unknown[]).map(
      (r) => scrubRecordDeep(r) as Record<string, unknown>,
    ),
    findingNotes: (findingNotes as unknown[]).map(
      (r) => scrubRecordDeep(r) as Record<string, unknown>,
    ),
    remediationPatches: sanitizedPatches,
    dismissalApprovalRequests: (dismissalApprovalRequests as unknown[]).map(
      (r) => scrubRecordDeep(r) as Record<string, unknown>,
    ),
    policyOverrides: {
      repositoryOverrides: (repositoryOverrides as unknown[]).map(
        (r) => scrubRecordDeep(r) as Record<string, unknown>,
      ),
      ruleOverrides: (ruleOverrides as unknown[]).map(
        (r) => scrubRecordDeep(r) as Record<string, unknown>,
      ),
    },
    suppressionRules: {
      rules: (suppressionRulesAll as unknown[]).map(
        (r) => scrubRecordDeep(r) as Record<string, unknown>,
      ),
      events: (suppressionEvents as unknown[]).map(
        (r) => scrubRecordDeep(r) as Record<string, unknown>,
      ),
    },
    storedScanInputs: sanitizedInputs,
    scanJobs: (scanJobs as unknown[]).map((r) => scrubRecordDeep(r) as Record<string, unknown>),
    webhookDeliveries: (webhookDeliveries as unknown[]).map(
      (r) => scrubRecordDeep(r) as Record<string, unknown>,
    ),
    webhookEvents: (webhookEvents as unknown[]).map(
      (r) => scrubRecordDeep(r) as Record<string, unknown>,
    ),
    backupIndexRecords: (backupIndexRecords as unknown[]).map(
      (r) => scrubRecordDeep(r) as Record<string, unknown>,
    ),
    nonErasableNotice: NON_ERASABLE_CATEGORY_REASONS,
  };

  const summaryCounts: Record<string, number> = {
    installationSettings: sections.installationSettings.length,
    tokenUsage: sections.tokenUsage.length,
    repositories: sections.repositories.length,
    pullRequests: sections.pullRequests.length,
    scanResults: sections.scanResults.length,
    findings: sections.findings.length,
    findingTriages: sections.findingTriages.length,
    findingNotes: sections.findingNotes.length,
    remediationPatches: sections.remediationPatches.length,
    dismissalApprovalRequests: sections.dismissalApprovalRequests.length,
    repositoryOverrides: sections.policyOverrides.repositoryOverrides.length,
    ruleOverrides: sections.policyOverrides.ruleOverrides.length,
    suppressionRules: sections.suppressionRules.rules.length,
    suppressionRuleEvents: sections.suppressionRules.events.length,
    storedScanInputs: sections.storedScanInputs.length,
    scanJobs: sections.scanJobs.length,
    webhookDeliveries: sections.webhookDeliveries.length,
    webhookEvents: sections.webhookEvents.length,
    backupIndexRecords: sections.backupIndexRecords.length,
  };

  const archiveForManifest = { ...sections, summaryCounts };
  const manifest = buildPrivacyExportManifest(
    archiveForManifest as unknown as Record<string, unknown>,
  );

  await db.auditLog?.create?.({
    data: sanitizeAuditLogInput({
      userId: options.actorUserId,
      action: "INSTALLATION_DATA_EXPORTED",
      resource: `installation:${installationId}`,
      decision: "EXPORTED",
      metadata: {
        installationId,
        exportedAt,
        archiveSha256: manifest.archiveSha256,
        summaryCounts,
      },
    }),
  });

  return {
    ...archiveForManifest,
    manifest,
  };
}

function collectRedisPatterns(scope: InstallationScope): string[] {
  const patterns = [
    `${FILE_SCAN_CACHE_PREFIX}inst:${scope.installationId}:*`,
    `scan-slot:${scope.installationId}*`,
    `in-flight-scans:${scope.installationId}*`,
    `installation:${scope.installationId}:*`,
  ];
  for (const repoId of scope.repositoryIds) {
    patterns.push(`${FILE_SCAN_CACHE_PREFIX}repo:${repoId}:*`);
  }
  return patterns;
}

function collectExactRedisKeys(scope: InstallationScope): string[] {
  const keys = new Set<string>();
  for (const cacheKey of scope.scanCacheKeys) {
    keys.add(cacheKey);
    if (!cacheKey.startsWith(SCAN_CACHE_PREFIX)) {
      keys.add(`${SCAN_CACHE_PREFIX}${cacheKey}`);
      keys.add(`${SCAN_HUNK_CACHE_PREFIX}${cacheKey}`);
    }
  }
  for (const hash of scope.audioContentHashes) {
    keys.add(`audio-cache:${hash}`);
  }
  for (const jobId of scope.scanJobIds) {
    keys.add(`sbom:result:${jobId}`);
  }
  for (const deliveryId of scope.webhookDeliveryIds) {
    keys.add(`${WEBHOOK_DELIVERY_KEY_PREFIX}${deliveryId}`);
  }
  return [...keys];
}

async function deleteMatchingRedisKeys(
  redisClient: RedisClientLike | null | undefined,
  scope: InstallationScope,
): Promise<number> {
  if (!redisClient) return 0;

  const keysToDelete = new Set<string>(collectExactRedisKeys(scope));
  const patterns = collectRedisPatterns(scope);

  if (typeof redisClient.scan === "function") {
    for (const pattern of patterns) {
      let cursor = "0";
      do {
        const res = await redisClient.scan(cursor, "MATCH", pattern, "COUNT", 100);
        const [nextCursor, found] = Array.isArray(res) ? res : ["0", []];
        cursor = String(nextCursor ?? "0");
        for (const k of found ?? []) {
          if (k) keysToDelete.add(k);
        }
      } while (cursor !== "0");
    }
  } else if (typeof redisClient.keys === "function") {
    for (const pattern of patterns) {
      const found = await redisClient.keys(pattern);
      for (const k of found ?? []) {
        if (k) keysToDelete.add(k);
      }
    }
  }

  let deleted = 0;
  if (typeof redisClient.del === "function" && keysToDelete.size > 0) {
    const keyList = [...keysToDelete];
    for (let i = 0; i < keyList.length; i += 200) {
      const batch = keyList.slice(i, i + 200);
      const count = await redisClient.del(...batch);
      deleted += Number.isFinite(count) ? count : batch.length;
    }
  }

  return deleted;
}

function jobMatchesInstallationScope(job: QueueJobLike, scope: InstallationScope): boolean {
  const data = (job.data ?? {}) as Record<string, unknown>;
  const payload =
    data.payload && typeof data.payload === "object"
      ? (data.payload as Record<string, unknown>)
      : undefined;
  const payloadInst =
    payload?.installation && typeof payload.installation === "object"
      ? (payload.installation as Record<string, unknown>)
      : undefined;
  const payloadRepo =
    payload?.repository && typeof payload.repository === "object"
      ? (payload.repository as Record<string, unknown>)
      : undefined;

  if (
    data.installationId !== undefined &&
    data.installationId !== null &&
    String(data.installationId).trim() === scope.installationId
  ) {
    return true;
  }
  if (
    payloadInst?.id !== undefined &&
    payloadInst.id !== null &&
    String(payloadInst.id).trim() === scope.installationId
  ) {
    return true;
  }
  if (typeof data.repositoryId === "string" && scope.repositoryIds.includes(data.repositoryId)) {
    return true;
  }
  if (
    typeof data.repositoryFullName === "string" &&
    scope.repositoryFullNames.includes(data.repositoryFullName)
  ) {
    return true;
  }
  if (
    typeof payloadRepo?.full_name === "string" &&
    scope.repositoryFullNames.includes(payloadRepo.full_name)
  ) {
    return true;
  }
  if (typeof data.scanJobId === "string" && scope.scanJobIds.includes(data.scanJobId)) {
    return true;
  }
  if (typeof data.deliveryId === "string" && scope.webhookDeliveryIds.includes(data.deliveryId)) {
    return true;
  }
  return false;
}

async function resolveDefaultQueues(): Promise<QueueLike[]> {
  if (process.env.NEXT_PUBLIC_MOCK_DB === "true") {
    return [];
  }
  const [webhookMod, scanMod, sbomMod] = await Promise.all([
    import("@/lib/queue/webhookQueue").catch(() => null),
    import("@/lib/queue/scanQueue").catch(() => null),
    import("@/lib/queue/sbomQueue").catch(() => null),
  ]);

  const candidates: unknown[] = [
    webhookMod?.webhookQueue,
    webhookMod?.webhookDLQ,
    scanMod?.scanQueue,
    scanMod?.scanDLQ,
    sbomMod?.sbomQueue,
    sbomMod?.sbomDLQ,
  ];
  return candidates.filter((q): q is QueueLike =>
    Boolean(
      q &&
      typeof q === "object" &&
      "getJobs" in q &&
      typeof (q as QueueLike).getJobs === "function",
    ),
  );
}

async function purgeQueuedJobsForScope(
  queues: readonly QueueLike[],
  scope: InstallationScope,
): Promise<number> {
  const states = ["waiting", "delayed", "paused", "completed", "failed", "prioritized"] as const;
  let removed = 0;

  for (const queue of queues) {
    if (!queue || typeof queue.getJobs !== "function") continue;
    const jobs = await queue.getJobs(states, 0, -1, true).catch(() => []);
    for (const job of jobs ?? []) {
      if (!jobMatchesInstallationScope(job, scope)) continue;
      if (typeof job.remove === "function") {
        await job.remove();
        removed += 1;
      }
    }
  }

  return removed;
}

async function eraseFileBackupIndexEntries(params: {
  filePath: string;
  installationId: string;
  repositoryIds: readonly string[];
}): Promise<number> {
  let raw: string;
  try {
    raw = await fs.readFile(params.filePath, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
      return 0;
    }
    throw err;
  }

  const parsed = JSON.parse(raw) as unknown;
  const records: Array<Record<string, unknown>> = Array.isArray(parsed)
    ? parsed
    : parsed &&
        typeof parsed === "object" &&
        Array.isArray((parsed as Record<string, unknown>).records)
      ? ((parsed as Record<string, unknown>).records as Array<Record<string, unknown>>)
      : [];

  const repoSet = new Set(params.repositoryIds);
  const kept: Array<Record<string, unknown>> = [];
  let removedCount = 0;

  for (const entry of records) {
    const entryInst =
      entry.installationId !== undefined && entry.installationId !== null
        ? String(entry.installationId)
        : "";
    const entryRepo = typeof entry.repositoryId === "string" ? entry.repositoryId : "";
    if (entryInst === params.installationId || (entryRepo && repoSet.has(entryRepo))) {
      removedCount += 1;
    } else {
      kept.push(entry);
    }
  }

  if (removedCount > 0) {
    const nextPayload = Array.isArray(parsed)
      ? kept
      : { ...(parsed as Record<string, unknown>), records: kept };
    const dir = path.dirname(params.filePath);
    const tmp = path.join(
      dir,
      `.${path.basename(params.filePath)}.tmp-${process.pid}-${crypto.randomBytes(4).toString("hex")}`,
    );
    await fs.writeFile(tmp, JSON.stringify(nextPayload, null, 2), "utf8");
    await fs.rename(tmp, params.filePath);
  }

  return removedCount;
}

export function computeInstallationErasureReceiptDigest(input: {
  installationId: string;
  deletedAt: string;
  countsByCategory: ErasureCategoryCounts;
  totalErased: number;
  nonErasableCategories: readonly NonErasableCategoryNotice[];
}): string {
  const orderedCounts = Object.fromEntries(
    Object.entries(input.countsByCategory).sort(([a], [b]) => a.localeCompare(b)),
  );
  const canonical = {
    schemaVersion: INSTALLATION_ERASURE_RECEIPT_SCHEMA_VERSION,
    installationId: input.installationId,
    deletedAt: input.deletedAt,
    countsByCategory: orderedCounts,
    totalErased: input.totalErased,
    nonErasableCategories: [...input.nonErasableCategories]
      .map((n) => ({
        category: n.category,
        preservedOrUnlinkedCount: n.preservedOrUnlinkedCount ?? 0,
        reason: n.reason,
      }))
      .sort((a, b) => a.category.localeCompare(b.category)),
  };
  return crypto.createHash("sha256").update(JSON.stringify(canonical), "utf8").digest("hex");
}

export function verifyInstallationErasureReceipt(
  receipt: SignedInstallationErasureReceipt,
  signingSecret: string,
): boolean {
  const expectedDigest = computeInstallationErasureReceiptDigest({
    installationId: receipt.installationId,
    deletedAt: receipt.deletedAt,
    countsByCategory: receipt.countsByCategory,
    totalErased: receipt.totalErased,
    nonErasableCategories: receipt.nonErasableCategories,
  });
  if (expectedDigest !== receipt.contentSha256) {
    return false;
  }
  const expectedTotal = Object.values(receipt.countsByCategory).reduce(
    (sum, value) => sum + (Number.isFinite(value) ? Number(value) : 0),
    0,
  );
  if (expectedTotal !== receipt.totalErased) {
    return false;
  }
  return verifyPurgeReceiptHmac(receipt.contentSha256, receipt.signature, signingSecret);
}

/**
 * Erases all tenant-scoped tables, Redis & Postgres caches, queued jobs, and
 * backup index records for an installation, then records an audit event and emits
 * a signed deletion receipt containing only counts, timestamp, and non-erasable notices.
 */
export async function eraseInstallationData(
  options: EraseInstallationDataOptions,
): Promise<SignedInstallationErasureReceipt> {
  const installationId = assertInstallationErasureConfirmed(
    options.installationId,
    options.confirmation,
  );
  const env = options.env ?? process.env;
  const signingSecret = resolveErasureReceiptSigningSecret(options.signingSecret, env);
  const db = (options.db ?? prisma) as TenantDbClient;
  const now = options.now ?? (() => new Date());
  const deletedAt = now().toISOString();

  const scope = await resolveInstallationScope(db, installationId, options.repositoryIds);

  const runTx = async (tx: TenantDbClient) => {
    const repoFilter =
      scope.repositoryIds.length > 0 ? { repositoryId: { in: scope.repositoryIds } } : null;
    const findingFilter =
      scope.findingIds.length > 0 ? { findingId: { in: scope.findingIds } } : null;
    const scanFilter =
      scope.scanResultIds.length > 0 ? { scanResultId: { in: scope.scanResultIds } } : null;
    const prFilter =
      scope.pullRequestIds.length > 0 ? { pullRequestId: { in: scope.pullRequestIds } } : null;

    const zero = { count: 0 };

    const audioDebriefCacheDel = findingFilter
      ? ((await tx.audioDebriefCache?.deleteMany?.({ where: findingFilter })) ?? zero)
      : zero;
    const remediationPatchesDel = findingFilter
      ? ((await tx.remediationPatch?.deleteMany?.({ where: findingFilter })) ?? zero)
      : zero;
    const findingNotesDel = findingFilter
      ? ((await tx.findingNote?.deleteMany?.({ where: findingFilter })) ?? zero)
      : zero;

    const notifOr: Array<Record<string, unknown>> = [];
    if (scope.findingIds.length > 0) notifOr.push({ findingId: { in: scope.findingIds } });
    if (scope.scanResultIds.length > 0) notifOr.push({ scanId: { in: scope.scanResultIds } });
    const notificationsDel =
      notifOr.length > 0
        ? ((await tx.notification?.deleteMany?.({
            where: notifOr.length === 1 ? notifOr[0] : { OR: notifOr },
          })) ?? zero)
        : zero;

    // Preserve immutable compliance logs while unlinking tenant foreign keys
    const armorOr: Array<Record<string, unknown>> = [];
    if (scope.findingIds.length > 0) armorOr.push({ findingId: { in: scope.findingIds } });
    if (scope.scanJobIds.length > 0) armorOr.push({ scanJobId: { in: scope.scanJobIds } });
    const armorUnlinked =
      armorOr.length > 0
        ? ((await tx.armorIQEnforcementLog?.updateMany?.({
            where: armorOr.length === 1 ? armorOr[0] : { OR: armorOr },
            data: { findingId: null, scanJobId: null },
          })) ?? zero)
        : zero;

    const findingsDel = scanFilter
      ? ((await tx.finding?.deleteMany?.({ where: scanFilter })) ?? zero)
      : zero;
    const scanResultsDel = prFilter
      ? ((await tx.scanResult?.deleteMany?.({ where: prFilter })) ?? zero)
      : zero;

    const storedInputOr: Array<Record<string, unknown>> = [];
    if (scope.repositoryIds.length > 0)
      storedInputOr.push({ repositoryId: { in: scope.repositoryIds } });
    if (scope.pullRequestIds.length > 0)
      storedInputOr.push({ pullRequestId: { in: scope.pullRequestIds } });
    const storedScanInputsDel =
      storedInputOr.length > 0
        ? ((await tx.storedScanInput?.deleteMany?.({
            where: storedInputOr.length === 1 ? storedInputOr[0] : { OR: storedInputOr },
          })) ?? zero)
        : zero;

    const webhookEventOr: Array<Record<string, unknown>> = [];
    if (scope.repositoryIds.length > 0)
      webhookEventOr.push({ repositoryId: { in: scope.repositoryIds } });
    if (scope.pullRequestIds.length > 0)
      webhookEventOr.push({ pullRequestId: { in: scope.pullRequestIds } });
    const webhookEventsDel =
      webhookEventOr.length > 0
        ? ((await tx.webhookEvent?.deleteMany?.({
            where: webhookEventOr.length === 1 ? webhookEventOr[0] : { OR: webhookEventOr },
          })) ?? zero)
        : zero;

    const webhookDeliveriesDel =
      (await tx.webhookDelivery?.deleteMany?.({
        where:
          scope.repositoryFullNames.length > 0
            ? {
                OR: [{ installationId }, { repository: { in: scope.repositoryFullNames } }],
              }
            : { installationId },
      })) ?? zero;

    const dismissalApprovalRequestsDel = repoFilter
      ? ((await tx.dismissalApprovalRequest?.deleteMany?.({ where: repoFilter })) ?? zero)
      : zero;
    const findingTriagesDel = repoFilter
      ? ((await tx.findingTriage?.deleteMany?.({ where: repoFilter })) ?? zero)
      : zero;
    const repositoryPolicyRuleOverridesDel = repoFilter
      ? ((await tx.repositoryPolicyRuleOverride?.deleteMany?.({ where: repoFilter })) ?? zero)
      : zero;
    const repositoryPolicyOverridesDel = repoFilter
      ? ((await tx.repositoryPolicyOverride?.deleteMany?.({ where: repoFilter })) ?? zero)
      : zero;
    const repositoryGroupMembersDel = repoFilter
      ? ((await tx.repositoryGroupMember?.deleteMany?.({ where: repoFilter })) ?? zero)
      : zero;
    const suppressionRuleEventsDel = repoFilter
      ? ((await tx.suppressionRuleEvent?.deleteMany?.({ where: repoFilter })) ?? zero)
      : zero;

    let suppressionRulesCleaned = 0;
    if (scope.repositoryIds.length > 0 && typeof tx.suppressionRule?.findMany === "function") {
      const repoSet = new Set(scope.repositoryIds);
      const matchingRules: Array<{ id: string; repositoryIds: string[]; scope?: string }> =
        (await tx.suppressionRule.findMany({
          where: { repositoryIds: { hasSome: scope.repositoryIds } },
          select: { id: true, repositoryIds: true, scope: true },
        })) ?? [];
      for (const rule of matchingRules) {
        const remaining = (rule.repositoryIds ?? []).filter((id) => !repoSet.has(id));
        if (remaining.length === 0 && rule.scope !== "ALL" && tx.suppressionRule.delete) {
          await tx.suppressionRule.delete({ where: { id: rule.id } });
        } else if (tx.suppressionRule.update) {
          await tx.suppressionRule.update({
            where: { id: rule.id },
            data: { repositoryIds: remaining },
          });
        }
        suppressionRulesCleaned += 1;
      }
    }

    const scanJobsDel =
      scope.scanJobIds.length > 0
        ? ((await tx.scanJob?.deleteMany?.({ where: { id: { in: scope.scanJobIds } } })) ?? zero)
        : zero;
    const pullRequestsDel = repoFilter
      ? ((await tx.pullRequest?.deleteMany?.({ where: repoFilter })) ?? zero)
      : zero;

    const repositoriesDel =
      scope.repositoryIds.length > 0
        ? ((await tx.repository?.deleteMany?.({
            where: { OR: [{ installationId }, { id: { in: scope.repositoryIds } }] },
          })) ?? zero)
        : ((await tx.repository?.deleteMany?.({ where: { installationId } })) ?? zero);

    const installationTokenUsageDel =
      (await tx.installationTokenUsage?.deleteMany?.({
        where:
          scope.repositoryIds.length > 0
            ? { OR: [{ installationId }, { repositoryId: { in: scope.repositoryIds } }] }
            : { installationId },
      })) ?? zero;

    const installationSettingsDel =
      (await tx.installationSettings?.deleteMany?.({ where: { installationId } })) ?? zero;

    const scanCacheDel =
      (await tx.scanCache?.deleteMany?.({
        where: { tenantId: { in: scope.scanCacheTenantIds } },
      })) ?? zero;

    const idempotencyKeysDel =
      (await tx.idempotencyKey?.deleteMany?.({
        where: { scope: { startsWith: `installation:${installationId}` } },
      })) ?? zero;

    const backupIndexRecordsDel =
      (await tx.backupIndexRecord?.deleteMany?.({
        where:
          scope.repositoryIds.length > 0
            ? { OR: [{ installationId }, { repositoryId: { in: scope.repositoryIds } }] }
            : { installationId },
      })) ?? zero;

    return {
      armorUnlinkedCount: armorUnlinked.count ?? 0,
      dbCounts: {
        repositories: repositoriesDel.count ?? 0,
        pullRequests: pullRequestsDel.count ?? 0,
        scanResults: scanResultsDel.count ?? 0,
        findings: findingsDel.count ?? 0,
        findingNotes: findingNotesDel.count ?? 0,
        remediationPatches: remediationPatchesDel.count ?? 0,
        findingTriages: findingTriagesDel.count ?? 0,
        dismissalApprovalRequests: dismissalApprovalRequestsDel.count ?? 0,
        storedScanInputs: storedScanInputsDel.count ?? 0,
        suppressionRuleEvents: suppressionRuleEventsDel.count ?? 0,
        suppressionRulesCleaned,
        repositoryGroupMembers: repositoryGroupMembersDel.count ?? 0,
        repositoryPolicyOverrides: repositoryPolicyOverridesDel.count ?? 0,
        repositoryPolicyRuleOverrides: repositoryPolicyRuleOverridesDel.count ?? 0,
        webhookEvents: webhookEventsDel.count ?? 0,
        webhookDeliveries: webhookDeliveriesDel.count ?? 0,
        scanJobs: scanJobsDel.count ?? 0,
        notifications: notificationsDel.count ?? 0,
        audioDebriefCache: audioDebriefCacheDel.count ?? 0,
        scanCache: scanCacheDel.count ?? 0,
        installationSettings: installationSettingsDel.count ?? 0,
        installationTokenUsage: installationTokenUsageDel.count ?? 0,
        idempotencyKeys: idempotencyKeysDel.count ?? 0,
        backupIndexRecords: backupIndexRecordsDel.count ?? 0,
      },
    };
  };

  const txResult =
    typeof db.$transaction === "function" ? await db.$transaction(runTx) : await runTx(db);

  // Purge Redis + in-memory tenant caches
  const redisClient =
    options.redisClient !== undefined
      ? options.redisClient
      : (rateLimitRedis as RedisClientLike | null);
  const redisDeleted = await deleteMatchingRedisKeys(redisClient, scope);
  let inMemoryCacheDeleted = defaultTenantAuditFilterCache.invalidateTenant(installationId).length;
  for (const repoId of scope.repositoryIds) {
    inMemoryCacheDeleted += defaultTenantAuditFilterCache.invalidateTenant(repoId).length;
  }

  (options.tombstoneRegistry ?? defaultErasureTombstoneRegistry).recordErasureTombstone({
    installationId,
    repositoryIds: scope.repositoryIds,
    erasedAtMs: Date.parse(deletedAt) || Date.now(),
  });

  // Purge queued jobs & DLQ items across BullMQ queues
  const queues = options.queues ?? (await resolveDefaultQueues());
  const queuedJobs = await purgeQueuedJobsForScope(queues, scope);

  // Purge backup index file records when configured
  let backupIndexFileEntries = 0;
  if (options.backupIndexStore) {
    backupIndexFileEntries += await options.backupIndexStore.eraseInstallationIndexEntries({
      installationId,
      repositoryIds: scope.repositoryIds,
    });
  }
  const indexFilePath = options.backupIndexFilePath ?? env.BACKUP_INDEX_PATH?.trim() ?? null;
  if (indexFilePath) {
    backupIndexFileEntries += await eraseFileBackupIndexEntries({
      filePath: indexFilePath,
      installationId,
      repositoryIds: scope.repositoryIds,
    });
  }

  const countsByCategory: ErasureCategoryCounts = {
    ...txResult.dbCounts,
    cachedEntries: redisDeleted + inMemoryCacheDeleted,
    queuedJobs,
    backupIndexFileEntries,
  };

  const totalErased = Object.values(countsByCategory).reduce((sum, count) => sum + count, 0);

  const nonErasableCategories: NonErasableCategoryNotice[] = NON_ERASABLE_CATEGORY_REASONS.map(
    (item) => ({
      ...item,
      ...(item.category === "armorIQEnforcementLog"
        ? { preservedOrUnlinkedCount: txResult.armorUnlinkedCount }
        : {}),
    }),
  );

  const contentSha256 = computeInstallationErasureReceiptDigest({
    installationId,
    deletedAt,
    countsByCategory,
    totalErased,
    nonErasableCategories,
  });

  const receiptId = `erase-${contentSha256.slice(0, 16)}`;
  const signature = signPurgeReceiptHmac(contentSha256, signingSecret);

  // Record audit trail for erasure without placing any sensitive payload in metadata
  await db.auditLog?.create?.({
    data: sanitizeAuditLogInput({
      userId: options.actorUserId,
      action: "INSTALLATION_DATA_ERASED",
      resource: `installation:${installationId}`,
      decision: "ERASED",
      metadata: {
        installationId,
        receiptId,
        deletedAt,
        totalErased,
        countsByCategory,
        contentSha256,
      },
    }),
  });

  return {
    schemaVersion: INSTALLATION_ERASURE_RECEIPT_SCHEMA_VERSION,
    receiptId,
    installationId,
    deletedAt,
    countsByCategory,
    totalErased,
    nonErasableCategories,
    contentSha256,
    signatureAlgorithm: "hmac-sha256",
    keyId: options.keyId ?? "hmac-sha256-v1",
    signature,
  };
}

import {
  auditMultiStoreErasureCompleteness,
  createErasureTombstoneRegistry,
  type AuditErasureCompletenessInput,
  type ErasureCompletenessAudit,
  type ErasureTombstoneRegistry,
  type TombstoneWriteCheckResult,
} from "./tombstone-completeness-guard";

export const defaultErasureTombstoneRegistry = createErasureTombstoneRegistry();

export function assertInstallationWriteNotTombstoned(
  tenantRef: { installationId?: string | null; repositoryId?: string | null },
  registry: ErasureTombstoneRegistry = defaultErasureTombstoneRegistry,
  nowMs?: number,
): TombstoneWriteCheckResult {
  return registry.assertTenantWritePermitted(tenantRef, nowMs);
}

export function auditInstallationErasureCompleteness(
  input: AuditErasureCompletenessInput,
): ErasureCompletenessAudit {
  return auditMultiStoreErasureCompleteness({
    ...input,
    cachePrefixes: input.cachePrefixes ?? [
      FILE_SCAN_CACHE_PREFIX,
      SCAN_CACHE_PREFIX,
      SCAN_HUNK_CACHE_PREFIX,
      WEBHOOK_DELIVERY_KEY_PREFIX,
    ],
  });
}
