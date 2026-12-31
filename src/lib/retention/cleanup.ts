/**
 * Data retention cleanup engine for self-hosted SecureFlow instances.
 *
 * Automatically deletes older findings and audit logs in bounded batches
 * when DATA_RETENTION_DAYS is configured. Off by default.
 *
 * Safety Guarantees:
 *  - Off by default: Without DATA_RETENTION_DAYS or an explicit override, no data is deleted.
 *  - Dry-run mode: When requested or by default in CLI, only counts and reports rows without deleting anything.
 *  - Bounded batching: Prevents long database table locks and memory exhaustion.
 *  - Integrity: Never deletes users, repositories, or policies.
 */

import {
  RetentionConfigError,
  MIN_RETENTION_DAYS,
  MAX_RETENTION_DAYS,
  calculateRetentionCutoff,
} from "./policy";
import {
  resolveRetentionArchiveDir,
  writeRetentionArchiveFile,
  type ArchiveFileWriter,
  type ArchiveRecordInput,
} from "./archive";

export { calculateRetentionCutoff };

/** Default rows touched per batch statement. */
export const DEFAULT_CLEANUP_BATCH_SIZE = 500;

/** Minimal Prisma interface needed for cleanup execution. */
export interface CleanupPrismaClient {
  finding: {
    count: (args: any) => Promise<number>;
    findMany: (args: any) => Promise<Array<{ id: string }>>;
    deleteMany: (args: any) => Promise<{ count: number }>;
  };
  auditLog: {
    count: (args: any) => Promise<number>;
    findMany: (args: any) => Promise<Array<{ id: string }>>;
    deleteMany: (args: any) => Promise<{ count: number }>;
    create?: (args: any) => Promise<any>;
  };
  webhookEvent?: {
    count: (args: any) => Promise<number>;
    findMany: (args: any) => Promise<Array<{ id: string }>>;
    deleteMany: (args: any) => Promise<{ count: number }>;
  };
}

export interface CleanupOptions {
  /** Explicit retention window in days. If omitted, reads DATA_RETENTION_DAYS from env. */
  days?: number;
  /** Explicit retention window in days for WebhookEvent delivery-ID records. */
  webhookEventDays?: number;
  /** When true, only counts eligible rows and deletes nothing. */
  dryRun?: boolean;
  /** Number of rows deleted per batch statement. Defaults to 500. */
  batchSize?: number;
  /** Reference timestamp injected for tests. Defaults to now. */
  now?: Date;
  /** Environment variable map injected for tests. */
  env?: Record<string, string | undefined>;
  /** Optional directory where purged findings and audit logs are archived before deletion. */
  archiveDir?: string | null;
  /** Optional writer hook used by tests to simulate storage writes/failures. */
  archiveWriter?: ArchiveFileWriter;
  /** Optional active legal holds evaluated hierarchically before deletion (#3384). */
  activeLegalHolds?: readonly CascadeLegalHoldRecord[];
}

export interface CleanupResult {
  success: boolean;
  enabled: boolean;
  dryRun: boolean;
  retentionDays: number | null;
  webhookEventRetentionDays?: number | null;
  cutoff: string | null;
  webhookEventCutoff?: string | null;
  findingsDeleted: number;
  auditLogsDeleted: number;
  webhookEventsDeleted?: number;
  findingsEligible?: number;
  auditLogsEligible?: number;
  webhookEventsEligible?: number;
  totalAffected: number;
  archiveEnabled: boolean;
  archiveDir: string | null;
  archiveFiles: string[];
  archivedCount: number;
  skippedDueToLegalHoldCount?: number;
  message: string;
}

/**
 * Parse a retention-days string from env.
 * Returns null if unset or blank (off by default).
 * Throws RetentionConfigError if present but invalid.
 */
export function parseDataRetentionDays(
  raw: string | undefined,
  varName = "DATA_RETENTION_DAYS",
): number | null {
  if (raw === undefined || raw.trim() === "") {
    return null;
  }

  const parsed = Number(raw.trim());

  if (!Number.isInteger(parsed)) {
    throw new RetentionConfigError(`${varName} must be a whole number of days, got "${raw}".`);
  }

  if (parsed < MIN_RETENTION_DAYS || parsed > MAX_RETENTION_DAYS) {
    throw new RetentionConfigError(
      `${varName} must be between ${MIN_RETENTION_DAYS} and ${MAX_RETENTION_DAYS} days, got ${parsed}.`,
    );
  }

  return parsed;
}

/**
 * Resolve the configured DATA_RETENTION_DAYS from environment.
 * Returns null if unset, meaning retention cleanup is disabled.
 */
export function resolveDataRetentionDays(
  env: Record<string, string | undefined> = process.env,
): number | null {
  return parseDataRetentionDays(env.DATA_RETENTION_DAYS, "DATA_RETENTION_DAYS");
}

/**
 * Resolve configured WEBHOOK_EVENT_RETENTION_DAYS from environment.
 */
export function resolveWebhookEventRetentionDays(
  env: Record<string, string | undefined> = process.env,
): number | null {
  return parseDataRetentionDays(env.WEBHOOK_EVENT_RETENTION_DAYS, "WEBHOOK_EVENT_RETENTION_DAYS");
}

function validateRetentionDays(days: number, label: string): void {
  if (!Number.isInteger(days) || days < MIN_RETENTION_DAYS || days > MAX_RETENTION_DAYS) {
    throw new RetentionConfigError(
      `${label} must be a whole number between ${MIN_RETENTION_DAYS} and ${MAX_RETENTION_DAYS}, got ${days}.`,
    );
  }
}

async function deleteOldRecordsInBatches(
  store: {
    findMany: (args: any) => Promise<Array<Record<string, any> & { id: string }>>;
    deleteMany: (args: any) => Promise<{ count: number }>;
  },
  dateField: string,
  cutoff: Date,
  batchSize: number,
  activeLegalHolds: readonly CascadeLegalHoldRecord[] = [],
  nowMs: number = Date.now(),
): Promise<{ deleted: number; skippedDueToLegalHoldCount: number }> {
  let deleted = 0;
  let skippedDueToLegalHoldCount = 0;
  const blockedIds: string[] = [];

  while (true) {
    const batch = await store.findMany({
      where: {
        [dateField]: { lt: cutoff },
        ...(blockedIds.length > 0 ? { id: { notIn: blockedIds } } : {}),
      },
      ...(activeLegalHolds.length === 0 ? { select: { id: true } } : {}),
      take: batchSize,
    });

    if (batch.length === 0) break;

    let ids = batch.map((r) => r.id);
    if (activeLegalHolds.length > 0) {
      const filtered = resolveCascadeLegalHoldExclusions({
        candidates: batch,
        activeHolds: activeLegalHolds,
        nowMs,
      });
      ids = filtered.eligibleIds;
      skippedDueToLegalHoldCount += filtered.skippedDueToLegalHoldCount;
      blockedIds.push(...filtered.heldIds);
    }

    if (ids.length > 0) {
      const deleteResult = await store.deleteMany({
        where: { id: { in: ids } },
      });
      deleted += deleteResult.count;
    }

    if (batch.length < batchSize || (activeLegalHolds.length > 0 && ids.length === 0)) break;
  }
  return { deleted, skippedDueToLegalHoldCount };
}

async function deleteAndArchiveFindingsAndAuditLogs(
  db: CleanupPrismaClient,
  cutoff: Date,
  batchSize: number,
  archiveDir: string,
  now: Date,
  writer?: ArchiveFileWriter,
  activeLegalHolds: readonly CascadeLegalHoldRecord[] = [],
): Promise<{
  findingsDeleted: number;
  auditLogsDeleted: number;
  archiveFiles: string[];
  archivedCount: number;
  skippedDueToLegalHoldCount: number;
}> {
  let findingsDeleted = 0;
  let auditLogsDeleted = 0;
  let archivedCount = 0;
  let skippedDueToLegalHoldCount = 0;
  const archiveFiles: string[] = [];
  const cutoffIso = cutoff.toISOString();
  let batchIndex = 0;
  let findingsDone = false;
  let auditLogsDone = false;
  const blockedFindingIds: string[] = [];
  const blockedAuditIds: string[] = [];
  const nowMs = now.getTime();

  while (!findingsDone || !auditLogsDone) {
    const rawFindingBatch = findingsDone
      ? []
      : await db.finding.findMany({
          where: {
            createdAt: { lt: cutoff },
            ...(blockedFindingIds.length > 0 ? { id: { notIn: blockedFindingIds } } : {}),
          },
          take: batchSize,
        });
    const rawAuditBatch = auditLogsDone
      ? []
      : await db.auditLog.findMany({
          where: {
            timestamp: { lt: cutoff },
            ...(blockedAuditIds.length > 0 ? { id: { notIn: blockedAuditIds } } : {}),
          },
          take: batchSize,
        });

    if (rawFindingBatch.length < batchSize) findingsDone = true;
    if (rawAuditBatch.length < batchSize) auditLogsDone = true;

    let findingBatch = rawFindingBatch;
    let auditBatch = rawAuditBatch;

    if (activeLegalHolds.length > 0) {
      const fFiltered = resolveCascadeLegalHoldExclusions({
        candidates: rawFindingBatch as Array<Record<string, any> & { id: string }>,
        activeHolds: activeLegalHolds,
        nowMs,
      });
      const aFiltered = resolveCascadeLegalHoldExclusions({
        candidates: rawAuditBatch as Array<Record<string, any> & { id: string }>,
        activeHolds: activeLegalHolds,
        nowMs,
      });
      findingBatch = fFiltered.eligible;
      auditBatch = aFiltered.eligible;
      blockedFindingIds.push(...fFiltered.heldIds);
      blockedAuditIds.push(...aFiltered.heldIds);
      skippedDueToLegalHoldCount +=
        fFiltered.skippedDueToLegalHoldCount + aFiltered.skippedDueToLegalHoldCount;
    }

    if (findingBatch.length === 0 && auditBatch.length === 0) {
      if (activeLegalHolds.length > 0 && (!findingsDone || !auditLogsDone)) {
        continue;
      }
      break;
    }

    batchIndex += 1;
    const records: ArchiveRecordInput[] = [
      ...findingBatch.map((row) => ({
        recordType: "finding" as const,
        retentionCutoff: cutoffIso,
        data: row as Record<string, unknown>,
      })),
      ...auditBatch.map((row) => ({
        recordType: "auditLog" as const,
        retentionCutoff: cutoffIso,
        data: row as Record<string, unknown>,
      })),
    ];

    // Write AND cryptographically verify the archive BEFORE issuing any delete statement.
    const written = await writeVerifiedRetentionArchiveFile({
      archiveDir,
      filePrefix: "retention-archive",
      records,
      archivedAt: now,
      batchIndex,
      writer,
    });
    if (written) {
      archiveFiles.push(written.filePath);
      archivedCount += written.recordCount;
    }

    if (findingBatch.length > 0) {
      const deleted = await db.finding.deleteMany({
        where: { id: { in: findingBatch.map((r) => r.id) } },
      });
      findingsDeleted += deleted.count;
    }

    if (auditBatch.length > 0) {
      const deleted = await db.auditLog.deleteMany({
        where: { id: { in: auditBatch.map((r) => r.id) } },
      });
      auditLogsDeleted += deleted.count;
    }
  }

  return {
    findingsDeleted,
    auditLogsDeleted,
    archiveFiles,
    archivedCount,
    skippedDueToLegalHoldCount,
  };
}

/**
 * Clean up older findings, audit logs, and webhook delivery records in bounded batches.
 *
 * If neither `DATA_RETENTION_DAYS` nor `WEBHOOK_EVENT_RETENTION_DAYS` (or explicit
 * options) is configured, no rows are deleted and the function returns `enabled: false`.
 *
 * Never deletes users, repositories, or policies.
 */
export async function cleanupDataRetention(
  db: CleanupPrismaClient,
  options: CleanupOptions = {},
): Promise<CleanupResult> {
  const dryRun = options.dryRun ?? false;
  const batchSize = Math.max(1, options.batchSize ?? DEFAULT_CLEANUP_BATCH_SIZE);
  const now = options.now ?? new Date();
  const archiveDir = resolveRetentionArchiveDir(options.archiveDir, options.env);
  const archiveEnabled = archiveDir !== null;

  const days = options.days !== undefined ? options.days : resolveDataRetentionDays(options.env);
  const configuredWebhookDays =
    options.webhookEventDays !== undefined
      ? options.webhookEventDays
      : resolveWebhookEventRetentionDays(options.env);
  const webhookEventDays = configuredWebhookDays ?? days;

  // If retention is not configured, exit safely without deleting anything.
  if (
    (days === null || days === undefined) &&
    (webhookEventDays === null || webhookEventDays === undefined)
  ) {
    return {
      success: true,
      enabled: false,
      dryRun,
      retentionDays: null,
      webhookEventRetentionDays: null,
      cutoff: null,
      webhookEventCutoff: null,
      findingsDeleted: 0,
      auditLogsDeleted: 0,
      webhookEventsDeleted: 0,
      totalAffected: 0,
      archiveEnabled,
      archiveDir,
      archiveFiles: [],
      archivedCount: 0,
      message: "DATA_RETENTION_DAYS is not configured (retention cleanup is off by default).",
    };
  }

  if (days !== null && days !== undefined) {
    validateRetentionDays(days, "Retention days");
  }
  if (webhookEventDays !== null && webhookEventDays !== undefined) {
    validateRetentionDays(webhookEventDays, "Webhook event retention days");
  }

  const cutoff = days !== null && days !== undefined ? calculateRetentionCutoff(days, now) : null;
  const webhookEventCutoff =
    webhookEventDays !== null && webhookEventDays !== undefined
      ? calculateRetentionCutoff(webhookEventDays, now)
      : null;

  // 1. Dry-run mode: Count and report without deleting anything.
  if (dryRun) {
    const findingsEligible = cutoff
      ? await db.finding.count({
          where: { createdAt: { lt: cutoff } },
        })
      : 0;

    const auditLogsEligible = cutoff
      ? await db.auditLog.count({
          where: { timestamp: { lt: cutoff } },
        })
      : 0;

    const webhookEventsEligible =
      webhookEventCutoff && db.webhookEvent
        ? await db.webhookEvent.count({
            where: { createdAt: { lt: webhookEventCutoff } },
          })
        : 0;

    const totalAffected = findingsEligible + auditLogsEligible + webhookEventsEligible;

    return {
      success: true,
      enabled: true,
      dryRun: true,
      retentionDays: days ?? null,
      webhookEventRetentionDays: webhookEventDays ?? null,
      cutoff: cutoff ? cutoff.toISOString() : null,
      webhookEventCutoff: webhookEventCutoff ? webhookEventCutoff.toISOString() : null,
      findingsDeleted: 0,
      auditLogsDeleted: 0,
      webhookEventsDeleted: 0,
      findingsEligible,
      auditLogsEligible,
      webhookEventsEligible,
      totalAffected,
      archiveEnabled,
      archiveDir,
      archiveFiles: [],
      archivedCount: 0,
      message: `Dry run: ${findingsEligible} finding(s), ${auditLogsEligible} audit log(s), and ${webhookEventsEligible} webhook delivery record(s) would be deleted.`,
    };
  }

  // 2. Optionally archive findings and audit logs before batched deletion.
  const activeLegalHolds = options.activeLegalHolds ?? [];
  const nowMs = now.getTime();
  let findingsDeleted = 0;
  let auditLogsDeleted = 0;
  let archiveFiles: string[] = [];
  let archivedCount = 0;
  let skippedDueToLegalHoldCount = 0;

  if (cutoff) {
    if (archiveDir) {
      const archived = await deleteAndArchiveFindingsAndAuditLogs(
        db,
        cutoff,
        batchSize,
        archiveDir,
        now,
        options.archiveWriter,
        activeLegalHolds,
      );
      findingsDeleted = archived.findingsDeleted;
      auditLogsDeleted = archived.auditLogsDeleted;
      archiveFiles = archived.archiveFiles;
      archivedCount = archived.archivedCount;
      skippedDueToLegalHoldCount += archived.skippedDueToLegalHoldCount;
    } else {
      const fDel = await deleteOldRecordsInBatches(
        db.finding,
        "createdAt",
        cutoff,
        batchSize,
        activeLegalHolds,
        nowMs,
      );
      const aDel = await deleteOldRecordsInBatches(
        db.auditLog,
        "timestamp",
        cutoff,
        batchSize,
        activeLegalHolds,
        nowMs,
      );
      findingsDeleted = fDel.deleted;
      auditLogsDeleted = aDel.deleted;
      skippedDueToLegalHoldCount += fDel.skippedDueToLegalHoldCount + aDel.skippedDueToLegalHoldCount;
    }
  }

  const webhookDel =
    webhookEventCutoff && db.webhookEvent
      ? await deleteOldRecordsInBatches(
          db.webhookEvent,
          "createdAt",
          webhookEventCutoff,
          batchSize,
          activeLegalHolds,
          nowMs,
        )
      : { deleted: 0, skippedDueToLegalHoldCount: 0 };
  const webhookEventsDeleted = webhookDel.deleted;
  skippedDueToLegalHoldCount += webhookDel.skippedDueToLegalHoldCount;

  const totalAffected = findingsDeleted + auditLogsDeleted + webhookEventsDeleted;

  // 3. Record the cleanup action in AuditLog if available (with current timestamp so it is kept).
  if (typeof db.auditLog.create === "function") {
    try {
      await db.auditLog.create({
        data: {
          userId: null,
          action: "DATA_RETENTION_CLEANUP",
          resource: "system",
          decision: "ALLOW",
          metadata: {
            retentionDays: days ?? null,
            webhookEventRetentionDays: webhookEventDays ?? null,
            cutoff: cutoff ? cutoff.toISOString() : null,
            webhookEventCutoff: webhookEventCutoff ? webhookEventCutoff.toISOString() : null,
            findingsDeleted,
            auditLogsDeleted,
            webhookEventsDeleted,
            totalAffected,
            archiveEnabled,
            archivedCount,
            archiveFiles,
            dryRun: false,
          },
        },
      });
    } catch (err) {
      // Non-fatal: an audit write failure must not turn a successful cleanup into an error.
      console.error("[DATA_RETENTION] Failed to record audit log:", err);
    }
  }

  return {
    success: true,
    enabled: true,
    dryRun: false,
    retentionDays: days ?? null,
    webhookEventRetentionDays: webhookEventDays ?? null,
    cutoff: cutoff ? cutoff.toISOString() : null,
    webhookEventCutoff: webhookEventCutoff ? webhookEventCutoff.toISOString() : null,
    findingsDeleted,
    auditLogsDeleted,
    webhookEventsDeleted,
    totalAffected,
    archiveEnabled,
    archiveDir,
    archiveFiles,
    archivedCount,
    ...(activeLegalHolds.length > 0 ? { skippedDueToLegalHoldCount } : {}),
    message: `Successfully deleted ${findingsDeleted} finding(s), ${auditLogsDeleted} audit log(s), and ${webhookEventsDeleted} webhook delivery record(s).`,
  };
}

import {
  resolveCascadeLegalHoldExclusions,
  type CascadeLegalHoldRecord,
} from "./legal-hold-archive-reconciler";
import { writeVerifiedRetentionArchiveFile } from "./archive";
