/**
 * Retention Legal-Hold & Compliance-Floor Guard (#2323)
 *
 * Prevents premature purging of records under active legal holds,
 * open security incidents, or regulatory minimum retention floors
 * (SOC2, HIPAA, PCI-DSS).
 */

export type ComplianceFloorFramework = "SOC2" | "HIPAA" | "PCI_DSS" | "ISO27001";
import {
  resolveActiveHoldTargets,
  type ScopedLegalHold,
} from "./hold-purge-guard";

export const FRAMEWORK_MIN_RETENTION_DAYS: Record<ComplianceFloorFramework, number> = {
  SOC2: 365,
  ISO27001: 365,
  PCI_DSS: 365,
  HIPAA: 2190, // 6 years
};

export type RetentionHoldReason =
  "LEGAL_HOLD_ACTIVE" | "OPEN_INCIDENT_LOCK" | "COMPLIANCE_FLOOR_NOT_MET";

export interface PurgeCandidateRecord {
  id: string;
  repositoryId?: string | null;
  createdAt: Date | string;
  legalHold?: boolean;
  openIncident?: boolean;
  frameworks?: ComplianceFloorFramework[];
}

export interface LegalHoldPolicyContext {
  now?: Date;
  heldRepositoryIds?: ReadonlySet<string> | readonly string[];
  heldRecordIds?: ReadonlySet<string> | readonly string[];
  enforcedFrameworks?: readonly ComplianceFloorFramework[];
}

export interface RetainedCandidate<T extends PurgeCandidateRecord = PurgeCandidateRecord> {
  record: T;
  reasons: RetentionHoldReason[];
  requiredMinimumDays?: number;
}

export interface LegalHoldPartitionResult<T extends PurgeCandidateRecord = PurgeCandidateRecord> {
  eligibleForPurge: T[];
  retainedWithReason: RetainedCandidate<T>[];
}

function toSet(input?: ReadonlySet<string> | readonly string[]): ReadonlySet<string> {
  if (!input) return new Set<string>();
  return input instanceof Set ? input : new Set(input);
}

/**
 * Partition purge candidates into eligible vs retained records with explicit audit reasons.
 */
export function partitionRetentionCandidates<T extends PurgeCandidateRecord>(
  candidates: readonly T[],
  cutoffDate: Date,
  context: LegalHoldPolicyContext = {},
): LegalHoldPartitionResult<T> {
  const now = context.now ?? new Date();
  const heldRepos = toSet(context.heldRepositoryIds);
  const heldRecords = toSet(context.heldRecordIds);
  const globalFrameworks = context.enforcedFrameworks ?? [];

  const eligibleForPurge: T[] = [];
  const retainedWithReason: RetainedCandidate<T>[] = [];

  for (const record of candidates) {
    const createdAt = new Date(record.createdAt);
    if (Number.isNaN(createdAt.getTime()) || createdAt > cutoffDate) {
      // Not even past the normal retention cutoff; keep without hold tag
      continue;
    }

    const reasons: RetentionHoldReason[] = [];

    if (
      record.legalHold ||
      heldRecords.has(record.id) ||
      (record.repositoryId && heldRepos.has(record.repositoryId))
    ) {
      reasons.push("LEGAL_HOLD_ACTIVE");
    }

    if (record.openIncident) {
      reasons.push("OPEN_INCIDENT_LOCK");
    }

    const combinedFrameworks = new Set<ComplianceFloorFramework>([
      ...globalFrameworks,
      ...(record.frameworks ?? []),
    ]);

    let requiredMinimumDays: number | undefined;
    if (combinedFrameworks.size > 0) {
      let maxFloorDays = 0;
      for (const fw of combinedFrameworks) {
        maxFloorDays = Math.max(maxFloorDays, FRAMEWORK_MIN_RETENTION_DAYS[fw] ?? 0);
      }
      if (maxFloorDays > 0) {
        const floorCutoffMs = now.getTime() - maxFloorDays * 24 * 60 * 60 * 1000;
        if (createdAt.getTime() > floorCutoffMs) {
          reasons.push("COMPLIANCE_FLOOR_NOT_MET");
          requiredMinimumDays = maxFloorDays;
        }
      }
    }

    if (reasons.length > 0) {
      retainedWithReason.push({ record, reasons, requiredMinimumDays });
    } else {
      eligibleForPurge.push(record);
    }
  }

  return { eligibleForPurge, retainedWithReason };
}

export function partitionWithScopedLegalHolds<
  T extends PurgeCandidateRecord & { tenantId?: string | null },
>(
  candidates: readonly T[],
  cutoffDate: Date,
  scopedHolds: readonly ScopedLegalHold[],
  context: LegalHoldPolicyContext = {},
): LegalHoldPartitionResult<T> {
  const nowMs = (context.now ?? new Date()).getTime();
  const resolved = resolveActiveHoldTargets(scopedHolds, nowMs);

  const mergedHeldRepos = new Set<string>([
    ...toSet(context.heldRepositoryIds),
    ...resolved.heldRepositoryIds,
  ]);
  const mergedHeldRecords = new Set<string>([
    ...toSet(context.heldRecordIds),
    ...resolved.heldRecordIds,
  ]);

  const enriched = candidates.map((c) => ({
    ...c,
    legalHold: Boolean(c.legalHold || (c.tenantId && resolved.heldTenantIds.has(c.tenantId))),
  }));

  return partitionRetentionCandidates(enriched, cutoffDate, {
    ...context,
    heldRepositoryIds: mergedHeldRepos,
    heldRecordIds: mergedHeldRecords,
  });
}
