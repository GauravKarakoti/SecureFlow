import prisma from "@/lib/prisma";
import { createLogger } from "@/lib/logger";
import { SUPPRESSED_STATUSES, type TriageStatus } from "./statuses";
import { isSuppressionActive } from "./expiry";
import { activeSuppressionWhere } from "./expiry-server";
import {
  evaluatePortfolioSla,
  type PortfolioSlaSummary,
  type SlaEvaluationOptions,
  type SlaFindingInput,
} from "./sla-escalation";
import {
  scoreRulePrecision,
  type PrecisionScorerOptions,
  type RulePrecisionScore,
  type TriageVerdictRecord,
} from "./precision-scorer";

/**
 * Triage lookups for the dashboard (#689, #1503).
 */

const log = createLogger({ context: { component: "triage-queries" } });

export { SUPPRESSED_STATUSES };
export type { TriageStatus };
import {
  routeFindingsToCodeowners,
  type FindingOwnerRoute,
} from "@/lib/repositories/codeowners-router";

export const MAX_SUPPRESSED_FINGERPRINTS = 5_000;
export const MAX_TRIAGE_ROWS = 5_000;

export interface TriageAssignee {
  id: string;
  name: string | null;
  email: string | null;
  codename: string | null;
  image: string | null;
}

export interface TriageEntry {
  status: string;
  note: string | null;
  dismissalReason?: string | null;
  expiresAt?: Date | null;
  resolvedAt?: Date | null;
  resolvedCommitSha?: string | null;
  firstSeenCommitSha?: string | null;
  lastSeenCommitSha?: string | null;
  firstSeenAt?: Date | null;
  lastSeenAt?: Date | null;
  rotationConfirmedAt?: Date | null;
  rotationConfirmedById?: string | null;
  rotationNote?: string | null;
  assigneeId?: string | null;
  assignee?: TriageAssignee | null;
}

export interface UserTriage {
  /** Fingerprints the user has dismissed (FALSE_POSITIVE / IGNORED) and not yet expired. */
  suppressedFingerprints: string[];
  /** `${repositoryId}:${fingerprint}` -> current triage state, for the UI. */
  byKey: Map<string, TriageEntry>;
  /** True when a cap stopped the read before the table was drained. */
  truncated: boolean;
}

export function triageKey(repositoryId: string, fingerprint: string): string {
  return `${repositoryId}:${fingerprint}`;
}

export interface SuppressedFingerprints {
  /** De-duplicated, ready to spread into a `notIn`. */
  fingerprints: string[];
  /** Membership test, for callers filtering in memory rather than in SQL. */
  has: (fingerprint: string) => boolean;
  /** True when `MAX_SUPPRESSED_FINGERPRINTS` stopped the read. */
  truncated: boolean;
}

/**
 * Just the fingerprints a user has dismissed and that are still actively suppressed.
 */
export async function getSuppressedFingerprints(userId: string): Promise<SuppressedFingerprints> {
  const rows = await prisma.findingTriage.findMany({
    where: {
      repository: { userId },
      ...activeSuppressionWhere(new Date()),
    },
    select: { fingerprint: true },
    take: MAX_SUPPRESSED_FINGERPRINTS + 1,
  });

  const truncated = rows.length > MAX_SUPPRESSED_FINGERPRINTS;

  const unique = new Set<string>();
  for (const row of rows.slice(0, MAX_SUPPRESSED_FINGERPRINTS)) {
    unique.add(row.fingerprint);
  }

  if (truncated) {
    log.warn("Suppressed-fingerprint list truncated by the query ceiling", {
      limit: MAX_SUPPRESSED_FINGERPRINTS,
      returned: unique.size,
    });
  }

  return {
    fingerprints: [...unique],
    has: (fingerprint: string) => unique.has(fingerprint),
    truncated,
  };
}

/**
 * Every triage row for the repositories a user owns, plus the active dismissed set.
 */
export async function getUserTriage(userId: string): Promise<UserTriage> {
  const rows = await prisma.findingTriage.findMany({
    where: {
      OR: [{ repository: { userId } }, { assigneeId: userId }],
    },
    select: {
      repositoryId: true,
      fingerprint: true,
      status: true,
      note: true,
      dismissalReason: true,
      expiresAt: true,
      resolvedAt: true,
      resolvedCommitSha: true,
      firstSeenCommitSha: true,
      lastSeenCommitSha: true,
      firstSeenAt: true,
      lastSeenAt: true,
      rotationConfirmedAt: true,
      rotationConfirmedById: true,
      rotationNote: true,
      assigneeId: true,
      assignee: {
        select: {
          id: true,
          name: true,
          email: true,
          codename: true,
          image: true,
        },
      },
    },
    orderBy: { updatedAt: "desc" },
    take: MAX_TRIAGE_ROWS + 1,
  });

  const truncated = rows.length > MAX_TRIAGE_ROWS;
  const kept = truncated ? rows.slice(0, MAX_TRIAGE_ROWS) : rows;

  const suppressed = new Set<string>();
  const byKey = new Map<string, TriageEntry>();
  const now = new Date();

  for (const row of kept) {
    byKey.set(triageKey(row.repositoryId, row.fingerprint), {
      status: row.status,
      note: row.note,
      dismissalReason: row.dismissalReason,
      expiresAt: row.expiresAt,
      resolvedAt: row.resolvedAt,
      resolvedCommitSha: row.resolvedCommitSha,
      firstSeenCommitSha: row.firstSeenCommitSha,
      lastSeenCommitSha: row.lastSeenCommitSha,
      firstSeenAt: row.firstSeenAt,
      lastSeenAt: row.lastSeenAt,
      rotationConfirmedAt: row.rotationConfirmedAt,
      rotationConfirmedById: row.rotationConfirmedById,
      rotationNote: row.rotationNote,
      assigneeId: row.assigneeId,
      assignee: row.assignee,
    });

    if (isSuppressionActive({ status: row.status, expiresAt: row.expiresAt }, now)) {
      suppressed.add(row.fingerprint);
    }
  }

  if (truncated) {
    log.warn("Triage lookup truncated by the query ceiling", {
      limit: MAX_TRIAGE_ROWS,
      returned: kept.length,
    });
  }

  return { suppressedFingerprints: [...suppressed], byKey, truncated };
}

/**
 * Compute SLA aging and breach escalation summary for dashboard findings using triage state.
 */
export function computeTriagePortfolioSla(
  findings: SlaFindingInput[],
  options?: SlaEvaluationOptions,
): PortfolioSlaSummary {
  return evaluatePortfolioSla(findings, options);
}

/**
 * Compute per-rule precision, Wilson confidence bounds, and false-positive drift diagnostics.
 */
export function computeTriageRulePrecision(
  records: readonly TriageVerdictRecord[],
  options?: PrecisionScorerOptions,
): RulePrecisionScore[] {
  return scoreRulePrecision(records, options);
}

/**
 * Route security findings to owning reviewers/teams using repository CODEOWNERS (#2817).
 */
export function routeTriageFindingsByCodeowners(
  codeownersContent: string,
  findings: ReadonlyArray<{ fileLocation: string }>,
): FindingOwnerRoute[] {
  return routeFindingsToCodeowners(codeownersContent, findings);
}
