/**
 * Deterministic Security Digest Prioritizer (#2322)
 *
 * Collapses duplicate findings by (repositoryId, fingerprint), ranks open items
 * by severity, SLA breach urgency, and occurrence frequency, and enforces
 * bounded maxItems with accurate overflow counts.
 */

export type DigestSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
import type { WeightedDigestBundle } from "./quiet-window-bundler";
import { computeDigestStateFingerprint } from "./window-hysteresis-guard";

export interface DigestFindingInput {
  id: string;
  repositoryId: string;
  repositoryName?: string;
  fingerprint?: string | null;
  type: string;
  severity: string;
  fileLocation: string;
  createdAt: Date | string;
  slaBreached?: boolean;
}

export interface PrioritizedDigestItem {
  dedupeKey: string;
  repositoryId: string;
  repositoryName?: string;
  fingerprint: string | null;
  type: string;
  severity: DigestSeverity;
  fileLocation: string;
  occurrenceCount: number;
  earliestDetectedAt: string;
  slaBreached: boolean;
  priorityScore: number;
}

export interface PrioritizeDigestResult {
  items: PrioritizedDigestItem[];
  totalUniqueFindings: number;
  overflowCount: number;
  countsBySeverity: Record<DigestSeverity, number>;
  slaBreachedCount: number;
}

const SEVERITY_WEIGHT: Record<DigestSeverity, number> = {
  CRITICAL: 100,
  HIGH: 60,
  MEDIUM: 30,
  LOW: 10,
  INFO: 1,
};

function normalizeSeverity(severity: string): DigestSeverity {
  const upper = severity.trim().toUpperCase();
  if (
    upper === "CRITICAL" ||
    upper === "HIGH" ||
    upper === "MEDIUM" ||
    upper === "LOW" ||
    upper === "INFO"
  ) {
    return upper;
  }
  return "MEDIUM";
}

/**
 * Deduplicate and rank findings for security digest emails.
 */
export function prioritizeDigestFindings(
  findings: readonly DigestFindingInput[],
  options: { maxItems?: number } = {},
): PrioritizeDigestResult {
  const maxItems = Math.max(1, options.maxItems ?? 10);
  const grouped = new Map<
    string,
    {
      item: DigestFindingInput;
      severity: DigestSeverity;
      occurrenceCount: number;
      earliestMs: number;
      slaBreached: boolean;
    }
  >();

  for (const f of findings) {
    const fp = f.fingerprint?.trim() || null;
    const dedupeKey = fp ? `${f.repositoryId}::${fp}` : `id::${f.id}`;
    const sev = normalizeSeverity(f.severity);
    const createdMs = new Date(f.createdAt).getTime();
    const safeMs = Number.isNaN(createdMs) ? 0 : createdMs;

    const existing = grouped.get(dedupeKey);
    if (!existing) {
      grouped.set(dedupeKey, {
        item: f,
        severity: sev,
        occurrenceCount: 1,
        earliestMs: safeMs,
        slaBreached: Boolean(f.slaBreached),
      });
    } else {
      existing.occurrenceCount += 1;
      existing.earliestMs = Math.min(existing.earliestMs, safeMs);
      existing.slaBreached = existing.slaBreached || Boolean(f.slaBreached);
      if (SEVERITY_WEIGHT[sev] > SEVERITY_WEIGHT[existing.severity]) {
        existing.severity = sev;
        existing.item = f;
      }
    }
  }

  const countsBySeverity: Record<DigestSeverity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFO: 0,
  };
  let slaBreachedCount = 0;

  const ranked: PrioritizedDigestItem[] = [];
  for (const [dedupeKey, entry] of grouped.entries()) {
    countsBySeverity[entry.severity] += 1;
    if (entry.slaBreached) slaBreachedCount += 1;

    const priorityScore =
      SEVERITY_WEIGHT[entry.severity] +
      (entry.slaBreached ? 50 : 0) +
      Math.min(25, (entry.occurrenceCount - 1) * 5);

    ranked.push({
      dedupeKey,
      repositoryId: entry.item.repositoryId,
      repositoryName: entry.item.repositoryName,
      fingerprint: entry.item.fingerprint?.trim() || null,
      type: entry.item.type,
      severity: entry.severity,
      fileLocation: entry.item.fileLocation,
      occurrenceCount: entry.occurrenceCount,
      earliestDetectedAt: new Date(entry.earliestMs).toISOString(),
      slaBreached: entry.slaBreached,
      priorityScore,
    });
  }

  ranked.sort((a, b) => {
    const scoreDiff = b.priorityScore - a.priorityScore;
    if (scoreDiff !== 0) return scoreDiff;
    return a.earliestDetectedAt.localeCompare(b.earliestDetectedAt);
  });

  const items = ranked.slice(0, maxItems);
  return {
    items,
    totalUniqueFindings: ranked.length,
    overflowCount: Math.max(0, ranked.length - items.length),
    countsBySeverity,
    slaBreachedCount,
  };
}

export function bundleDigestFindingsWeighted(
  findings: readonly DigestFindingInput[],
  maxItems = 10,
): WeightedDigestBundle {
  const all = prioritizeDigestFindings(findings, { maxItems: Math.max(1, findings.length) });
  const included = all.items.slice(0, Math.max(1, maxItems));
  const dropped = all.items.slice(included.length);
  const overflowBySeverity: Record<DigestSeverity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFO: 0,
  };
  for (const item of dropped) {
    overflowBySeverity[item.severity] += 1;
  }
  return {
    included,
    overflowBySeverity,
    overflowCount: dropped.length,
  };
}

/**
 * Prioritizes digest findings and returns a deterministic SHA-256 backlog state
 * fingerprint for cross-week quiet-period comparison.
 */
export function summarizeAndFingerprintDigest(
  findings: readonly DigestFindingInput[],
  options: { maxItems?: number } = {},
): PrioritizeDigestResult & { fingerprint: string } {
  const result = prioritizeDigestFindings(findings, options);
  const fingerprint = computeDigestStateFingerprint({
    newFindingsCount: 0,
    dismissedFindingsCount: 0,
    resolvedFindingsCount: 0,
    blockedPrsCount: 0,
    countsBySeverity: result.countsBySeverity,
    slaBreachedCount: result.slaBreachedCount,
    topItems: result.items.map((item) => ({
      dedupeKey: item.dedupeKey,
      severity: item.severity,
      slaBreached: item.slaBreached,
    })),
  });
  return { ...result, fingerprint };
}
