/**
 * Weighted remediation-velocity & churn-guard scoring engine (#2868).
 */

export interface RemediationEventInput {
  contributorId: string;
  fingerprint: string;
  severity: string;
  mttrHours: number;
  resolvedAtMs: number;
}

export interface ContributorRemediationScore {
  contributorId: string;
  score: number;
  resolvedCount: number;
  dedupedChurnCount: number;
  medianMttrHours: number | null;
}

const SEVERITY_POINTS: Record<string, number> = {
  CRITICAL: 100,
  HIGH: 50,
  MEDIUM: 20,
  LOW: 5,
  INFO: 1,
};

function computeMedian(values: readonly number[]): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) {
    return Math.round(sorted[mid]! * 100) / 100;
  }
  return Math.round(((sorted[mid - 1]! + sorted[mid]!) / 2) * 100) / 100;
}

export function scoreRemediationEvents(
  events: readonly RemediationEventInput[],
): ContributorRemediationScore[] {
  const byContributor = new Map<
    string,
    {
      seenFingerprints: Map<string, RemediationEventInput>;
      totalEvents: number;
    }
  >();

  for (const ev of events) {
    const id = ev.contributorId.trim();
    if (!id || !ev.fingerprint.trim()) continue;
    let bucket = byContributor.get(id);
    if (!bucket) {
      bucket = { seenFingerprints: new Map(), totalEvents: 0 };
      byContributor.set(id, bucket);
    }
    bucket.totalEvents += 1;

    // Anti-gaming churn guard: keep only the latest resolution per fingerprint
    const existing = bucket.seenFingerprints.get(ev.fingerprint);
    if (!existing || ev.resolvedAtMs > existing.resolvedAtMs) {
      bucket.seenFingerprints.set(ev.fingerprint, ev);
    }
  }

  const results: ContributorRemediationScore[] = [];
  for (const [contributorId, data] of byContributor.entries()) {
    let score = 0;
    const mttrs: number[] = [];

    for (const ev of data.seenFingerprints.values()) {
      const base = SEVERITY_POINTS[ev.severity.trim().toUpperCase()] ?? 5;
      const safeMttr = Math.max(0, ev.mttrHours);
      const speedBonus = safeMttr <= 4 ? 25 : safeMttr <= 24 ? 10 : 0;
      score += base + speedBonus;
      mttrs.push(safeMttr);
    }

    const resolvedCount = data.seenFingerprints.size;
    results.push({
      contributorId,
      score,
      resolvedCount,
      dedupedChurnCount: data.totalEvents - resolvedCount,
      medianMttrHours: computeMedian(mttrs),
    });
  }

  return results.sort(
    (a, b) =>
      b.score - a.score ||
      (a.medianMttrHours ?? Infinity) - (b.medianMttrHours ?? Infinity) ||
      a.contributorId.localeCompare(b.contributorId),
  );
}

export function summarizeLeaderboardStandings(
  contributors: ReadonlyArray<{ score?: number; resolvedCount?: number }>,
): { contributorCount: number; topScore: number } {
  let topScore = 0;
  for (const c of contributors) {
    if (typeof c.score === "number" && c.score > topScore) {
      topScore = c.score;
    }
  }
  return { contributorCount: contributors.length, topScore };
}
