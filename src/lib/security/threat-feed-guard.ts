export type ThreatFeedState = "ACTIVE" | "DEGRADED_STALE" | "CIRCUIT_OPEN_EXPIRED";

export interface ThreatFeedFreshnessResult {
  state: ThreatFeedState;
  ageMs: number;
  admitIndicators: boolean;
}

export interface IocObservation {
  indicator: string;
  sourceName: string;
  malicious: boolean;
  reportedConfidence: number; // 0..100
}

export interface IocConsensusResult {
  indicator: string;
  weightedConfidence: number;
  verdict: "BLOCK" | "REVIEW" | "IGNORE";
}

export function evaluateThreatFeedFreshness(input: {
  lastUpdatedIso: string;
  nowMs?: number;
  softStaleMs?: number;
  hardExpiredMs?: number;
}): ThreatFeedFreshnessResult {
  const parsed = Date.parse(input.lastUpdatedIso);
  const nowMs = input.nowMs ?? Date.now();
  const softStaleMs = Math.max(60_000, input.softStaleMs ?? 12 * 60 * 60 * 1000);
  const hardExpiredMs = Math.max(softStaleMs, input.hardExpiredMs ?? 24 * 60 * 60 * 1000);

  if (!Number.isFinite(parsed)) {
    return { state: "CIRCUIT_OPEN_EXPIRED", ageMs: hardExpiredMs, admitIndicators: false };
  }

  const ageMs = Math.max(0, nowMs - parsed);
  if (ageMs >= hardExpiredMs) {
    return { state: "CIRCUIT_OPEN_EXPIRED", ageMs, admitIndicators: false };
  }
  if (ageMs >= softStaleMs) {
    return { state: "DEGRADED_STALE", ageMs, admitIndicators: true };
  }
  return { state: "ACTIVE", ageMs, admitIndicators: true };
}

export function scoreAggregatedIocConfidence(
  indicator: string,
  observations: readonly IocObservation[],
  sourceWeights: Readonly<Record<string, number>> = {},
): IocConsensusResult {
  if (!observations || observations.length === 0) {
    return { indicator, weightedConfidence: 0, verdict: "IGNORE" };
  }

  let totalWeight = 0;
  let weightedSum = 0;

  for (const obs of observations) {
    const weight = Math.max(0.1, sourceWeights[obs.sourceName] ?? 1);
    const clampedConf = Math.max(0, Math.min(100, obs.reportedConfidence));
    const signedConf = obs.malicious ? clampedConf : 0;
    weightedSum += signedConf * weight;
    totalWeight += weight;
  }

  const weightedConfidence =
    totalWeight > 0 ? Math.round(weightedSum / totalWeight) : 0;

  let verdict: "BLOCK" | "REVIEW" | "IGNORE" = "IGNORE";
  if (weightedConfidence >= 75) verdict = "BLOCK";
  else if (weightedConfidence >= 40) verdict = "REVIEW";

  return { indicator, weightedConfidence, verdict };
}
