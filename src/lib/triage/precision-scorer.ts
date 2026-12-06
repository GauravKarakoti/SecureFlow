export type RuleHealthStatus = "HEALTHY" | "DRIFTING" | "NOISY";

export type TuningRecommendation = "KEEP_ACTIVE" | "TIGHTEN_SELECTOR" | "DISABLE_OR_REFINE";

export interface TriageVerdictRecord {
  ruleId: string;
  ruleName?: string;
  status: string;
  timestamp?: Date | string | number;
}

export interface RulePrecisionScore {
  ruleId: string;
  ruleName: string;
  totalVerdicts: number;
  truePositives: number;
  falsePositives: number;
  acceptedRisk: number;
  precision: number;
  falsePositiveRate: number;
  wilsonLower: number;
  wilsonUpper: number;
  driftDelta: number;
  health: RuleHealthStatus;
  recommendation: TuningRecommendation;
}

export interface PrecisionScorerOptions {
  noisyFprThreshold?: number;
  driftDropThreshold?: number;
  minSampleSize?: number;
  recentCutoffMs?: number;
}

const TP_STATUSES = new Set(["FIXED", "RESOLVED", "CONFIRMED", "OPEN", "IN_PROGRESS"]);
const FP_STATUSES = new Set(["FALSE_POSITIVE", "IGNORED", "DISMISSED"]);
const AR_STATUSES = new Set(["ACCEPTED_RISK", "WONT_FIX"]);

export function wilsonScoreInterval(
  successes: number,
  total: number,
  z: number = 1.96,
): { lower: number; upper: number } {
  if (total <= 0) return { lower: 0, upper: 1 };
  const p = Math.max(0, Math.min(1, successes / total));
  const z2 = z * z;
  const denom = 1 + z2 / total;
  const center = p + z2 / (2 * total);
  const margin = z * Math.sqrt((p * (1 - p) + z2 / (4 * total)) / total);
  return {
    lower: Number(Math.max(0, (center - margin) / denom).toFixed(4)),
    upper: Number(Math.min(1, (center + margin) / denom).toFixed(4)),
  };
}

function toTimestampMs(val: Date | string | number | undefined): number | null {
  if (val === undefined) return null;
  const ms = val instanceof Date ? val.getTime() : typeof val === "number" ? val : Date.parse(val);
  return Number.isFinite(ms) ? ms : null;
}

export function scoreRulePrecision(
  records: readonly TriageVerdictRecord[],
  options: PrecisionScorerOptions = {},
): RulePrecisionScore[] {
  const noisyFprThreshold = options.noisyFprThreshold ?? 0.4;
  const driftDropThreshold = options.driftDropThreshold ?? 0.15;
  const minSampleSize = options.minSampleSize ?? 3;

  const grouped = new Map<string, TriageVerdictRecord[]>();
  for (const rec of records) {
    const id = String(rec.ruleId || "").trim();
    if (!id) continue;
    const list = grouped.get(id);
    if (list) list.push(rec);
    else grouped.set(id, [rec]);
  }

  const results: RulePrecisionScore[] = [];

  for (const [ruleId, items] of grouped.entries()) {
    let tp = 0;
    let fp = 0;
    let ar = 0;
    let ruleName = ruleId;

    for (const item of items) {
      if (item.ruleName) ruleName = item.ruleName;
      const st = String(item.status || "")
        .trim()
        .toUpperCase();
      if (FP_STATUSES.has(st)) fp += 1;
      else if (AR_STATUSES.has(st)) ar += 1;
      else if (TP_STATUSES.has(st)) tp += 1;
    }

    const denom = tp + fp;
    const precision = denom > 0 ? Number((tp / denom).toFixed(4)) : 1;
    const falsePositiveRate = Number((1 - precision).toFixed(4));
    const wilson = wilsonScoreInterval(tp, denom);

    let driftDelta = 0;
    if (typeof options.recentCutoffMs === "number") {
      let priorTp = 0;
      let priorFp = 0;
      let recentTp = 0;
      let recentFp = 0;
      for (const item of items) {
        const ms = toTimestampMs(item.timestamp);
        if (ms === null) continue;
        const st = String(item.status || "")
          .trim()
          .toUpperCase();
        const isFp = FP_STATUSES.has(st);
        const isTp = TP_STATUSES.has(st);
        if (!isFp && !isTp) continue;
        if (ms >= options.recentCutoffMs) {
          if (isTp) recentTp += 1;
          else recentFp += 1;
        } else {
          if (isTp) priorTp += 1;
          else priorFp += 1;
        }
      }
      if (priorTp + priorFp > 0 && recentTp + recentFp > 0) {
        const priorPrec = priorTp / (priorTp + priorFp);
        const recentPrec = recentTp / (recentTp + recentFp);
        driftDelta = Number((recentPrec - priorPrec).toFixed(4));
      }
    }

    let health: RuleHealthStatus = "HEALTHY";
    let recommendation: TuningRecommendation = "KEEP_ACTIVE";

    if (denom >= minSampleSize && falsePositiveRate >= noisyFprThreshold) {
      health = "NOISY";
      recommendation = "DISABLE_OR_REFINE";
    } else if (denom >= minSampleSize && driftDelta <= -driftDropThreshold) {
      health = "DRIFTING";
      recommendation = "TIGHTEN_SELECTOR";
    }

    results.push({
      ruleId,
      ruleName,
      totalVerdicts: items.length,
      truePositives: tp,
      falsePositives: fp,
      acceptedRisk: ar,
      precision,
      falsePositiveRate,
      wilsonLower: wilson.lower,
      wilsonUpper: wilson.upper,
      driftDelta,
      health,
      recommendation,
    });
  }

  return results.sort((a, b) => {
    if (a.precision !== b.precision) return a.precision - b.precision;
    if (b.falsePositives !== a.falsePositives) return b.falsePositives - a.falsePositives;
    return a.ruleId.localeCompare(b.ruleId);
  });
}
