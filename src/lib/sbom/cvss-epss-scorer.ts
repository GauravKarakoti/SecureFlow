/**
 * Deterministic CVSS v3.1 vector parser and EPSS-weighted exploitability
 * scorer (#2694).
 */
import type { VulnerabilityMatch } from "@/types/sbom";

export interface CvssV31Metrics {
  version: "3.1" | "3.0";
  AV: "N" | "A" | "L" | "P";
  AC: "L" | "H";
  PR: "N" | "L" | "H";
  UI: "N" | "R";
  S: "U" | "C";
  C: "H" | "L" | "N";
  I: "H" | "L" | "N";
  A: "H" | "L" | "N";
}

export interface ParsedCvssV31 {
  metrics: CvssV31Metrics;
  baseScore: number;
  severity: "NONE" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
}

export type RemediationSlaTier = "P0_IMMEDIATE" | "P1_7D" | "P2_30D" | "P3_90D";

export interface ExploitabilityInput {
  cvssVector?: string | null;
  cvssScore?: number | null;
  epssScore?: number | null;
  kevListed?: boolean;
}

export interface ExploitabilityScore {
  cvssBaseScore: number;
  epssScore: number;
  kevListed: boolean;
  compositeScore: number;
  slaTier: RemediationSlaTier;
}

export interface ScoredVulnerabilityMatch extends VulnerabilityMatch {
  exploitability: ExploitabilityScore;
}

const AV_WEIGHT: Record<CvssV31Metrics["AV"], number> = {
  N: 0.85,
  A: 0.62,
  L: 0.55,
  P: 0.2,
};

const AC_WEIGHT: Record<CvssV31Metrics["AC"], number> = {
  L: 0.77,
  H: 0.44,
};

const PR_WEIGHT_UNCHANGED: Record<CvssV31Metrics["PR"], number> = {
  N: 0.85,
  L: 0.62,
  H: 0.27,
};

const PR_WEIGHT_CHANGED: Record<CvssV31Metrics["PR"], number> = {
  N: 0.85,
  L: 0.68,
  H: 0.5,
};

const UI_WEIGHT: Record<CvssV31Metrics["UI"], number> = {
  N: 0.85,
  R: 0.62,
};

const CIA_WEIGHT: Record<CvssV31Metrics["C"], number> = {
  H: 0.56,
  L: 0.22,
  N: 0,
};

function roundUp1(val: number): number {
  return Math.ceil(val * 10 - 1e-9) / 10;
}

export function parseCvssV31Vector(vector: string): ParsedCvssV31 | null {
  const trimmed = vector.trim();
  const match = /^CVSS:(3\.[01])\/(.+)$/.exec(trimmed);
  if (!match) return null;

  const version = match[1] as "3.0" | "3.1";
  const parts = match[2].split("/");
  const kv = new Map<string, string>();
  for (const part of parts) {
    const idx = part.indexOf(":");
    if (idx <= 0) return null;
    kv.set(part.slice(0, idx), part.slice(idx + 1));
  }

  const av = kv.get("AV");
  const ac = kv.get("AC");
  const pr = kv.get("PR");
  const ui = kv.get("UI");
  const s = kv.get("S");
  const c = kv.get("C");
  const i = kv.get("I");
  const a = kv.get("A");

  if (
    !av || !(av in AV_WEIGHT) ||
    !ac || !(ac in AC_WEIGHT) ||
    !pr || !(pr in PR_WEIGHT_UNCHANGED) ||
    !ui || !(ui in UI_WEIGHT) ||
    !s || (s !== "U" && s !== "C") ||
    !c || !(c in CIA_WEIGHT) ||
    !i || !(i in CIA_WEIGHT) ||
    !a || !(a in CIA_WEIGHT)
  ) {
    return null;
  }

  const metrics: CvssV31Metrics = {
    version,
    AV: av as CvssV31Metrics["AV"],
    AC: ac as CvssV31Metrics["AC"],
    PR: pr as CvssV31Metrics["PR"],
    UI: ui as CvssV31Metrics["UI"],
    S: s,
    C: c as CvssV31Metrics["C"],
    I: i as CvssV31Metrics["I"],
    A: a as CvssV31Metrics["A"],
  };

  const iss =
    1 - (1 - CIA_WEIGHT[metrics.C]) * (1 - CIA_WEIGHT[metrics.I]) * (1 - CIA_WEIGHT[metrics.A]);
  const impact =
    metrics.S === "U"
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);

  const prWeight =
    metrics.S === "U" ? PR_WEIGHT_UNCHANGED[metrics.PR] : PR_WEIGHT_CHANGED[metrics.PR];
  const exploitability =
    8.22 * AV_WEIGHT[metrics.AV] * AC_WEIGHT[metrics.AC] * prWeight * UI_WEIGHT[metrics.UI];

  let baseScore = 0;
  if (impact > 0) {
    baseScore =
      metrics.S === "U"
        ? roundUp1(Math.min(impact + exploitability, 10))
        : roundUp1(Math.min(1.08 * (impact + exploitability), 10));
  }

  const severity: ParsedCvssV31["severity"] =
    baseScore === 0
      ? "NONE"
      : baseScore < 4.0
        ? "LOW"
        : baseScore < 7.0
          ? "MEDIUM"
          : baseScore < 9.0
            ? "HIGH"
            : "CRITICAL";

  return { metrics, baseScore, severity };
}

function clamp(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  return Math.max(min, Math.min(max, value));
}

export function computeExploitabilityScore(
  input: ExploitabilityInput,
): ExploitabilityScore {
  const parsed = input.cvssVector ? parseCvssV31Vector(input.cvssVector) : null;
  const cvssBaseScore = clamp(
    parsed ? parsed.baseScore : (input.cvssScore ?? 0),
    0,
    10,
  );
  const epssScore = clamp(input.epssScore ?? 0, 0, 1);
  const kevListed = Boolean(input.kevListed);

  // Weighted deterministic composite (0..100):
  // 55% CVSS base severity + 30% EPSS probability + 15% KEV active-exploitation boost
  const raw =
    (cvssBaseScore / 10) * 55 + epssScore * 30 + (kevListed ? 15 : 0);
  const compositeScore = Number(clamp(raw, 0, 100).toFixed(2));

  const slaTier: RemediationSlaTier =
    kevListed || compositeScore >= 80
      ? "P0_IMMEDIATE"
      : compositeScore >= 60
        ? "P1_7D"
        : compositeScore >= 35
          ? "P2_30D"
          : "P3_90D";

  return {
    cvssBaseScore,
    epssScore,
    kevListed,
    compositeScore,
    slaTier,
  };
}

const SEVERITY_FALLBACK_SCORE: Record<string, number> = {
  CRITICAL: 9.5,
  HIGH: 7.5,
  MEDIUM: 5.0,
  LOW: 2.5,
};

export function prioritizeVulnerabilityMatches(
  matches: VulnerabilityMatch[],
  signalsById: Record<string, ExploitabilityInput> = {},
): ScoredVulnerabilityMatch[] {
  const scored: ScoredVulnerabilityMatch[] = matches.map((m) => {
    const signal = signalsById[m.id] ?? {};
    const fallbackScore =
      signal.cvssScore ??
      (typeof m.cvssScore === "number"
        ? m.cvssScore
        : SEVERITY_FALLBACK_SCORE[String(m.severity).toUpperCase()] ?? 0);
    const exploitability = computeExploitabilityScore({
      cvssVector: signal.cvssVector,
      cvssScore: fallbackScore,
      epssScore: signal.epssScore,
      kevListed: signal.kevListed,
    });
    return { ...m, exploitability };
  });

  return scored.sort(
    (a, b) =>
      b.exploitability.compositeScore - a.exploitability.compositeScore ||
      a.id.localeCompare(b.id),
  );
}
