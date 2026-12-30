/**
 * P0 zero-day advisory parser & affected-SBOM blast-radius matcher (#2869).
 */
import {
  redactIntakePiiAndSecrets,
  type IntakeRedactionResult,
} from "./intake-confidence-guard";
import { buildDegradedEmergencyFallbackPlan } from "./multimodal-degradation-guard";
import type { LifeSavingAction } from "./schemas";

export interface EmergencyAdvisory {
  advisoryId: string;
  ecosystem: string;
  packageName: string;
  affectedRange: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
}

export interface RepoSbomSnapshot {
  repositoryId: string;
  repositoryName: string;
  criticalityWeight?: number;
  dependencies: ReadonlyArray<{
    ecosystem: string;
    name: string;
    version: string;
  }>;
}

export interface BlastRadiusImpact {
  repositoryId: string;
  repositoryName: string;
  matchedVersions: string[];
  exposureScore: number;
}

export function parseSemverTuple(version: string): [number, number, number] | null {
  const clean =
    version
      .trim()
      .replace(/^[v^~]/, "")
      .split("-")[0] ?? "";
  const match = /^(\d+)\.(\d+)(?:\.(\d+))?$/.exec(clean);
  if (!match) return null;
  return [Number(match[1]), Number(match[2]), Number(match[3] ?? 0)];
}

export function compareSemver(a: string, b: string): number {
  const pa = parseSemverTuple(a);
  const pb = parseSemverTuple(b);
  if (!pa || !pb) return a.localeCompare(b);
  for (let i = 0; i < 3; i++) {
    if (pa[i]! !== pb[i]!) return pa[i]! - pb[i]!;
  }
  return 0;
}

export function matchesSemverRange(version: string, rangeExpr: string): boolean {
  const parts = rangeExpr.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return false;

  for (const part of parts) {
    const m = /^(<=|>=|<|>|=)?\s*(.+)$/.exec(part);
    if (!m) return false;
    const op = m[1] ?? "=";
    const target = m[2]!;
    if (!parseSemverTuple(version) || !parseSemverTuple(target)) return false;

    const cmp = compareSemver(version, target);
    if (op === "<" && !(cmp < 0)) return false;
    if (op === "<=" && !(cmp <= 0)) return false;
    if (op === ">" && !(cmp > 0)) return false;
    if (op === ">=" && !(cmp >= 0)) return false;
    if (op === "=" && !(cmp === 0)) return false;
  }

  return true;
}

export function parseP0AdvisoryPayload(raw: unknown): EmergencyAdvisory | null {
  if (!raw || typeof raw !== "object") return null;
  const obj = raw as Record<string, unknown>;
  const advisoryId = typeof obj.advisoryId === "string" ? obj.advisoryId.trim() : "";
  const ecosystem = typeof obj.ecosystem === "string" ? obj.ecosystem.trim().toLowerCase() : "";
  const packageName =
    typeof obj.packageName === "string" ? obj.packageName.trim().toLowerCase() : "";
  const affectedRange = typeof obj.affectedRange === "string" ? obj.affectedRange.trim() : "";

  if (!advisoryId || !ecosystem || !packageName || !affectedRange) {
    return null;
  }

  const rawSev = typeof obj.severity === "string" ? obj.severity.trim().toUpperCase() : "CRITICAL";
  const severity: EmergencyAdvisory["severity"] =
    rawSev === "HIGH" || rawSev === "MEDIUM" || rawSev === "LOW" ? rawSev : "CRITICAL";

  return { advisoryId, ecosystem, packageName, affectedRange, severity };
}

const SEV_WEIGHT: Record<EmergencyAdvisory["severity"], number> = {
  CRITICAL: 100,
  HIGH: 60,
  MEDIUM: 30,
  LOW: 10,
};

export function matchAdvisoryBlastRadius(
  advisory: EmergencyAdvisory,
  snapshots: readonly RepoSbomSnapshot[],
): BlastRadiusImpact[] {
  const impacts: BlastRadiusImpact[] = [];
  const baseWeight = SEV_WEIGHT[advisory.severity];

  for (const repo of snapshots) {
    const matchedVersions: string[] = [];
    for (const dep of repo.dependencies) {
      if (
        dep.ecosystem.trim().toLowerCase() === advisory.ecosystem &&
        dep.name.trim().toLowerCase() === advisory.packageName &&
        matchesSemverRange(dep.version, advisory.affectedRange)
      ) {
        matchedVersions.push(dep.version);
      }
    }

    if (matchedVersions.length > 0) {
      const critMultiplier = Math.max(1, repo.criticalityWeight ?? 1);
      impacts.push({
        repositoryId: repo.repositoryId,
        repositoryName: repo.repositoryName,
        matchedVersions,
        exposureScore: baseWeight * matchedVersions.length * critMultiplier,
      });
    }
  }

  return impacts.sort(
    (a, b) => b.exposureScore - a.exposureScore || a.repositoryName.localeCompare(b.repositoryName),
  );
}

export function sanitizeIntakeAndMatchAdvisory(
  rawIntakeTranscript: string,
  advisory: EmergencyAdvisory,
  snapshots: readonly RepoSbomSnapshot[],
): {
  redaction: IntakeRedactionResult;
  impacts: BlastRadiusImpact[];
} {
  const redaction = redactIntakePiiAndSecrets(rawIntakeTranscript);
  const impacts = matchAdvisoryBlastRadius(advisory, snapshots);
  return { redaction, impacts };
}

/**
 * Matches a P0 advisory against repository SBOM snapshots and synthesizes a
 * deterministic degraded fallback containment plan when upstream AI/MCP calls fail.
 */
export function summarizeAdvisoryDegradedFallback(
  advisory: EmergencyAdvisory,
  snapshots: readonly RepoSbomSnapshot[],
  failureReason?: string,
): {
  impacts: BlastRadiusImpact[];
  fallbackAction: LifeSavingAction;
} {
  const impacts = matchAdvisoryBlastRadius(advisory, snapshots);
  const fallbackAction = buildDegradedEmergencyFallbackPlan({
    rawText: `${advisory.advisoryId} ${advisory.packageName}`,
    advisoryId: advisory.advisoryId,
    advisorySeverity: advisory.severity,
    impacts,
    failureReason,
  });
  return { impacts, fallbackAction };
}
