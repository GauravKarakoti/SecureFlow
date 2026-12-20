import type { PrivacyExportManifest } from "./export-manifest";
import {
  evaluateSessionAnomaly,
  type SessionFingerprint,
} from "./session-anomaly-guard";

export const REQUIRED_GDPR_EXPORT_DOMAINS = [
  "profile",
  "repositories",
  "findings",
  "auditLogs",
] as const;

export interface ExportCompletenessResult {
  complete: boolean;
  missingDomains: string[];
  invalidChecksumSections: string[];
  invalidArchiveChecksum: boolean;
}

export type SessionSecurityAction = "ALLOW" | "STEP_UP_AUTH" | "REVOKE_SESSION";

export interface SessionActionPlan {
  sessionId: string;
  action: SessionSecurityAction;
  score: number;
  reasons: string[];
}

const SHA256_HEX_RE = /^[a-f0-9]{64}$/i;

/**
 * Verifies that a GDPR privacy export manifest covers all required user data
 * domains and carries valid SHA-256 digests before release.
 */
export function verifyPrivacyExportCompleteness(
  manifest: PrivacyExportManifest,
  requiredDomains: readonly string[] = REQUIRED_GDPR_EXPORT_DOMAINS,
): ExportCompletenessResult {
  const bySection = new Map(manifest.sections.map((s) => [s.section, s]));
  const missingDomains: string[] = [];
  const invalidChecksumSections: string[] = [];

  for (const domain of requiredDomains) {
    if (!bySection.has(domain)) {
      missingDomains.push(domain);
    }
  }

  for (const section of manifest.sections) {
    if (!SHA256_HEX_RE.test(section.sha256)) {
      invalidChecksumSections.push(section.section);
    }
  }

  const invalidArchiveChecksum = !SHA256_HEX_RE.test(manifest.archiveSha256);

  return {
    complete:
      missingDomains.length === 0 &&
      invalidChecksumSections.length === 0 &&
      !invalidArchiveChecksum,
    missingDomains,
    invalidChecksumSections,
    invalidArchiveChecksum,
  };
}

/**
 * Evaluates session fingerprint drift and impossible-travel velocity to emit
 * deterministic ALLOW, STEP_UP_AUTH, or REVOKE_SESSION actions.
 */
export function planSessionAnomalyAction(input: {
  sessionId: string;
  baseline: SessionFingerprint;
  current: SessionFingerprint;
  travelSpeedKmh?: number;
  revokeThreshold?: number;
  stepUpThreshold?: number;
}): SessionActionPlan {
  const base = evaluateSessionAnomaly({
    baseline: input.baseline,
    current: input.current,
  });

  const reasons = [...base.reasons];
  let score = base.score;

  if (typeof input.travelSpeedKmh === "number" && input.travelSpeedKmh > 900) {
    score = Math.min(100, score + 60);
    reasons.push("IMPOSSIBLE_TRAVEL_VELOCITY");
  }

  const revokeThreshold = input.revokeThreshold ?? 85;
  const stepUpThreshold = input.stepUpThreshold ?? 45;

  let action: SessionSecurityAction = "ALLOW";
  if (score >= revokeThreshold) {
    action = "REVOKE_SESSION";
  } else if (score >= stepUpThreshold) {
    action = "STEP_UP_AUTH";
  }

  return {
    sessionId: input.sessionId,
    action,
    score,
    reasons,
  };
}
