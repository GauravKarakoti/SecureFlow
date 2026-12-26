/**
 * Concurrent-session cap & device-fingerprint anomaly revocation guard (#2815).
 */

import {
  planSessionAnomalyAction,
  type SessionActionPlan,
} from "./gdpr-session-verifier";
import {
  evaluateSessionBindingAnomaly,
  type SessionBindingEvaluation,
} from "./session-anomaly-proof";

export interface SessionFingerprint {
  userAgent: string;
  ipAddress: string;
}

export interface ActiveSessionRecord {
  sessionId: string;
  lastActiveAtMs: number;
  createdAtMs: number;
}

export interface SessionAnomalyResult {
  anomalous: boolean;
  score: number;
  reasons: string[];
}

export function normalizeUserAgentFamily(ua: string): string {
  const lower = ua.trim().toLowerCase();
  if (!lower) return "unknown";
  // Strip patch/build numbers so benign browser auto-updates do not trigger false positives
  return lower.replace(/\d+(?:\.\d+){1,3}/g, "X").replace(/\s+/g, " ");
}

export function extractIpSubnetPrefix(ip: string): string {
  const trimmed = ip.trim();
  if (!trimmed) return "unknown";
  if (trimmed.includes(".")) {
    const parts = trimmed.split(".");
    return parts.length >= 3 ? `${parts[0]}.${parts[1]}.${parts[2]}.0/24` : trimmed;
  }
  if (trimmed.includes(":")) {
    const parts = trimmed.split(":");
    return parts.slice(0, 3).join(":") + "::/48";
  }
  return trimmed;
}

export function evaluateSessionAnomaly(input: {
  baseline: SessionFingerprint;
  current: SessionFingerprint;
  threshold?: number;
}): SessionAnomalyResult {
  const threshold = input.threshold ?? 70;
  const reasons: string[] = [];
  let score = 0;

  const baseUa = normalizeUserAgentFamily(input.baseline.userAgent);
  const currUa = normalizeUserAgentFamily(input.current.userAgent);
  if (baseUa !== currUa) {
    score += 55;
    reasons.push("USER_AGENT_FAMILY_DRIFT");
  }

  const baseSubnet = extractIpSubnetPrefix(input.baseline.ipAddress);
  const currSubnet = extractIpSubnetPrefix(input.current.ipAddress);
  if (baseSubnet !== currSubnet) {
    score += 45;
    reasons.push("IP_SUBNET_JUMP");
  }

  return {
    anomalous: score >= threshold,
    score: Math.min(100, score),
    reasons,
  };
}

export function enforceConcurrentSessionCap<T extends ActiveSessionRecord>(
  sessions: readonly T[],
  maxConcurrentSessions = 5,
): { retained: T[]; evicted: T[] } {
  const cap = Math.max(1, Math.floor(maxConcurrentSessions));
  const sorted = [...sessions].sort(
    (a, b) =>
      b.lastActiveAtMs - a.lastActiveAtMs ||
      b.createdAtMs - a.createdAtMs ||
      a.sessionId.localeCompare(b.sessionId),
  );

  return {
    retained: sorted.slice(0, cap),
    evicted: sorted.slice(cap),
  };
}

/**
 * Evaluates session fingerprint drift and impossible-travel velocity to emit
 * deterministic ALLOW, STEP_UP_AUTH, or REVOKE_SESSION actions.
 */
export function evaluateSessionActionPlan(input: {
  sessionId: string;
  baseline: SessionFingerprint;
  current: SessionFingerprint;
  travelSpeedKmh?: number;
  revokeThreshold?: number;
  stepUpThreshold?: number;
}): SessionActionPlan {
  return planSessionAnomalyAction(input);
}

export function evaluateSessionBindingWithImpossibleTravel(input: {
  baseline: SessionFingerprint;
  current: SessionFingerprint;
  distanceKm?: number;
  elapsedMinutes?: number;
  maxTravelSpeedKmh?: number;
}): SessionBindingEvaluation {
  const uaMismatch =
    normalizeUserAgentFamily(input.baseline.userAgent) !==
    normalizeUserAgentFamily(input.current.userAgent);
  const subnetJump =
    extractIpSubnetPrefix(input.baseline.ipAddress) !==
    extractIpSubnetPrefix(input.current.ipAddress);
  return evaluateSessionBindingAnomaly({
    uaMismatch,
    subnetJump,
    distanceKm: input.distanceKm,
    elapsedMinutes: input.elapsedMinutes,
    maxTravelSpeedKmh: input.maxTravelSpeedKmh,
  });
}
