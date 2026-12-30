import type { IncidentEscalationLevel } from "./blast-radius";
import {
  computeIncidentVelocityStats,
  type IncidentVelocityMetrics,
  type IncidentVelocityRecord,
} from "./storm-mttc-correlator";

export type SlaStatus = "ON_TRACK" | "WARN_75_PERCENT" | "BREACHED_ESCALATE";

export interface IncidentSlaPolicy {
  sev1AckMinutes?: number;
  sev2AckMinutes?: number;
  sev3AckMinutes?: number;
  sev4AckMinutes?: number;
  warningThresholdRatio?: number;
}

export interface EscalationRoutingDecision {
  escalationLevel: IncidentEscalationLevel;
  slaStatus: SlaStatus;
  elapsedMinutes: number;
  slaMinutes: number;
  remainingMinutes: number;
  targetChannel: string;
  shouldPageOnCall: boolean;
}

const DEFAULT_SLA_MINUTES: Record<IncidentEscalationLevel, number> = {
  SEV1: 15,
  SEV2: 60,
  SEV3: 240,
  SEV4: 1440,
};

const TARGET_CHANNELS: Record<IncidentEscalationLevel, string> = {
  SEV1: "pagerduty-secops-p1",
  SEV2: "slack-security-incident",
  SEV3: "security-triage-queue",
  SEV4: "repo-owner-digest",
};

export function evaluateSlaEscalation(input: {
  escalationLevel: IncidentEscalationLevel;
  openedAtMs: number;
  acknowledged?: boolean;
  nowMs?: number;
  policy?: IncidentSlaPolicy;
}): EscalationRoutingDecision {
  const nowMs = input.nowMs ?? Date.now();
  const policy = input.policy ?? {};
  const warningRatio = Math.min(0.99, Math.max(0.1, policy.warningThresholdRatio ?? 0.75));

  const slaByLevel: Record<IncidentEscalationLevel, number> = {
    SEV1: policy.sev1AckMinutes ?? DEFAULT_SLA_MINUTES.SEV1,
    SEV2: policy.sev2AckMinutes ?? DEFAULT_SLA_MINUTES.SEV2,
    SEV3: policy.sev3AckMinutes ?? DEFAULT_SLA_MINUTES.SEV3,
    SEV4: policy.sev4AckMinutes ?? DEFAULT_SLA_MINUTES.SEV4,
  };

  const slaMinutes = Math.max(1, slaByLevel[input.escalationLevel]);
  const elapsedMinutes = Math.max(0, (nowMs - input.openedAtMs) / 60_000);
  const remainingMinutes = Math.max(0, Number((slaMinutes - elapsedMinutes).toFixed(2)));

  let slaStatus: SlaStatus = "ON_TRACK";
  if (!input.acknowledged) {
    if (elapsedMinutes >= slaMinutes) {
      slaStatus = "BREACHED_ESCALATE";
    } else if (elapsedMinutes >= slaMinutes * warningRatio) {
      slaStatus = "WARN_75_PERCENT";
    }
  }

  const targetChannel =
    slaStatus === "BREACHED_ESCALATE" && input.escalationLevel !== "SEV1"
      ? TARGET_CHANNELS.SEV1
      : TARGET_CHANNELS[input.escalationLevel];

  return {
    escalationLevel: input.escalationLevel,
    slaStatus,
    elapsedMinutes: Number(elapsedMinutes.toFixed(2)),
    slaMinutes,
    remainingMinutes,
    targetChannel,
    shouldPageOnCall:
      input.escalationLevel === "SEV1" || slaStatus === "BREACHED_ESCALATE",
  };
}

/**
 * Evaluates single-incident SLA routing alongside cohort MTTD/MTTC velocity and
 * active containment-regression checks.
 */
export function routeEscalationWithVelocityAudit(input: {
  escalationLevel: IncidentEscalationLevel;
  openedAtMs: number;
  acknowledged?: boolean;
  nowMs?: number;
  policy?: IncidentSlaPolicy;
  history: readonly IncidentVelocityRecord[];
}): {
  decision: EscalationRoutingDecision;
  velocity: IncidentVelocityMetrics;
} {
  const nowMs = input.nowMs ?? Date.now();
  const decision = evaluateSlaEscalation({
    escalationLevel: input.escalationLevel,
    openedAtMs: input.openedAtMs,
    acknowledged: input.acknowledged,
    nowMs,
    policy: input.policy,
  });
  const velocity = computeIncidentVelocityStats(input.history, nowMs);
  return { decision, velocity };
}
