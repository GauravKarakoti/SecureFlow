export interface AlertCooldownEntry {
  lastSentAtMs: number;
  lastSeverityRank: number;
}

export interface CoalesceDecision {
  allowed: boolean;
  reason: "FIRST_ALERT" | "COOLDOWN_EXPIRED" | "SEVERITY_ESCALATED" | "SUPPRESSED_COOLDOWN";
  suppressedRemainingMs: number;
}

const SEV_RANK: Record<string, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1,
};

function severityRankOf(sev: string): number {
  return SEV_RANK[sev.trim().toUpperCase()] ?? 2;
}

export class AlertCooldownCoalescer {
  private readonly cooldownMs: number;
  private readonly state = new Map<string, AlertCooldownEntry>();

  constructor(cooldownMs = 5 * 60_000) {
    this.cooldownMs = Math.max(1_000, cooldownMs);
  }

  evaluate(
    channelId: string,
    dedupKey: string,
    severity: string,
    nowMs = Date.now(),
  ): CoalesceDecision {
    const key = `${channelId}\0${dedupKey}`;
    const rank = severityRankOf(severity);
    const existing = this.state.get(key);

    if (!existing) {
      this.state.set(key, { lastSentAtMs: nowMs, lastSeverityRank: rank });
      return { allowed: true, reason: "FIRST_ALERT", suppressedRemainingMs: 0 };
    }

    const elapsed = nowMs - existing.lastSentAtMs;
    if (elapsed >= this.cooldownMs) {
      this.state.set(key, { lastSentAtMs: nowMs, lastSeverityRank: rank });
      return { allowed: true, reason: "COOLDOWN_EXPIRED", suppressedRemainingMs: 0 };
    }

    if (rank > existing.lastSeverityRank) {
      this.state.set(key, { lastSentAtMs: nowMs, lastSeverityRank: rank });
      return { allowed: true, reason: "SEVERITY_ESCALATED", suppressedRemainingMs: 0 };
    }

    return {
      allowed: false,
      reason: "SUPPRESSED_COOLDOWN",
      suppressedRemainingMs: Math.max(0, this.cooldownMs - elapsed),
    };
  }

  clear(): void {
    this.state.clear();
  }
}

export function resolveRoutingTierForSeverity(severity: string): "IMMEDIATE" | "DIGEST" {
  const rank = severityRankOf(severity);
  return rank >= 4 ? "IMMEDIATE" : "DIGEST";
}
