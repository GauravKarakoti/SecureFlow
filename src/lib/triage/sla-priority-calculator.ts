/**
 * Deterministic SLA-breach escalation & finding-aging priority calculator (#2760).
 */

export type PrioritySlaSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export type SlaBreachStatus = "EXEMPT" | "ON_TRACK" | "AT_RISK" | "BREACHED";

export interface SlaPriorityInput {
  id: string;
  severity: PrioritySlaSeverity;
  status: string;
  createdAt: Date | string;
  customBudgetHours?: number;
}

export interface SlaPriorityResult {
  id: string;
  severity: PrioritySlaSeverity;
  breachStatus: SlaBreachStatus;
  dueAt: string;
  elapsedHours: number;
  remainingHours: number;
  remainingBudgetPct: number;
  priorityScore: number;
}

const DEFAULT_HOURS_BY_SEVERITY: Record<PrioritySlaSeverity, number> = {
  CRITICAL: 24,
  HIGH: 72,
  MEDIUM: 336,
  LOW: 720,
  INFO: 2160,
};

const SEVERITY_WEIGHT: Record<PrioritySlaSeverity, number> = {
  CRITICAL: 40,
  HIGH: 30,
  MEDIUM: 20,
  LOW: 10,
  INFO: 5,
};

const EXEMPT_STATUSES = new Set([
  "RESOLVED",
  "FIXED",
  "FALSE_POSITIVE",
  "WONT_FIX",
  "IGNORED",
  "ACCEPTED_RISK",
  "SUPPRESSED",
]);

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

export function calculateSlaPriority(
  input: SlaPriorityInput,
  now: Date = new Date(),
): SlaPriorityResult {
  const createdMs = new Date(input.createdAt).getTime();
  const budgetHours =
    typeof input.customBudgetHours === "number" && input.customBudgetHours > 0
      ? input.customBudgetHours
      : DEFAULT_HOURS_BY_SEVERITY[input.severity];

  const dueAt = new Date(createdMs + budgetHours * 3_600_000).toISOString();
  const elapsedHours = Math.max(0, round2((now.getTime() - createdMs) / 3_600_000));
  const remainingHours = round2(budgetHours - elapsedHours);
  const remainingBudgetPct = round2(
    Math.max(0, Math.min(100, (remainingHours / budgetHours) * 100)),
  );

  const normalizedStatus = input.status.trim().toUpperCase();
  if (EXEMPT_STATUSES.has(normalizedStatus)) {
    return {
      id: input.id,
      severity: input.severity,
      breachStatus: "EXEMPT",
      dueAt,
      elapsedHours,
      remainingHours,
      remainingBudgetPct,
      priorityScore: 0,
    };
  }

  const ratio = elapsedHours / budgetHours;
  const breachStatus: SlaBreachStatus =
    ratio >= 1 ? "BREACHED" : ratio >= 0.75 ? "AT_RISK" : "ON_TRACK";

  const statusBoost =
    breachStatus === "BREACHED" ? 45 : breachStatus === "AT_RISK" ? 25 : 5;
  const agingBoost = Math.min(15, Math.round(ratio * 10));
  const priorityScore = Math.min(
    100,
    SEVERITY_WEIGHT[input.severity] + statusBoost + agingBoost,
  );

  return {
    id: input.id,
    severity: input.severity,
    breachStatus,
    dueAt,
    elapsedHours,
    remainingHours,
    remainingBudgetPct,
    priorityScore,
  };
}

export function rankFindingsBySlaPriority(
  inputs: readonly SlaPriorityInput[],
  now: Date = new Date(),
): SlaPriorityResult[] {
  return inputs
    .map((item) => calculateSlaPriority(item, now))
    .sort(
      (a, b) =>
        b.priorityScore - a.priorityScore ||
        a.remainingHours - b.remainingHours ||
        a.id.localeCompare(b.id),
    );
}
