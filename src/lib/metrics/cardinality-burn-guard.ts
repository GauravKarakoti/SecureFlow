export type BurnRateAlertLevel = "HEALTHY" | "SLOW_BURN_WARN" | "FAST_BURN_PAGE";

export interface SliBurnRateEvaluation {
  alertLevel: BurnRateAlertLevel;
  burnRate: number;
  errorRate: number;
  errorBudgetRatio: number;
  consumedBudgetFraction: number;
}

export function evaluateSliBurnRate(input: {
  goodEvents: number;
  totalEvents: number;
  sloTarget: number; // e.g., 0.999
  windowHours?: number;
  sloPeriodHours?: number; // default 30d = 720h
}): SliBurnRateEvaluation {
  const total = Math.max(0, input.totalEvents);
  const good = Math.max(0, Math.min(total, input.goodEvents));
  const sloTarget = Math.min(0.99999, Math.max(0.5, input.sloTarget));
  const errorBudgetRatio = Number((1 - sloTarget).toFixed(6));

  if (total === 0) {
    return {
      alertLevel: "HEALTHY",
      burnRate: 0,
      errorRate: 0,
      errorBudgetRatio,
      consumedBudgetFraction: 0,
    };
  }

  const bad = total - good;
  const errorRate = Number((bad / total).toFixed(6));
  const burnRate = Number((errorRate / Math.max(1e-9, errorBudgetRatio)).toFixed(2));
  const windowHours = Math.max(0.01, input.windowHours ?? 1);
  const periodHours = Math.max(1, input.sloPeriodHours ?? 720);
  const consumedBudgetFraction = Number(
    ((burnRate * windowHours) / periodHours).toFixed(4),
  );

  let alertLevel: BurnRateAlertLevel = "HEALTHY";
  if (burnRate >= 14.4) {
    alertLevel = "FAST_BURN_PAGE";
  } else if (burnRate >= 2.0) {
    alertLevel = "SLOW_BURN_WARN";
  }

  return {
    alertLevel,
    burnRate,
    errorRate,
    errorBudgetRatio,
    consumedBudgetFraction,
  };
}
