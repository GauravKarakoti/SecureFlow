export interface DashboardSeverityCounts {
  CRITICAL: number;
  HIGH: number;
  MEDIUM: number;
  LOW: number;
  INFO: number;
}

export interface MaterializedDashboardCounts {
  open: number;
  fixed: number;
  dismissed: number;
  total: number;
  bySeverity: DashboardSeverityCounts;
}

export interface AuthoritativeFindingRow {
  status: string;
  severity: string;
}

export interface DashboardCountDriftReport {
  driftDetected: boolean;
  invariantViolations: string[];
  deltas: {
    open: number;
    fixed: number;
    dismissed: number;
    total: number;
  };
  reconciled: MaterializedDashboardCounts;
}

function clampNonNegative(n: number): number {
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
}

function emptySeverityCounts(): DashboardSeverityCounts {
  return { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
}

/**
 * Verifies materialized dashboard summary invariants (`open + fixed + dismissed === total`,
 * `sum(bySeverity) === open`), clamps corrupted values, and reconciles against
 * authoritative finding rows.
 */
export function reconcileDashboardFindingCounts(input: {
  materialized: MaterializedDashboardCounts;
  authoritativeRows: readonly AuthoritativeFindingRow[];
}): DashboardCountDriftReport {
  const m = input.materialized;
  const invariantViolations: string[] = [];

  if (m.open < 0 || !Number.isFinite(m.open)) invariantViolations.push("NEGATIVE_OR_NAN_OPEN");
  if (m.fixed < 0 || !Number.isFinite(m.fixed)) invariantViolations.push("NEGATIVE_OR_NAN_FIXED");
  if (m.dismissed < 0 || !Number.isFinite(m.dismissed)) {
    invariantViolations.push("NEGATIVE_OR_NAN_DISMISSED");
  }
  if (m.total < 0 || !Number.isFinite(m.total)) invariantViolations.push("NEGATIVE_OR_NAN_TOTAL");

  const matOpen = clampNonNegative(m.open);
  const matFixed = clampNonNegative(m.fixed);
  const matDismissed = clampNonNegative(m.dismissed);
  const matTotal = clampNonNegative(m.total);

  if (matOpen + matFixed + matDismissed !== matTotal) {
    invariantViolations.push("STATUS_SUM_MISMATCH");
  }

  const matSevSum =
    clampNonNegative(m.bySeverity.CRITICAL) +
    clampNonNegative(m.bySeverity.HIGH) +
    clampNonNegative(m.bySeverity.MEDIUM) +
    clampNonNegative(m.bySeverity.LOW) +
    clampNonNegative(m.bySeverity.INFO);
  if (matSevSum !== matOpen) {
    invariantViolations.push("SEVERITY_BUCKET_SUM_MISMATCH");
  }

  const reconciled: MaterializedDashboardCounts = {
    open: 0,
    fixed: 0,
    dismissed: 0,
    total: 0,
    bySeverity: emptySeverityCounts(),
  };

  for (const row of input.authoritativeRows) {
    const status = row.status.trim().toUpperCase();
    const sev = row.severity.trim().toUpperCase();
    reconciled.total += 1;

    if (status === "RESOLVED" || status === "FIXED") {
      reconciled.fixed += 1;
    } else if (status === "DISMISSED" || status === "FALSE_POSITIVE" || status === "IGNORED") {
      reconciled.dismissed += 1;
    } else {
      reconciled.open += 1;
      if (
        sev === "CRITICAL" ||
        sev === "HIGH" ||
        sev === "MEDIUM" ||
        sev === "LOW" ||
        sev === "INFO"
      ) {
        reconciled.bySeverity[sev] += 1;
      } else {
        reconciled.bySeverity.INFO += 1;
      }
    }
  }

  const deltas = {
    open: reconciled.open - matOpen,
    fixed: reconciled.fixed - matFixed,
    dismissed: reconciled.dismissed - matDismissed,
    total: reconciled.total - matTotal,
  };

  const driftDetected =
    invariantViolations.length > 0 ||
    deltas.open !== 0 ||
    deltas.fixed !== 0 ||
    deltas.dismissed !== 0 ||
    deltas.total !== 0;

  return {
    driftDetected,
    invariantViolations,
    deltas,
    reconciled,
  };
}
