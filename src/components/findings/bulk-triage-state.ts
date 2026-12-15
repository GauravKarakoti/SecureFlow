/**
 * Interactive findings bulk-triage state machine with range selection,
 * transition validation, and optimistic rollback (#2787).
 */

export type BulkTriageStatus =
  | "OPEN"
  | "IN_REVIEW"
  | "RESOLVED"
  | "FALSE_POSITIVE"
  | "ACCEPTED_RISK";

export interface TriageCandidate {
  id: string;
  severity: string;
  status: string;
}

export interface BulkTriageState {
  selectedIds: string[];
  lastSelectedId: string | null;
  statusesById: Record<string, string>;
  previousSnapshot: Record<string, string> | null;
  validationError: string | null;
  isSubmitting: boolean;
}

export type BulkTriageAction =
  | { type: "TOGGLE_SELECT"; id: string }
  | { type: "RANGE_SELECT"; targetId: string; orderedIds: readonly string[] }
  | { type: "SELECT_ALL"; orderedIds: readonly string[] }
  | { type: "CLEAR_SELECTION" }
  | { type: "BEGIN_OPTIMISTIC_UPDATE"; targetStatus: BulkTriageStatus }
  | { type: "COMMIT_UPDATE" }
  | { type: "ROLLBACK_UPDATE"; errorMessage: string }
  | { type: "SYNC_STATUSES"; statusesById: Record<string, string> };

export function createInitialBulkTriageState(
  statusesById: Record<string, string> = {},
): BulkTriageState {
  return {
    selectedIds: [],
    lastSelectedId: null,
    statusesById: { ...statusesById },
    previousSnapshot: null,
    validationError: null,
    isSubmitting: false,
  };
}

export function validateBulkTriageTransition(input: {
  targetStatus: BulkTriageStatus;
  selectedFindings: readonly TriageCandidate[];
  reason?: string;
}): { valid: boolean; error: string | null } {
  if (input.selectedFindings.length === 0) {
    return { valid: false, error: "Select at least one finding to triage." };
  }

  const requiresReason =
    input.targetStatus === "FALSE_POSITIVE" ||
    input.targetStatus === "ACCEPTED_RISK";

  const hasHighOrCritical = input.selectedFindings.some((f) => {
    const sev = f.severity.toUpperCase();
    return sev === "CRITICAL" || sev === "HIGH";
  });

  if (requiresReason && hasHighOrCritical) {
    const trimmed = (input.reason ?? "").trim();
    if (trimmed.length < 8) {
      return {
        valid: false,
        error: `Marking CRITICAL/HIGH findings as ${input.targetStatus} requires a justification of at least 8 characters.`,
      };
    }
  }

  return { valid: true, error: null };
}

export function bulkTriageReducer(
  state: BulkTriageState,
  action: BulkTriageAction,
): BulkTriageState {
  switch (action.type) {
    case "TOGGLE_SELECT": {
      const exists = state.selectedIds.includes(action.id);
      const selectedIds = exists
        ? state.selectedIds.filter((id) => id !== action.id)
        : [...state.selectedIds, action.id];
      return {
        ...state,
        selectedIds,
        lastSelectedId: action.id,
        validationError: null,
      };
    }
    case "RANGE_SELECT": {
      const anchor = state.lastSelectedId;
      if (!anchor) {
        return bulkTriageReducer(state, {
          type: "TOGGLE_SELECT",
          id: action.targetId,
        });
      }
      const a = action.orderedIds.indexOf(anchor);
      const b = action.orderedIds.indexOf(action.targetId);
      if (a === -1 || b === -1) {
        return bulkTriageReducer(state, {
          type: "TOGGLE_SELECT",
          id: action.targetId,
        });
      }
      const [start, end] = a <= b ? [a, b] : [b, a];
      const range = action.orderedIds.slice(start, end + 1);
      const merged = Array.from(new Set([...state.selectedIds, ...range]));
      return {
        ...state,
        selectedIds: merged,
        lastSelectedId: action.targetId,
        validationError: null,
      };
    }
    case "SELECT_ALL":
      return {
        ...state,
        selectedIds: [...action.orderedIds],
        validationError: null,
      };
    case "CLEAR_SELECTION":
      return {
        ...state,
        selectedIds: [],
        lastSelectedId: null,
        validationError: null,
      };
    case "BEGIN_OPTIMISTIC_UPDATE": {
      const snapshot = { ...state.statusesById };
      const next = { ...state.statusesById };
      for (const id of state.selectedIds) {
        next[id] = action.targetStatus;
      }
      return {
        ...state,
        statusesById: next,
        previousSnapshot: snapshot,
        isSubmitting: true,
        validationError: null,
      };
    }
    case "COMMIT_UPDATE":
      return {
        ...state,
        previousSnapshot: null,
        isSubmitting: false,
        selectedIds: [],
      };
    case "ROLLBACK_UPDATE":
      return {
        ...state,
        statusesById: state.previousSnapshot ?? state.statusesById,
        previousSnapshot: null,
        isSubmitting: false,
        validationError: action.errorMessage,
      };
    case "SYNC_STATUSES":
      return {
        ...state,
        statusesById: { ...action.statusesById },
      };
  }
}
