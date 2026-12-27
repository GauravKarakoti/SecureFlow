import type { LifeSavingAction } from "./schemas";
import {
  calibrateAdvisoryConfidence,
  type AdvisoryConfidenceSignals,
  type CalibratedConfidenceResult,
} from "./intake-confidence-guard";

/** Below this, an action that would change something is held for a human. */
export const MIN_ACTION_CONFIDENCE = 0.5;

/** These ask nobody to change anything, so they pass at any confidence. */
const PASSIVE_ACTIONS: ReadonlyArray<LifeSavingAction["action"]> = ["MONITOR", "ALERT"];

/**
 * Downgrades a low-confidence action to MONITOR. The prompt already asks the
 * model to do this; this check applies when it does not.
 */
export function applyConfidenceThreshold(action: LifeSavingAction): LifeSavingAction {
  if (action.confidence >= MIN_ACTION_CONFIDENCE || PASSIVE_ACTIONS.includes(action.action)) {
    return action;
  }
  return {
    ...action,
    action: "MONITOR",
    rationale: `Held ${action.action}: confidence ${action.confidence} is below ${MIN_ACTION_CONFIDENCE}.`,
    metadata: {
      ...action.metadata,
      heldAction: action.action,
      heldRationale: action.rationale ?? null,
    },
  };
}

export function calibrateAndApplyAdvisoryConfidence(
  action: LifeSavingAction,
  signals: AdvisoryConfidenceSignals,
): {
  calibration: CalibratedConfidenceResult;
  action: LifeSavingAction;
} {
  const calibration = calibrateAdvisoryConfidence(signals);
  const adjusted = applyConfidenceThreshold({
    ...action,
    confidence: calibration.confidence,
  });
  return { calibration, action: adjusted };
}
