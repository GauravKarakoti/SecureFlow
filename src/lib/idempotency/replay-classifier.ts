import type { AcquireResult } from "./request-guard";

export type ReplayConflictCategory =
  | "NEW_EXECUTION"
  | "SAFE_REPLAY"
  | "IN_FLIGHT_CONFLICT"
  | "PAYLOAD_MISMATCH";

export interface IdempotencyClassificationResult<T = unknown> {
  category: ReplayConflictCategory;
  shouldExecute: boolean;
  httpStatus: number | null;
  compositeKey?: string;
  payloadHash?: string;
  replayedBody?: T;
  reason?: string;
}

/**
 * Classifies an idempotency acquisition outcome into deterministic API
 * execution semantics (`NEW_EXECUTION`, `SAFE_REPLAY`, `IN_FLIGHT_CONFLICT` 409,
 * or `PAYLOAD_MISMATCH` 422).
 */
export function classifyIdempotencyOutcome<T = unknown>(
  outcome: AcquireResult<T>,
): IdempotencyClassificationResult<T> {
  switch (outcome.outcome) {
    case "ACQUIRED":
      return {
        category: "NEW_EXECUTION",
        shouldExecute: true,
        httpStatus: null,
        compositeKey: outcome.compositeKey,
        payloadHash: outcome.payloadHash,
      };
    case "REPLAY":
      return {
        category: "SAFE_REPLAY",
        shouldExecute: false,
        httpStatus: outcome.status,
        replayedBody: outcome.body,
      };
    case "IN_FLIGHT":
      return {
        category: "IN_FLIGHT_CONFLICT",
        shouldExecute: false,
        httpStatus: 409,
        reason: outcome.reason,
      };
    case "CONFLICT":
      return {
        category: "PAYLOAD_MISMATCH",
        shouldExecute: false,
        httpStatus: 422,
        reason: outcome.reason,
      };
  }
}
