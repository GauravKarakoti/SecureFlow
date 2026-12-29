import type { DeadLetterEntry } from "./dlq";
import {
  classifyWebhookHttpStatusForDlq,
  computeDeterministicJitteredBackoffDelay,
  verifyBackoffScheduleInvariants,
  type BackoffScheduleVerificationResult,
} from "./dlq-jitter-guard";

/**
 * Deterministic DLQ Replay Classifier & Poison-Pill Quarantine Evaluator (#2378)
 */

export type DlqReplayClassification =
  "TRANSIENT_REPLAYABLE" | "RATE_LIMITED_BACKOFF" | "POISON_PILL_QUARANTINE";

export interface DlqClassificationDecision {
  dlqId: string;
  classification: DlqReplayClassification;
  eligibleForReplay: boolean;
  recommendedDelayMs: number;
  reason: string;
}

/**
 * Classify a DeadLetterEntry for safe replay or poison-pill quarantine.
 */
export function classifyDlqEntry(
  entry: Pick<
    DeadLetterEntry,
    "id" | "statusCode" | "attempts" | "failureReason" | "circuitBroken"
  >,
  options: { maxReplayAttempts?: number; jitterRatio?: number; seedKey?: string } = {},
): DlqClassificationDecision {
  const maxReplayAttempts = Math.max(1, options.maxReplayAttempts ?? 5);

  if (entry.attempts >= maxReplayAttempts) {
    return {
      dlqId: entry.id,
      classification: "POISON_PILL_QUARANTINE",
      eligibleForReplay: false,
      recommendedDelayMs: 0,
      reason: `Exceeded max replay ceiling (${entry.attempts}/${maxReplayAttempts} attempts).`,
    };
  }

  const verdict = classifyWebhookHttpStatusForDlq({
    statusCode: entry.statusCode,
    failureReason: entry.failureReason,
    circuitBroken: entry.circuitBroken,
  });

  if (verdict.quarantine) {
    return {
      dlqId: entry.id,
      classification: "POISON_PILL_QUARANTINE",
      eligibleForReplay: false,
      recommendedDelayMs: 0,
      reason: verdict.reason,
    };
  }

  const isRateLimitedOrCircuit =
    verdict.bucket === "RATE_LIMITED_429" || verdict.bucket === "CIRCUIT_BROKEN";

  const delayMs = computeDeterministicJitteredBackoffDelay({
    attemptCount: Math.max(1, entry.attempts),
    baseDelayMs: isRateLimitedOrCircuit ? 15_000 : 2_000,
    maxDelayMs: isRateLimitedOrCircuit ? 300_000 : 60_000,
    jitterRatio: options.jitterRatio ?? 0,
    seedKey: options.seedKey ?? entry.id,
  });

  return {
    dlqId: entry.id,
    classification: isRateLimitedOrCircuit ? "RATE_LIMITED_BACKOFF" : "TRANSIENT_REPLAYABLE",
    eligibleForReplay: true,
    recommendedDelayMs: delayMs,
    reason: verdict.reason,
  };
}

/**
 * Partition a batch of DLQ entries into replayable vs quarantined buckets.
 */
export function partitionDlqBatch(
  entries: readonly DeadLetterEntry[],
  options: { maxReplayAttempts?: number } = {},
): {
  replayable: DeadLetterEntry[];
  quarantined: Array<{ entry: DeadLetterEntry; decision: DlqClassificationDecision }>;
} {
  const replayable: DeadLetterEntry[] = [];
  const quarantined: Array<{ entry: DeadLetterEntry; decision: DlqClassificationDecision }> = [];

  for (const entry of entries) {
    const decision = classifyDlqEntry(entry, options);
    if (decision.eligibleForReplay) {
      replayable.push(entry);
    } else {
      quarantined.push({ entry, decision });
    }
  }

  return { replayable, quarantined };
}

/**
 * Generates and verifies a bounded replay delay schedule for remaining attempts
 * of a DLQ entry.
 */
export function planDlqReplaySchedule(
  entry: Pick<
    DeadLetterEntry,
    "id" | "statusCode" | "attempts" | "failureReason" | "circuitBroken"
  >,
  options: { maxReplayAttempts?: number; jitterRatio?: number } = {},
): {
  scheduleMs: number[];
  verification: BackoffScheduleVerificationResult;
} {
  const maxReplayAttempts = Math.max(1, options.maxReplayAttempts ?? 5);
  const scheduleMs: number[] = [];

  for (let attempt = Math.max(1, entry.attempts); attempt < maxReplayAttempts; attempt++) {
    const decision = classifyDlqEntry(
      { ...entry, attempts: attempt },
      { maxReplayAttempts, jitterRatio: options.jitterRatio ?? 0.15, seedKey: entry.id },
    );
    if (!decision.eligibleForReplay) break;
    scheduleMs.push(decision.recommendedDelayMs);
  }

  const verification = verifyBackoffScheduleInvariants(scheduleMs, {
    minDelayMs: 500,
    maxDelayMs: 300_000,
  });

  return { scheduleMs, verification };
}
