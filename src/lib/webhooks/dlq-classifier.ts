import type { DeadLetterEntry } from "./dlq";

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

const PERMANENT_4XX = new Set([400, 401, 403, 404, 410, 422]);
const POISON_ERROR_REGEX =
  /malformed|invalid[_ ]payload|schema[_ ]error|bad[_ ]signature|unsupported/i;

/**
 * Classify a DeadLetterEntry for safe replay or poison-pill quarantine.
 */
export function classifyDlqEntry(
  entry: Pick<
    DeadLetterEntry,
    "id" | "statusCode" | "attempts" | "failureReason" | "circuitBroken"
  >,
  options: { maxReplayAttempts?: number } = {},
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

  if (entry.statusCode !== null && PERMANENT_4XX.has(entry.statusCode)) {
    return {
      dlqId: entry.id,
      classification: "POISON_PILL_QUARANTINE",
      eligibleForReplay: false,
      recommendedDelayMs: 0,
      reason: `Permanent HTTP ${entry.statusCode} response; quarantining to prevent infinite replay.`,
    };
  }

  if (POISON_ERROR_REGEX.test(entry.failureReason)) {
    return {
      dlqId: entry.id,
      classification: "POISON_PILL_QUARANTINE",
      eligibleForReplay: false,
      recommendedDelayMs: 0,
      reason: `Non-transient failure signature: "${entry.failureReason}".`,
    };
  }

  if (entry.statusCode === 429 || entry.circuitBroken) {
    const delayMs = Math.min(300_000, 15_000 * Math.pow(2, Math.max(0, entry.attempts - 1)));
    return {
      dlqId: entry.id,
      classification: "RATE_LIMITED_BACKOFF",
      eligibleForReplay: true,
      recommendedDelayMs: delayMs,
      reason: entry.circuitBroken
        ? "Circuit breaker was open; schedule replay with backoff."
        : "Receiver rate-limited (HTTP 429); schedule replay with backoff.",
    };
  }

  return {
    dlqId: entry.id,
    classification: "TRANSIENT_REPLAYABLE",
    eligibleForReplay: true,
    recommendedDelayMs: Math.min(60_000, 2_000 * Math.pow(2, Math.max(0, entry.attempts - 1))),
    reason: `Transient delivery failure (status ${entry.statusCode ?? "network_error"}); eligible for replay.`,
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
