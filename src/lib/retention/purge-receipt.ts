import { createHash } from "node:crypto";
import {
  partitionRetentionCandidates,
  type LegalHoldPartitionResult,
  type LegalHoldPolicyContext,
  type PurgeCandidateRecord,
  type RetainedCandidate,
} from "./legal-hold";
import { signPurgeReceiptHmac, verifyPurgeReceiptHmac } from "./hold-purge-guard";

export interface CryptographicPurgeReceipt {
  schemaVersion: "1.0.0";
  receiptId: string;
  receiptHash: string;
  cutoffIso: string;
  generatedAtIso: string;
  purgedCount: number;
  purgedRecordIds: string[];
  heldByLegalHoldCount: number;
  otherRetainedCount: number;
  frameworks: string[];
}

export interface StagedPurgePlan<
  T extends PurgeCandidateRecord = PurgeCandidateRecord,
> extends LegalHoldPartitionResult<T> {
  heldByLegalHold: Array<RetainedCandidate<T>>;
  otherRetained: Array<RetainedCandidate<T>>;
  receipt: CryptographicPurgeReceipt;
}

export function computePurgeReceiptHash(input: {
  cutoffIso: string;
  generatedAtIso: string;
  purgedRecordIds: readonly string[];
  heldByLegalHoldCount: number;
  otherRetainedCount: number;
  frameworks: readonly string[];
}): string {
  const canonical = {
    cutoffIso: input.cutoffIso,
    generatedAtIso: input.generatedAtIso,
    purgedRecordIds: [...input.purgedRecordIds].sort(),
    heldByLegalHoldCount: input.heldByLegalHoldCount,
    otherRetainedCount: input.otherRetainedCount,
    frameworks: [...input.frameworks].sort(),
  };
  return createHash("sha256").update(JSON.stringify(canonical), "utf8").digest("hex");
}

/**
 * Partitions retention candidates into purgeable, legal-hold, and grace/compliance
 * buckets, emitting a deterministic SHA-256 purge receipt.
 */
export function buildStagedPurgePlanWithReceipt<T extends PurgeCandidateRecord>(
  candidates: readonly T[],
  cutoffDate: Date,
  context: LegalHoldPolicyContext = {},
  options: { generatedAt?: Date } = {},
): StagedPurgePlan<T> {
  const partition = partitionRetentionCandidates(candidates, cutoffDate, context);
  const heldByLegalHold = partition.retainedWithReason.filter((r) =>
    r.reasons.includes("LEGAL_HOLD_ACTIVE"),
  );
  const otherRetained = partition.retainedWithReason.filter(
    (r) => !r.reasons.includes("LEGAL_HOLD_ACTIVE"),
  );

  const purgedRecordIds = partition.eligibleForPurge.map((r) => r.id).sort();
  const cutoffIso = cutoffDate.toISOString();
  const generatedAtIso = (options.generatedAt ?? cutoffDate).toISOString();
  const frameworks = [...(context.enforcedFrameworks ?? [])].sort();

  const receiptHash = computePurgeReceiptHash({
    cutoffIso,
    generatedAtIso,
    purgedRecordIds,
    heldByLegalHoldCount: heldByLegalHold.length,
    otherRetainedCount: otherRetained.length,
    frameworks,
  });

  return {
    ...partition,
    heldByLegalHold,
    otherRetained,
    receipt: {
      schemaVersion: "1.0.0",
      receiptId: `purge-${receiptHash.slice(0, 16)}`,
      receiptHash,
      cutoffIso,
      generatedAtIso,
      purgedCount: purgedRecordIds.length,
      purgedRecordIds,
      heldByLegalHoldCount: heldByLegalHold.length,
      otherRetainedCount: otherRetained.length,
      frameworks,
    },
  };
}

export function verifyPurgeReceipt(receipt: CryptographicPurgeReceipt): boolean {
  const expected = computePurgeReceiptHash({
    cutoffIso: receipt.cutoffIso,
    generatedAtIso: receipt.generatedAtIso,
    purgedRecordIds: receipt.purgedRecordIds,
    heldByLegalHoldCount: receipt.heldByLegalHoldCount,
    otherRetainedCount: receipt.otherRetainedCount,
    frameworks: receipt.frameworks,
  });
  return expected === receipt.receiptHash && receipt.purgedCount === receipt.purgedRecordIds.length;
}

export interface SignedStagedPurgePlan<
  T extends PurgeCandidateRecord = PurgeCandidateRecord,
> extends StagedPurgePlan<T> {
  signature: string;
}

export function buildSignedPurgePlanWithReceipt<T extends PurgeCandidateRecord>(
  candidates: readonly T[],
  cutoffDate: Date,
  signingSecret: string,
  context: LegalHoldPolicyContext = {},
  options: { generatedAt?: Date } = {},
): SignedStagedPurgePlan<T> {
  const plan = buildStagedPurgePlanWithReceipt(candidates, cutoffDate, context, options);
  const signature = signPurgeReceiptHmac(plan.receipt.receiptHash, signingSecret);
  return { ...plan, signature };
}

export function verifySignedPurgeReceipt(
  receipt: CryptographicPurgeReceipt,
  signature: string,
  signingSecret: string,
): boolean {
  return (
    verifyPurgeReceipt(receipt) &&
    verifyPurgeReceiptHmac(receipt.receiptHash, signature, signingSecret)
  );
}
