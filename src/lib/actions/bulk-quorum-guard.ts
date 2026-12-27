export type BulkBatchRejectionCode =
  | "EMPTY_BATCH"
  | "BATCH_LIMIT_EXCEEDED"
  | "TENANT_BOUNDARY_VIOLATION"
  | "SELF_APPROVAL_BLOCKED"
  | "QUORUM_NOT_MET"
  | "MISSING_AUDIT_REASON";

export interface BulkActionItem {
  id: string;
  tenantId: string;
}

export interface BulkBatchValidationResult<T extends BulkActionItem> {
  valid: boolean;
  code?: BulkBatchRejectionCode;
  dedupedItems: T[];
}

export interface BulkQuorumPolicyResult {
  allowed: boolean;
  code?: BulkBatchRejectionCode;
  distinctApprovers: string[];
}

export function validateBulkActionBatch<T extends BulkActionItem>(
  actorTenantId: string,
  items: readonly T[],
  maxBatchSize = 100,
): BulkBatchValidationResult<T> {
  if (!items || items.length === 0) {
    return { valid: false, code: "EMPTY_BATCH", dedupedItems: [] };
  }
  if (items.length > Math.max(1, maxBatchSize)) {
    return { valid: false, code: "BATCH_LIMIT_EXCEEDED", dedupedItems: [] };
  }

  const seen = new Set<string>();
  const dedupedItems: T[] = [];
  for (const item of items) {
    if (item.tenantId !== actorTenantId) {
      return {
        valid: false,
        code: "TENANT_BOUNDARY_VIOLATION",
        dedupedItems: [],
      };
    }
    if (!seen.has(item.id)) {
      seen.add(item.id);
      dedupedItems.push(item);
    }
  }

  return { valid: true, dedupedItems };
}

export function enforceBulkQuorumPolicy(input: {
  requesterId: string;
  approverIds: readonly string[];
  reason?: string | null;
  requiredQuorum?: number;
  minReasonLength?: number;
}): BulkQuorumPolicyResult {
  const reqId = input.requesterId.trim();
  const minReason = Math.max(0, input.minReasonLength ?? 8);
  if (minReason > 0 && (!input.reason || input.reason.trim().length < minReason)) {
    return { allowed: false, code: "MISSING_AUDIT_REASON", distinctApprovers: [] };
  }

  if (input.approverIds.some((id) => id.trim() === reqId)) {
    return { allowed: false, code: "SELF_APPROVAL_BLOCKED", distinctApprovers: [] };
  }

  const distinctApprovers = Array.from(
    new Set(input.approverIds.map((id) => id.trim()).filter(Boolean)),
  );
  const required = Math.max(1, input.requiredQuorum ?? 2);
  if (distinctApprovers.length < required) {
    return { allowed: false, code: "QUORUM_NOT_MET", distinctApprovers };
  }

  return { allowed: true, distinctApprovers };
}
