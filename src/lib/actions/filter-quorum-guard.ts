import {
  enforceBulkQuorumPolicy,
  validateBulkActionBatch,
  type BulkActionItem,
  type BulkBatchRejectionCode,
} from "./bulk-quorum-guard";

export interface BoundedSavedViewFilters {
  severity?: string[];
  confidence?: string[];
  type?: string[];
  status?: string[];
  category?: string[];
  repositoryId?: string;
  search?: string;
  from?: string;
  to?: string;
  sort?: string;
  expiring?: string;
  assignee?: string;
}

export type TriageQuorumRejectionCode =
  | "SELF_APPROVAL_FORBIDDEN"
  | "INSUFFICIENT_APPROVER_ROLE"
  | "MISSING_ACTORS";

export interface TriageApprovalQuorumInput {
  requesterId: string;
  approverId: string;
  approverRole: string;
  severity: string;
  status: string;
}

export interface TriageApprovalQuorumResult {
  approved: boolean;
  requiresQuorum: boolean;
  rejectionCode: TriageQuorumRejectionCode | null;
}

const ALLOWED_SEVERITIES = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]);
const ALLOWED_CONFIDENCE = new Set(["HIGH", "MEDIUM", "LOW"]);
const ALLOWED_STATUSES = new Set([
  "OPEN",
  "DISMISSED",
  "RESOLVED",
  "FALSE_POSITIVE",
  "IGNORED",
]);
const ALLOWED_SORTS = new Set([
  "newest",
  "oldest",
  "severity",
  "severity_desc",
  "severity_asc",
]);
const QUORUM_SENSITIVE_SEVERITIES = new Set(["CRITICAL", "HIGH"]);
const QUORUM_DISMISS_STATUSES = new Set(["DISMISSED", "FALSE_POSITIVE", "IGNORED"]);
const ELIGIBLE_APPROVER_ROLES = new Set(["OWNER", "ADMIN", "TRIAGER"]);

function sanitizeAllowedTokens(
  raw: unknown,
  allowed: ReadonlySet<string> | null,
  maxItems: number,
): string[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const deduped: string[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (typeof item !== "string") continue;
    const normalized = allowed ? item.trim().toUpperCase() : item.trim();
    if (!normalized) continue;
    if (allowed && !allowed.has(normalized)) continue;
    if (!seen.has(normalized)) {
      seen.add(normalized);
      deduped.push(normalized);
      if (deduped.length >= maxItems) break;
    }
  }
  return deduped.length > 0 ? deduped : undefined;
}

/**
 * Normalizes saved-view filter payloads to allowed enum values, bounded array
 * lengths, and sanitized strings, stripping unrecognized keys.
 */
export function normalizeBoundedSavedViewFilters(
  filters: Record<string, unknown> = {},
  options: { maxArrayItems?: number } = {},
): BoundedSavedViewFilters {
  const maxItems = Math.max(1, Math.min(25, options.maxArrayItems ?? 10));
  const out: BoundedSavedViewFilters = {};

  const severity = sanitizeAllowedTokens(filters.severity, ALLOWED_SEVERITIES, maxItems);
  if (severity) out.severity = severity;

  const confidence = sanitizeAllowedTokens(filters.confidence, ALLOWED_CONFIDENCE, maxItems);
  if (confidence) out.confidence = confidence;

  const status = sanitizeAllowedTokens(filters.status, ALLOWED_STATUSES, maxItems);
  if (status) out.status = status;

  const type = sanitizeAllowedTokens(filters.type, null, maxItems);
  if (type) out.type = type;

  const category = sanitizeAllowedTokens(filters.category, null, maxItems);
  if (category) out.category = category;

  if (typeof filters.repositoryId === "string" && filters.repositoryId.trim()) {
    out.repositoryId = filters.repositoryId.trim().slice(0, 128);
  }
  if (typeof filters.search === "string" && filters.search.trim()) {
    out.search = filters.search.trim().slice(0, 200);
  }
  if (typeof filters.from === "string" && /^\d{4}-\d{2}-\d{2}$/.test(filters.from.trim())) {
    out.from = filters.from.trim();
  }
  if (typeof filters.to === "string" && /^\d{4}-\d{2}-\d{2}$/.test(filters.to.trim())) {
    out.to = filters.to.trim();
  }
  if (typeof filters.sort === "string" && ALLOWED_SORTS.has(filters.sort.trim().toLowerCase())) {
    out.sort = filters.sort.trim().toLowerCase();
  }
  if (typeof filters.expiring === "string" && filters.expiring.trim()) {
    out.expiring = filters.expiring.trim().slice(0, 32);
  }
  if (typeof filters.assignee === "string" && filters.assignee.trim()) {
    out.assignee = filters.assignee.trim().slice(0, 128);
  }

  return out;
}

/**
 * Enforces two-person quorum and approver-role eligibility on CRITICAL/HIGH
 * triage dismissals so requesters cannot self-approve sensitive suppressions.
 */
export function evaluateTriageApprovalQuorum(
  input: TriageApprovalQuorumInput,
): TriageApprovalQuorumResult {
  const sev = input.severity.trim().toUpperCase();
  const status = input.status.trim().toUpperCase();
  const requiresQuorum =
    QUORUM_SENSITIVE_SEVERITIES.has(sev) && QUORUM_DISMISS_STATUSES.has(status);

  if (!requiresQuorum) {
    return { approved: true, requiresQuorum: false, rejectionCode: null };
  }

  const reqId = input.requesterId.trim();
  const appId = input.approverId.trim();
  if (!reqId || !appId) {
    return { approved: false, requiresQuorum: true, rejectionCode: "MISSING_ACTORS" };
  }
  if (reqId === appId) {
    return {
      approved: false,
      requiresQuorum: true,
      rejectionCode: "SELF_APPROVAL_FORBIDDEN",
    };
  }

  const role = input.approverRole.trim().toUpperCase();
  if (!ELIGIBLE_APPROVER_ROLES.has(role)) {
    return {
      approved: false,
      requiresQuorum: true,
      rejectionCode: "INSUFFICIENT_APPROVER_ROLE",
    };
  }

  return { approved: true, requiresQuorum: true, rejectionCode: null };
}

export function validateAndEnforceBulkQuorum<T extends BulkActionItem>(input: {
  actorTenantId: string;
  requesterId: string;
  approverIds: readonly string[];
  reason?: string | null;
  items: readonly T[];
  maxBatchSize?: number;
  requiredQuorum?: number;
}): {
  allowed: boolean;
  code?: BulkBatchRejectionCode;
  dedupedCount: number;
  distinctApprovers: string[];
} {
  const batch = validateBulkActionBatch(input.actorTenantId, input.items, input.maxBatchSize);
  if (!batch.valid) {
    return { allowed: false, code: batch.code, dedupedCount: 0, distinctApprovers: [] };
  }
  const quorum = enforceBulkQuorumPolicy({
    requesterId: input.requesterId,
    approverIds: input.approverIds,
    reason: input.reason,
    requiredQuorum: input.requiredQuorum,
  });
  return {
    allowed: quorum.allowed,
    code: quorum.code,
    dedupedCount: batch.dedupedItems.length,
    distinctApprovers: quorum.distinctApprovers,
  };
}
