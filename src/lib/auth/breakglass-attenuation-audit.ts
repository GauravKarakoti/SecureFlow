export type BreakGlassRejectionCode =
  | "SELF_APPROVAL_DENIED"
  | "MISSING_TICKET_REF"
  | "INSUFFICIENT_JUSTIFICATION"
  | "INVALID_TTL"
  | "TTL_EXCEEDS_CEILING"
  | "INVALID_ROLE_TARGET"
  | "GRANT_EXPIRED";

export interface EvaluateBreakGlassInput {
  requesterId: string;
  approverId: string;
  baselineRole: string;
  targetRole: string;
  ticketRef: string;
  justification: string;
  requestedTtlMs: number;
  maxAllowedTtlMs?: number;
  minJustificationLength?: number;
  grantedAtMs?: number;
  nowMs?: number;
}

export interface BreakGlassElevationDecision {
  approved: boolean;
  active: boolean;
  baselineRole: string;
  targetRole: string;
  effectiveRole: string;
  revertedToBaseline: boolean;
  expiresAtMs: number | null;
  remainingMs: number;
  rejectionReasons: BreakGlassRejectionCode[];
  reasons: string[];
}

export interface AuditTokenScopeAttenuationInput {
  parentScopes: readonly string[];
  requestedScopes: readonly string[];
  validScopeCatalog?: readonly string[];
}

export interface TokenScopeAttenuationAuditResult {
  clean: boolean;
  grantedScopes: string[];
  droppedFromParentScopes: string[];
  deniedEscalationScopes: string[];
  unrecognizedScopes: string[];
}

const DEFAULT_MAX_BREAKGLASS_TTL_MS = 4 * 60 * 60 * 1000;
const DEFAULT_MIN_JUSTIFICATION_LENGTH = 15;

const ROLE_HIERARCHY_RANK: Readonly<Record<string, number>> = {
  VIEWER: 1,
  MEMBER: 1,
  TRIAGER: 2,
  OPERATOR: 2,
  SECURITY_LEAD: 3,
  ADMIN: 4,
  OWNER: 5,
};

function normalizeRoleName(raw: string): string {
  return String(raw ?? "")
    .trim()
    .toUpperCase();
}

function stripRepoScopePrefix(scope: string): { scopedRepo: string | null; actionScope: string } {
  const match = /^repo:([^:]+):(.+)$/.exec(scope);
  if (!match) {
    return { scopedRepo: null, actionScope: scope };
  }
  return { scopedRepo: match[1]!, actionScope: match[2]! };
}

/**
 * Evaluates a time-boxed P0 break-glass privilege elevation request under strict
 * dual-control separation of duties (`requesterId !== approverId`), ticket
 * traceability, TTL ceilings, and automatic reversion back to `baselineRole` on expiry.
 */
export function evaluateBreakGlassRoleElevation(
  input: EvaluateBreakGlassInput,
): BreakGlassElevationDecision {
  const nowMs =
    typeof input.nowMs === "number" && Number.isFinite(input.nowMs) ? input.nowMs : Date.now();
  const grantedAtMs =
    typeof input.grantedAtMs === "number" && Number.isFinite(input.grantedAtMs)
      ? input.grantedAtMs
      : nowMs;
  const maxAllowedTtlMs = Math.max(
    60_000,
    Math.floor(input.maxAllowedTtlMs ?? DEFAULT_MAX_BREAKGLASS_TTL_MS),
  );
  const minJustificationLen = Math.max(
    4,
    Math.floor(input.minJustificationLength ?? DEFAULT_MIN_JUSTIFICATION_LENGTH),
  );

  const rejectionReasons: BreakGlassRejectionCode[] = [];
  const reasons: string[] = [];

  const requester = String(input.requesterId ?? "")
    .trim()
    .toLowerCase();
  const approver = String(input.approverId ?? "")
    .trim()
    .toLowerCase();
  if (!requester || !approver || requester === approver) {
    rejectionReasons.push("SELF_APPROVAL_DENIED");
    reasons.push(
      "Dual-control approval requires two distinct non-empty requester and approver IDs.",
    );
  }

  const ticketRef = String(input.ticketRef ?? "").trim();
  if (!ticketRef || ticketRef.length < 3) {
    rejectionReasons.push("MISSING_TICKET_REF");
    reasons.push("A valid incident ticket reference (e.g. INC-1234) is mandatory.");
  }

  const justification = String(input.justification ?? "").trim();
  if (justification.length < minJustificationLen) {
    rejectionReasons.push("INSUFFICIENT_JUSTIFICATION");
    reasons.push(`Break-glass justification must be at least ${minJustificationLen} characters.`);
  }

  const requestedTtlMs = Number(input.requestedTtlMs);
  if (!Number.isFinite(requestedTtlMs) || requestedTtlMs <= 0) {
    rejectionReasons.push("INVALID_TTL");
    reasons.push("Break-glass TTL must be a positive duration in milliseconds.");
  } else if (requestedTtlMs > maxAllowedTtlMs) {
    rejectionReasons.push("TTL_EXCEEDS_CEILING");
    reasons.push(
      `Requested TTL (${requestedTtlMs}ms) exceeds max allowed emergency ceiling (${maxAllowedTtlMs}ms).`,
    );
  }

  const baselineRole = normalizeRoleName(input.baselineRole);
  const targetRole = normalizeRoleName(input.targetRole);
  const baselineRank = ROLE_HIERARCHY_RANK[baselineRole];
  const targetRank = ROLE_HIERARCHY_RANK[targetRole];
  if (baselineRank === undefined || targetRank === undefined || targetRank < baselineRank) {
    rejectionReasons.push("INVALID_ROLE_TARGET");
    reasons.push(`Invalid break-glass role transition '${baselineRole}' -> '${targetRole}'.`);
  }

  const validTtl = Number.isFinite(requestedTtlMs) && requestedTtlMs > 0;
  const expiresAtMs = validTtl ? grantedAtMs + Math.floor(requestedTtlMs) : null;
  const expired = expiresAtMs !== null && nowMs >= expiresAtMs;

  if (expired) {
    rejectionReasons.push("GRANT_EXPIRED");
    reasons.push("Break-glass elevation grant has expired; reverting to baseline role.");
  }

  const structuralApproved = rejectionReasons.filter((r) => r !== "GRANT_EXPIRED").length === 0;
  const active = rejectionReasons.length === 0;
  const effectiveRole = active ? targetRole : baselineRole;

  return {
    approved: structuralApproved,
    active,
    baselineRole,
    targetRole,
    effectiveRole,
    revertedToBaseline: expired || !active,
    expiresAtMs,
    remainingMs: expiresAtMs !== null ? Math.max(0, expiresAtMs - nowMs) : 0,
    rejectionReasons,
    reasons,
  };
}

/**
 * Computes a parent-vs-requested child token scope attenuation diff cleanly,
 * separating attenuated granted scopes from dropped parent capabilities, denied
 * privilege escalations, and unrecognized/wildcard scopes (`*`).
 */
export function auditTokenScopeAttenuation(
  input: AuditTokenScopeAttenuationInput,
): TokenScopeAttenuationAuditResult {
  const parentScopes = Array.from(new Set(input.parentScopes.map((s) => s.trim()).filter(Boolean)));
  const requestedScopes = Array.from(
    new Set(input.requestedScopes.map((s) => s.trim()).filter(Boolean)),
  );
  const parentSet = new Set(parentScopes);
  const catalogSet = input.validScopeCatalog
    ? new Set(input.validScopeCatalog.map((s) => s.trim()).filter(Boolean))
    : null;

  const grantedScopes: string[] = [];
  const deniedEscalationScopes: string[] = [];
  const unrecognizedScopes: string[] = [];

  for (const reqScope of requestedScopes) {
    if (reqScope === "*" || reqScope.endsWith(":*")) {
      unrecognizedScopes.push(reqScope);
      continue;
    }

    const { actionScope } = stripRepoScopePrefix(reqScope);
    if (catalogSet && !catalogSet.has(reqScope) && !catalogSet.has(actionScope)) {
      unrecognizedScopes.push(reqScope);
      continue;
    }

    const coveredByParent =
      parentSet.has(reqScope) || (actionScope !== reqScope && parentSet.has(actionScope));

    if (!coveredByParent) {
      deniedEscalationScopes.push(reqScope);
      continue;
    }

    grantedScopes.push(reqScope);
  }

  const grantedSet = new Set(grantedScopes);
  const droppedFromParentScopes = parentScopes.filter((parentScope) => {
    if (grantedSet.has(parentScope)) return false;
    return !grantedScopes.some((g) => stripRepoScopePrefix(g).actionScope === parentScope);
  });

  return {
    clean: deniedEscalationScopes.length === 0 && unrecognizedScopes.length === 0,
    grantedScopes,
    droppedFromParentScopes,
    deniedEscalationScopes,
    unrecognizedScopes,
  };
}
