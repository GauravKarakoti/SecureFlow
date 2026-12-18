/**
 * Deterministic API-key scope-hierarchy & least-privilege permission evaluator (#2764).
 */

export interface ParsedScopeToken {
  raw: string;
  resource: string;
  action: string;
  isWildcard: boolean;
}

export interface LeastPrivilegeAuditResult {
  allowed: boolean;
  missingScopes: string[];
  overPrivilegedWildcards: string[];
  excessScopes: string[];
  leastPrivilegeCompliant: boolean;
}

const ACTION_HIERARCHY: Record<string, number> = {
  read: 1,
  write: 2,
  admin: 3,
  "*": 4,
};

export function parseScopeToken(rawScope: string): ParsedScopeToken | null {
  const normalized = rawScope.trim().toLowerCase();
  if (!normalized) return null;

  if (normalized === "*") {
    return { raw: rawScope, resource: "*", action: "*", isWildcard: true };
  }

  const colonIdx = normalized.indexOf(":");
  if (colonIdx <= 0 || colonIdx === normalized.length - 1) return null;

  const resource = normalized.slice(0, colonIdx);
  const action = normalized.slice(colonIdx + 1);
  return {
    raw: rawScope,
    resource,
    action,
    isWildcard: resource === "*" || resource === "admin" || action === "*",
  };
}

function scopeSatisfies(granted: ParsedScopeToken, required: ParsedScopeToken): boolean {
  if (granted.resource === "*" || (granted.resource === "admin" && granted.action === "*")) {
    return true;
  }
  if (granted.resource !== required.resource) return false;
  if (granted.action === "*") return true;

  const grantedRank = ACTION_HIERARCHY[granted.action] ?? 0;
  const requiredRank = ACTION_HIERARCHY[required.action] ?? 0;
  if (grantedRank > 0 && requiredRank > 0) {
    return grantedRank >= requiredRank;
  }
  return granted.action === required.action;
}

export function evaluateLeastPrivilegeScopes(input: {
  grantedScopes: readonly string[];
  requiredScopes: readonly string[];
  allowWildcards?: boolean;
}): LeastPrivilegeAuditResult {
  const allowWildcards = input.allowWildcards ?? false;
  const parsedGranted = input.grantedScopes
    .map(parseScopeToken)
    .filter((t): t is ParsedScopeToken => t !== null);
  const parsedRequired = input.requiredScopes
    .map(parseScopeToken)
    .filter((t): t is ParsedScopeToken => t !== null);

  const missingScopes: string[] = [];
  for (const req of parsedRequired) {
    const satisfied = parsedGranted.some((g) => scopeSatisfies(g, req));
    if (!satisfied) {
      missingScopes.push(`${req.resource}:${req.action}`);
    }
  }

  const overPrivilegedWildcards = parsedGranted
    .filter((g) => g.isWildcard)
    .map((g) => g.raw);

  const excessScopes = parsedGranted
    .filter((g) => !parsedRequired.some((req) => scopeSatisfies(g, req)))
    .map((g) => g.raw);

  const wildcardViolation = !allowWildcards && overPrivilegedWildcards.length > 0;
  const allowed = missingScopes.length === 0 && !wildcardViolation;
  const leastPrivilegeCompliant =
    allowed && overPrivilegedWildcards.length === 0 && excessScopes.length === 0;

  return {
    allowed,
    missingScopes,
    overPrivilegedWildcards,
    excessScopes,
    leastPrivilegeCompliant,
  };
}
