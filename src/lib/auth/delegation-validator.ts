import { getUserRole, ROLE_PERMISSIONS, type InstallationRole } from "./permissions";
import { attenuateScopes } from "./scope-attenuation";
import {
  verifyDelegationChain,
  type ChainVerificationOptions,
  type ChainVerificationResult,
  type DelegationHop,
} from "./attenuated-chain-guard";
import {
  auditTokenScopeAttenuation,
  type TokenScopeAttenuationAuditResult,
} from "./breakglass-attenuation-audit";

export type DelegationRejectionCode =
  | "PARENT_EXPIRED"
  | "CHILD_ALREADY_EXPIRED"
  | "EXPIRY_EXCEEDS_PARENT"
  | "INVALID_EXPIRY"
  | "ROLE_ESCALATION_DENIED"
  | "SCOPE_ESCALATION_DENIED";

export interface DelegatedGrantInput {
  parentRole: InstallationRole | string;
  parentScopes: readonly string[];
  parentExpiresAt: Date | string;
  requestedRole?: InstallationRole | string;
  requestedScopes: readonly string[];
  requestedExpiresAt: Date | string;
  clampExpiry?: boolean;
  now?: Date;
}

export interface DelegatedGrantValidationResult {
  valid: boolean;
  effectiveRole: InstallationRole;
  effectiveScopes: string[];
  effectiveExpiresAt: Date | null;
  rejectionReasons: DelegationRejectionCode[];
}

function isRoleSubset(child: InstallationRole, parent: InstallationRole): boolean {
  const parentPerms = ROLE_PERMISSIONS[parent];
  const childPerms = ROLE_PERMISSIONS[child];
  for (const perm of childPerms) {
    if (!parentPerms.has(perm)) {
      return false;
    }
  }
  return true;
}

/**
 * Validates and attenuates a time-boxed delegated RBAC grant so a child token
 * can never exceed its parent principal's effective role, scope set, or expiry.
 */
export function validateDelegatedGrant(input: DelegatedGrantInput): DelegatedGrantValidationResult {
  const now = input.now ?? new Date();
  const rejectionReasons: DelegationRejectionCode[] = [];

  const parentRole = getUserRole(input.parentRole);
  const requestedRole = input.requestedRole ? getUserRole(input.requestedRole) : parentRole;

  if (!isRoleSubset(requestedRole, parentRole)) {
    rejectionReasons.push("ROLE_ESCALATION_DENIED");
  }

  const parentExp = new Date(input.parentExpiresAt);
  const childExp = new Date(input.requestedExpiresAt);
  let effectiveExpiresAt: Date | null = null;

  if (Number.isNaN(parentExp.getTime()) || Number.isNaN(childExp.getTime())) {
    rejectionReasons.push("INVALID_EXPIRY");
  } else {
    if (parentExp.getTime() <= now.getTime()) {
      rejectionReasons.push("PARENT_EXPIRED");
    }
    if (childExp.getTime() <= now.getTime()) {
      rejectionReasons.push("CHILD_ALREADY_EXPIRED");
    }
    if (childExp.getTime() > parentExp.getTime()) {
      if (input.clampExpiry) {
        effectiveExpiresAt = parentExp;
      } else {
        rejectionReasons.push("EXPIRY_EXCEEDS_PARENT");
      }
    } else {
      effectiveExpiresAt = childExp;
    }
  }

  const attenuatedScopes = attenuateScopes(input.parentScopes, input.requestedScopes);
  if (attenuatedScopes.length !== new Set(input.requestedScopes).size) {
    rejectionReasons.push("SCOPE_ESCALATION_DENIED");
  }

  return {
    valid: rejectionReasons.length === 0,
    effectiveRole: isRoleSubset(requestedRole, parentRole) ? requestedRole : parentRole,
    effectiveScopes: attenuatedScopes,
    effectiveExpiresAt,
    rejectionReasons,
  };
}

export function validateDelegatedChain(
  chain: readonly DelegationHop[],
  options: ChainVerificationOptions = {},
): ChainVerificationResult {
  return verifyDelegationChain(
    chain,
    (parentScopes, requestedScopes) => attenuateScopes(parentScopes, requestedScopes),
    options,
  );
}

/**
 * Validates a delegated grant and emits a structured scope attenuation diff
 * distinguishing granted, dropped, escalated, and unrecognized scopes (#3394).
 */
export function validateDelegatedGrantWithDiff(
  input: DelegatedGrantInput,
  options: { validScopeCatalog?: readonly string[] } = {},
): DelegatedGrantValidationResult & {
  scopeAudit: TokenScopeAttenuationAuditResult;
} {
  const validation = validateDelegatedGrant(input);
  const scopeAudit = auditTokenScopeAttenuation({
    parentScopes: input.parentScopes,
    requestedScopes: input.requestedScopes,
    validScopeCatalog: options.validScopeCatalog,
  });
  return {
    ...validation,
    valid: validation.valid && scopeAudit.clean,
    scopeAudit,
  };
}
