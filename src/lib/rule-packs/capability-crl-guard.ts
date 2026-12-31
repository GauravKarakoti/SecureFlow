import type { RulePackPermissions } from "./manifest";

export type CapabilityUpgradeClassification =
  "SAFE_PATCH" | "CAPABILITY_REDUCED" | "CAPABILITY_ESCALATION";

export interface CapabilityUpgradeDiff {
  classification: CapabilityUpgradeClassification;
  requiresAdminApproval: boolean;
  previousVersion: string;
  nextVersion: string;
  versionDowngrade: boolean;
  escalatedFlags: string[];
  reducedFlags: string[];
  escalatedLimits: Array<{ field: "timeoutMs" | "maxMemoryMb"; from: number; to: number }>;
  reducedLimits: Array<{ field: "timeoutMs" | "maxMemoryMb"; from: number; to: number }>;
  reasons: string[];
}

export interface CrlEntry {
  keyId?: string;
  packId?: string;
  yankedVersion?: string;
  yankedVersions?: readonly string[];
  revokedBeforeMs?: number;
  reason?: string;
}

export type CrlVerificationFailureCode = "KEY_REVOKED" | "PACK_VERSION_YANKED" | "KEY_ID_REQUIRED";

export interface VerifyRulePackCrlInput {
  keyId?: string | null;
  packId: string;
  version: string;
  signedAtMs?: number | null;
  algorithm?: "ed25519" | "hmac-sha256" | null;
  requireKeyId?: boolean;
  minIssuedAtMs?: number;
}

export interface VerifyRulePackCrlResult {
  valid: boolean;
  code?: CrlVerificationFailureCode;
  reason?: string;
  matchedEntry?: CrlEntry;
}

const CAPABILITY_BOOLEAN_FIELDS: ReadonlyArray<keyof RulePackPermissions> = [
  "readFiles",
  "readPatch",
  "readContent",
  "emitAnnotations",
  "network",
  "filesystem",
  "env",
];

const DEFAULT_TIMEOUT_LIMIT = 1_000;
const DEFAULT_MEMORY_LIMIT = 64;

export function parseSemverTriple(version: string): {
  major: number;
  minor: number;
  patch: number;
  prerelease: string;
} | null {
  const match = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(
    version.trim(),
  );
  if (!match) return null;
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] ?? "",
  };
}

export function compareSemverVersions(a: string, b: string): number {
  const pa = parseSemverTriple(a);
  const pb = parseSemverTriple(b);
  if (!pa || !pb) {
    return a.localeCompare(b);
  }
  if (pa.major !== pb.major) return pa.major - pb.major;
  if (pa.minor !== pb.minor) return pa.minor - pb.minor;
  if (pa.patch !== pb.patch) return pa.patch - pb.patch;
  if (!pa.prerelease && pb.prerelease) return 1;
  if (pa.prerelease && !pb.prerelease) return -1;
  return pa.prerelease.localeCompare(pb.prerelease);
}

/**
 * Compares previous vs next rule-pack versions and requested permissions so
 * any newly granted high-risk flag, resource increase, or version downgrade
 * dominates capability reductions and demands explicit admin sign-off.
 */
export function diffRulePackCapabilities(
  previousPermissions: RulePackPermissions,
  nextPermissions: RulePackPermissions,
  previousVersion: string,
  nextVersion: string,
): CapabilityUpgradeDiff {
  const escalatedFlags: string[] = [];
  const reducedFlags: string[] = [];
  const escalatedLimits: Array<{ field: "timeoutMs" | "maxMemoryMb"; from: number; to: number }> =
    [];
  const reducedLimits: Array<{ field: "timeoutMs" | "maxMemoryMb"; from: number; to: number }> = [];
  const reasons: string[] = [];

  const versionDowngrade = compareSemverVersions(nextVersion, previousVersion) < 0;
  if (versionDowngrade) {
    reasons.push(`Version downgrade detected (${previousVersion} -> ${nextVersion}).`);
  }

  for (const field of CAPABILITY_BOOLEAN_FIELDS) {
    const prevVal = Boolean(previousPermissions[field]);
    const nextVal = Boolean(nextPermissions[field]);
    if (!prevVal && nextVal) {
      escalatedFlags.push(String(field));
      reasons.push(`Newly granted permission '${String(field)}'.`);
    } else if (prevVal && !nextVal) {
      reducedFlags.push(String(field));
    }
  }

  const prevTimeout = previousPermissions.timeoutMs ?? DEFAULT_TIMEOUT_LIMIT;
  const nextTimeout = nextPermissions.timeoutMs ?? DEFAULT_TIMEOUT_LIMIT;
  if (nextTimeout > prevTimeout) {
    escalatedLimits.push({ field: "timeoutMs", from: prevTimeout, to: nextTimeout });
    reasons.push(`timeoutMs increased (${prevTimeout} -> ${nextTimeout}).`);
  } else if (nextTimeout < prevTimeout) {
    reducedLimits.push({ field: "timeoutMs", from: prevTimeout, to: nextTimeout });
  }

  const prevMemory = previousPermissions.maxMemoryMb ?? DEFAULT_MEMORY_LIMIT;
  const nextMemory = nextPermissions.maxMemoryMb ?? DEFAULT_MEMORY_LIMIT;
  if (nextMemory > prevMemory) {
    escalatedLimits.push({ field: "maxMemoryMb", from: prevMemory, to: nextMemory });
    reasons.push(`maxMemoryMb increased (${prevMemory} -> ${nextMemory}).`);
  } else if (nextMemory < prevMemory) {
    reducedLimits.push({ field: "maxMemoryMb", from: prevMemory, to: nextMemory });
  }

  let classification: CapabilityUpgradeClassification = "SAFE_PATCH";
  const requiresAdminApproval =
    escalatedFlags.length > 0 || escalatedLimits.length > 0 || versionDowngrade;

  if (requiresAdminApproval) {
    classification = "CAPABILITY_ESCALATION";
  } else if (reducedFlags.length > 0 || reducedLimits.length > 0) {
    classification = "CAPABILITY_REDUCED";
  }

  return {
    classification,
    requiresAdminApproval,
    previousVersion,
    nextVersion,
    versionDowngrade,
    escalatedFlags,
    reducedFlags,
    escalatedLimits,
    reducedLimits,
    reasons,
  };
}

/**
 * Checks rule-pack signature key IDs, pack+version yank entries, and issuance
 * cutoffs against a Key/Package Revocation List (CRL) failing closed cleanly.
 */
export function verifyRulePackAgainstCrl(
  input: VerifyRulePackCrlInput,
  crlEntries: readonly CrlEntry[],
): VerifyRulePackCrlResult {
  const keyId = input.keyId?.trim() ?? "";

  if (input.requireKeyId && !keyId) {
    return {
      valid: false,
      code: "KEY_ID_REQUIRED",
      reason: `Signed rule pack '${input.packId}@${input.version}' omitted required keyId for CRL auditing.`,
    };
  }

  if (typeof input.minIssuedAtMs === "number" && Number.isFinite(input.minIssuedAtMs)) {
    if (
      typeof input.signedAtMs !== "number" ||
      !Number.isFinite(input.signedAtMs) ||
      input.signedAtMs < input.minIssuedAtMs
    ) {
      return {
        valid: false,
        code: "KEY_REVOKED",
        reason: `Signature timestamp for '${input.packId}@${input.version}' is missing or predates minimum security cutoff (${input.minIssuedAtMs}).`,
      };
    }
  }

  for (const entry of crlEntries) {
    if (entry.packId && entry.packId === input.packId) {
      const yankedMatch =
        entry.yankedVersion === input.version ||
        Boolean(entry.yankedVersions?.includes(input.version));
      if (yankedMatch) {
        return {
          valid: false,
          code: "PACK_VERSION_YANKED",
          reason:
            entry.reason ??
            `Rule pack '${input.packId}@${input.version}' is explicitly yanked by revocation policy.`,
          matchedEntry: entry,
        };
      }
    }

    if (entry.keyId && keyId && entry.keyId === keyId) {
      if (entry.revokedBeforeMs === undefined) {
        return {
          valid: false,
          code: "KEY_REVOKED",
          reason: entry.reason ?? `Signing key '${keyId}' is revoked in host CRL.`,
          matchedEntry: entry,
        };
      }

      if (
        typeof input.signedAtMs !== "number" ||
        !Number.isFinite(input.signedAtMs) ||
        input.signedAtMs < entry.revokedBeforeMs
      ) {
        return {
          valid: false,
          code: "KEY_REVOKED",
          reason:
            entry.reason ??
            `Signing key '${keyId}' was compromised before ${entry.revokedBeforeMs}; pack signature timestamp invalid.`,
          matchedEntry: entry,
        };
      }
    }
  }

  return { valid: true };
}
