import type { Dependency } from "@/types/sbom";

export type SriHashAlgorithm = "sha512" | "sha384" | "sha256" | "sha1" | "md5" | "unknown";

export interface SriHashValidationResult {
  validFormat: boolean;
  algorithm: SriHashAlgorithm;
  meetsSha512Policy: boolean;
  isWeak: boolean;
  reason?: string;
}

const EXPECTED_DIGEST_BYTES: Partial<Record<SriHashAlgorithm, number>> = {
  sha512: 64,
  sha384: 48,
  sha256: 32,
  sha1: 20,
  md5: 16,
};

const BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;

/**
 * Validates an npm/pnpm/yarn Subresource Integrity (SRI) string, checking
 * algorithm strength and exact decoded byte length (`sha512` = 64 bytes).
 */
export function validateSriIntegrityHash(rawIntegrity: string): SriHashValidationResult {
  const trimmed = rawIntegrity.trim();
  if (!trimmed) {
    return {
      validFormat: false,
      algorithm: "unknown",
      meetsSha512Policy: false,
      isWeak: true,
      reason: "Missing integrity hash.",
    };
  }

  // npm allows space-delimited multi-hashes; accept if at least one valid token passes, preferring strongest
  const tokens = trimmed.split(/\s+/).filter(Boolean);
  let bestResult: SriHashValidationResult | null = null;

  for (const token of tokens) {
    const dash = token.indexOf("-");
    if (dash <= 0) continue;
    const algRaw = token.slice(0, dash).toLowerCase();
    const digestB64 = token.slice(dash + 1);
    const alg: SriHashAlgorithm =
      algRaw === "sha512" ||
      algRaw === "sha384" ||
      algRaw === "sha256" ||
      algRaw === "sha1" ||
      algRaw === "md5"
        ? algRaw
        : "unknown";

    if (alg === "unknown" || !BASE64_PATTERN.test(digestB64) || digestB64.length % 4 !== 0) {
      continue;
    }

    const decodedBytes = Buffer.from(digestB64, "base64").byteLength;
    const expectedBytes = EXPECTED_DIGEST_BYTES[alg];
    if (expectedBytes && decodedBytes !== expectedBytes) {
      continue;
    }

    const isWeak = alg === "sha1" || alg === "md5";
    const candidate: SriHashValidationResult = {
      validFormat: true,
      algorithm: alg,
      meetsSha512Policy: alg === "sha512",
      isWeak,
      ...(isWeak ? { reason: `Weak ${alg} integrity digest detected.` } : {}),
    };

    if (!bestResult || candidate.meetsSha512Policy || (!candidate.isWeak && bestResult.isWeak)) {
      bestResult = candidate;
    }
  }

  if (bestResult) return bestResult;

  if (trimmed.toLowerCase().startsWith("sha1-")) {
    return {
      validFormat: false,
      algorithm: "sha1",
      meetsSha512Policy: false,
      isWeak: true,
      reason: "Weak sha1 integrity hash detected.",
    };
  }

  return {
    validFormat: false,
    algorithm: "unknown",
    meetsSha512Policy: false,
    isWeak: true,
    reason: `Malformed or unsupported SRI integrity string "${trimmed}".`,
  };
}

export interface LockfileEntryIntegrityAudit {
  totalPackages: number;
  sha512Count: number;
  sha512CoveragePct: number;
  weakOrMalformedPackages: Array<{ packageName: string; reason: string }>;
}

/**
 * Audits resolved lockfile package entries for cryptographic SHA-512 SRI coverage.
 */
export function auditLockfileSha512Coverage(
  entries: ReadonlyArray<{ packageName: string; integrity?: string | null }>,
): LockfileEntryIntegrityAudit {
  let sha512Count = 0;
  const weakOrMalformedPackages: Array<{ packageName: string; reason: string }> = [];

  for (const entry of entries) {
    const res = validateSriIntegrityHash(entry.integrity ?? "");
    if (res.validFormat && res.meetsSha512Policy) {
      sha512Count += 1;
    } else {
      weakOrMalformedPackages.push({
        packageName: entry.packageName,
        reason: res.reason ?? "Non-SHA-512 integrity digest.",
      });
    }
  }

  const totalPackages = entries.length;
  const sha512CoveragePct =
    totalPackages > 0 ? Math.round((sha512Count / totalPackages) * 100) : 100;

  return {
    totalPackages,
    sha512Count,
    sha512CoveragePct,
    weakOrMalformedPackages,
  };
}

export interface SbomSupplyChainGateDecision {
  decision: "PASS" | "WARN" | "BLOCK";
  copyleftViolationsCount: number;
  integrityIssuesCount: number;
  sha512CoveragePct?: number;
  reasons: string[];
}

/**
 * Evaluates a combined SBOM copyleft-license & lockfile-integrity gate decision
 * from dependency license compliance violations and lockfile audit findings.
 */
export function evaluateCopyleftAndIntegrityGate(input: {
  dependencies: readonly Dependency[];
  licenseViolationsCount: number;
  unknownLicensesCount: number;
  integrityValid: boolean;
  integrityIssuesCount: number;
  sha512CoveragePct?: number;
  requireSha512?: boolean;
  blockOnUnknownLicenses?: boolean;
}): SbomSupplyChainGateDecision {
  const reasons: string[] = [];
  let decision: "PASS" | "WARN" | "BLOCK" = "PASS";

  if (input.licenseViolationsCount > 0) {
    decision = "BLOCK";
    reasons.push(
      `${input.licenseViolationsCount} dependency license/copyleft violation(s) detected.`,
    );
  }

  if (!input.integrityValid || input.integrityIssuesCount > 0) {
    decision = "BLOCK";
    reasons.push(`${input.integrityIssuesCount} lockfile integrity issue(s) detected.`);
  }

  if (
    input.requireSha512 &&
    typeof input.sha512CoveragePct === "number" &&
    input.sha512CoveragePct < 100
  ) {
    decision = "BLOCK";
    reasons.push(
      `SHA-512 integrity coverage (${input.sha512CoveragePct}%) is below required 100%.`,
    );
  }

  if (input.unknownLicensesCount > 0) {
    if (input.blockOnUnknownLicenses) {
      decision = "BLOCK";
    } else if (decision === "PASS") {
      decision = "WARN";
    }
    reasons.push(`${input.unknownLicensesCount} dependency(ies) carry unknown/unparsed licenses.`);
  }

  if (reasons.length === 0) {
    reasons.push("All SBOM SPDX license checks and lockfile SHA-512 integrity audits passed.");
  }

  return {
    decision,
    copyleftViolationsCount: input.licenseViolationsCount,
    integrityIssuesCount: input.integrityIssuesCount,
    sha512CoveragePct: input.sha512CoveragePct,
    reasons,
  };
}
