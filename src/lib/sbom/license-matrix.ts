import type { Dependency } from "@/types/sbom";

/**
 * Deterministic SPDX License Compatibility Matrix & Copyleft Risk Evaluator (#2377)
 */

export type DistributionModel = "PROPRIETARY" | "SAAS" | "OPEN_SOURCE";

export type CompatibilityVerdict = "COMPATIBLE" | "REVIEW_REQUIRED" | "INCOMPATIBLE";

export interface LicenseCompatibilityResult {
  licenseId: string;
  distributionModel: DistributionModel;
  verdict: CompatibilityVerdict;
  copyleftRisk: "NONE" | "WEAK" | "STRONG" | "NETWORK_STRONG";
  remediation?: string;
}

export interface DependencyMatrixSummary {
  distributionModel: DistributionModel;
  total: number;
  compatibleCount: number;
  reviewRequiredCount: number;
  incompatibleCount: number;
  findings: Array<{
    dependency: Dependency;
    result: LicenseCompatibilityResult;
  }>;
}

const PERMISSIVE = new Set([
  "MIT",
  "APACHE-2.0",
  "BSD-2-CLAUSE",
  "BSD-3-CLAUSE",
  "ISC",
  "0BSD",
  "UNLICENSE",
  "CC0-1.0",
]);

const WEAK_COPYLEFT = new Set(["LGPL-2.1", "LGPL-2.1-ONLY", "LGPL-3.0", "MPL-2.0", "EPL-2.0"]);

const STRONG_COPYLEFT = new Set([
  "GPL-2.0",
  "GPL-2.0-ONLY",
  "GPL-3.0",
  "GPL-3.0-ONLY",
  "GPL-3.0-OR-LATER",
]);

const NETWORK_COPYLEFT = new Set(["AGPL-3.0", "AGPL-3.0-ONLY", "AGPL-3.0-OR-LATER", "SSPL-1.0"]);

/**
 * Evaluate a single SPDX license identifier against a target distribution model.
 */
export function evaluateLicenseCompatibility(
  licenseId: string | undefined,
  distributionModel: DistributionModel,
): LicenseCompatibilityResult {
  const normalized = (licenseId ?? "UNKNOWN").trim().toUpperCase();

  if (PERMISSIVE.has(normalized)) {
    return {
      licenseId: normalized,
      distributionModel,
      verdict: "COMPATIBLE",
      copyleftRisk: "NONE",
    };
  }

  if (NETWORK_COPYLEFT.has(normalized)) {
    const compatible = distributionModel === "OPEN_SOURCE";
    return {
      licenseId: normalized,
      distributionModel,
      verdict: compatible ? "COMPATIBLE" : "INCOMPATIBLE",
      copyleftRisk: "NETWORK_STRONG",
      remediation: compatible
        ? undefined
        : `Network copyleft (${normalized}) requires releasing full server source code under ${distributionModel}; replace with a permissive alternative.`,
    };
  }

  if (STRONG_COPYLEFT.has(normalized)) {
    if (distributionModel === "OPEN_SOURCE") {
      return {
        licenseId: normalized,
        distributionModel,
        verdict: "COMPATIBLE",
        copyleftRisk: "STRONG",
      };
    }
    if (distributionModel === "SAAS") {
      return {
        licenseId: normalized,
        distributionModel,
        verdict: "REVIEW_REQUIRED",
        copyleftRisk: "STRONG",
        remediation: `Strong copyleft (${normalized}) in SAAS requires verifying no binary redistribution occurs.`,
      };
    }
    return {
      licenseId: normalized,
      distributionModel,
      verdict: "INCOMPATIBLE",
      copyleftRisk: "STRONG",
      remediation: `Strong copyleft (${normalized}) is incompatible with PROPRIETARY distribution; replace or obtain commercial license.`,
    };
  }

  if (WEAK_COPYLEFT.has(normalized)) {
    return {
      licenseId: normalized,
      distributionModel,
      verdict: distributionModel === "PROPRIETARY" ? "REVIEW_REQUIRED" : "COMPATIBLE",
      copyleftRisk: "WEAK",
      remediation:
        distributionModel === "PROPRIETARY"
          ? `Weak copyleft (${normalized}) requires dynamic linking or preserving modification notices.`
          : undefined,
    };
  }

  return {
    licenseId: normalized,
    distributionModel,
    verdict: "REVIEW_REQUIRED",
    copyleftRisk: "NONE",
    remediation: `Unrecognized or missing SPDX license "${normalized}" requires legal review.`,
  };
}

/**
 * Evaluate compatibility across all SBOM dependencies for a distribution model.
 */
export function evaluateDependenciesDistributionMatrix(
  dependencies: readonly Dependency[],
  distributionModel: DistributionModel,
): DependencyMatrixSummary {
  let compatibleCount = 0;
  let reviewRequiredCount = 0;
  let incompatibleCount = 0;
  const findings: Array<{ dependency: Dependency; result: LicenseCompatibilityResult }> = [];

  for (const dep of dependencies) {
    const result = evaluateLicenseCompatibility(dep.license, distributionModel);
    if (result.verdict === "COMPATIBLE") compatibleCount++;
    else if (result.verdict === "REVIEW_REQUIRED") reviewRequiredCount++;
    else incompatibleCount++;

    if (result.verdict !== "COMPATIBLE") {
      findings.push({ dependency: dep, result });
    }
  }

  return {
    distributionModel,
    total: dependencies.length,
    compatibleCount,
    reviewRequiredCount,
    incompatibleCount,
    findings,
  };
}
