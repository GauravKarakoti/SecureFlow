/**
 * Deterministic SPDX/CycloneDX license-compatibility & copyleft risk evaluator (#2745).
 */

export type DistributionProfile = "proprietary" | "permissive-oss" | "copyleft-compatible";

export type LicenseRiskClass =
  "permissive" | "weak-copyleft" | "strong-copyleft" | "network-copyleft" | "unknown";

export type CompatibilityVerdict = "allow" | "warn" | "block";

export interface LicenseCompatibilityResult {
  expression: string;
  normalizedTokens: string[];
  riskClass: LicenseRiskClass;
  verdict: CompatibilityVerdict;
  reason: string;
}

const ALIAS_MAP: Record<string, string> = {
  "MIT/X11": "MIT",
  "APACHE 2.0": "Apache-2.0",
  "APACHE-2": "Apache-2.0",
  "BSD 3-CLAUSE": "BSD-3-Clause",
  "BSD 2-CLAUSE": "BSD-2-Clause",
  GPLV3: "GPL-3.0-only",
  "GPL-3.0": "GPL-3.0-only",
  GPLV2: "GPL-2.0-only",
  "AGPL-3.0": "AGPL-3.0-only",
  "LGPL-3.0": "LGPL-3.0-only",
};

const PERMISSIVE_IDS = new Set([
  "MIT",
  "ISC",
  "Apache-2.0",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "0BSD",
  "Unlicense",
  "CC0-1.0",
  "Zlib",
]);

const WEAK_COPYLEFT_IDS = new Set([
  "MPL-2.0",
  "LGPL-2.1-only",
  "LGPL-2.1-or-later",
  "LGPL-3.0-only",
  "LGPL-3.0-or-later",
  "EPL-2.0",
]);

const STRONG_COPYLEFT_IDS = new Set([
  "GPL-2.0-only",
  "GPL-2.0-or-later",
  "GPL-3.0-only",
  "GPL-3.0-or-later",
]);

const NETWORK_COPYLEFT_IDS = new Set(["AGPL-3.0-only", "AGPL-3.0-or-later", "SSPL-1.0"]);

export function normalizeSpdxLicenseAlias(raw: string): string {
  const trimmed = raw.trim().replace(/^\(+|\)+$/g, "");
  return ALIAS_MAP[trimmed.toUpperCase()] ?? trimmed;
}

export function classifyLicenseRisk(licenseId: string): LicenseRiskClass {
  const normalized = normalizeSpdxLicenseAlias(licenseId);
  if (PERMISSIVE_IDS.has(normalized)) return "permissive";
  if (WEAK_COPYLEFT_IDS.has(normalized)) return "weak-copyleft";
  if (STRONG_COPYLEFT_IDS.has(normalized)) return "strong-copyleft";
  if (NETWORK_COPYLEFT_IDS.has(normalized)) return "network-copyleft";
  return "unknown";
}

function verdictForRisk(
  risk: LicenseRiskClass,
  profile: DistributionProfile,
): { verdict: CompatibilityVerdict; reason: string } {
  if (risk === "permissive") {
    return { verdict: "allow", reason: "Permissive license is compatible with all profiles." };
  }
  if (risk === "network-copyleft") {
    return profile === "copyleft-compatible"
      ? { verdict: "warn", reason: "Network copyleft requires source disclosure for SaaS usage." }
      : {
          verdict: "block",
          reason: `Network copyleft is incompatible with ${profile} distribution.`,
        };
  }
  if (risk === "strong-copyleft") {
    return profile === "copyleft-compatible"
      ? { verdict: "allow", reason: "Strong copyleft allowed under copyleft-compatible profile." }
      : {
          verdict: "block",
          reason: `Strong copyleft is incompatible with ${profile} distribution.`,
        };
  }
  if (risk === "weak-copyleft") {
    return profile === "permissive-oss"
      ? { verdict: "warn", reason: "Weak copyleft triggers file-level reciprocity notice." }
      : profile === "proprietary"
        ? {
            verdict: "warn",
            reason: "Weak copyleft requires dynamic-linking/modification compliance.",
          }
        : { verdict: "allow", reason: "Weak copyleft allowed under copyleft-compatible profile." };
  }
  return {
    verdict: "warn",
    reason: "Unrecognized license identifier requires manual legal review.",
  };
}

const VERDICT_RANK: Record<CompatibilityVerdict, number> = {
  allow: 0,
  warn: 1,
  block: 2,
};

export function evaluateLicenseCompatibility(
  expression: string,
  profile: DistributionProfile,
): LicenseCompatibilityResult {
  const trimmed = expression.trim();
  if (!trimmed) {
    return {
      expression,
      normalizedTokens: [],
      riskClass: "unknown",
      verdict: "warn",
      reason: "Missing SPDX license expression.",
    };
  }

  // Handle OR disjunctive expressions by choosing the most favorable branch
  if (/\s+OR\s+/i.test(trimmed)) {
    const branches = trimmed
      .split(/\s+OR\s+/i)
      .map((b) => evaluateLicenseCompatibility(b, profile));
    branches.sort((a, b) => VERDICT_RANK[a.verdict] - VERDICT_RANK[b.verdict]);
    const best = branches[0];
    return {
      expression,
      normalizedTokens: branches.flatMap((b) => b.normalizedTokens),
      riskClass: best.riskClass,
      verdict: best.verdict,
      reason: `Dual-licensed OR branch selected (${best.normalizedTokens.join(", ")}): ${best.reason}`,
    };
  }

  // Handle AND conjunctive expressions by enforcing the strictest branch
  if (/\s+AND\s+/i.test(trimmed)) {
    const branches = trimmed
      .split(/\s+AND\s+/i)
      .map((b) => evaluateLicenseCompatibility(b, profile));
    branches.sort((a, b) => VERDICT_RANK[b.verdict] - VERDICT_RANK[a.verdict]);
    const strictest = branches[0];
    return {
      expression,
      normalizedTokens: branches.flatMap((b) => b.normalizedTokens),
      riskClass: strictest.riskClass,
      verdict: strictest.verdict,
      reason: `Conjunctive AND requires all terms; strictest term verdict=${strictest.verdict}: ${strictest.reason}`,
    };
  }

  const baseId = trimmed.split(/\s+WITH\s+/i)[0];
  const normalized = normalizeSpdxLicenseAlias(baseId);
  const riskClass = classifyLicenseRisk(normalized);
  const { verdict, reason } = verdictForRisk(riskClass, profile);

  return {
    expression,
    normalizedTokens: [normalized],
    riskClass,
    verdict,
    reason,
  };
}
