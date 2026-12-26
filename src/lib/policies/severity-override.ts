import { z } from "zod";
import {
  STORED_SEVERITIES,
  parseStoredSeverity,
  storedSeverityRank,
  toStoredSeverity,
  type StoredSeverity,
} from "@/lib/severity";

export const POLICY_SEVERITY_OVERRIDE_ACTION = "POLICY_SEVERITY_OVERRIDE" as const;
export const POLICY_SEVERITY_RESET_ACTION = "POLICY_SEVERITY_RESET" as const;

export const overridePolicySeveritySchema = z.object({
  templateId: z.string().trim().min(1, "Missing policy template ID").max(64),
  severity: z.enum(STORED_SEVERITIES as unknown as [string, ...string[]]),
});

export const resetPolicySeveritySchema = z.object({
  templateId: z.string().trim().min(1, "Missing policy template ID").max(64),
});

export type OverridePolicySeverityInput = z.infer<typeof overridePolicySeveritySchema>;
export type ResetPolicySeverityInput = z.infer<typeof resetPolicySeveritySchema>;

export interface PolicySeverityOverrideResult {
  ok: boolean;
  error?: string;
  effectiveSeverity?: StoredSeverity;
  defaultSeverity?: StoredSeverity;
  isOverridden?: boolean;
}

export interface PolicySeverityCandidate {
  id?: string;
  name?: string;
  description?: string;
  severity?: unknown;
  defaultSeverity?: unknown;
  severityOverride?: unknown;
  rules?: unknown;
}

export interface FindingPolicyMatchable {
  severity?: unknown;
  type?: unknown;
  title?: unknown;
  description?: unknown;
  ruleId?: unknown;
  cwe?: unknown;
  policyId?: unknown;
  policyTemplateId?: unknown;
  policyName?: unknown;
  matchedSignatures?: readonly unknown[];
  matchedPolicyId?: string;
  matchedPolicyName?: string;
}

/**
 * Resolves the effective severity of a policy given its template default and any
 * per-user/organization override.
 */
export function resolveEffectivePolicySeverity(
  defaultSeverity: unknown,
  severityOverride: unknown,
): StoredSeverity {
  const overrideParsed = parseStoredSeverity(severityOverride);
  if (overrideParsed !== null) {
    return overrideParsed;
  }
  return toStoredSeverity(defaultSeverity);
}

/**
 * True when an override exists and differs from the policy's default severity.
 */
export function isPolicySeverityOverridden(
  defaultSeverity: unknown,
  severityOverride: unknown,
): boolean {
  const overrideParsed = parseStoredSeverity(severityOverride);
  if (overrideParsed === null) return false;
  return overrideParsed !== toStoredSeverity(defaultSeverity);
}

/**
 * Extracts raw rule condition strings from either `string[]` or `{ conditions: string[] }`.
 */
export function extractPolicyConditionTokens(rules: unknown): string[] {
  let rawList: unknown[] = [];
  if (Array.isArray(rules)) {
    rawList = rules;
  } else if (
    rules &&
    typeof rules === "object" &&
    Array.isArray((rules as { conditions?: unknown[] }).conditions)
  ) {
    rawList = (rules as { conditions: unknown[] }).conditions;
  }

  return rawList
    .filter((item): item is string => typeof item === "string")
    .map((item) => item.trim().toLowerCase())
    .filter((item) => item.length > 0 && item !== "*" && item !== "*/*");
}

function normalizeToken(value: unknown): string {
  if (typeof value !== "string") return "";
  return value.trim().toLowerCase();
}

function normalizeIdentifierKey(value: unknown): string {
  if (typeof value !== "string") return "";
  return value
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "");
}

/**
 * Deterministic keyword/rule-ID associations for built-in policy names & IDs
 * so both deterministic rule findings and AI findings inherit overridden severities.
 */
const BUILTIN_POLICY_SIGNAL_TOKENS: Readonly<Record<string, readonly string[]>> = {
  enforceparameterizedqueries: ["sql", "raw_query", "sql-injection", "cwe-89", "sqli"],
  preventpiilogging: ["pii", "sensitive_data", "print/sensitive", "email", "ssn"],
  blockinternalnetworkrequestssssrf: ["ssrf", "internal_ip", "metadata_service", "cwe-918"],
  enforcestrictcorspolicies: ["cors", "access-control-allow-origin", "cors_"],
  blockhardcodedsecrets: ["secret", "api_key", "private_key", "credential", "cwe-798"],
  nohardcodedsecrets: ["secret", "api_key", "private_key", "credential", "cwe-798"],
  knownvulnerabledeps: ["known_vulnerable_dep", "dep_", "cve-", "dependency", "osv"],
  novulnerabledependencies: ["known_vulnerable_dep", "dep_", "cve-", "dependency", "osv"],
  noweakcrypto: [
    "weak_hash",
    "weak_cipher",
    "static_iv",
    "insecure_random",
    "weak_rsa",
    "md5",
    "sha1",
  ],
  avoidweakcryptography: ["weak_hash", "weak_cipher", "static_iv", "insecure_random", "weak_rsa"],
  preventpathtraversal: ["path_traversal", "zip_slip", "traversal", "cwe-22"],
  preventredos: ["redos", "catastrophic backtracking", "cwe-1333"],
  preventjwtmisuse: ["jwt", "alg: none", "cwe-347"],
  securecicdworkflows: ["workflow", "github/workflows", "pull_request_target"],
  secureiacconfigurations: ["iac_", "terraform", "kubernetes", "dockerfile"],
};

function matchesConditionPattern(condition: string, haystack: string): boolean {
  const trimmed = condition.replace(/\*+/g, " ").trim();
  if (!trimmed) return false;
  if (haystack.includes(trimmed)) return true;
  const parts = trimmed
    .split(/[/:._-]+/)
    .map((p) => p.trim())
    .filter((p) => p.length >= 3);
  if (parts.length === 0) return false;
  return parts.every((part) => haystack.includes(part));
}

function collectFindingSearchText(finding: FindingPolicyMatchable): string {
  const parts: string[] = [];
  for (const field of [
    finding.ruleId,
    finding.type,
    finding.title,
    finding.description,
    finding.cwe,
    finding.policyName,
  ]) {
    if (typeof field === "string" && field.trim()) {
      parts.push(field.toLowerCase());
    }
  }
  if (Array.isArray(finding.matchedSignatures)) {
    for (const sig of finding.matchedSignatures) {
      if (typeof sig === "string" && sig.trim()) {
        parts.push(sig.toLowerCase());
      }
    }
  }
  return parts.join(" ");
}

export function doesFindingMatchPolicy(
  finding: FindingPolicyMatchable,
  policy: PolicySeverityCandidate,
): boolean {
  const findingPolicyId = normalizeToken(finding.policyTemplateId ?? finding.policyId);
  const policyId = normalizeToken(policy.id);
  if (findingPolicyId && policyId && findingPolicyId === policyId) {
    return true;
  }

  const findingPolicyNameKey = normalizeIdentifierKey(finding.policyName);
  const policyNameKey = normalizeIdentifierKey(policy.name);
  if (findingPolicyNameKey && policyNameKey && findingPolicyNameKey === policyNameKey) {
    return true;
  }

  const haystack = collectFindingSearchText(finding);
  if (!haystack) return false;

  const conditions = extractPolicyConditionTokens(policy.rules);
  for (const cond of conditions) {
    if (matchesConditionPattern(cond, haystack)) {
      return true;
    }
  }

  if (policyNameKey) {
    const builtInTokens = BUILTIN_POLICY_SIGNAL_TOKENS[policyNameKey];
    if (builtInTokens && builtInTokens.some((token) => haystack.includes(token))) {
      return true;
    }
  }

  if (policyId) {
    const idKey = normalizeIdentifierKey(policyId);
    const builtInTokens = BUILTIN_POLICY_SIGNAL_TOKENS[idKey];
    if (builtInTokens && builtInTokens.some((token) => haystack.includes(token))) {
      return true;
    }
  }

  return false;
}

/**
 * Applies overridden active policy severities to matched findings so both PR blocking
 * decisions (`ArmorIQPolicyEngine.evaluateFindings`) and stored/reported finding
 * severity counts reflect each user's or organization's effective policy severities.
 */
export function applyPolicySeverityOverrides<T extends FindingPolicyMatchable>(
  findings: readonly T[],
  activePolicies: readonly PolicySeverityCandidate[] = [],
): Array<T & { matchedPolicyId?: string; matchedPolicyName?: string }> {
  if (!Array.isArray(findings) || findings.length === 0) {
    return [...(findings ?? [])];
  }

  const candidatePolicies = activePolicies.filter((policy) => {
    const hasExplicitOverride = parseStoredSeverity(policy.severityOverride) !== null;
    const hasDifferentDefault =
      policy.defaultSeverity !== undefined &&
      toStoredSeverity(policy.defaultSeverity) !== toStoredSeverity(policy.severity);
    return hasExplicitOverride || hasDifferentDefault;
  });

  if (candidatePolicies.length === 0) {
    // Still honor findings carrying explicit `policyId` / `policyName` attribution.
    const attributedOnly = findings.some((f) =>
      Boolean(f.policyId || f.policyTemplateId || f.policyName),
    );
    if (!attributedOnly) {
      return [...findings];
    }
  }

  const searchablePolicies = candidatePolicies.length > 0 ? candidatePolicies : activePolicies;

  return findings.map((finding) => {
    let matchedPolicy: PolicySeverityCandidate | null = null;
    let bestSeverity: StoredSeverity | null = null;

    for (const policy of searchablePolicies) {
      // Without an explicit severity override, only apply policy severity when
      // the finding explicitly references this policy by ID or name.
      const isOverridden =
        parseStoredSeverity(policy.severityOverride) !== null ||
        (policy.defaultSeverity !== undefined &&
          toStoredSeverity(policy.defaultSeverity) !== toStoredSeverity(policy.severity));

      const matched = isOverridden
        ? doesFindingMatchPolicy(finding, policy)
        : (Boolean(policy.id) &&
            normalizeToken(finding.policyTemplateId ?? finding.policyId) ===
              normalizeToken(policy.id)) ||
          (Boolean(policy.name) &&
            normalizeIdentifierKey(finding.policyName) === normalizeIdentifierKey(policy.name));

      if (!matched) continue;

      const candidateSeverity = resolveEffectivePolicySeverity(
        policy.defaultSeverity ?? policy.severity,
        policy.severityOverride ?? policy.severity,
      );

      if (
        bestSeverity === null ||
        storedSeverityRank(candidateSeverity) < storedSeverityRank(bestSeverity)
      ) {
        bestSeverity = candidateSeverity;
        matchedPolicy = policy;
      }
    }

    if (!bestSeverity || !matchedPolicy) {
      return finding;
    }

    return {
      ...finding,
      severity: bestSeverity,
      ...(matchedPolicy.id ? { matchedPolicyId: matchedPolicy.id } : {}),
      ...(matchedPolicy.name ? { matchedPolicyName: matchedPolicy.name } : {}),
    } as T & { matchedPolicyId?: string; matchedPolicyName?: string };
  });
}
