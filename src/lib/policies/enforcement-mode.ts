import { z } from "zod";
import {
  doesFindingMatchPolicy,
  type FindingPolicyMatchable,
  type PolicySeverityCandidate,
} from "./severity-override";

export const POLICY_ENFORCEMENT_MODES = ["ENFORCE", "SHADOW"] as const;
export type PolicyEnforcementMode = (typeof POLICY_ENFORCEMENT_MODES)[number];

export const POLICY_ENFORCEMENT_MODE_ACTION = "POLICY_ENFORCEMENT_MODE" as const;

export const setPolicyEnforcementModeSchema = z.object({
  templateId: z.string().trim().min(1, "Missing policy template ID").max(64),
  enforcementMode: z
    .string()
    .trim()
    .transform((v) => v.toUpperCase())
    .pipe(z.enum(POLICY_ENFORCEMENT_MODES)),
});

export type SetPolicyEnforcementModeInput = z.infer<typeof setPolicyEnforcementModeSchema>;

export interface PolicyEnforcementResult {
  ok: boolean;
  error?: string;
  enforcementMode?: PolicyEnforcementMode;
  previousMode?: PolicyEnforcementMode;
}

export interface PolicyEnforcementCandidate extends PolicySeverityCandidate {
  id?: string;
  name?: string;
  enforcementMode?: unknown;
  isActive?: boolean;
}

/**
 * Normalizes any policy enforcement mode representation (`"enforce"`, `"ENFORCE"`,
 * `"shadow"`, `"SHADOW"`) to `"ENFORCE" | "SHADOW"`, defaulting to `fallback`.
 */
export function normalizeEnforcementMode(
  value: unknown,
  fallback: PolicyEnforcementMode = "ENFORCE",
): PolicyEnforcementMode {
  if (typeof value !== "string") return fallback;
  const upper = value.trim().toUpperCase();
  if (upper === "SHADOW") return "SHADOW";
  if (upper === "ENFORCE") return "ENFORCE";
  return fallback;
}

/**
 * Resolves the effective enforcement mode for a policy given its template
 * default and optional per-user/organization toggle override (#3201).
 */
export function resolveEffectiveEnforcementMode(
  templateMode: unknown,
  toggleMode?: unknown,
): PolicyEnforcementMode {
  if (typeof toggleMode === "string") {
    const upper = toggleMode.trim().toUpperCase();
    if (upper === "SHADOW" || upper === "ENFORCE") {
      return upper;
    }
  }
  return normalizeEnforcementMode(templateMode, "ENFORCE");
}

/**
 * True when a finding originated from a shadow-mode policy and must never
 * block pull requests or alter Check Run conclusions (#3201).
 */
export function isShadowFinding(finding: unknown): boolean {
  if (!finding || typeof finding !== "object") return false;
  const f = finding as { isShadow?: unknown; enforcementMode?: unknown };
  if (f.isShadow === true) return true;
  if (
    typeof f.enforcementMode === "string" &&
    f.enforcementMode.trim().toUpperCase() === "SHADOW"
  ) {
    return true;
  }
  return false;
}

/**
 * Partitions findings into enforced findings (which count toward blocking and
 * risk score) vs shadow findings (visible everywhere, never blocking).
 */
export function partitionEnforcedAndShadowFindings<T>(findings: readonly T[]): {
  enforced: T[];
  shadow: T[];
} {
  const enforced: T[] = [];
  const shadow: T[] = [];
  for (const finding of findings) {
    if (isShadowFinding(finding)) {
      shadow.push(finding);
    } else {
      enforced.push(finding);
    }
  }
  return { enforced, shadow };
}

function normalizeIdKey(value: unknown): string {
  if (typeof value !== "string") return "";
  return value
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "");
}

function hasExplicitPolicyAttribution(
  finding: FindingPolicyMatchable,
  policy: PolicyEnforcementCandidate,
): boolean {
  const explicitId = finding.policyTemplateId ?? finding.policyId ?? finding.matchedPolicyId;
  if (
    typeof explicitId === "string" &&
    explicitId.trim() &&
    typeof policy.id === "string" &&
    policy.id.trim() &&
    explicitId.trim().toLowerCase() === policy.id.trim().toLowerCase()
  ) {
    return true;
  }
  const explicitName = finding.matchedPolicyName ?? finding.policyName;
  const findingNameKey = normalizeIdKey(explicitName);
  const policyNameKey = normalizeIdKey(policy.name);
  return Boolean(findingNameKey && policyNameKey && findingNameKey === policyNameKey);
}

/**
 * Attributes findings triggered by active `SHADOW` policies with `isShadow: true`,
 * `shadowPolicyId`, and `shadowPolicyName`. Findings that also match an active
 * `ENFORCE` policy remain enforced unless explicitly attributed solely to the
 * shadow policy.
 */
export function tagShadowFindings<T extends FindingPolicyMatchable>(
  findings: readonly T[],
  activePolicies: readonly PolicyEnforcementCandidate[] = [],
): Array<T & { isShadow?: boolean; shadowPolicyId?: string; shadowPolicyName?: string }> {
  if (!Array.isArray(findings) || findings.length === 0) {
    return [...(findings ?? [])];
  }

  const shadowPolicies = activePolicies.filter(
    (p) => p.isActive !== false && normalizeEnforcementMode(p.enforcementMode) === "SHADOW",
  );
  if (shadowPolicies.length === 0) {
    return [...findings];
  }

  const enforcedPolicies = activePolicies.filter(
    (p) => p.isActive !== false && normalizeEnforcementMode(p.enforcementMode) === "ENFORCE",
  );

  return findings.map((finding) => {
    if (isShadowFinding(finding)) {
      return finding as T & {
        isShadow?: boolean;
        shadowPolicyId?: string;
        shadowPolicyName?: string;
      };
    }

    // Check explicit shadow attribution first (e.g., AI tagged `policyName` or preset matched).
    const explicitShadow = shadowPolicies.find((policy) =>
      hasExplicitPolicyAttribution(finding, policy),
    );
    if (explicitShadow) {
      return {
        ...finding,
        isShadow: true,
        ...(explicitShadow.id ? { shadowPolicyId: explicitShadow.id } : {}),
        ...(explicitShadow.name ? { shadowPolicyName: explicitShadow.name } : {}),
        ...(typeof finding.policyName === "string" && finding.policyName.trim()
          ? {}
          : explicitShadow.name
            ? { policyName: explicitShadow.name }
            : {}),
      };
    }

    // Check rule/token matches against shadow policies when no active enforced policy matches.
    const matchedShadow = shadowPolicies.find((policy) => doesFindingMatchPolicy(finding, policy));
    if (!matchedShadow) {
      return finding;
    }

    const explicitlyAttributedToEnforced = enforcedPolicies.some((policy) =>
      hasExplicitPolicyAttribution(finding, policy),
    );
    if (explicitlyAttributedToEnforced) {
      return finding;
    }

    const alsoMatchesEnforced = enforcedPolicies.some((policy) =>
      doesFindingMatchPolicy(finding, policy),
    );
    if (alsoMatchesEnforced) {
      return finding;
    }

    return {
      ...finding,
      isShadow: true,
      ...(matchedShadow.id ? { shadowPolicyId: matchedShadow.id } : {}),
      ...(matchedShadow.name ? { shadowPolicyName: matchedShadow.name } : {}),
      ...(typeof finding.policyName === "string" && finding.policyName.trim()
        ? {}
        : matchedShadow.name
          ? { policyName: matchedShadow.name }
          : {}),
    };
  });
}
