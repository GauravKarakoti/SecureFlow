/**
 * OWASP Top 10 (2021) Taxonomy & Official Link Resolver (#2655).
 *
 * Provides canonical identifiers (A01:2021 - A10:2021), validation,
 * official owasp.org documentation links, and mappings from CWE IDs and built-in policies.
 */

import {
  enrichCweTaxonomy,
  getCwesForOwaspFromMap,
  normalizeCweIds,
} from "@/lib/armor/taxonomy-enricher";
import { BUILT_IN_POLICIES, resolvePolicyTaxonomy } from "@/lib/policies/built-in";
import { resolveCwe } from "@/lib/cwe";

export const OWASP_CATEGORY_IDS = [
  "A01:2021",
  "A02:2021",
  "A03:2021",
  "A04:2021",
  "A05:2021",
  "A06:2021",
  "A07:2021",
  "A08:2021",
  "A09:2021",
  "A10:2021",
] as const;

export type OwaspCategoryId = (typeof OWASP_CATEGORY_IDS)[number];

export interface OwaspCategoryDefinition {
  id: OwaspCategoryId;
  code: string;
  name: string;
  label: string;
  url: string;
}

export const OWASP_TOP_10_CATALOG: Readonly<Record<OwaspCategoryId, OwaspCategoryDefinition>> = {
  "A01:2021": {
    id: "A01:2021",
    code: "A01",
    name: "Broken Access Control",
    label: "A01:2021-Broken Access Control",
    url: "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
  },
  "A02:2021": {
    id: "A02:2021",
    code: "A02",
    name: "Cryptographic Failures",
    label: "A02:2021-Cryptographic Failures",
    url: "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
  },
  "A03:2021": {
    id: "A03:2021",
    code: "A03",
    name: "Injection",
    label: "A03:2021-Injection",
    url: "https://owasp.org/Top10/A03_2021-Injection/",
  },
  "A04:2021": {
    id: "A04:2021",
    code: "A04",
    name: "Insecure Design",
    label: "A04:2021-Insecure Design",
    url: "https://owasp.org/Top10/A04_2021-Insecure_Design/",
  },
  "A05:2021": {
    id: "A05:2021",
    code: "A05",
    name: "Security Misconfiguration",
    label: "A05:2021-Security Misconfiguration",
    url: "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
  },
  "A06:2021": {
    id: "A06:2021",
    code: "A06",
    name: "Vulnerable and Outdated Components",
    label: "A06:2021-Vulnerable and Outdated Components",
    url: "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/",
  },
  "A07:2021": {
    id: "A07:2021",
    code: "A07",
    name: "Identification and Authentication Failures",
    label: "A07:2021-Identification and Authentication Failures",
    url: "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
  },
  "A08:2021": {
    id: "A08:2021",
    code: "A08",
    name: "Software and Data Integrity Failures",
    label: "A08:2021-Software and Data Integrity Failures",
    url: "https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/",
  },
  "A09:2021": {
    id: "A09:2021",
    code: "A09",
    name: "Security Logging and Monitoring Failures",
    label: "A09:2021-Security Logging and Monitoring Failures",
    url: "https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/",
  },
  "A10:2021": {
    id: "A10:2021",
    code: "A10",
    name: "Server-Side Request Forgery (SSRF)",
    label: "A10:2021-Server-Side Request Forgery",
    url: "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/",
  },
};

export const OWASP_CATEGORY_LIST: readonly OwaspCategoryDefinition[] = OWASP_CATEGORY_IDS.map(
  (id) => OWASP_TOP_10_CATALOG[id],
);

const STRICT_OWASP_ID_REGEX = /^A(?:0[1-9]|10):2021$/i;
const FLEXIBLE_OWASP_CODE_REGEX = /\b(?:OWASP[-_:]?\s*)?(A(?:0[1-9]|10))(?::?(2021))?\b/i;

/**
 * Checks if a value is an exact canonical OWASP Top 10 (2021) identifier (e.g. "A03:2021").
 */
export function isValidOwaspCategory(value: unknown): value is OwaspCategoryId {
  if (typeof value !== "string") return false;
  return STRICT_OWASP_ID_REGEX.test(value.trim());
}

/**
 * Normalizes OWASP variants (e.g. "OWASP-A03", "OWASP:A03:2021", "a03:2021", "A03:2021-Injection")
 * into canonical OwaspCategoryId ("A03:2021"), or returns null if uninterpretable / "none".
 */
export function normalizeOwaspCategory(value: unknown): OwaspCategoryId | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.toLowerCase() === "none") return null;

  const match = trimmed.match(FLEXIBLE_OWASP_CODE_REGEX);
  if (!match || !match[1]) return null;

  const candidate = `${match[1].toUpperCase()}:2021` as OwaspCategoryId;
  return candidate in OWASP_TOP_10_CATALOG ? candidate : null;
}

export function getOwaspDefinition(category: unknown): OwaspCategoryDefinition | null {
  const normalized = normalizeOwaspCategory(category);
  return normalized ? OWASP_TOP_10_CATALOG[normalized] : null;
}

export function getOwaspUrl(category: unknown): string {
  return getOwaspDefinition(category)?.url ?? "";
}

export function getOwaspTagVariants(categories: readonly OwaspCategoryId[]): string[] {
  const tags = new Set<string>();
  for (const id of categories) {
    const def = OWASP_TOP_10_CATALOG[id];
    if (!def) continue;
    tags.add(id);
    tags.add(`OWASP-${def.code}`);
    tags.add(`OWASP:${id}`);
  }
  return Array.from(tags);
}

export function getCwesForOwaspCategory(category: unknown): string[] {
  const normalized = normalizeOwaspCategory(category);
  if (!normalized) return [];
  const cwes = new Set(getCwesForOwaspFromMap(normalized));
  for (const policy of BUILT_IN_POLICIES) {
    if (policy.owasp === normalized && policy.cwe !== "none") {
      cwes.add(policy.cwe);
    }
  }
  return Array.from(cwes);
}

/**
 * Resolves the canonical OWASP Top 10 (2021) category for a finding from:
 * 1. Explicit owaspCategory / owasp field
 * 2. complianceTags (e.g. "OWASP-A03" or "OWASP:A03:2021")
 * 3. Built-in policy taxonomy mapping (by policyName / ruleId / type)
 * 4. Primary CWE identifier
 */
export function resolveOwaspCategory(finding: {
  owaspCategory?: string | null;
  owasp?: string | null;
  cwe?: string | null;
  policyName?: string | null;
  policy?: string | null;
  ruleId?: string | null;
  type?: string | null;
  complianceTags?: readonly string[] | null;
}): OwaspCategoryId | undefined {
  const direct = normalizeOwaspCategory(finding.owaspCategory ?? finding.owasp);
  if (direct) return direct;

  if (Array.isArray(finding.complianceTags)) {
    for (const tag of finding.complianceTags) {
      const fromTag = normalizeOwaspCategory(tag);
      if (fromTag) return fromTag;
    }
  }

  const builtInTax = resolvePolicyTaxonomy(finding);
  const fromPolicy = normalizeOwaspCategory(builtInTax.owasp);
  if (fromPolicy) return fromPolicy;

  for (const cwe of normalizeCweIds(finding.cwe ?? builtInTax.cwe)) {
    const enriched = enrichCweTaxonomy(cwe);
    const fromEnriched = normalizeOwaspCategory(enriched.owaspTop10);
    if (fromEnriched) return fromEnriched;
  }

  return undefined;
}

/**
 * Resolves normalized CWE and OWASP category IDs together for persistence and API serialization.
 */
export function resolveFindingCategories(finding: {
  cwe?: string | null;
  owaspCategory?: string | null;
  owasp?: string | null;
  policyName?: string | null;
  policy?: string | null;
  ruleId?: string | null;
  type?: string | null;
  explanation?: string | null;
  description?: string | null;
  codeSnippet?: string | null;
  fileLocation?: string | null;
  complianceTags?: readonly string[] | null;
}): { cwe: string | null; owaspCategory: OwaspCategoryId | null } {
  const resolvedCwe =
    resolveCwe({
      cwe: finding.cwe,
      type: finding.type,
      policy: finding.policy ?? finding.policyName,
      policyName: finding.policyName,
      ruleId: finding.ruleId,
      explanation: finding.explanation,
      description: finding.description,
      codeSnippet: finding.codeSnippet,
      fileLocation: finding.fileLocation,
    }) ?? null;

  const resolvedOwasp =
    resolveOwaspCategory({
      owaspCategory: finding.owaspCategory,
      owasp: finding.owasp,
      cwe: resolvedCwe,
      policyName: finding.policyName,
      policy: finding.policy,
      ruleId: finding.ruleId,
      type: finding.type,
      complianceTags: finding.complianceTags,
    }) ?? null;

  return {
    cwe: resolvedCwe,
    owaspCategory: resolvedOwasp,
  };
}
