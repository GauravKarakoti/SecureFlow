const DETERMINISTIC_RULE_PREFIXES = [
  "RULE:",
  "SEC_",
  "PATTERN",
  "IAC",
  "QNX-",
  "CUSTOM-",
  "SECRET_",
  "WEAK_CRYPTO",
  "JWT_",
  "SSRF_",
  "CORS_",
  "OPEN_REDIRECT",
  "PATH_TRAVERSAL",
  "REDOS_",
  "LICENSE_",
  "WORKFLOW_",
  "SUBMODULE",
  "NOTEBOOK",
  "POSTMAN",
  "PRIVACY",
  "GRAPHQL",
  "FRONTEND",
  "CI_",
  "BICEP",
  "ARM_",
  "ANSIBLE",
  "SERVERLESS",
  "MOBILE_",
];

const LIFECYCLE_TAGS = new Set(["PR", "BASELINE", "POST_MERGE"]);

function isDeterministicRuleTag(tag: string): boolean {
  const upper = tag.trim().toUpperCase();
  return DETERMINISTIC_RULE_PREFIXES.some((prefix) => upper.startsWith(prefix));
}

/**
 * Resolves the canonical rule ID and origin (`deterministic` vs `ai`) for a persisted finding.
 */
export function resolveFindingRuleIdentity(finding: {
  type: string;
  cwe?: string | null;
  tag?: string | null;
  complianceTags?: readonly string[] | null;
  suppressionRuleId?: string | null;
}): { ruleId: string; source: "deterministic" | "ai" } {
  const tags = Array.isArray(finding.complianceTags) ? finding.complianceTags : [];

  for (const rawTag of tags) {
    const trimmed = String(rawTag ?? "").trim();
    if (!trimmed) continue;
    if (/^rule:/i.test(trimmed)) {
      const ruleName = trimmed.slice(5).trim();
      if (ruleName) {
        return { ruleId: ruleName, source: "deterministic" };
      }
    }
    if (isDeterministicRuleTag(trimmed)) {
      return { ruleId: trimmed, source: "deterministic" };
    }
  }

  const singleTag = typeof finding.tag === "string" ? finding.tag.trim() : "";
  if (singleTag && !LIFECYCLE_TAGS.has(singleTag.toUpperCase())) {
    return {
      ruleId: singleTag,
      source: isDeterministicRuleTag(singleTag) ? "deterministic" : "ai",
    };
  }

  const cwe = typeof finding.cwe === "string" ? finding.cwe.trim().toUpperCase() : "";
  const typeLabel = String(finding.type || "OTHER")
    .trim()
    .toUpperCase();
  return {
    ruleId: cwe ? `${typeLabel} (${cwe})` : typeLabel,
    source: "ai",
  };
}
