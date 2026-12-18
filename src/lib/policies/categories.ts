export type PolicyCategoryId =
  "all" | "secrets" | "injection" | "config" | "auth" | "dependencies" | "web3";

export interface PolicyCategoryDefinition {
  id: PolicyCategoryId;
  label: string;
}

export const POLICY_CATEGORIES: readonly PolicyCategoryDefinition[] = [
  { id: "all", label: "All" },
  { id: "secrets", label: "Secrets" },
  { id: "injection", label: "Injection" },
  { id: "config", label: "Config" },
  { id: "auth", label: "Auth & Audit" },
  { id: "dependencies", label: "Dependencies" },
  { id: "web3", label: "Web3 & ZK" },
] as const;

const VALID_CATEGORY_IDS = new Set<string>(POLICY_CATEGORIES.map((c) => c.id));

export function normalizePolicyCategory(raw?: string | null): PolicyCategoryId {
  if (!raw) return "all";
  const normalized = raw.trim().toLowerCase();
  return VALID_CATEGORY_IDS.has(normalized) ? (normalized as PolicyCategoryId) : "all";
}

export interface CategorizablePolicy {
  name?: string | null;
  description?: string | null;
  category?: string | null;
  rules?: unknown;
}

function extractRuleConditionsText(rules: unknown): string {
  if (!rules) return "";
  if (Array.isArray(rules)) {
    return rules.map((item) => (typeof item === "string" ? item : JSON.stringify(item))).join(" ");
  }
  if (typeof rules === "object") {
    const obj = rules as { conditions?: unknown };
    if (Array.isArray(obj.conditions)) {
      return obj.conditions
        .map((item) => (typeof item === "string" ? item : JSON.stringify(item)))
        .join(" ");
    }
    return JSON.stringify(rules);
  }
  return "";
}

function classifyHaystack(haystack: string): Exclude<PolicyCategoryId, "all"> | null {
  if (
    /\b(web3|solidity|reentrancy|tx\.origin|soroban|solana|circom|aleo|zk|zero[- ]knowledge|smart contract)\b/.test(
      haystack,
    ) ||
    haystack.includes("web3/")
  ) {
    return "web3";
  }

  if (
    /\b(injection|sql|xss|deserialization|cross-site scripting|eval|document\.write)\b/.test(
      haystack,
    ) ||
    haystack.includes("sql/") ||
    haystack.includes("xss/")
  ) {
    return "injection";
  }

  if (
    /\b(secret|secrets|pii|credential|credentials|token|tokens|password|api key|redaction)\b/.test(
      haystack,
    ) ||
    haystack.includes("pii/") ||
    haystack.includes("auth/token/")
  ) {
    return "secrets";
  }

  if (
    /\b(cve|dependency|dependencies|supply chain|unpinned|docker base image)\b/.test(haystack) ||
    haystack.includes("deps/") ||
    haystack.includes("docker/image/")
  ) {
    return "dependencies";
  }

  if (
    /\b(mfa|authorization|authz|audit|privileged|access control|role check)\b/.test(haystack) ||
    haystack.includes("audit/") ||
    haystack.includes("authz/") ||
    haystack.includes("auth/mfa/")
  ) {
    return "auth";
  }

  if (
    /\b(cors|csp|https|http|tls|iac|terraform|s3|storage|container|containers|iam|ssrf|hashing|crypto|config)\b/.test(
      haystack,
    ) ||
    haystack.includes("iac/") ||
    haystack.includes("config/") ||
    haystack.includes("network/")
  ) {
    return "config";
  }

  return null;
}

/**
 * Classifies a built-in or custom policy template into one of the UI filter categories (#2719).
 */
export function resolvePolicyCategory(
  policy: CategorizablePolicy,
): Exclude<PolicyCategoryId, "all"> {
  const explicit = policy.category?.trim().toLowerCase();
  if (explicit && explicit !== "all" && VALID_CATEGORY_IDS.has(explicit)) {
    return explicit as Exclude<PolicyCategoryId, "all">;
  }

  const primaryText = [
    policy.name ?? "",
    policy.category ?? "",
    extractRuleConditionsText(policy.rules),
  ]
    .join(" ")
    .toLowerCase();
  const primaryMatch = classifyHaystack(primaryText);
  if (primaryMatch) {
    return primaryMatch;
  }

  const descriptionMatch = classifyHaystack((policy.description ?? "").toLowerCase());
  return descriptionMatch ?? "config";
}

export function filterPolicies<T extends CategorizablePolicy>(
  policies: readonly T[],
  options: { query?: string | null; category?: string | null },
): T[] {
  const query = (options.query ?? "").trim().toLowerCase();
  const category = normalizePolicyCategory(options.category);

  return policies.filter((policy) => {
    if (category !== "all" && resolvePolicyCategory(policy) !== category) {
      return false;
    }

    if (!query) {
      return true;
    }

    const name = (policy.name ?? "").toLowerCase();
    const description = (policy.description ?? "").toLowerCase();
    return name.includes(query) || description.includes(query);
  });
}
