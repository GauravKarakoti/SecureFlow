/**
 * Repository-level YAML configuration (`.secureflow.yml`) loader, Zod validator,
 * and precedence helpers (#2356).
 *
 * Security guarantee: `.secureflow.yml` is ALWAYS read from the pull request's
 * trusted *base* branch (`baseRef`), never from the PR head commit/branch, so a
 * PR modifying `.secureflow.yml` cannot disable or weaken its own security scan.
 *
 * On parse/schema errors, SecureFlow records human-readable validation errors
 * to surface on a PR comment and safely falls back to the dashboard policies.
 */

import {
  parseSecureFlowYaml,
  SECUREFLOW_YAML_FILE,
  type NormalizedSecureFlowYamlConfig,
  type ParseSecureFlowYamlResult,
  type YamlBlockingSeverity,
  type YamlMinSeverity,
  type YamlValidationError,
} from "secureflow-cli/contracts";
import { BUILT_IN_POLICIES, type BuiltInPolicyDefinition } from "@/lib/policies/built-in";
import { compileIgnorePatterns } from "@/lib/armor/ignore-rules";
import { isAtLeast, parseSeverity } from "@/lib/severity";
import { resolveBaseRef, type IgnoreConfigClient } from "./ignore-config";

export {
  SECUREFLOW_YAML_FILE,
  parseSecureFlowYaml,
  type NormalizedSecureFlowYamlConfig,
  type ParseSecureFlowYamlResult,
  type YamlBlockingSeverity,
  type YamlMinSeverity,
  type YamlValidationError,
};

export interface TrustedYamlConfigResult {
  rawFound: boolean;
  valid: boolean;
  config: NormalizedSecureFlowYamlConfig | null;
  errors: string[];
}

export interface PolicyLike {
  id?: string;
  name?: string;
  description?: string;
  severity?: string;
  action?: string;
  rules?: unknown;
  isDefault?: boolean;
  isActive?: boolean;
  slug?: string;
}

function isNotFound(error: unknown): boolean {
  return (
    typeof error === "object" && error !== null && (error as { status?: unknown }).status === 404
  );
}

function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Normalizes a policy identifier (ID, slug, filename slug, or human-readable name)
 * for case- and separator-insensitive matching in `.secureflow.yml` overrides.
 */
export function normalizePolicyKey(value: string): string {
  return value
    .trim()
    .toLowerCase()
    .replace(/\.md$/i, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

/**
 * Validates `.secureflow.yml` content with Zod and compiles every ignore glob
 * against the scanner's glob compiler so bad patterns fail gracefully before scanning.
 */
export function parseTrustedYamlContent(
  content: string,
  filePath = SECUREFLOW_YAML_FILE,
): ParseSecureFlowYamlResult {
  const result = parseSecureFlowYaml(content, filePath);
  if (!result.valid || !result.config) {
    return result;
  }

  const globErrors: YamlValidationError[] = [];
  for (const glob of result.config.ignore) {
    try {
      const compiled = compileIgnorePatterns([glob]);
      if (compiled.length === 0 || !(compiled[0] instanceof RegExp)) {
        globErrors.push({
          file: filePath,
          line: 1,
          message: `ignore: Could not compile glob pattern "${glob}"`,
          code: "INVALID_GLOB",
        });
      }
    } catch (err) {
      globErrors.push({
        file: filePath,
        line: 1,
        message: `ignore: Invalid glob pattern "${glob}" (${describeError(err)})`,
        code: "INVALID_GLOB",
      });
    }
  }

  if (globErrors.length > 0) {
    return {
      valid: false,
      config: null,
      errors: globErrors.map((e) => e.message),
      validationErrors: globErrors,
    };
  }

  return result;
}

/**
 * Loads `.secureflow.yml` strictly from `baseRef`.
 * - 404 / missing file -> `rawFound: false, valid: true, config: null`.
 * - Non-404 API error -> logs warning and safely resolves to fallback (`config: null`).
 * - Parse / Zod error -> `rawFound: true, valid: false, config: null, errors: [...]`.
 */
export async function loadBaseYamlConfig(
  client: IgnoreConfigClient,
  args: { owner: string; repo: string; baseRef: string },
): Promise<TrustedYamlConfigResult> {
  try {
    const { data } = await client.rest.repos.getContent({
      owner: args.owner,
      repo: args.repo,
      path: SECUREFLOW_YAML_FILE,
      ref: args.baseRef,
    });

    if (!data || typeof data !== "object" || Array.isArray(data)) {
      return { rawFound: false, valid: true, config: null, errors: [] };
    }

    const { content } = data as { content?: unknown };
    if (typeof content !== "string") {
      return { rawFound: false, valid: true, config: null, errors: [] };
    }

    const utf8 = Buffer.from(content, "base64").toString("utf8");
    const parsed = parseTrustedYamlContent(utf8, SECUREFLOW_YAML_FILE);
    if (!parsed.valid || !parsed.config) {
      console.warn(
        `[YamlConfig] Invalid ${SECUREFLOW_YAML_FILE} on ${args.owner}/${args.repo}@${args.baseRef}; falling back to dashboard policies: ${parsed.errors.join("; ")}`,
      );
      return {
        rawFound: true,
        valid: false,
        config: null,
        errors: parsed.errors,
      };
    }

    return {
      rawFound: true,
      valid: true,
      config: parsed.config,
      errors: [],
    };
  } catch (error) {
    if (!isNotFound(error)) {
      console.warn(
        `[YamlConfig] Could not read ${SECUREFLOW_YAML_FILE} from ${args.owner}/${args.repo}@${args.baseRef}; falling back to dashboard policies: ${describeError(error)}`,
      );
    }
    return { rawFound: false, valid: true, config: null, errors: [] };
  }
}

/**
 * Loads `.secureflow.yml` from the pull request's base branch (never PR head).
 */
export async function loadTrustedYamlConfig(
  client: IgnoreConfigClient,
  args: { owner: string; repo: string; prNumber: number; baseRef?: string | null },
): Promise<TrustedYamlConfigResult> {
  const baseRef = args.baseRef || (await resolveBaseRef(client, args));

  if (!baseRef) {
    console.warn(
      `[YamlConfig] No trusted base ref for ${args.owner}/${args.repo}#${args.prNumber}; falling back to dashboard policies.`,
    );
    return { rawFound: false, valid: true, config: null, errors: [] };
  }

  return loadBaseYamlConfig(client, {
    owner: args.owner,
    repo: args.repo,
    baseRef,
  });
}

function collectPolicyIdentifiers(policy: PolicyLike): string[] {
  const keys: string[] = [];
  if (policy.id) {
    keys.push(policy.id.trim().toLowerCase(), normalizePolicyKey(policy.id));
  }
  if (policy.slug) {
    keys.push(policy.slug.trim().toLowerCase(), normalizePolicyKey(policy.slug));
  }
  if (policy.name) {
    keys.push(policy.name.trim().toLowerCase(), normalizePolicyKey(policy.name));
  }
  if (policy.rules && typeof policy.rules === "object" && "slug" in policy.rules) {
    const ruleSlug = (policy.rules as { slug?: unknown }).slug;
    if (typeof ruleSlug === "string" && ruleSlug.trim()) {
      keys.push(ruleSlug.trim().toLowerCase(), normalizePolicyKey(ruleSlug));
    }
  }
  return keys.filter((k) => k.length > 0);
}

/**
 * Applies `.secureflow.yml` per-policy enabled/disabled overrides over the user/org
 * dashboard policy list.
 *
 * Precedence:
 * 1. If `yamlConfig` is null (absent or failed validation), dashboard policies apply unchanged.
 * 2. Policies marked `false` / `disabled` in `.secureflow.yml` are removed even if active in dashboard.
 * 3. Policies marked `true` / `enabled` in `.secureflow.yml` are kept (or added from the built-in
 *    or supplied catalog when not already active in dashboard).
 */
export function resolveYamlPolicyOverrides<T extends PolicyLike>(
  dashboardPolicies: readonly T[],
  yamlConfig?: NormalizedSecureFlowYamlConfig | null,
  builtInCatalog: readonly BuiltInPolicyDefinition[] = BUILT_IN_POLICIES,
  additionalPolicies: readonly PolicyLike[] = [],
): {
  activePolicies: T[];
  policies: T[];
  enabledKeys: Set<string>;
  disabledKeys: Set<string>;
} {
  const enabledKeys = new Set<string>();
  const disabledKeys = new Set<string>();

  if (!yamlConfig || Object.keys(yamlConfig.policyOverrides).length === 0) {
    const copy = [...dashboardPolicies];
    return {
      activePolicies: copy,
      policies: copy,
      enabledKeys,
      disabledKeys,
    };
  }

  for (const [rawKey, isEnabled] of Object.entries(yamlConfig.policyOverrides)) {
    const exact = rawKey.trim().toLowerCase();
    const norm = normalizePolicyKey(rawKey);
    const target = isEnabled ? enabledKeys : disabledKeys;
    if (exact) target.add(exact);
    if (norm) target.add(norm);
  }

  // Remove dashboard policies disabled by repo .secureflow.yml
  const resolved: T[] = dashboardPolicies.filter((policy) => {
    const identifiers = collectPolicyIdentifiers(policy);
    if (identifiers.some((id) => disabledKeys.has(id))) {
      return false;
    }
    return true;
  });

  // Ensure explicitly enabled policies are present (activating built-in policies when missing from dashboard)
  const presentKeys = new Set<string>();
  for (const p of resolved) {
    for (const id of collectPolicyIdentifiers(p)) {
      presentKeys.add(id);
    }
  }

  for (const [rawKey, isEnabled] of Object.entries(yamlConfig.policyOverrides)) {
    if (!isEnabled) continue;
    const norm = normalizePolicyKey(rawKey);
    const exact = rawKey.trim().toLowerCase();
    if (presentKeys.has(exact) || presentKeys.has(norm)) {
      continue;
    }

    const catalogMatch = additionalPolicies.find((candidate) =>
      collectPolicyIdentifiers(candidate).some((id) => id === exact || id === norm),
    );
    if (catalogMatch) {
      const added = {
        ...catalogMatch,
        isActive: true,
      } as unknown as T;
      resolved.push(added);
      for (const id of collectPolicyIdentifiers(added)) {
        presentKeys.add(id);
      }
      continue;
    }

    const builtInMatch = builtInCatalog.find((bp) => {
      const bpSlugNorm = normalizePolicyKey(bp.slug);
      const bpNameNorm = normalizePolicyKey(bp.name);
      return (
        bp.slug.toLowerCase() === exact ||
        bp.name.toLowerCase() === exact ||
        bpSlugNorm === norm ||
        bpNameNorm === norm
      );
    });

    if (builtInMatch) {
      const slugNorm = normalizePolicyKey(builtInMatch.slug);
      const added = {
        id: `yaml:${slugNorm}`,
        name: builtInMatch.name,
        description: builtInMatch.description,
        severity: builtInMatch.severity,
        action: builtInMatch.action,
        rules: {
          source: "secureflow.yml",
          slug: slugNorm,
        },
        isDefault: builtInMatch.isDefault,
        isActive: true,
      } as unknown as T;
      resolved.push(added);
      for (const id of collectPolicyIdentifiers(added)) {
        presentKeys.add(id);
      }
    }
  }

  return {
    activePolicies: resolved,
    policies: resolved,
    enabledKeys,
    disabledKeys,
  };
}

export const applyYamlPolicyOverrides = resolveYamlPolicyOverrides;

/**
 * Merges ignore globs from `.secureflowignore` / request config with `.secureflow.yml` `ignore`,
 * preserving order and deduplicating identical entries.
 */
export function mergeYamlIgnoreGlobs(
  existingIgnores: readonly string[],
  yamlConfig?: NormalizedSecureFlowYamlConfig | null,
): string[] {
  if (!yamlConfig || yamlConfig.ignore.length === 0) {
    return [...existingIgnores];
  }
  return Array.from(new Set([...existingIgnores, ...yamlConfig.ignore]));
}

export const mergeYamlIgnorePaths = mergeYamlIgnoreGlobs;

/**
 * Filters findings below the repository's configured `.secureflow.yml` `minSeverity`.
 */
export function filterFindingsByMinSeverity<T extends { severity?: unknown }>(
  findings: readonly T[],
  minSeverity?: YamlMinSeverity | null,
): T[] {
  if (!minSeverity) {
    return [...findings];
  }
  const threshold = parseSeverity(minSeverity);
  if (!threshold) {
    return [...findings];
  }
  return findings.filter((f) => isAtLeast(f.severity, threshold));
}

/**
 * Applies the repository `.secureflow.yml` minimum blocking severity override
 * (`minBlockingSeverity` / `blockingSeverity` / `blockOn`) onto a gate config.
 */
export function applyYamlBlockingSeverity<T extends { blockOn: unknown }>(
  gateConfig: T,
  yamlConfig?: NormalizedSecureFlowYamlConfig | null,
): T {
  if (!yamlConfig?.minBlockingSeverity) {
    return gateConfig;
  }
  return {
    ...gateConfig,
    blockOn: yamlConfig.minBlockingSeverity,
  };
}

/**
 * Renders a clear, actionable PR comment notice when `.secureflow.yml` fails Zod/YAML validation.
 */
export function formatYamlConfigErrorSection(errors: readonly string[]): string {
  if (!errors || errors.length === 0) {
    return "";
  }
  const items = errors.map((e) => `- \`${e.replace(/`/g, "'")}\``).join("\n");
  return [
    `### ⚠️ Invalid \`.secureflow.yml\` Configuration`,
    ``,
    `SecureFlow found syntax or schema validation errors in \`.secureflow.yml\` on the base branch and **fell back to your dashboard policies** so this scan could still complete:`,
    ``,
    items,
    ``,
    `Fix the configuration and run \`npx secureflow validate .secureflow.yml\` locally before merging.`,
  ].join("\n");
}

export const formatYamlConfigErrorNotice = formatYamlConfigErrorSection;
