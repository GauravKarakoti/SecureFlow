import nextjsData from "./presets/data/nextjs.json";
import expressData from "./presets/data/express.json";
import djangoData from "./presets/data/django.json";
import springData from "./presets/data/spring.json";
import { policyPresetSchema, type PolicyPreset, type PolicyPresetRule } from "./presets-schema";
import { parseUnifiedPatch, addedLines } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import { maskFindingText } from "@/lib/armor/secret-masking";
import { compileIgnorePatterns } from "@/lib/armor/ignore-rules";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

export { policyPresetSchema, policyPresetRuleSchema } from "./presets-schema";
export type {
  PolicyPreset,
  PolicyPresetRule,
  PolicyPresetSeverity,
  PolicyPresetAction,
} from "./presets-schema";

const RAW_PRESETS: readonly unknown[] = [nextjsData, expressData, djangoData, springData];

/**
 * Validated registry of all built-in framework security policy presets (#2166).
 */
export const FRAMEWORK_PRESETS: readonly PolicyPreset[] = RAW_PRESETS.map((raw) =>
  policyPresetSchema.parse(raw),
);

export const FRAMEWORK_PRESET_IDS = FRAMEWORK_PRESETS.map((p) => p.id);

export const PRESET_TAG_PREFIX = "preset:";

export function presetComplianceTag(presetId: string): string {
  return `${PRESET_TAG_PREFIX}${presetId.trim().toLowerCase()}`;
}

export function getPresetById(id: string | null | undefined): PolicyPreset | undefined {
  if (!id || typeof id !== "string") return undefined;
  const normalized = id.trim().toLowerCase();
  return FRAMEWORK_PRESETS.find((p) => p.id === normalized);
}

export function normalizePresetIds(ids: readonly string[] | null | undefined): string[] {
  if (!Array.isArray(ids)) return [];
  const valid = new Set<string>();
  for (const raw of ids) {
    if (typeof raw !== "string") continue;
    const preset = getPresetById(raw);
    if (preset) valid.add(preset.id);
  }
  return Array.from(valid).sort();
}

export function resolvePresetsByIds(ids: readonly string[] | null | undefined): PolicyPreset[] {
  return normalizePresetIds(ids)
    .map((id) => getPresetById(id))
    .filter((p): p is PolicyPreset => Boolean(p));
}

/**
 * Extracts a human-readable preset name from `Finding.complianceTags` or `policyName`.
 */
export function extractPresetFromComplianceTags(
  complianceTags?: readonly string[] | null,
): { presetId: string; presetName: string } | null {
  if (!Array.isArray(complianceTags)) return null;
  for (const tag of complianceTags) {
    if (typeof tag !== "string") continue;
    if (tag.startsWith(PRESET_TAG_PREFIX)) {
      const id = tag.slice(PRESET_TAG_PREFIX.length);
      const preset = getPresetById(id);
      if (preset) {
        return { presetId: preset.id, presetName: preset.name };
      }
    }
  }
  return null;
}

export interface ManifestFileInput {
  filename: string;
  content: string;
}

export interface PresetSuggestion {
  preset: PolicyPreset;
  detectedVia: string[];
}

function escapeRegex(value: string): string {
  return value.replace(/[.+^${}()|[\]\\]/g, "\\$&");
}

/**
 * Detects repository frameworks from manifest files (`package.json`, `requirements.txt`,
 * `pyproject.toml`, `Pipfile`, `pom.xml`, `build.gradle`, `build.gradle.kts`, and framework
 * config markers) and suggests matching framework policy presets during onboarding (#2166).
 */
export function suggestPresetsFromManifests(
  manifests: readonly ManifestFileInput[],
): PresetSuggestion[] {
  if (!Array.isArray(manifests) || manifests.length === 0) return [];

  const reasonsByPresetId = new Map<string, Set<string>>();

  const addReason = (presetId: string, reason: string) => {
    let set = reasonsByPresetId.get(presetId);
    if (!set) {
      set = new Set<string>();
      reasonsByPresetId.set(presetId, set);
    }
    set.add(reason);
  };

  for (const manifest of manifests) {
    const filename = (manifest.filename || "").trim();
    if (!filename) continue;
    const normalizedPath = filename.replace(/\\/g, "/");
    const basename = (normalizedPath.split("/").pop() || "").toLowerCase();
    const content = manifest.content || "";
    const lowerContent = content.toLowerCase();

    // Exact config filename hints
    if (/^next\.config\.(?:js|mjs|ts|cjs)$/.test(basename)) {
      addReason("nextjs", basename);
    } else if (basename === "manage.py") {
      addReason("django", basename);
    } else if (
      (basename === "application.yml" ||
        basename === "application.yaml" ||
        basename === "application.properties") &&
      (lowerContent.includes("management.endpoints") || lowerContent.includes("spring."))
    ) {
      addReason("spring", basename);
    }

    // package.json (Next.js, Express)
    if (basename === "package.json") {
      let matchedStructured = false;
      try {
        const pkg = JSON.parse(content) as Record<string, unknown>;
        const deps = {
          ...(typeof pkg.dependencies === "object" && pkg.dependencies ? pkg.dependencies : {}),
          ...(typeof pkg.devDependencies === "object" && pkg.devDependencies
            ? pkg.devDependencies
            : {}),
          ...(typeof pkg.peerDependencies === "object" && pkg.peerDependencies
            ? pkg.peerDependencies
            : {}),
        } as Record<string, unknown>;
        if (Object.prototype.hasOwnProperty.call(deps, "next")) {
          addReason("nextjs", `${basename} (dependency: next)`);
        }
        if (Object.prototype.hasOwnProperty.call(deps, "express")) {
          addReason("express", `${basename} (dependency: express)`);
        }
        matchedStructured = true;
      } catch {
        // Fallback string search below for partial manifests
      }
      if (!matchedStructured) {
        if (/"next"\s*:/.test(lowerContent)) addReason("nextjs", `${basename} (next)`);
        if (/"express"\s*:/.test(lowerContent)) addReason("express", `${basename} (express)`);
      }
    }

    // Python manifests (Django)
    if (
      basename === "requirements.txt" ||
      basename.endsWith("requirements.txt") ||
      basename === "pyproject.toml" ||
      basename === "pipfile" ||
      basename === "setup.py"
    ) {
      if (/\bdjango\b/i.test(content)) {
        addReason("django", `${basename} (django)`);
      }
    }

    // Java / Kotlin manifests (Spring)
    if (basename === "pom.xml" || basename === "build.gradle" || basename === "build.gradle.kts") {
      if (/org\.springframework\.boot|spring-boot-starter|org\.springframework:/i.test(content)) {
        addReason("spring", `${basename} (spring-boot)`);
      }
    }

    // Generic check against each preset's package identifiers if not already detected
    for (const preset of FRAMEWORK_PRESETS) {
      for (const pkg of preset.packages) {
        if (
          basename !== "package.json" &&
          new RegExp(`\\b${escapeRegex(pkg)}\\b`, "i").test(content) &&
          preset.manifests.some((m) => basename === m.toLowerCase())
        ) {
          addReason(preset.id, `${basename} (${pkg})`);
        }
      }
    }
  }

  return FRAMEWORK_PRESETS.filter((preset) => reasonsByPresetId.has(preset.id)).map((preset) => ({
    preset,
    detectedVia: Array.from(reasonsByPresetId.get(preset.id)!),
  }));
}

export interface PresetActivePolicyEntry {
  id: string;
  name: string;
  description: string;
  severity: string;
  action: string;
  rules: { conditions: string[] };
  isDefault: boolean;
  isActive: boolean;
  guidance: string;
  presetId: string;
  presetName: string;
}

/**
 * Converts enabled preset IDs into active policy definitions compatible with the
 * scanner's LLM instruction builder and finding attribution.
 */
export function toScannerActivePolicies(presetIds: readonly string[]): PresetActivePolicyEntry[] {
  const presets = resolvePresetsByIds(presetIds);
  const policies: PresetActivePolicyEntry[] = [];

  for (const preset of presets) {
    for (const rule of preset.policies) {
      policies.push({
        id: rule.id,
        name: `${rule.name} [${preset.name}]`,
        description: rule.description,
        severity: rule.severity,
        action: rule.action,
        rules: { conditions: rule.rules.conditions },
        isDefault: false,
        isActive: true,
        guidance: rule.guidance,
        presetId: preset.id,
        presetName: preset.name,
      });
    }
  }

  return policies;
}

export interface PresetScanFinding extends ScanFinding {
  presetId: string;
  presetName: string;
  guidance: string;
  complianceTags: string[];
}

function fileMatchesPresetGlobs(filename: string, globs?: readonly string[]): boolean {
  if (!globs || globs.length === 0) return true;
  const compiled = compileIgnorePatterns([...globs]);
  const normalized = filename.replace(/\\/g, "/").replace(/^\.\//, "");
  return compiled.some((re) => re.test(normalized));
}

function findMatchedLineNumber(
  file: FileChange,
  rule: PolicyPresetRule,
  compiledPatterns: RegExp[],
): { lineNumber: number; snippet: string } | null {
  const patchLines = addedLines(parseUnifiedPatch(file.patch || ""));
  if (patchLines.length === 0) return null;

  for (const entry of patchLines) {
    for (const regex of compiledPatterns) {
      regex.lastIndex = 0;
      if (regex.test(entry.content)) {
        return { lineNumber: entry.number, snippet: entry.content.trim() };
      }
    }
  }

  // Fallback for multi-line patterns (e.g. getServerSideProps spanning multiple lines or Spring YAML)
  const combinedAdded = patchLines.map((l) => l.content).join("\n");
  for (const regex of compiledPatterns) {
    regex.lastIndex = 0;
    const match = regex.exec(combinedAdded);
    if (match) {
      const beforeMatch = combinedAdded.slice(0, match.index);
      const offsetLines = beforeMatch ? beforeMatch.split("\n").length - 1 : 0;
      const lineEntry = patchLines[offsetLines] ?? patchLines[0]!;
      return {
        lineNumber: lineEntry.number,
        snippet: lineEntry.content.trim() || match[0].split("\n")[0]!.trim(),
      };
    }
  }

  return null;
}

/**
 * Evaluates enabled framework preset rules deterministically against changed PR files (#2166).
 * Emits findings attributed with `policyName`, `presetId`, `presetName`, and `complianceTags`.
 */
export function runPresetSecurityRules(
  files: readonly FileChange[],
  options: { activePresetIds?: readonly string[]; repositoryId?: string } = {},
): PresetScanFinding[] {
  const presets = resolvePresetsByIds(options.activePresetIds ?? []);
  if (presets.length === 0 || files.length === 0) return [];

  const findings: PresetScanFinding[] = [];
  const repoId = options.repositoryId || "default-repo";

  for (const file of files) {
    if (!file.patch || !file.patch.trim()) continue;

    for (const preset of presets) {
      for (const policy of preset.policies) {
        const patterns = policy.rules.regexPatterns ?? [];
        if (patterns.length === 0) continue;
        if (!fileMatchesPresetGlobs(file.filename, policy.rules.fileGlobs)) continue;

        const compiled = patterns.map((p) => new RegExp(p, "m"));
        const match = findMatchedLineNumber(file, policy, compiled);
        if (!match) continue;

        const snippet = maskFindingText(match.snippet);
        const fingerprint = computeFingerprint(repoId, file.filename, policy.name, snippet);
        const dyn = computeDynamicFingerprint(repoId, file.filename, policy.name, snippet);

        findings.push({
          type: "Misconfig",
          severity: policy.severity,
          confidence: "HIGH",
          description: `[${preset.name}] ${policy.description}`,
          fileLocation: file.filename,
          lineStart: match.lineNumber,
          lineEnd: match.lineNumber,
          codeSnippet: snippet,
          remediation: policy.guidance,
          guidance: policy.guidance,
          policyName: policy.name,
          presetId: preset.id,
          presetName: preset.name,
          complianceTags: [presetComplianceTag(preset.id), preset.name],
          fingerprint,
          dynamicFingerprint: dyn.fingerprint,
          signatureVersion: dyn.signatureVersion,
          matchedSignatures: [policy.id, presetComplianceTag(preset.id)],
        });
      }
    }
  }

  return findings;
}
