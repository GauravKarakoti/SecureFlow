/**
 * Monorepo Nearest `.secureflow.json` Resolution & Per-Package Gating (#3262)
 *
 * Resolves the nearest `<dir>/.secureflow.json` from the PR base branch for each
 * changed file, merges ancestor configs cleanly onto repository defaults under a
 * documented precedence order, and partitions changed files + findings into
 * per-package groups so each changed package receives its own GitHub Check Run
 * with its own gate verdict (and unchanged packages emit no Check Run).
 */

import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { normalizeGatePath, iq, type PolicyResult } from "@/lib/armor/iq";
import {
  DEFAULT_GATE_CONFIG,
  SECUREFLOW_CONFIG_FILE,
  formatGateSummaryLine,
  parseSecureFlowConfig,
  type GateConfig,
} from "./gate-config";
import type { IgnoreConfigClient } from "./ignore-config";
import { checkRunConclusion } from "./scan-persistence";

export const MONOREPO_CHECK_RUN_BASE_NAME = "SecureFlow Scan";

export interface RawMonorepoConfigEntry {
  /** Directory path normalized without leading/trailing slashes (`""` for repo root). */
  dir: string;
  /** Full path to config file (e.g. `packages/payments/.secureflow.json`). */
  configPath: string;
  /** Raw JSON content of `.secureflow.json`. */
  rawJson: string;
}

export interface MonorepoPackageConfig {
  /** Package directory (`""` for repo root). */
  packageDir: string;
  /** Display label (`"root"` or package path or explicit `packageName` from config). */
  packageLabel: string;
  /** Config file path that defined this package boundary, or `"defaults"`. */
  configPath: string;
  /** Check Run name posted to GitHub (`SecureFlow Scan` or `SecureFlow Scan (<package>)`). */
  checkRunName: string;
  /** Merged effective GateConfig (defaults -> repo/ancestors -> nearest package). */
  gateConfig: GateConfig;
  /** Ancestor config paths consulted in precedence order (lowest to highest). */
  inheritanceChain: string[];
}

export interface MonorepoPackageGroup {
  packageDir: string;
  packageLabel: string;
  configPath: string;
  checkRunName: string;
  gateConfig: GateConfig;
  inheritanceChain: string[];
  files: FileChange[];
}

export interface MonorepoPackageEvaluation<TFinding extends ScanFinding = ScanFinding> {
  packageDir: string;
  packageLabel: string;
  configPath: string;
  checkRunName: string;
  gateConfig: GateConfig;
  gateSummary: string | null;
  files: FileChange[];
  findings: TFinding[];
  decision: PolicyResult;
  conclusion: "success" | "action_required" | "failure";
}

export interface MonorepoResolutionResult {
  /** True when at least one changed file falls under a nested non-root `.secureflow.json`. */
  isMonorepo: boolean;
  /** Ordered list of package groups with >= 1 changed file (unchanged packages omitted). */
  groups: MonorepoPackageGroup[];
  /** Lookup map from normalized changed file path -> resolved packageDir. */
  fileToPackageDir: Map<string, string>;
}

/** Normalizes a repository directory path (`""` for root). */
export function normalizeDirectoryPath(rawDir: string): string {
  const normalized = normalizeGatePath(rawDir).replace(/\/+$/, "");
  return normalized === "." ? "" : normalized;
}

/**
 * Returns ancestor directories for a file ordered from repo root (`""`) down
 * to the file's immediate directory.
 */
export function listAncestorDirectories(filePath: string): string[] {
  const normalized = normalizeGatePath(filePath);
  if (!normalized) return [""];

  const segments = normalized.split("/").filter(Boolean);
  const dirs: string[] = [""];
  // Last segment is filename; build directories up to segments.length - 1
  for (let i = 1; i < segments.length; i++) {
    dirs.push(segments.slice(0, i).join("/"));
  }
  return dirs;
}

/** Converts a directory path into the corresponding `.secureflow.json` path. */
export function configPathForDirectory(dir: string): string {
  const cleanDir = normalizeDirectoryPath(dir);
  return cleanDir ? `${cleanDir}/${SECUREFLOW_CONFIG_FILE}` : SECUREFLOW_CONFIG_FILE;
}

function stripJsonCommentsSimple(text: string): string {
  let out = "";
  let inString = false;
  let quote = "";
  let escaped = false;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    const next = text[i + 1];

    if (inLineComment) {
      if (ch === "\n") {
        inLineComment = false;
        out += ch;
      }
      continue;
    }
    if (inBlockComment) {
      if (ch === "*" && next === "/") {
        inBlockComment = false;
        i += 1;
      }
      continue;
    }
    if (inString) {
      out += ch;
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === quote) inString = false;
      continue;
    }
    if (ch === '"' || ch === "'") {
      inString = true;
      quote = ch;
      out += ch;
      continue;
    }
    if (ch === "/" && next === "/") {
      inLineComment = true;
      i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      inBlockComment = true;
      i += 1;
      continue;
    }
    out += ch;
  }

  return out;
}

function parseRawObjectSafe(rawJson: string): Record<string, unknown> | null {
  try {
    const parsed = JSON.parse(stripJsonCommentsSimple(rawJson));
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // parseSecureFlowConfig handles malformed JSON warning & safe defaults
  }
  return null;
}

function extractExplicitPackageLabel(rawObj: Record<string, unknown> | null): string | null {
  if (!rawObj) return null;
  const candidate =
    rawObj.packageName ??
    rawObj.name ??
    (rawObj.package && typeof rawObj.package === "object" && !Array.isArray(rawObj.package)
      ? (rawObj.package as Record<string, unknown>).name
      : undefined);
  if (typeof candidate === "string" && candidate.trim()) {
    return candidate.trim();
  }
  return null;
}

/**
 * Merges a child `.secureflow.json` layer onto a parent `GateConfig` respecting
 * deterministic field precedence: ONLY keys explicitly declared in the child
 * raw JSON override/extend the parent config; omitted keys continue to inherit
 * from the parent (repository defaults -> ancestors -> nearest package).
 */
export function mergeMonorepoGateConfig(
  parentConfig: GateConfig,
  childRawJson: string,
): GateConfig {
  const childParsed = parseSecureFlowConfig(childRawJson);
  const rawObj = parseRawObjectSafe(childRawJson);
  if (!rawObj) {
    return { ...parentConfig };
  }

  const gateObj =
    rawObj.gate && typeof rawObj.gate === "object" && !Array.isArray(rawObj.gate)
      ? (rawObj.gate as Record<string, unknown>)
      : {};
  const rulesObj =
    rawObj.rules && typeof rawObj.rules === "object" && !Array.isArray(rawObj.rules)
      ? (rawObj.rules as Record<string, unknown>)
      : {};
  const confidenceObj =
    rawObj.confidence && typeof rawObj.confidence === "object" && !Array.isArray(rawObj.confidence)
      ? (rawObj.confidence as Record<string, unknown>)
      : {};

  const hasGateKey = (...keys: string[]) =>
    keys.some((k) => Object.prototype.hasOwnProperty.call(gateObj, k));
  const hasRootOrGateKey = (...keys: string[]) =>
    keys.some(
      (k) =>
        Object.prototype.hasOwnProperty.call(rawObj, k) ||
        Object.prototype.hasOwnProperty.call(gateObj, k),
    );

  const merged: GateConfig = {
    ...parentConfig,
  };

  if (hasGateKey("blockOn", "blockAt")) merged.blockOn = childParsed.blockOn;
  if (hasGateKey("reviewOn", "reviewAt")) merged.reviewOn = childParsed.reviewOn;

  // Child overrides and paths take precedence (evaluated before parent overrides/paths)
  if (hasGateKey("overrides") && childParsed.overrides) {
    merged.overrides = [...childParsed.overrides, ...(parentConfig.overrides ?? [])];
  }
  if (hasGateKey("paths") && childParsed.paths) {
    merged.paths = [...childParsed.paths, ...(parentConfig.paths ?? [])];
  }
  if (hasRootOrGateKey("policyScopes") && childParsed.policyScopes) {
    merged.policyScopes = [...childParsed.policyScopes, ...(parentConfig.policyScopes ?? [])];
  }

  if (
    Object.prototype.hasOwnProperty.call(confidenceObj, "minCommentConfidence") ||
    Object.prototype.hasOwnProperty.call(confidenceObj, "minConfidence") ||
    hasRootOrGateKey("minCommentConfidence", "minConfidence")
  ) {
    merged.minCommentConfidence = childParsed.minCommentConfidence;
  }
  if (
    Object.prototype.hasOwnProperty.call(confidenceObj, "minBlockingConfidence") ||
    hasRootOrGateKey("minBlockingConfidence")
  ) {
    merged.minBlockingConfidence = childParsed.minBlockingConfidence;
  }
  if (
    Object.prototype.hasOwnProperty.call(confidenceObj, "filterBlocking") ||
    hasRootOrGateKey("filterBlocking")
  ) {
    merged.filterBlocking = childParsed.filterBlocking;
  }

  if (
    Object.prototype.hasOwnProperty.call(rulesObj, "disabled") ||
    Object.prototype.hasOwnProperty.call(rulesObj, "disabledRules") ||
    hasRootOrGateKey("disabledRules")
  ) {
    merged.disabledRules = childParsed.disabledRules ?? [];
  }

  if (
    Object.prototype.hasOwnProperty.call(rawObj, "presets") ||
    Object.prototype.hasOwnProperty.call(rulesObj, "presets") ||
    hasGateKey("presets")
  ) {
    merged.presets = childParsed.presets;
  }

  // Propagate any rule enable booleans if explicitly declared in child
  const ruleFlagKeys: Array<keyof GateConfig> = [
    "iacRulesEnabled",
    "dependencyCveEnabled",
    "patternRulesEnabled",
    "unicodeRulesEnabled",
    "ssrfRulesEnabled",
    "openRedirectRulesEnabled",
    "corsCookieRulesEnabled",
    "defaultCredentialRulesEnabled",
    "errorStackDebugRulesEnabled",
    "weakCryptoRulesEnabled",
    "redosRulesEnabled",
    "pathTraversalRulesEnabled",
    "jwtRulesEnabled",
    "licenseRulesEnabled",
    "obfuscationRulesEnabled",
    "outboundRulesEnabled",
    "sensitiveFileRulesEnabled",
    "dependencyRulesEnabled",
  ];

  for (const key of ruleFlagKeys) {
    if (childParsed[key] !== undefined) {
      (merged as unknown as Record<string, unknown>)[key] = childParsed[key];
    }
  }

  return merged;
}

/** Formats the GitHub Check Run name for a package (preserving single-repo default name). */
export function formatPackageCheckRunName(packageLabel: string, isMonorepo: boolean): string {
  if (!isMonorepo) return MONOREPO_CHECK_RUN_BASE_NAME;
  const label = packageLabel.trim() || "root";
  const formatted = `${MONOREPO_CHECK_RUN_BASE_NAME} (${label})`;
  return formatted.length > 255 ? formatted.slice(0, 255) : formatted;
}

/**
 * Resolves the nearest `.secureflow.json` configuration per changed file from an
 * in-memory map of `dir -> rawJson` (where `""` represents repository root),
 * merges each hierarchy onto `repoDefaultConfig`, and groups changed files by
 * package directory. Packages without changed files produce no group.
 */
export function resolveMonorepoPackagesFromConfigs(
  files: readonly FileChange[],
  configByDir: ReadonlyMap<string, string>,
  repoDefaultConfig: GateConfig = DEFAULT_GATE_CONFIG,
): MonorepoResolutionResult {
  const normalizedConfigs = new Map<string, string>();
  for (const [rawDir, rawJson] of configByDir.entries()) {
    normalizedConfigs.set(normalizeDirectoryPath(rawDir), rawJson);
  }

  if (files.length === 0) {
    return {
      isMonorepo: false,
      groups: [],
      fileToPackageDir: new Map(),
    };
  }

  const matchedPackageDirs = new Set<string>();
  const fileNearestDir = new Map<string, string>();

  for (const file of files) {
    const ancestors = listAncestorDirectories(file.filename);
    // Nearest match is the deepest ancestor with a `.secureflow.json` (falling back to root `""`)
    let nearestDir = "";
    for (let i = ancestors.length - 1; i >= 0; i--) {
      const candidate = ancestors[i]!;
      if (normalizedConfigs.has(candidate)) {
        nearestDir = candidate;
        break;
      }
    }
    const normPath = normalizeGatePath(file.filename);
    fileNearestDir.set(normPath, nearestDir);
    matchedPackageDirs.add(nearestDir);
  }

  const isMonorepo = Array.from(matchedPackageDirs).some((dir) => dir !== "");

  // Cache merged GateConfig per packageDir by walking ancestors from root -> leaf
  const resolvedConfigs = new Map<string, MonorepoPackageConfig>();

  for (const pkgDir of matchedPackageDirs) {
    const ancestors = pkgDir ? listAncestorDirectories(`${pkgDir}/placeholder`) : [""];
    let currentConfig: GateConfig = { ...repoDefaultConfig };
    const inheritanceChain: string[] = [];
    let explicitLabel: string | null = null;
    let deepestConfigPath = normalizedConfigs.has("") ? SECUREFLOW_CONFIG_FILE : "defaults";

    for (const dir of ancestors) {
      const rawJson = normalizedConfigs.get(dir);
      if (rawJson === undefined) continue;
      currentConfig = mergeMonorepoGateConfig(currentConfig, rawJson);
      const cfgPath = configPathForDirectory(dir);
      inheritanceChain.push(cfgPath);
      deepestConfigPath = cfgPath;
      if (dir === pkgDir) {
        explicitLabel = extractExplicitPackageLabel(parseRawObjectSafe(rawJson));
      }
    }

    const packageLabel = explicitLabel ?? (pkgDir || "root");
    resolvedConfigs.set(pkgDir, {
      packageDir: pkgDir,
      packageLabel,
      configPath: deepestConfigPath,
      checkRunName: formatPackageCheckRunName(packageLabel, isMonorepo),
      gateConfig: currentConfig,
      inheritanceChain,
    });
  }

  // Group changed files deterministically ordered by packageDir
  const groupFiles = new Map<string, FileChange[]>();
  for (const file of files) {
    const normPath = normalizeGatePath(file.filename);
    const pkgDir = fileNearestDir.get(normPath) ?? "";
    const bucket = groupFiles.get(pkgDir) ?? [];
    bucket.push(file);
    groupFiles.set(pkgDir, bucket);
  }

  const sortedDirs = Array.from(groupFiles.keys()).sort((a, b) => {
    if (a === b) return 0;
    if (a === "") return 1; // put sub-packages before root
    if (b === "") return -1;
    return a < b ? -1 : 1;
  });

  const groups: MonorepoPackageGroup[] = sortedDirs.map((dir) => {
    const meta = resolvedConfigs.get(dir)!;
    return {
      ...meta,
      files: groupFiles.get(dir)!,
    };
  });

  return {
    isMonorepo,
    groups,
    fileToPackageDir: fileNearestDir,
  };
}

/**
 * Fetches `.secureflow.json` files from `baseRef` across every unique ancestor
 * directory of `files` (skipping 404s cleanly) and groups changed files by package.
 */
export async function loadMonorepoPackagesFromBase(
  client: IgnoreConfigClient,
  args: {
    owner: string;
    repo: string;
    baseRef: string;
    files: readonly FileChange[];
    repoDefaultConfig?: GateConfig;
  },
): Promise<MonorepoResolutionResult> {
  const uniqueDirs = new Set<string>();
  for (const file of args.files) {
    for (const dir of listAncestorDirectories(file.filename)) {
      uniqueDirs.add(dir);
    }
  }

  const configByDir = new Map<string, string>();
  const dirsToFetch = Array.from(uniqueDirs).sort();

  await Promise.all(
    dirsToFetch.map(async (dir) => {
      const path = configPathForDirectory(dir);
      try {
        const res = await client.rest.repos.getContent({
          owner: args.owner,
          repo: args.repo,
          path,
          ref: args.baseRef,
        });
        const data = res?.data;
        if (!data || typeof data !== "object" || Array.isArray(data)) return;
        const rawContent = (data as { content?: unknown }).content;
        if (typeof rawContent !== "string") return;
        const decoded = Buffer.from(rawContent, "base64").toString("utf8");
        configByDir.set(dir, decoded);
      } catch {
        // Missing `.secureflow.json` (404) or transient read skip falls through to parent/defaults
      }
    }),
  );

  return resolveMonorepoPackagesFromConfigs(
    args.files,
    configByDir,
    args.repoDefaultConfig ?? DEFAULT_GATE_CONFIG,
  );
}

/**
 * Evaluates each changed package group's findings independently using its
 * resolved merged `GateConfig` and computes per-package verdict + conclusion.
 */
export function evaluateMonorepoPackageGates<TFinding extends ScanFinding>(
  resolution: MonorepoResolutionResult,
  findings: readonly TFinding[],
  applyInstallationLocks?: (pkgGateConfig: GateConfig) => GateConfig,
): MonorepoPackageEvaluation<TFinding>[] {
  return resolution.groups.map((group) => {
    const fileSet = new Set(group.files.map((f) => normalizeGatePath(f.filename)));
    const pkgFindings = findings.filter((finding) =>
      fileSet.has(normalizeGatePath(finding.fileLocation)),
    );
    const effectiveGate = applyInstallationLocks
      ? applyInstallationLocks(group.gateConfig)
      : group.gateConfig;
    const decision = iq.evaluateFindings(pkgFindings, effectiveGate);

    return {
      packageDir: group.packageDir,
      packageLabel: group.packageLabel,
      configPath: group.configPath,
      checkRunName: group.checkRunName,
      gateConfig: effectiveGate,
      gateSummary: formatGateSummaryLine(effectiveGate),
      files: group.files,
      findings: pkgFindings,
      decision,
      conclusion: checkRunConclusion(decision),
    };
  });
}

const VERDICT_SEVERITY_RANK: Record<PolicyResult, number> = {
  BLOCKED: 0,
  "REVIEW REQUIRED": 1,
  PASS: 2,
};

/** Computes the aggregate PR verdict across all evaluated packages. */
export function aggregatePackageDecisions(
  evaluations: readonly Pick<MonorepoPackageEvaluation, "decision">[],
): PolicyResult {
  if (evaluations.length === 0) return "PASS";
  let worst: PolicyResult = "PASS";
  for (const ev of evaluations) {
    if (VERDICT_SEVERITY_RANK[ev.decision] < VERDICT_SEVERITY_RANK[worst]) {
      worst = ev.decision;
    }
  }
  return worst;
}
