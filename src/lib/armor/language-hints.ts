/**
 * Extension-Scoped Security Hints Selector (#2725)
 *
 * Loads curated hints from a single reviewed catalog file (`language-security-hints.json`),
 * selects only hints matching file extensions present in the current diff batch,
 * skips unknown extensions, and enforces a configurable token budget.
 */

import path from "node:path";
import { estimateTextTokens } from "./diff-chunker";
import hintCatalog from "./language-security-hints.json";

export interface LanguageHintGroup {
  label: string;
  extensions: readonly string[];
  hints: readonly string[];
}

export interface SelectLanguageHintsOptions {
  /** Maximum estimated tokens for the rendered hints section. */
  maxTokens?: number;
}

export interface SelectedLanguageHintsResult {
  section: string;
  matchedExtensions: string[];
  matchedGroupIds: string[];
  truncatedByBudget: boolean;
  estimatedTokens: number;
}

export const LANGUAGE_HINTS_HEADER = "LANGUAGE-SPECIFIC SECURITY HINTS (scoped to files in diff):";
export const DEFAULT_LANGUAGE_HINTS_MAX_TOKENS: number =
  typeof hintCatalog.maxDefaultTokens === "number" && hintCatalog.maxDefaultTokens > 0
    ? hintCatalog.maxDefaultTokens
    : 240;

const GROUP_ENTRIES: Array<[string, LanguageHintGroup]> = Object.entries(hintCatalog.groups);
const EXTENSION_TO_GROUP_ID = new Map<string, string>();
const GROUP_BY_ID = new Map<string, LanguageHintGroup>();

for (const [groupId, group] of GROUP_ENTRIES) {
  GROUP_BY_ID.set(groupId, group);
  for (const ext of group.extensions) {
    EXTENSION_TO_GROUP_ID.set(ext.toLowerCase(), groupId);
  }
}

export function getLanguageSecurityHintCatalog(): Readonly<Record<string, LanguageHintGroup>> {
  return hintCatalog.groups;
}

/**
 * Resolves the token budget for language-specific hints from options or environment.
 */
export function resolveLanguageHintsMaxTokens(configured?: number | string): number {
  const raw = configured ?? process.env.SCANNER_HINTS_MAX_TOKENS;
  if (raw === undefined || raw === null || raw === "") {
    return DEFAULT_LANGUAGE_HINTS_MAX_TOKENS;
  }
  const n = typeof raw === "number" ? raw : Number(String(raw).trim());
  if (!Number.isFinite(n) || n <= 0) {
    return DEFAULT_LANGUAGE_HINTS_MAX_TOKENS;
  }
  return Math.floor(n);
}

/**
 * Extracts a lowercase file extension (including leading `.`) from a path, or null if none.
 */
export function extractNormalizedExtension(filePath: unknown): string | null {
  if (typeof filePath !== "string" || !filePath.trim()) return null;
  const normalized = filePath.trim().replace(/\\/g, "/");
  const base = path.posix.basename(normalized);
  if (!base || base === "." || base === "..") return null;
  const dotIndex = base.lastIndexOf(".");
  if (dotIndex <= 0 || dotIndex === base.length - 1) return null;
  return base.slice(dotIndex).toLowerCase();
}

/**
 * Selects and formats curated security hints for the file extensions present in `filenames`,
 * strictly bounded by `maxTokens`. Unknown extensions produce no extra hints.
 */
export function selectLanguageSecurityHints(
  filenames: readonly string[],
  options: SelectLanguageHintsOptions = {},
): SelectedLanguageHintsResult {
  const maxTokens = resolveLanguageHintsMaxTokens(options.maxTokens);
  const matchedExtensions: string[] = [];
  const seenExtensions = new Set<string>();
  const candidateGroupIds: string[] = [];
  const seenGroupIds = new Set<string>();

  for (const filename of filenames) {
    const ext = extractNormalizedExtension(filename);
    if (!ext) continue;
    const groupId = EXTENSION_TO_GROUP_ID.get(ext);
    if (!groupId) continue;

    if (!seenExtensions.has(ext)) {
      seenExtensions.add(ext);
      matchedExtensions.push(ext);
    }
    if (!seenGroupIds.has(groupId)) {
      seenGroupIds.add(groupId);
      candidateGroupIds.push(groupId);
    }
  }

  if (candidateGroupIds.length === 0) {
    return {
      section: "",
      matchedExtensions: [],
      matchedGroupIds: [],
      truncatedByBudget: false,
      estimatedTokens: 0,
    };
  }

  const lines: string[] = [LANGUAGE_HINTS_HEADER];
  if (estimateTextTokens(lines[0]) > maxTokens) {
    return {
      section: "",
      matchedExtensions,
      matchedGroupIds: [],
      truncatedByBudget: true,
      estimatedTokens: 0,
    };
  }

  const includedGroupIds: string[] = [];
  let truncatedByBudget = false;

  for (const groupId of candidateGroupIds) {
    const group = GROUP_BY_ID.get(groupId);
    if (!group || group.hints.length === 0) continue;

    const fullLine = `- ${group.label}: ${group.hints.join(" ")}`;
    const fullSection = [...lines, fullLine].join("\n");

    if (estimateTextTokens(fullSection) <= maxTokens) {
      lines.push(fullLine);
      includedGroupIds.push(groupId);
      continue;
    }

    // Try fitting a partial subset of hints for this group if the full line exceeds remaining budget
    const partialHints: string[] = [];
    for (const hint of group.hints) {
      const candidateLine = `- ${group.label}: ${[...partialHints, hint].join(" ")}`;
      const candidateSection = [...lines, candidateLine].join("\n");
      if (estimateTextTokens(candidateSection) <= maxTokens) {
        partialHints.push(hint);
      } else {
        break;
      }
    }

    if (partialHints.length > 0) {
      lines.push(`- ${group.label}: ${partialHints.join(" ")}`);
      includedGroupIds.push(groupId);
    }

    truncatedByBudget = true;
    break;
  }

  if (includedGroupIds.length === 0) {
    return {
      section: "",
      matchedExtensions,
      matchedGroupIds: [],
      truncatedByBudget: true,
      estimatedTokens: 0,
    };
  }

  const section = lines.join("\n");
  return {
    section,
    matchedExtensions,
    matchedGroupIds: includedGroupIds,
    truncatedByBudget,
    estimatedTokens: estimateTextTokens(section),
  };
}

/**
 * Convenience helper returning the rendered hints section (or empty string if none).
 */
export function buildLanguageSecurityHintsSection(
  filenames: readonly string[],
  options: SelectLanguageHintsOptions = {},
): string {
  return selectLanguageSecurityHints(filenames, options).section;
}
