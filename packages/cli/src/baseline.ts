/**
 * Findings Baseline Engine for SecureFlow CLI (#2060)
 *
 * Records known existing violations in legacy codebases (.secureflow-baseline.json)
 * and filters them out of pre-commit and CI scans so commits only fail on
 * newly introduced security violations.
 */

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import type { FileScanResult, Violation, Severity } from "./scanner.js";
import { normalizeScanPath } from "./ignore.js";

export const DEFAULT_BASELINE_FILENAME = ".secureflow-baseline.json";

export interface BaselineViolation {
  fingerprint: string;
  path: string;
  line: number;
  reason: string;
  ruleId?: string | undefined;
  snippet: string;
  snippetHash: string;
  severity?: Severity | undefined;
}

export interface BaselineFile {
  version: 1 | string;
  generatedAt?: string | undefined;
  createdAt?: string | undefined;
  generator?: string | undefined;
  gitCommit?: string | undefined;
  toolVersion?: string | undefined;
  violations: BaselineViolation[];
}

export interface FilterBaselineResult {
  filteredResults: FileScanResult[];
  results: FileScanResult[];
  baselineSuppressedCount: number;
  suppressedCount: number;
  newViolationCount: number;
  newCount: number;
}

export interface BaselineCoverageEntry {
  path: string;
  status: "scanned" | "skipped" | "failed" | "deleted";
  reason?: string;
}
export interface BaselineUpdateOptions {
  gitCommit?: string | undefined;
  toolVersion?: string | undefined;
  /** Deletion is opt-in; omitted paths never imply successful scanning. */
  coverage?: BaselineCoverageEntry[] | undefined;
}
export interface UpdateBaselineResult {
  updatedBaseline: BaselineFile;
  addedCount: number;
  removedCount: number;
  retainedUnscannedCount: number;
}

/**
 * Computes SHA-256 fingerprint of snippet string.
 */
export function computeSnippetHash(snippet: string): string {
  return crypto.createHash("sha256").update(snippet.trim()).digest("hex");
}

/**
 * Computes deterministic context fingerprint for a baseline entry.
 */
export function computeBaselineFingerprint(
  filePath: string,
  reason: string,
  snippet: string,
  ruleId?: string,
): string {
  const normPath = normalizeScanPath(filePath);
  const normSnippet = snippet.trim();
  const rulePart = ruleId ? ruleId.trim() : reason.trim();
  return crypto
    .createHash("sha256")
    .update(`${normPath}::${rulePart}::${normSnippet}`)
    .digest("hex");
}

/**
 * Creates a BaselineFile document from current file scan results.
 */
export function createBaselineFromResults(
  results: FileScanResult[],
  options?: { gitCommit?: string | undefined; toolVersion?: string | undefined },
): BaselineFile {
  const violations: BaselineViolation[] = [];
  const seenFingerprints = new Set<string>();

  for (const fileResult of results) {
    const normPath = normalizeScanPath(fileResult.path);
    for (const v of fileResult.violations) {
      const snippetHash = computeSnippetHash(v.text);
      const fingerprint = computeBaselineFingerprint(normPath, v.reason, v.text, v.ruleId);

      if (!seenFingerprints.has(fingerprint)) {
        seenFingerprints.add(fingerprint);
        violations.push({
          fingerprint,
          path: normPath,
          line: v.line,
          reason: v.reason,
          ruleId: v.ruleId,
          snippet: v.text.trim(),
          snippetHash,
          ...(v.severity ? { severity: v.severity } : {}),
        });
      }
    }
  }

  // Stable sort by path then line
  violations.sort((a, b) => {
    if (a.path !== b.path) return a.path.localeCompare(b.path);
    return a.line - b.line;
  });

  return {
    version: 1,
    generatedAt: new Date().toISOString(),
    gitCommit: options?.gitCommit,
    toolVersion: options?.toolVersion || "3.10.0",
    violations,
  };
}

const MAX_BASELINE_BYTES = 5 * 1024 * 1024;
function isBaseline(value: unknown): value is BaselineFile {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const data = value as BaselineFile;
  if (
    (data.version !== 1 && data.version !== "1.0.0") ||
    !Array.isArray(data.violations) ||
    data.violations.length > 50000
  )
    return false;
  return data.violations.every(
    (entry) =>
      entry &&
      typeof entry === "object" &&
      typeof entry.fingerprint === "string" &&
      entry.fingerprint.length > 0 &&
      typeof entry.path === "string" &&
      entry.path.length > 0 &&
      !path.isAbsolute(entry.path) &&
      !entry.path.replaceAll("\\", "/").split("/").includes("..") &&
      Number.isSafeInteger(entry.line) &&
      entry.line >= 1 &&
      typeof entry.reason === "string" &&
      entry.reason.trim().length > 0 &&
      typeof entry.snippet === "string" &&
      typeof entry.snippetHash === "string" &&
      entry.snippetHash === computeSnippetHash(entry.snippet) &&
      (entry.ruleId === undefined || typeof entry.ruleId === "string") &&
      (entry.severity === undefined ||
        ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].includes(entry.severity)),
  );
}

/**
 * Loads and validates a baseline file from disk.
 * Returns null if file does not exist or is invalid JSON/schema.
 */
export function loadBaseline(
  baselinePath: string = DEFAULT_BASELINE_FILENAME,
  repoRoot?: string,
): BaselineFile | null {
  const targetPath =
    repoRoot && !path.isAbsolute(baselinePath)
      ? path.resolve(repoRoot, baselinePath)
      : path.resolve(baselinePath);

  if (!fs.existsSync(targetPath)) {
    return null;
  }

  try {
    if (fs.statSync(targetPath).size > MAX_BASELINE_BYTES) return null;
    const raw = fs.readFileSync(targetPath, "utf-8");
    if (Buffer.byteLength(raw) > MAX_BASELINE_BYTES) return null;
    const data: unknown = JSON.parse(raw);
    return isBaseline(data) ? data : null;
  } catch {
    return null;
  }
}

/**
 * Writes a baseline document to disk.
 */
export function saveBaseline(
  baseline: BaselineFile,
  baselinePath: string = DEFAULT_BASELINE_FILENAME,
  repoRoot?: string,
): string {
  const targetPath =
    repoRoot && !path.isAbsolute(baselinePath)
      ? path.resolve(repoRoot, baselinePath)
      : path.resolve(baselinePath);

  const dir = path.dirname(targetPath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }

  if (!isBaseline(baseline))
    throw new Error("Invalid baseline document; existing file was not changed");
  const serialized = JSON.stringify(baseline, null, 2) + "\n";
  if (Buffer.byteLength(serialized) > MAX_BASELINE_BYTES) throw new Error("Baseline exceeds 5 MiB");
  const temporary = path.join(dir, `.${path.basename(targetPath)}.${crypto.randomUUID()}.tmp`);
  let descriptor: number | undefined;
  try {
    descriptor = fs.openSync(temporary, "wx", 0o600);
    fs.writeFileSync(descriptor, serialized, "utf-8");
    fs.fsyncSync(descriptor);
    fs.closeSync(descriptor);
    descriptor = undefined;
    fs.renameSync(temporary, targetPath);
  } finally {
    if (descriptor !== undefined) fs.closeSync(descriptor);
    if (fs.existsSync(temporary)) fs.unlinkSync(temporary);
  }
  return targetPath;
}

/**
 * Matches a violation against baseline entries with line-shift tolerance.
 */
export function matchViolationAgainstBaseline(
  violation: Violation,
  filePath: string,
  baselineViolations: BaselineViolation[],
): BaselineViolation | null {
  const normPath = normalizeScanPath(filePath);
  const snippet = violation.text.trim();
  const snippetHash = computeSnippetHash(snippet);
  const fingerprint = computeBaselineFingerprint(
    normPath,
    violation.reason,
    snippet,
    violation.ruleId,
  );

  for (const entry of baselineViolations) {
    if (normalizeScanPath(entry.path) !== normPath) continue;
    const currentRule = violation.ruleId?.trim(),
      oldRule = entry.ruleId?.trim();
    const sameRule =
      currentRule || oldRule
        ? currentRule === oldRule
        : entry.reason.trim() === violation.reason.trim();
    if (!sameRule) continue;
    // A line shift is harmless; a changed snippet or a different rule is new evidence.
    if (
      entry.fingerprint === fingerprint ||
      (entry.snippet.trim() === snippet && entry.snippetHash === snippetHash)
    )
      return entry;
  }

  return null;
}

/**
 * Filters file scan results against a baseline document.
 * Violations matching the baseline are marked as "existing" baselineState and suppressed.
 * Violations not in baseline are marked as "new" baselineState and remain active.
 */
export function filterResultsWithBaseline(
  results: FileScanResult[],
  baseline: BaselineFile,
): FilterBaselineResult {
  let baselineSuppressedCount = 0;
  let newViolationCount = 0;

  const filteredResults: FileScanResult[] = results.map((fileResult) => {
    const activeViolations: Violation[] = [];
    const suppressedViolations: Violation[] = [...(fileResult.suppressedViolations || [])];

    for (const v of fileResult.violations) {
      const match = matchViolationAgainstBaseline(v, fileResult.path, baseline.violations);

      if (match) {
        baselineSuppressedCount++;
        const suppressed: Violation = {
          ...v,
          baselineState: "existing",
          suppression: {
            reason: `Matched baseline entry (${match.fingerprint.slice(0, 8)})`,
            line: v.line,
          },
        };
        suppressedViolations.push(suppressed);
      } else {
        newViolationCount++;
        const newViolation: Violation = {
          ...v,
          baselineState: "new",
        };
        activeViolations.push(newViolation);
      }
    }

    return {
      ...fileResult,
      violations: activeViolations,
      ...(suppressedViolations.length > 0 ? { suppressedViolations } : {}),
    };
  });

  return {
    filteredResults,
    results: filteredResults,
    baselineSuppressedCount,
    suppressedCount: baselineSuppressedCount,
    newViolationCount,
    newCount: newViolationCount,
  };
}

/**
 * Updates an existing baseline document with current results:
 * - Retains existing entries that still exist or were not scanned
 * - Appends newly detected entries
 * - Computes added and removed counts
 */
export function updateBaselineWithResults(
  existingBaseline: BaselineFile | null,
  results: FileScanResult[],
  options: BaselineUpdateOptions = {},
): UpdateBaselineResult {
  if (existingBaseline && !isBaseline(existingBaseline))
    throw new Error("Invalid existing baseline");
  const coverage = new Map<string, BaselineCoverageEntry["status"]>();
  for (const result of results) {
    const key = normalizeScanPath(result.path);
    const status = result.skipped ? "skipped" : "scanned";
    // Any partial/failed view must take precedence over a successful view.
    if (coverage.get(key) !== "skipped") coverage.set(key, status);
  }
  for (const entry of options.coverage ?? []) {
    if (!["scanned", "skipped", "failed", "deleted"].includes(entry.status))
      throw new Error("Invalid coverage status");
    const key = normalizeScanPath(entry.path);
    const matching = results.filter((result) => normalizeScanPath(result.path) === key);
    if (
      entry.status === "scanned" &&
      (!matching.length || matching.some((result) => result.skipped))
    )
      throw new Error("Successful coverage requires complete scan results");
    if (entry.status === "deleted" && matching.length)
      throw new Error("A deleted file cannot also have scan results");
    const previous = coverage.get(key);
    coverage.set(key, previous === "failed" || previous === "skipped" ? previous : entry.status);
  }
  const scanned = results.filter(
    (result) => coverage.get(normalizeScanPath(result.path)) === "scanned",
  );
  const current = createBaselineFromResults(scanned, options);
  const retained: BaselineViolation[] = [];
  let removedCount = 0,
    retainedUnscannedCount = 0;
  for (const entry of existingBaseline?.violations ?? []) {
    const status = coverage.get(normalizeScanPath(entry.path));
    if (status !== "scanned" && status !== "deleted") {
      retained.push(entry);
      retainedUnscannedCount++;
      continue;
    }
    const stillPresent = scanned.some(
      (result) =>
        normalizeScanPath(result.path) === normalizeScanPath(entry.path) &&
        result.violations.some((violation) =>
          matchViolationAgainstBaseline(violation, result.path, [entry]),
        ),
    );
    if (!stillPresent) removedCount++;
  }
  const addedCount = current.violations.filter(
    (entry) =>
      !matchViolationAgainstBaseline(
        {
          line: entry.line,
          text: entry.snippet,
          reason: entry.reason,
          ...(entry.ruleId ? { ruleId: entry.ruleId } : {}),
        },
        entry.path,
        existingBaseline?.violations ?? [],
      ),
  ).length;
  const merged = new Map<string, BaselineViolation>();
  for (const entry of [...retained, ...current.violations])
    merged.set(
      JSON.stringify([
        normalizeScanPath(entry.path),
        entry.ruleId?.trim() || entry.reason.trim(),
        entry.snippetHash,
      ]),
      entry,
    );
  const updatedBaseline: BaselineFile = {
    ...existingBaseline,
    ...current,
    violations: [...merged.values()].sort(
      (a, b) =>
        a.path.localeCompare(b.path) ||
        a.line - b.line ||
        a.fingerprint.localeCompare(b.fingerprint),
    ),
  };
  return { updatedBaseline, addedCount, removedCount, retainedUnscannedCount };
}
