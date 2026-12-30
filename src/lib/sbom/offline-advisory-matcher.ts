import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { computeDynamicFingerprint } from "@/lib/armor/fingerprint";
import { detectFileLanguage } from "@/lib/scanner/language-detector";
import type { Dependency, SeverityLevel } from "@/types/sbom";
import { parseManifestFile, isSupportedManifest } from "./dependency-parser";
import {
  isVersionInOsvRanges,
  normalizeAdvisoryEcosystem,
  normalizeEcosystemPackageName,
  type AdvisoryEcosystem,
  type OsvAffectedRangeSpec,
} from "./ecosystem-version";

export const OFFLINE_ADVISORY_SCHEMA_VERSION = "1.0.0";
export const DEFAULT_OFFLINE_MIRROR_PATH = path.resolve(
  process.cwd(),
  "src/data/advisories/osv-mirror.json",
);
/** Documented wall-clock ceiling for parsing + offline OSV matching + import scanning on large lockfiles. */
export const DEFAULT_LOCKFILE_MATCH_BUDGET_MS = 1000;

export interface OfflineOsvAdvisory {
  id: string;
  ecosystem: string;
  packageName: string;
  aliases?: string[];
  severity: SeverityLevel;
  summary: string;
  ranges: OsvAffectedRangeSpec[];
  versions?: string[];
}

export interface OfflineAdvisoryMirrorDataset {
  schemaVersion: string;
  datasetVersion: string;
  updatedAt: string;
  source: string;
  sha256: string;
  advisories: OfflineOsvAdvisory[];
}

export interface PackageImportLocation {
  importedInFiles: string[];
  inChangedDiff: boolean;
  inExistingSource: boolean;
}

export interface OfflineAdvisoryFinding {
  advisoryId: string;
  osvId: string;
  ecosystem: AdvisoryEcosystem;
  packageName: string;
  installedVersion: string;
  manifestFile: string;
  isTransitive: boolean;
  severity: SeverityLevel;
  summary: string;
  affectedRange: string;
  fixedVersion: string | null;
  isImported: boolean;
  importLocationKind: "changed" | "existing" | "none";
  importedInFiles: string[];
}

export interface OfflineAdvisoryScanResult {
  datasetVersion: string;
  totalDependencies: number;
  findings: OfflineAdvisoryFinding[];
  elapsedMs: number;
  budgetMs: number;
  withinBudget: boolean;
}

const INDEXED_MIRROR_CACHE = new WeakMap<
  OfflineAdvisoryMirrorDataset,
  Map<string, OfflineOsvAdvisory[]>
>();
let cachedDefaultDataset: {
  mtimeMs: number;
  filePath: string;
  dataset: OfflineAdvisoryMirrorDataset;
} | null = null;

export function computeAdvisoryMirrorDigest(advisories: readonly OfflineOsvAdvisory[]): string {
  const canonical = [...advisories].sort((a, b) =>
    `${a.ecosystem}:${a.packageName}:${a.id}`.localeCompare(
      `${b.ecosystem}:${b.packageName}:${b.id}`,
    ),
  );
  return crypto.createHash("sha256").update(JSON.stringify(canonical), "utf8").digest("hex");
}

export function verifyOfflineAdvisoryDataset(dataset: OfflineAdvisoryMirrorDataset): {
  valid: boolean;
  error?: string;
} {
  if (!dataset || typeof dataset !== "object") {
    return { valid: false, error: "Dataset must be a JSON object." };
  }
  if (!dataset.datasetVersion || !dataset.sha256 || !Array.isArray(dataset.advisories)) {
    return { valid: false, error: "Dataset missing datasetVersion, sha256, or advisories array." };
  }
  const computed = computeAdvisoryMirrorDigest(dataset.advisories);
  if (computed !== dataset.sha256) {
    return {
      valid: false,
      error: `Offline advisory dataset SHA-256 mismatch (expected ${computed}, got ${dataset.sha256}). Run "npm run advisories:sync" to refresh.`,
    };
  }
  return { valid: true };
}

export function loadOfflineAdvisoryMirror(
  mirrorPath: string = DEFAULT_OFFLINE_MIRROR_PATH,
): OfflineAdvisoryMirrorDataset {
  const stat = fs.statSync(/*turbopackIgnore: true*/ mirrorPath);
  if (
    cachedDefaultDataset &&
    cachedDefaultDataset.filePath === mirrorPath &&
    cachedDefaultDataset.mtimeMs === stat.mtimeMs
  ) {
    return cachedDefaultDataset.dataset;
  }

  const raw = fs.readFileSync(/*turbopackIgnore: true*/ mirrorPath, "utf8");
  const parsed = JSON.parse(raw) as OfflineAdvisoryMirrorDataset;
  const check = verifyOfflineAdvisoryDataset(parsed);
  if (!check.valid) {
    throw new Error(check.error);
  }

  cachedDefaultDataset = {
    filePath: mirrorPath,
    mtimeMs: stat.mtimeMs,
    dataset: parsed,
  };
  return parsed;
}

/**
 * Builds an O(1) lookup index keyed by `${ecosystem}:${normalizedPackageName}`.
 * Cached per dataset reference via WeakMap so repeated scans reuse the index.
 */
export function getAdvisoryIndex(
  dataset: OfflineAdvisoryMirrorDataset,
): Map<string, OfflineOsvAdvisory[]> {
  const cached = INDEXED_MIRROR_CACHE.get(dataset);
  if (cached) return cached;

  const index = new Map<string, OfflineOsvAdvisory[]>();
  for (const adv of dataset.advisories) {
    const eco = normalizeAdvisoryEcosystem(adv.ecosystem);
    if (!eco) continue;
    const normPkg = normalizeEcosystemPackageName(eco, adv.packageName);
    const key = `${eco}:${normPkg}`;
    const list = index.get(key) ?? [];
    list.push(adv);
    index.set(key, list);
  }
  INDEXED_MIRROR_CACHE.set(dataset, index);
  return index;
}

function normalizeJsModuleSpecifier(specifier: string): string {
  const cleaned = specifier.trim();
  if (!cleaned || cleaned.startsWith(".") || cleaned.startsWith("/")) return "";
  if (cleaned.startsWith("@")) {
    const parts = cleaned.split("/");
    return parts.length >= 2 ? `${parts[0]}/${parts[1]}` : cleaned;
  }
  return cleaned.split("/")[0] ?? cleaned;
}

function extractImportsFromSourceText(text: string, filename: string): string[] {
  const imported = new Set<string>();
  const lower = filename.toLowerCase();

  if (/\.(?:ts|tsx|js|jsx|mjs|cjs)$/i.test(lower)) {
    const jsPatterns = [
      /(?:^|[\s;])(?:import|export)\s+[^'"`\n;]*?\s+from\s+["']([^"']+)["']/gm,
      /(?:^|[\s;])import\s*\(\s*["']([^"']+)["']\s*\)/gm,
      /(?:^|[\s;])import\s+["']([^"']+)["']/gm,
      /\brequire\s*\(\s*["']([^"']+)["']\s*\)/gm,
    ];
    for (const rx of jsPatterns) {
      rx.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = rx.exec(text)) !== null) {
        const mod = normalizeJsModuleSpecifier(m[1] ?? "");
        if (mod) imported.add(`npm:${normalizeEcosystemPackageName("npm", mod)}`);
      }
    }
  } else if (/\.py$/i.test(lower)) {
    const pyImport =
      /^[ \t]*(?:from[ \t]+([A-Za-z0-9_.-]+)[ \t]+import|import[ \t]+([A-Za-z0-9_., \t-]+))/gm;
    let m: RegExpExecArray | null;
    while ((m = pyImport.exec(text)) !== null) {
      const fromPkg = m[1]?.split(".")[0];
      if (fromPkg) {
        imported.add(`pypi:${normalizeEcosystemPackageName("pypi", fromPkg)}`);
      }
      if (m[2]) {
        for (const item of m[2].split(",")) {
          const rootPkg = item
            .trim()
            .split(/\s+as\s+/i)[0]
            ?.split(".")[0];
          if (rootPkg) {
            imported.add(`pypi:${normalizeEcosystemPackageName("pypi", rootPkg)}`);
          }
        }
      }
    }
  } else if (/\.go$/i.test(lower)) {
    const goQuoted = /^\s*(?:import\s+)?(?:[A-Za-z0-9_.]+\s+)?"([^"\s]+)"/gm;
    let m: RegExpExecArray | null;
    while ((m = goQuoted.exec(text)) !== null) {
      const pkg = m[1] ?? "";
      if (pkg.includes(".") && pkg.includes("/")) {
        imported.add(`go:${pkg}`);
      }
    }
  } else if (/\.rs$/i.test(lower)) {
    const rustImport = /^\s*(?:use|extern\s+crate)\s+([A-Za-z0-9_]+)/gm;
    let m: RegExpExecArray | null;
    while ((m = rustImport.exec(text)) !== null) {
      const crateName = m[1] ?? "";
      if (crateName && crateName !== "crate" && crateName !== "self" && crateName !== "super") {
        imported.add(`cargo:${normalizeEcosystemPackageName("cargo", crateName)}`);
      }
    }
  } else if (/\.rb$/i.test(lower)) {
    const rbRequire = /^\s*require\s*\(?\s*["']([^"']+)["']\s*\)?/gm;
    let m: RegExpExecArray | null;
    while ((m = rbRequire.exec(text)) !== null) {
      const gem = (m[1] ?? "").split("/")[0];
      if (gem) imported.add(`gem:${normalizeEcosystemPackageName("gem", gem)}`);
    }
  } else if (/\.(?:java|kt|scala)$/i.test(lower)) {
    const javaImport = /^\s*import\s+(?:static\s+)?([A-Za-z0-9_.]+)\s*;/gm;
    let m: RegExpExecArray | null;
    while ((m = javaImport.exec(text)) !== null) {
      const fqn = m[1] ?? "";
      if (fqn) imported.add(`maven:${fqn}`);
    }
  }

  return [...imported];
}

function extractAddedDiffLinesText(patch: string): string {
  const added: string[] = [];
  for (const line of patch.split(/\r?\n/)) {
    if (line.startsWith("+++") || line.startsWith("---")) continue;
    if (line.startsWith("+")) added.push(line.slice(1));
  }
  return added.join("\n");
}

/**
 * Scans changed diff lines and existing source file contents to determine which
 * packages are actually imported by the codebase.
 */
export function scanSourceImports(
  changedFiles: readonly FileChange[],
  existingSourceFiles: readonly FileChange[] = [],
): Map<string, PackageImportLocation> {
  const importMap = new Map<string, PackageImportLocation>();

  const record = (pkgKey: string, filename: string, kind: "changed" | "existing") => {
    const entry = importMap.get(pkgKey) ?? {
      importedInFiles: [],
      inChangedDiff: false,
      inExistingSource: false,
    };
    if (!entry.importedInFiles.includes(filename)) {
      entry.importedInFiles.push(filename);
    }
    if (kind === "changed") entry.inChangedDiff = true;
    else entry.inExistingSource = true;
    importMap.set(pkgKey, entry);
  };

  for (const file of changedFiles) {
    if (isSupportedManifest(file.filename)) continue;
    if (file.patch) {
      const addedText = extractAddedDiffLinesText(file.patch);
      for (const pkgKey of extractImportsFromSourceText(addedText, file.filename)) {
        record(pkgKey, file.filename, "changed");
      }
    }
    if (file.content) {
      for (const pkgKey of extractImportsFromSourceText(file.content, file.filename)) {
        record(pkgKey, file.filename, "existing");
      }
    }
  }

  for (const file of existingSourceFiles) {
    if (isSupportedManifest(file.filename)) continue;
    const text = file.content ?? (file.patch ? extractAddedDiffLinesText(file.patch) : "");
    if (!text) continue;
    for (const pkgKey of extractImportsFromSourceText(text, file.filename)) {
      record(pkgKey, file.filename, "existing");
    }
  }

  return importMap;
}

const PYPI_IMPORT_ALIASES: Record<string, string[]> = {
  pyyaml: ["yaml"],
  pillow: ["pil"],
  beautifulsoup4: ["bs4"],
  "scikit-learn": ["sklearn"],
};

function findPackageImportStatus(
  ecosystem: AdvisoryEcosystem,
  packageName: string,
  importMap: Map<string, PackageImportLocation>,
): PackageImportLocation | null {
  const norm = normalizeEcosystemPackageName(ecosystem, packageName);
  const directKey = `${ecosystem}:${norm}`;
  if (importMap.has(directKey)) {
    return importMap.get(directKey)!;
  }

  if (ecosystem === "pypi") {
    const aliases = PYPI_IMPORT_ALIASES[norm] ?? [];
    for (const alias of aliases) {
      const found = importMap.get(`pypi:${alias}`);
      if (found) return found;
    }
  }

  if (ecosystem === "go") {
    for (const [k, loc] of importMap.entries()) {
      if (!k.startsWith("go:")) continue;
      const importedPath = k.slice(3);
      if (importedPath === norm || importedPath.startsWith(`${norm}/`)) {
        return loc;
      }
    }
  }

  if (ecosystem === "maven") {
    const [groupId, artifactId] = norm.split(":");
    for (const [k, loc] of importMap.entries()) {
      if (!k.startsWith("maven:")) continue;
      const fqn = k.slice(6);
      if (
        (groupId && fqn.startsWith(groupId)) ||
        (artifactId && fqn.toLowerCase().includes(artifactId.toLowerCase()))
      ) {
        return loc;
      }
    }
  }

  return null;
}

function formatAdvisoryPrimaryId(adv: OfflineOsvAdvisory): string {
  const cve = adv.aliases?.find((alias) => alias.startsWith("CVE-"));
  return cve ?? adv.id;
}

/**
 * Matches parsed dependencies against the locally mirrored OSV dataset and correlates
 * each vulnerable package with whether it is imported in source files.
 */
export function matchDependenciesOffline(options: {
  dependencies: readonly Dependency[];
  changedFiles?: readonly FileChange[];
  existingSourceFiles?: readonly FileChange[];
  dataset?: OfflineAdvisoryMirrorDataset;
  mirrorPath?: string;
  budgetMs?: number;
}): OfflineAdvisoryScanResult {
  const budgetMs = options.budgetMs ?? DEFAULT_LOCKFILE_MATCH_BUDGET_MS;
  const start = performance.now();
  const dataset = options.dataset ?? loadOfflineAdvisoryMirror(options.mirrorPath);
  const index = getAdvisoryIndex(dataset);
  const importMap = scanSourceImports(
    options.changedFiles ?? [],
    options.existingSourceFiles ?? [],
  );

  const findings: OfflineAdvisoryFinding[] = [];
  const seenKeys = new Set<string>();

  for (const dep of options.dependencies) {
    const eco = normalizeAdvisoryEcosystem(dep.ecosystem);
    if (!eco || !dep.version || dep.version === "unknown") continue;

    const normPkg = normalizeEcosystemPackageName(eco, dep.name);
    const candidates = index.get(`${eco}:${normPkg}`);
    if (!candidates || candidates.length === 0) continue;

    for (const adv of candidates) {
      let matched = isVersionInOsvRanges(eco, dep.version, adv.ranges);
      if (!matched.affected && adv.versions?.includes(dep.version)) {
        matched = {
          affected: true,
          affectedRange: `==${dep.version}`,
          fixedVersion: null,
        };
      }
      if (!matched.affected) continue;

      const dedupeKey = `${dep.manifestFile}:${eco}:${normPkg}:${dep.version}:${adv.id}`;
      if (seenKeys.has(dedupeKey)) continue;
      seenKeys.add(dedupeKey);

      const importLoc = findPackageImportStatus(eco, dep.name, importMap);
      const isImported = Boolean(importLoc);
      const importLocationKind: OfflineAdvisoryFinding["importLocationKind"] = importLoc
        ? importLoc.inChangedDiff
          ? "changed"
          : "existing"
        : "none";

      findings.push({
        advisoryId: formatAdvisoryPrimaryId(adv),
        osvId: adv.id,
        ecosystem: eco,
        packageName: dep.name,
        installedVersion: dep.version,
        manifestFile: dep.manifestFile,
        isTransitive: Boolean(dep.isTransitive),
        severity: adv.severity,
        summary: adv.summary,
        affectedRange: matched.affectedRange ?? "affected",
        fixedVersion: matched.fixedVersion,
        isImported,
        importLocationKind,
        importedInFiles: importLoc?.importedInFiles ?? [],
      });
    }
  }

  const elapsedMs = Math.round((performance.now() - start) * 1000) / 1000;
  return {
    datasetVersion: dataset.datasetVersion,
    totalDependencies: options.dependencies.length,
    findings,
    elapsedMs,
    budgetMs,
    withinBudget: elapsedMs <= budgetMs,
  };
}

function reconstructContentForParser(file: FileChange): string {
  if (typeof file.content === "string" && file.content.length > 0) {
    return file.content;
  }
  const patch = file.patch ?? "";
  const lines = patch.split(/\r?\n/);
  const isUnifiedDiff =
    patch.includes("@@") ||
    lines.some((line) => line.startsWith("+++ ") || line.startsWith("--- "));

  if (!isUnifiedDiff) {
    const hasAddedLines = lines.some((line) => line.startsWith("+"));
    if (!hasAddedLines) return patch;
    return lines.map((line) => (line.startsWith("+") ? line.slice(1) : line)).join("\n");
  }

  return lines
    .filter(
      (line) =>
        !line.startsWith("@@") &&
        !line.startsWith("---") &&
        !line.startsWith("+++") &&
        !line.startsWith("-"),
    )
    .map((line) => (line.startsWith("+") ? line.slice(1) : line))
    .join("\n");
}

/**
 * Parses changed manifests/lockfiles, matches them offline against the local OSV
 * mirror, checks whether vulnerable packages are imported, and converts hits to
 * standardized `ScanFinding` objects.
 */
export function runOfflineDependencyAdvisoryScan(
  files: readonly FileChange[],
  options: {
    repositoryId?: string;
    existingSourceFiles?: readonly FileChange[];
    dataset?: OfflineAdvisoryMirrorDataset;
    mirrorPath?: string;
    budgetMs?: number;
  } = {},
): OfflineAdvisoryScanResult & { scanFindings: ScanFinding[] } {
  const start = performance.now();
  const budgetMs = options.budgetMs ?? DEFAULT_LOCKFILE_MATCH_BUDGET_MS;

  const dependencies: Dependency[] = [];
  for (const file of files) {
    if (!isSupportedManifest(file.filename)) continue;
    const text = reconstructContentForParser(file);
    if (!text.trim()) continue;
    dependencies.push(...parseManifestFile(text, file.filename));
  }

  const matchResult = matchDependenciesOffline({
    dependencies,
    changedFiles: files,
    existingSourceFiles: options.existingSourceFiles,
    dataset: options.dataset,
    mirrorPath: options.mirrorPath,
    budgetMs,
  });

  const repositoryId = options.repositoryId || "default-repo";
  const scanFindings: ScanFinding[] = matchResult.findings.map((hit) => {
    const importLabel = hit.isImported
      ? `imported in ${hit.importedInFiles.join(", ")} (${hit.importLocationKind} source)`
      : "not imported in scanned source";
    const fixLabel = hit.fixedVersion
      ? `Upgrade to >= ${hit.fixedVersion}`
      : "No patched version listed";
    const snippet = `${hit.packageName}@${hit.installedVersion} [${hit.advisoryId} | range: ${hit.affectedRange} | fixed: ${hit.fixedVersion ?? "none"} | imported: ${hit.isImported ? "yes" : "no"}]`;

    const dynFp = computeDynamicFingerprint(
      repositoryId,
      hit.manifestFile,
      "Vulnerability",
      `${hit.packageName}:${hit.installedVersion}:${hit.advisoryId}`,
    );
    const langInfo = detectFileLanguage(hit.manifestFile, snippet);

    return {
      type: "Vulnerability",
      severity: hit.severity,
      confidence: hit.isImported ? "HIGH" : "MEDIUM",
      confidenceReason: `Offline OSV match (${hit.advisoryId}, dataset ${matchResult.datasetVersion}): ${importLabel}.`,
      description: `[DEPENDENCY_KNOWN_VULNERABILITY] ${hit.packageName}@${hit.installedVersion} matches ${hit.advisoryId} (affected: ${hit.affectedRange}, fixed: ${hit.fixedVersion ?? "none"}, imported: ${hit.isImported ? `yes in ${hit.importedInFiles.join(", ")}` : "no"}): ${hit.summary}`,
      fileLocation: hit.manifestFile,
      codeSnippet: snippet,
      lineStart: 1,
      lineEnd: 1,
      dynamicFingerprint: dynFp.fingerprint,
      signatureVersion: "1.0.0",
      matchedSignatures: ["DEPENDENCY_KNOWN_VULNERABILITY", hit.advisoryId],
      isZeroDay: false,
      language: langInfo.language,
      remediation: `${fixLabel} (${hit.advisoryId}, affected ${hit.affectedRange}). Package is currently ${importLabel}.`,
    };
  });

  const elapsedMs = Math.round((performance.now() - start) * 1000) / 1000;
  return {
    ...matchResult,
    elapsedMs,
    withinBudget: elapsedMs <= budgetMs,
    scanFindings,
  };
}
