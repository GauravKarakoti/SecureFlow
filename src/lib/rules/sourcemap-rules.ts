/**
 * Deterministic Source Map (`*.map`) Inspection Rules (#2996)
 *
 * Inspects committed source maps (`*.map` in build output such as `dist/`,
 * `build/`, `.next/`, `out/`, etc.):
 *
 *  1. Scans embedded `sourcesContent` entries (and indexed `sections[].map` maps)
 *     using SecureFlow's deterministic secret detectors, reporting the original
 *     source filename from `sources[]` (`SEC_SOURCEMAP_SOURCES_CONTENT_SECRET`, CWE-312).
 *  2. Flags non-secret embedded `sourcesContent` source disclosure at LOW
 *     severity (`SEC_SOURCEMAP_SOURCES_CONTENT_DISCLOSURE`, CWE-540).
 *  3. Emits at most a LOW-severity notice when a committed `.map` omits
 *     `sourcesContent` (`SEC_SOURCEMAP_NO_SOURCES_CONTENT`, CWE-540).
 *  4. Enforces `maxMapBytes` (default 2 MiB) so oversized source maps are
 *     skipped with a clear skipped notice instead of blocking the scan, and
 *     safely skips malformed JSON maps without crashing.
 */

import path from "node:path";
import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import {
  detectSecretsInAddedLines,
  isPlaceholder,
  maskSecretValue,
} from "@/lib/armor/secret-detector";
import { maskFindingText } from "@/lib/armor/secret-masking";
import { createRuleDisableFilter } from "./disable-resolver";

export const SOURCEMAP_RULE_IDS = {
  SOURCES_CONTENT_SECRET: "SEC_SOURCEMAP_SOURCES_CONTENT_SECRET",
  SOURCES_CONTENT_DISCLOSURE: "SEC_SOURCEMAP_SOURCES_CONTENT_DISCLOSURE",
  NO_SOURCES_CONTENT: "SEC_SOURCEMAP_NO_SOURCES_CONTENT",
} as const;

export type SourceMapRuleId = (typeof SOURCEMAP_RULE_IDS)[keyof typeof SOURCEMAP_RULE_IDS];

export const DEFAULT_MAX_SOURCEMAP_BYTES = 2 * 1024 * 1024; // 2 MiB

export interface SourceMapRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  customPlaceholders?: readonly string[];
  /** Maximum byte size per `.map` file before skipping with a notice. Default 2 MiB. */
  maxMapBytes?: number;
}

export interface SkippedSourceMapRecord {
  filename: string;
  reason: "oversized-sourcemap" | "malformed-sourcemap";
  totalBytes?: number;
  limitBytes?: number;
  notice: string;
}

export interface SourceMapScanResult {
  findings: ScanFinding[];
  skippedMaps: SkippedSourceMapRecord[];
}

interface ParsedSourceSection {
  sources: string[];
  sourcesContent: Array<string | null>;
  sourceRoot?: string;
}

const SUPPLEMENTAL_SOURCEMAP_TOKEN_PATTERNS: readonly { name: string; pattern: RegExp }[] = [
  { name: "Stripe Secret Key", pattern: /\b(?:sk|rk)_(?:test|live)_[A-Za-z0-9]{12,}\b/g },
  { name: "Stripe Webhook Secret", pattern: /\bwhsec_[A-Za-z0-9]{16,}\b/g },
  {
    name: "OpenAI / Anthropic API Key",
    pattern: /\bsk-(?:proj-|ant-api\d*-)?[A-Za-z0-9_-]{20,}\b/g,
  },
  { name: "Google API Key", pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { name: "GitHub Token", pattern: /\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}\b/g },
  { name: "GitLab Personal Access Token", pattern: /\bglpat-[A-Za-z0-9_-]{16,}\b/g },
  { name: "npm Access Token", pattern: /\bnpm_[A-Za-z0-9]{16,}\b/g },
  { name: "JWT", pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { name: "Bearer Token", pattern: /\bBearer\s+([A-Za-z0-9\-._~+/]{10,}=*)/gi },
];

export function isSourceMapFile(filename: string): boolean {
  return Boolean(filename) && filename.trim().toLowerCase().endsWith(".map");
}

function reconstructRawMapSource(file: FileChange): string | null {
  if (typeof file.content === "string" && file.content.length > 0) {
    return file.content;
  }
  const patch = file.patch ?? "";
  if (!patch.trim()) return null;

  if (patch.includes("@@") && (patch.includes("\n+") || patch.startsWith("+"))) {
    try {
      const parsed = parseUnifiedPatch(patch);
      if (parsed.lines.length > 0) {
        return parsed.lines
          .filter((l) => l.kind === "added" || l.kind === "context")
          .map((l) => l.content)
          .join("\n");
      }
    } catch {
      // Fall through to raw reconstruction
    }
  }

  return patch
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((line) => (line.startsWith("+") && !line.startsWith("+++") ? line.slice(1) : line))
    .join("\n");
}

function normalizeOriginalSourcePath(rawSource: unknown, sourceRoot?: string, index = 0): string {
  if (typeof rawSource !== "string" || !rawSource.trim()) {
    return `source[${index}]`;
  }
  let normalized = rawSource.trim();
  // Strip common bundler URI schemes like webpack:/// or turbopack://
  normalized = normalized.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/\/?/, "");
  if (sourceRoot && sourceRoot.trim() && !normalized.startsWith(sourceRoot.trim())) {
    const cleanRoot = sourceRoot.trim().replace(/\/+$/, "");
    normalized = path.posix.join(cleanRoot, normalized);
  }
  return path.posix.normalize(normalized.replace(/\\/g, "/"));
}

function collectMapSections(parsed: unknown): ParsedSourceSection[] {
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return [];
  }
  const obj = parsed as Record<string, unknown>;
  const out: ParsedSourceSection[] = [];

  if (Array.isArray(obj.sections)) {
    for (const sec of obj.sections) {
      if (sec && typeof sec === "object" && "map" in sec) {
        out.push(...collectMapSections((sec as { map?: unknown }).map));
      }
    }
    return out;
  }

  const sources = Array.isArray(obj.sources)
    ? obj.sources.map((s) => (typeof s === "string" ? s : ""))
    : [];
  const sourcesContent = Array.isArray(obj.sourcesContent)
    ? obj.sourcesContent.map((sc) => (typeof sc === "string" ? sc : null))
    : [];
  const sourceRoot = typeof obj.sourceRoot === "string" ? obj.sourceRoot : undefined;

  out.push({ sources, sourcesContent, sourceRoot });
  return out;
}

function scanSupplementalSecrets(
  sourceFileName: string,
  numberedLines: readonly { number: number; content: string }[],
  customPlaceholders: readonly string[],
  repositoryId: string,
): ScanFinding[] {
  const results: ScanFinding[] = [];
  for (const line of numberedLines) {
    for (const entry of SUPPLEMENTAL_SOURCEMAP_TOKEN_PATTERNS) {
      entry.pattern.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = entry.pattern.exec(line.content)) !== null) {
        const raw = m[1] ?? m[0]!;
        if (isPlaceholder(raw, [...customPlaceholders])) continue;
        const masked = maskSecretValue(raw);
        const snippet = line.content.replace(raw, masked).trim();
        const dynFp = computeDynamicFingerprint(
          repositoryId,
          sourceFileName,
          "Secret",
          `${SOURCEMAP_RULE_IDS.SOURCES_CONTENT_SECRET}:${masked}`,
        );
        results.push({
          type: "Secret",
          severity: "HIGH",
          description: `${entry.name} detected inside source map \`sourcesContent\``,
          fileLocation: sourceFileName,
          lineStart: line.number,
          lineEnd: line.number,
          codeSnippet: snippet,
          dynamicFingerprint: dynFp.fingerprint,
          matchedSignatures: [entry.name],
        });
      }
    }
  }
  return results;
}

/**
 * Inspects committed `.map` files for embedded `sourcesContent` secrets and
 * source code exposure, capping oversized maps with a skipped notice (#2996).
 */
export function inspectSourceMaps(
  fileChanges: readonly FileChange[],
  options: SourceMapRuleOptions = {},
): SourceMapScanResult {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "sourceMaps",
  );
  if (filter.familyDisabled) {
    return { findings: [], skippedMaps: [] };
  }

  const repositoryId = options.repositoryId || "default-repo";
  const customPlaceholders = options.customPlaceholders ?? [];
  const maxMapBytes =
    typeof options.maxMapBytes === "number" && options.maxMapBytes > 0
      ? options.maxMapBytes
      : DEFAULT_MAX_SOURCEMAP_BYTES;

  const findings: ScanFinding[] = [];
  const skippedMaps: SkippedSourceMapRecord[] = [];
  const seenKeys = new Set<string>();

  for (const file of fileChanges) {
    if (!isSourceMapFile(file.filename)) continue;

    const rawText = reconstructRawMapSource(file);
    if (!rawText || !rawText.trim()) continue;

    const totalBytes = Buffer.byteLength(rawText, "utf8");
    if (totalBytes > maxMapBytes) {
      skippedMaps.push({
        filename: file.filename,
        reason: "oversized-sourcemap",
        totalBytes,
        limitBytes: maxMapBytes,
        notice: `Source map "${file.filename}" skipped (${totalBytes} bytes exceeds ${maxMapBytes} byte cap).`,
      });
      continue;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText);
    } catch {
      skippedMaps.push({
        filename: file.filename,
        reason: "malformed-sourcemap",
        notice: `Source map "${file.filename}" is malformed JSON and was skipped.`,
      });
      continue;
    }

    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      skippedMaps.push({
        filename: file.filename,
        reason: "malformed-sourcemap",
        notice: `Source map "${file.filename}" does not contain a valid JSON source map object and was skipped.`,
      });
      continue;
    }

    const rootObj = parsed as Record<string, unknown>;
    const hasMapFields =
      typeof rootObj.version === "number" ||
      Array.isArray(rootObj.sources) ||
      Array.isArray(rootObj.sections);
    if (!hasMapFields) {
      skippedMaps.push({
        filename: file.filename,
        reason: "malformed-sourcemap",
        notice: `File "${file.filename}" is missing required source map metadata and was skipped.`,
      });
      continue;
    }

    const sections = collectMapSections(parsed);
    let hasNonEmptySourcesContent = false;
    let mapSecretCount = 0;

    for (const sec of sections) {
      for (let i = 0; i < sec.sourcesContent.length; i++) {
        const embedded = sec.sourcesContent[i];
        if (typeof embedded !== "string" || !embedded.trim()) continue;

        hasNonEmptySourcesContent = true;
        const originalFile = normalizeOriginalSourcePath(sec.sources[i], sec.sourceRoot, i);

        if (filter.isRuleDisabled(SOURCEMAP_RULE_IDS.SOURCES_CONTENT_SECRET)) {
          continue;
        }

        const numberedLines = embedded
          .replace(/\r\n/g, "\n")
          .split("\n")
          .map((content, idx) => ({ number: idx + 1, content }));

        const coreMatches = detectSecretsInAddedLines(
          originalFile,
          numberedLines,
          [...customPlaceholders],
          repositoryId,
        );
        const extraMatches = scanSupplementalSecrets(
          originalFile,
          numberedLines,
          customPlaceholders,
          repositoryId,
        );

        const combined: ScanFinding[] = [...coreMatches];
        for (const em of extraMatches) {
          if (!combined.some((cm) => cm.lineStart === em.lineStart)) {
            combined.push(em);
          }
        }

        for (const base of combined) {
          const sourceLine = base.lineStart ?? 1;
          const dedupKey = `${file.filename}:${originalFile}:${sourceLine}`;
          if (seenKeys.has(dedupKey)) continue;
          seenKeys.add(dedupKey);

          mapSecretCount += 1;
          const safeSnippet = maskFindingText(
            `[source: ${originalFile}:${sourceLine}] ${base.codeSnippet}`,
          );
          const remediation = [
            `1. Remove \`${file.filename}\` from version control and add \`*.map\` (plus build output directories like \`dist/\`, \`build/\`) to \`.gitignore\`.`,
            `2. Strip embedded source code by disabling \`sourcesContent\` in bundler source map generation (\`includeSources: false\` / \`hidden-source-map\`).`,
            `3. Remove the hardcoded credential from \`${originalFile}\` (line ${sourceLine}) and rotate it immediately.`,
          ].join("\n");

          findings.push({
            ...base,
            type: "Secret",
            severity: base.severity === "CRITICAL" ? "CRITICAL" : "HIGH",
            confidence: "HIGH",
            confidenceReason: `Deterministic secret scan of source map sourcesContent (${originalFile}:${sourceLine})`,
            fileLocation: file.filename,
            lineStart: 1,
            lineEnd: 1,
            codeSnippet: safeSnippet,
            description: `[${SOURCEMAP_RULE_IDS.SOURCES_CONTENT_SECRET}] (CWE-312) Secret leaked in committed source map \`${file.filename}\` for original source file \`${originalFile}\` (source line ${sourceLine}).\n\n${remediation}`,
            remediation,
            guidance: remediation,
            cwe: "CWE-312",
            matchedSignatures: Array.from(
              new Set([
                SOURCEMAP_RULE_IDS.SOURCES_CONTENT_SECRET,
                ...(base.matchedSignatures ?? []),
              ]),
            ),
            fingerprint: computeFingerprint(
              repositoryId,
              file.filename,
              "Secret",
              `${SOURCEMAP_RULE_IDS.SOURCES_CONTENT_SECRET}:${originalFile}:${safeSnippet}`,
            ),
          });
        }
      }
    }

    if (
      hasNonEmptySourcesContent &&
      mapSecretCount === 0 &&
      !filter.isRuleDisabled(SOURCEMAP_RULE_IDS.SOURCES_CONTENT_DISCLOSURE)
    ) {
      const firstOriginal = sections[0]?.sources.length
        ? normalizeOriginalSourcePath(sections[0].sources[0], sections[0].sourceRoot, 0)
        : "unknown";
      const remediation = [
        `1. Exclude committed build maps (\`*.map\`) via \`.gitignore\` or configure your bundler to omit \`sourcesContent\` in production artifacts.`,
      ].join("\n");
      const snippet = `sourcesContent embedded (e.g. ${firstOriginal})`;
      findings.push({
        type: "Misconfig",
        severity: "LOW",
        confidence: "HIGH",
        confidenceReason: `Source map embeds original sourcesContent (${file.filename})`,
        fileLocation: file.filename,
        lineStart: 1,
        lineEnd: 1,
        codeSnippet: snippet,
        description: `[${SOURCEMAP_RULE_IDS.SOURCES_CONTENT_DISCLOSURE}] (CWE-540) Committed source map \`${file.filename}\` embeds original \`sourcesContent\` (starting with \`${firstOriginal}\`), disclosing unminified source code and comments.\n\n${remediation}`,
        remediation,
        guidance: remediation,
        cwe: "CWE-540",
        matchedSignatures: [SOURCEMAP_RULE_IDS.SOURCES_CONTENT_DISCLOSURE],
        fingerprint: computeFingerprint(
          repositoryId,
          file.filename,
          "Misconfig",
          `${SOURCEMAP_RULE_IDS.SOURCES_CONTENT_DISCLOSURE}:${snippet}`,
        ),
        dynamicFingerprint: computeDynamicFingerprint(
          repositoryId,
          file.filename,
          "Misconfig",
          `${SOURCEMAP_RULE_IDS.SOURCES_CONTENT_DISCLOSURE}:${snippet}`,
        ).fingerprint,
      });
    } else if (
      !hasNonEmptySourcesContent &&
      !filter.isRuleDisabled(SOURCEMAP_RULE_IDS.NO_SOURCES_CONTENT)
    ) {
      const remediation = `Exclude build artifacts (\`*.map\`) from Git using \`.gitignore\` unless source maps are intentionally hosted privately.`;
      const snippet = `committed source map without sourcesContent (${file.filename})`;
      findings.push({
        type: "Misconfig",
        severity: "LOW",
        confidence: "MEDIUM",
        confidenceReason: `Committed source map without sourcesContent notice (${file.filename})`,
        fileLocation: file.filename,
        lineStart: 1,
        lineEnd: 1,
        codeSnippet: snippet,
        description: `[${SOURCEMAP_RULE_IDS.NO_SOURCES_CONTENT}] (CWE-540) Notice: Committed source map \`${file.filename}\` does not embed \`sourcesContent\`, but still exposes internal module file paths in build output.\n\n${remediation}`,
        remediation,
        guidance: remediation,
        cwe: "CWE-540",
        matchedSignatures: [SOURCEMAP_RULE_IDS.NO_SOURCES_CONTENT],
        fingerprint: computeFingerprint(
          repositoryId,
          file.filename,
          "Misconfig",
          `${SOURCEMAP_RULE_IDS.NO_SOURCES_CONTENT}:${snippet}`,
        ),
        dynamicFingerprint: computeDynamicFingerprint(
          repositoryId,
          file.filename,
          "Misconfig",
          `${SOURCEMAP_RULE_IDS.NO_SOURCES_CONTENT}:${snippet}`,
        ).fingerprint,
      });
    }
  }

  return { findings, skippedMaps };
}

export function runSourceMapSecurityRules(
  fileChanges: readonly FileChange[],
  options: SourceMapRuleOptions = {},
): ScanFinding[] {
  return inspectSourceMaps(fileChanges, options).findings;
}
