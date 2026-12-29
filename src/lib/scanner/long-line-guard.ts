/**
 * Long / Minified Line Guard (#2920)
 *
 * Detects excessively long single lines (common in minified JS/CSS bundles or generated code)
 * and strips them into inert empty lines before running deterministic regex rules or LLM
 * prompts, preserving exact 1-based line numbers for surrounding normal lines and reporting
 * skipped line counts in scan summaries.
 */

import {
  detectMinifiedBundleCharacteristics,
  sliceOversizedCodeLine,
  type MinifiedBundleAnalysis,
} from "./minified-hunk-packer";

export const DEFAULT_MAX_LINE_LENGTH = 2_000;
export const MIN_MAX_LINE_LENGTH = 64;

export interface LongLineFileRecord {
  filename: string;
  skippedLines: number;
  maxObservedLength: number;
}

export interface LongLineSummary {
  totalSkippedLines: number;
  maxLineLength: number;
  files: LongLineFileRecord[];
}

export interface MinimalFileChangeLike {
  filename: string;
  patch: string;
  content?: string;
}

/**
 * Resolves the configured line-length threshold from options, gate config, or environment.
 */
export function resolveMaxLineLength(
  configured?:
    | number
    | string
    | {
        maxLineLength?: number | null;
        scanner?: { maxLineLength?: number | null };
        gate?: { maxLineLength?: number | null };
      }
    | null,
): number {
  let raw: unknown = configured;
  if (configured && typeof configured === "object") {
    raw =
      configured.maxLineLength ??
      configured.scanner?.maxLineLength ??
      configured.gate?.maxLineLength;
  }
  const envRaw = process.env.SCANNER_MAX_LINE_LENGTH ?? process.env.MAX_LINE_LENGTH;
  const candidate = raw ?? envRaw;
  if (candidate === undefined || candidate === null || candidate === "") {
    return DEFAULT_MAX_LINE_LENGTH;
  }
  const parsed = typeof candidate === "number" ? candidate : Number(String(candidate).trim());
  if (!Number.isFinite(parsed) || !Number.isInteger(parsed) || parsed < MIN_MAX_LINE_LENGTH) {
    return DEFAULT_MAX_LINE_LENGTH;
  }
  return parsed;
}

/**
 * Filters raw source file content so any line longer than `maxLineLength` becomes an empty line,
 * keeping 1-based line numbers intact for all normal lines.
 */
export function filterContentLongLines(
  content: string,
  maxLineLength: number = DEFAULT_MAX_LINE_LENGTH,
): { content: string; skippedLines: number; maxObservedLength: number } {
  if (!content) {
    return { content: "", skippedLines: 0, maxObservedLength: 0 };
  }

  const limit =
    Number.isInteger(maxLineLength) && maxLineLength >= MIN_MAX_LINE_LENGTH
      ? maxLineLength
      : DEFAULT_MAX_LINE_LENGTH;

  const lines = content.split(/\r?\n/);
  let skippedLines = 0;
  let maxObservedLength = 0;

  const filtered = lines.map((line) => {
    if (line.length > limit) {
      skippedLines += 1;
      if (line.length > maxObservedLength) {
        maxObservedLength = line.length;
      }
      return "";
    }
    return line;
  });

  if (skippedLines === 0) {
    return { content, skippedLines: 0, maxObservedLength: 0 };
  }

  return {
    content: filtered.join("\n"),
    skippedLines,
    maxObservedLength,
  };
}

const HUNK_HEADER_LINE = /^@@\s+-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@/;
const DIFF_META_PREFIXES = ["diff ", "index ", "--- ", "+++ ", "new file ", "deleted file ", "\\"];

/**
 * Filters unified diff patches (or raw patch lines) so any line whose content exceeds
 * `maxLineLength` is replaced with an empty line of matching diff prefix (`+` / `-` / ` `),
 * keeping hunk headers and line numbers accurate.
 */
export function filterPatchLongLines(
  patch: string,
  maxLineLength: number = DEFAULT_MAX_LINE_LENGTH,
): { patch: string; skippedLines: number; maxObservedLength: number } {
  if (!patch) {
    return { patch: "", skippedLines: 0, maxObservedLength: 0 };
  }

  const limit =
    Number.isInteger(maxLineLength) && maxLineLength >= MIN_MAX_LINE_LENGTH
      ? maxLineLength
      : DEFAULT_MAX_LINE_LENGTH;

  const hasTrailingNewline = patch.endsWith("\n");
  const lines = patch.replace(/\r\n/g, "\n").split("\n");
  let skippedLines = 0;
  let maxObservedLength = 0;
  let inHunk = false;

  const out = lines.map((raw) => {
    if (HUNK_HEADER_LINE.test(raw)) {
      inHunk = true;
      return raw;
    }

    if (!inHunk && DIFF_META_PREFIXES.some((prefix) => raw.startsWith(prefix))) {
      return raw;
    }

    if (raw.startsWith("\\")) {
      return raw;
    }

    if (raw.startsWith("+") || raw.startsWith("-") || raw.startsWith(" ")) {
      const payload = raw.slice(1);
      if (payload.length > limit) {
        // Count added & context lines (and strip oversized removed lines too so regex never stalls)
        if (!raw.startsWith("-")) {
          skippedLines += 1;
          if (payload.length > maxObservedLength) {
            maxObservedLength = payload.length;
          }
        }
        return raw[0];
      }
      return raw;
    }

    if (raw.length > limit) {
      skippedLines += 1;
      if (raw.length > maxObservedLength) {
        maxObservedLength = raw.length;
      }
      return "";
    }

    return raw;
  });

  if (skippedLines === 0 && out.every((line, i) => line === lines[i])) {
    return { patch, skippedLines: 0, maxObservedLength: 0 };
  }

  const joined = out.join("\n");
  return {
    patch: hasTrailingNewline && !joined.endsWith("\n") ? `${joined}\n` : joined,
    skippedLines,
    maxObservedLength,
  };
}

/**
 * Filters a batch of `FileChange` items before regex rule evaluation or chunking (#2920).
 */
export function filterFileChangesForLongLines<T extends MinimalFileChangeLike>(
  files: readonly T[],
  options: { maxLineLength?: number | null } = {},
): { files: T[]; summary: LongLineSummary } {
  const maxLineLength = resolveMaxLineLength(options.maxLineLength ?? undefined);
  const summaryFiles: LongLineFileRecord[] = [];
  let totalSkippedLines = 0;

  const filteredFiles = files.map((file) => {
    const patchRes = file.patch
      ? filterPatchLongLines(file.patch, maxLineLength)
      : { patch: file.patch, skippedLines: 0, maxObservedLength: 0 };
    const contentRes =
      typeof file.content === "string"
        ? filterContentLongLines(file.content, maxLineLength)
        : { content: undefined, skippedLines: 0, maxObservedLength: 0 };

    const skippedForFile =
      patchRes.skippedLines > 0 ? patchRes.skippedLines : contentRes.skippedLines;
    const maxObservedLength = Math.max(patchRes.maxObservedLength, contentRes.maxObservedLength);

    if (skippedForFile > 0) {
      totalSkippedLines += skippedForFile;
      summaryFiles.push({
        filename: file.filename,
        skippedLines: skippedForFile,
        maxObservedLength,
      });
    }

    if (patchRes.patch === file.patch && contentRes.content === file.content) {
      return file;
    }

    return {
      ...file,
      patch: patchRes.patch,
      ...(typeof file.content === "string" ? { content: contentRes.content } : {}),
    };
  });

  return {
    files: filteredFiles,
    summary: {
      totalSkippedLines,
      maxLineLength,
      files: summaryFiles,
    },
  };
}

/**
 * Formats a concise human-readable Markdown notice when long lines were skipped (#2920).
 */
export function formatLongLineSkipNotice(summary?: LongLineSummary | null): string {
  if (!summary || summary.totalSkippedLines <= 0 || summary.files.length === 0) {
    return "";
  }

  const lines = [
    `> ⏭️ **${summary.totalSkippedLines} long line${summary.totalSkippedLines === 1 ? "" : "s"} skipped** (exceeding ${summary.maxLineLength.toLocaleString("en-US")} characters, likely minified or generated) across **${summary.files.length} file${summary.files.length === 1 ? "" : "s"}** before regex rules:`,
  ];
  for (const item of summary.files.slice(0, 20)) {
    lines.push(
      `> - \`${item.filename}\`: ${item.skippedLines} line${item.skippedLines === 1 ? "" : "s"} (max ${item.maxObservedLength.toLocaleString("en-US")} chars)`,
    );
  }
  if (summary.files.length > 20) {
    lines.push(`> - *...and ${summary.files.length - 20} more file(s)*`);
  }
  return `${lines.join("\n")}\n\n`;
}

/**
 * Filters oversized lines AND audits each file for minified/bundle signals, returning
 * bounded preview slices for inspected oversized files.
 */
export function filterAndInspectMinifiedFiles<T extends MinimalFileChangeLike>(
  files: readonly T[],
  options: { maxLineLength?: number | null } = {},
): {
  files: T[];
  summary: LongLineSummary;
  minifiedFiles: string[];
  analyses: Array<{ filename: string; analysis: MinifiedBundleAnalysis; previewSlices: string[] }>;
} {
  const { files: filtered, summary } = filterFileChangesForLongLines(files, options);
  const minifiedFiles: string[] = [];
  const analyses: Array<{
    filename: string;
    analysis: MinifiedBundleAnalysis;
    previewSlices: string[];
  }> = [];

  for (const f of files) {
    const sampleSource = f.content ?? f.patch ?? "";
    const analysis = detectMinifiedBundleCharacteristics(sampleSource, f.filename);
    if (analysis.likelyMinified) {
      minifiedFiles.push(f.filename);
    }
    const longestLine = sampleSource
      .split(/\r?\n/)
      .reduce((best, cur) => (cur.length > best.length ? cur : best), "");
    const previewSlices = sliceOversizedCodeLine(longestLine, 512, 4);
    analyses.push({ filename: f.filename, analysis, previewSlices });
  }

  return { files: filtered, summary, minifiedFiles, analyses };
}
