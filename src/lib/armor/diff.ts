/**
 * The one place a unified diff is read.
 *
 * Two things need to know what a patch contains, and they need to agree:
 *
 *  - the scanner, which renders the numbered snippet handed to the model, and
 *  - the webhook worker, which decides which line numbers GitHub will accept an
 *    inline review comment on.
 *
 * They used to be separate parsers written months apart (`extractAddedLines` in
 * `./scanner` and `getCommentableLines` in `@/lib/queue/worker`), and they did
 * not agree. `extractAddedLines` had been hardened three times — `inHunk`
 * tracking so `++i;` isn't mistaken for a `+++ b/file` header, the
 * no-newline marker, marker-less empty context lines — and none of that ever
 * reached the other copy. The result was that the line number the model was
 * told about and the set of lines a comment could be anchored on drifted apart
 * inside the same hunk, so findings were dropped to the summary body or, worse,
 * anchored on a neighbouring line (#589).
 *
 * The fix is structural rather than a third round of the same patch: parse
 * once, into a shape that carries everything both callers need, and derive both
 * projections from that walk. The two views cannot disagree because there is
 * only one traversal.
 */

/**
 * What a line is on the *new* side of the diff.
 *
 * `added` is a `+` line, `context` is an unchanged line carried into the new
 * file. Deleted lines have no new-side identity and are not represented at all
 * — they consume no line number and must never be scanned, since the pull
 * request removes them.
 */
export type DiffLineKind = "added" | "context";

export interface FileRename {
  from: string;
  to: string;
}

export interface DiffMetadata {
  renamedFiles: FileRename[];
  deletedFiles: string[];
}

/**
 * Extracts file rename and deletion metadata from unified git diff headers (#2052).
 * Supports standard git diff, rename from/to directives, and deleted file modes.
 */
export function extractDiffFileMetadata(patch: string): DiffMetadata {
  const renamedFiles: FileRename[] = [];
  const deletedFiles: string[] = [];
  if (!patch) return { renamedFiles, deletedFiles };

  const lines = patch.split(/\r?\n/);
  let currentOldFile: string | null = null;
  let currentRenameFrom: string | null = null;

  for (const line of lines) {
    const trimmed = line.trim();

    // diff --git a/path/A b/path/B
    const diffMatch = trimmed.match(/^diff --git a\/(.+) b\/(.+)$/);
    if (diffMatch) {
      currentOldFile = diffMatch[1] ?? null;
      currentRenameFrom = null;
      continue;
    }

    // --- a/path/A
    const fileHeaderMatch = trimmed.match(/^---\s+(?:a\/)?(.+)$/);
    if (fileHeaderMatch && fileHeaderMatch[1] && fileHeaderMatch[1] !== "/dev/null") {
      currentOldFile = fileHeaderMatch[1].trim();
    }

    // rename from <path>
    const renameFromMatch = trimmed.match(/^rename from (.+)$/);
    if (renameFromMatch && renameFromMatch[1]) {
      currentRenameFrom = renameFromMatch[1].trim().replace(/^a\//, "");
      continue;
    }

    // rename to <path>
    const renameToMatch = trimmed.match(/^rename to (.+)$/);
    if (renameToMatch && renameToMatch[1] && currentRenameFrom) {
      renamedFiles.push({
        from: currentRenameFrom,
        to: renameToMatch[1].trim().replace(/^b\//, ""),
      });
      currentRenameFrom = null;
      continue;
    }

    // deleted file mode 100644 or deleted file
    if (trimmed.startsWith("deleted file mode") || trimmed === "deleted file") {
      if (currentOldFile) {
        const cleanOld = currentOldFile.replace(/^a\//, "").trim();
        if (!deletedFiles.includes(cleanOld)) {
          deletedFiles.push(cleanOld);
        }
      }
      continue;
    }

    // +++ /dev/null
    if (trimmed === "+++ /dev/null" || trimmed.startsWith("+++ /dev/null")) {
      if (currentOldFile) {
        const cleanOld = currentOldFile.replace(/^a\//, "").trim();
        if (!deletedFiles.includes(cleanOld)) {
          deletedFiles.push(cleanOld);
        }
      }
    }
  }

  return { renamedFiles, deletedFiles };
}

export interface DiffLine {
  /** Line number in the file as it will exist after the pull request merges. */
  number: number;
  /** The line's text, with the diff marker stripped. */
  content: string;
  kind: DiffLineKind;
}

export interface ParsedPatch {
  /** Every new-side line the patch describes, in file order. */
  lines: DiffLine[];
  /** How many `@@` hunks were seen. Zero means the patch had no header. */
  hunkCount: number;
}

export interface ParsedHunk {
  /** 0-based ordinal of this hunk inside the file's patch. */
  hunkIndex: number;
  /** Raw `@@ -old,cnt +new,cnt @@` header line, or null when the patch had no `@@` header. */
  header: string | null;
  /** First new-side line number in this hunk (1-based for `@@` hunks, 0 when headerless). */
  newStart: number;
  /** Number of new-side lines covered by this hunk (context + added). */
  newCount: number;
  /** Raw hunk patch slice (from `@@` header through last line of this hunk). */
  rawPatch: string;
  /** Parsed lines contained strictly within this hunk. */
  parsed: ParsedPatch;
}

/**
 * `@@ -old,count +new,count @@` — the counts are optional, because git omits
 * them for a single-line range (`@@ -1 +7 @@`).
 *
 * The new-side count is captured because it is the only reliable way to know
 * where one file's hunk ends and the next file begins. Without it, `inHunk`
 * stayed true across a multi-file patch and the next `+++ b/file` header was
 * parsed as an added source line.
 */
const HUNK_HEADER = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/;

/**
 * A real `---` / `+++` file header: the marker followed by whitespace or the
 * end of the line.
 *
 * The whitespace is the whole point. Testing `line.startsWith('+++')` matched
 * an added line whose own content began with `++` (`++i;`, `++count`): it was
 * dropped from the scan, and because the counter was not advanced with it,
 * every following line in that hunk was reported one number too low.
 */
const FILE_HEADER = /^(?:---|\+\+\+)(?:\s|$)/;

/** Git metadata emitted before the first hunk of a patch. */
const GIT_METADATA =
  /^(?:diff |index |old mode|new mode|similarity |dissimilarity |rename |copy |new file|deleted file|Binary files )/;

/**
 * Walk a unified diff once and return every line that exists on the new side.
 *
 * Header recognition is restricted to the region before the first `@@`, which
 * is the only place a header can legally appear. Inside a hunk every line is
 * content, so a diff of a diff — a patch file checked into the repository, a
 * fixture, a snippet in a markdown code block — is read as the source text it
 * is rather than being partly eaten as metadata.
 */
export function parseUnifiedPatch(patch: string): ParsedPatch {
  if (!patch) return { lines: [], hunkCount: 0 };

  const lines: DiffLine[] = [];
  let newLine = 0;
  let inHunk = false;
  let hunkCount = 0;
  /** New-side lines still expected in the current hunk. */
  let newLinesRemaining = 0;

  // Normalize leading BOM, CRLF line endings, and drop trailing newline so line numbers never shift.
  const normalized = (patch.startsWith("\uFEFF") ? patch.slice(1) : patch).replace(/\r\n/g, "\n");
  const body = normalized.endsWith("\n") ? normalized.slice(0, -1) : normalized;

  const pushLine = (content: string, kind: DiffLineKind) => {
    const cleanContent = newLine === 1 && content.startsWith("\uFEFF") ? content.slice(1) : content;
    lines.push({ number: newLine, content: cleanContent, kind });
    newLine += 1;
    if (newLinesRemaining > 0) {
      newLinesRemaining -= 1;
      if (newLinesRemaining === 0) inHunk = false;
    }
  };

  for (const raw of body.split("\n")) {
    const hunk = raw.match(HUNK_HEADER);
    if (hunk) {
      newLine = parseInt(hunk[1], 10);
      newLinesRemaining = hunk[2] === undefined ? 1 : parseInt(hunk[2], 10);
      inHunk = newLinesRemaining > 0;
      hunkCount += 1;
      continue;
    }

    if (!inHunk && (FILE_HEADER.test(raw) || GIT_METADATA.test(raw))) {
      continue;
    }

    // "\ No newline at end of file" is a note about the line above it, not a
    // line of its own. It carries no number and must not advance the counter.
    if (raw.startsWith("\\")) continue;

    if (raw.startsWith("+")) {
      pushLine(raw.slice(1), "added");
      continue;
    }

    if (raw.startsWith("-")) {
      // Removed from the new file, so it consumes no new-file line number.
      continue;
    }

    if (raw.startsWith(" ")) {
      pushLine(raw.slice(1), "context");
      continue;
    }

    if (raw === "") {
      // A context line whose leading space was stripped — any
      // trailing-whitespace normaliser between git and us produces these.
      // Treating it as "not a line" desynchronises everything after it, which
      // is precisely the drift this module exists to remove.
      pushLine("", "context");
    }

    // Anything else inside a hunk is unrecognised. It is deliberately dropped
    // without advancing the counter: guessing would shift every line after it.
  }

  return { lines, hunkCount };
}

/**
 * Splits a unified diff patch for a single file into individual hunks (#2368).
 * Patches without `@@` headers are returned as a single fallback hunk (`header: null`)
 * so callers can treat every scannable patch uniformly.
 */
export function splitPatchIntoHunks(patch: string): ParsedHunk[] {
  if (!patch || !patch.trim()) return [];

  const normalized = (patch.startsWith("\uFEFF") ? patch.slice(1) : patch).replace(/\r\n/g, "\n");
  const body = normalized.endsWith("\n") ? normalized.slice(0, -1) : normalized;
  const rawLines = body.split("\n");

  const hunks: ParsedHunk[] = [];
  let inHunk = false;
  let newLinesRemaining = 0;
  let currentHeader: string | null = null;
  let currentNewStart = 0;
  let currentNewCount = 0;
  let currentRawLines: string[] = [];
  const headerlessLines: string[] = [];

  const flushHunk = () => {
    if (currentHeader === null) return;
    const rawPatch = currentRawLines.join("\n");
    const parsed = parseUnifiedPatch(rawPatch);
    hunks.push({
      hunkIndex: hunks.length,
      header: currentHeader,
      newStart: currentNewStart,
      newCount: currentNewCount > 0 ? currentNewCount : parsed.lines.length,
      rawPatch,
      parsed,
    });
    currentHeader = null;
    currentRawLines = [];
  };

  for (const raw of rawLines) {
    const hunk = raw.match(HUNK_HEADER);
    if (hunk) {
      flushHunk();
      currentHeader = raw;
      currentNewStart = parseInt(hunk[1], 10);
      currentNewCount = hunk[2] === undefined ? 1 : parseInt(hunk[2], 10);
      newLinesRemaining = currentNewCount;
      inHunk = newLinesRemaining > 0;
      currentRawLines = [raw];
      continue;
    }

    if (currentHeader === null) {
      if (!inHunk && (FILE_HEADER.test(raw) || GIT_METADATA.test(raw))) {
        continue;
      }
      headerlessLines.push(raw);
      continue;
    }

    if (!inHunk && (FILE_HEADER.test(raw) || GIT_METADATA.test(raw))) {
      continue;
    }

    currentRawLines.push(raw);

    if (raw.startsWith("\\") || raw.startsWith("-")) {
      continue;
    }

    if (raw.startsWith("+") || raw.startsWith(" ") || raw === "") {
      if (newLinesRemaining > 0) {
        newLinesRemaining -= 1;
        if (newLinesRemaining === 0) inHunk = false;
      }
    }
  }

  flushHunk();

  if (hunks.length === 0 && headerlessLines.length > 0) {
    const rawPatch = headerlessLines.join("\n");
    const parsed = parseUnifiedPatch(rawPatch);
    if (parsed.lines.length > 0) {
      hunks.push({
        hunkIndex: 0,
        header: null,
        newStart: parsed.lines[0]?.number ?? 0,
        newCount: parsed.lines.length,
        rawPatch,
        parsed,
      });
    }
  }

  return hunks;
}

/**
 * Reconstructs a unified diff patch containing only the selected hunks while preserving
 * any leading `diff --git` / `---` / `+++` headers from the original patch (#2368).
 */
export function buildPatchFromHunks(originalPatch: string, hunks: readonly ParsedHunk[]): string {
  if (hunks.length === 0) return "";
  if (hunks.some((h) => h.header === null)) {
    return hunks.map((h) => h.rawPatch).join("\n");
  }

  const normalized = originalPatch.replace(/\r\n/g, "\n");
  const body = normalized.endsWith("\n") ? normalized.slice(0, -1) : normalized;
  const prefixLines: string[] = [];
  for (const raw of body.split("\n")) {
    if (HUNK_HEADER.test(raw)) break;
    if (FILE_HEADER.test(raw) || GIT_METADATA.test(raw)) {
      prefixLines.push(raw);
    }
  }

  return [...prefixLines, ...hunks.map((h) => h.rawPatch)].join("\n");
}

/**
 * Render a parsed patch as the `<line>: <text>` block handed to the model.
 *
 * Both added and context lines are emitted. The scan prompt tells the model to
 * flag anything it can see, and a vulnerability is frequently only recognisable
 * with the surrounding lines present — but deleted lines are excluded, so a
 * finding is never raised against code the pull request removes.
 */
export function renderNumberedLines(parsed: ParsedPatch): string {
  return parsed.lines.map((line) => `${line.number}: ${line.content}`).join("\n");
}

export interface RenderDiffOptions {
  /**
   * Maximum unchanged context lines to include before and after each changed hunk/block.
   * Capped between 0 and 20. Defaults to 5 (#2006).
   */
  contextLines?: number;
  /**
   * Optional full file content of the new version of the file.
   * If provided, allows fetching unchanged lines around each hunk even if the patch had fewer (#2006).
   */
  fullContent?: string;
  /**
   * Whether to prefix lines with [CHANGED] and [UNCHANGED CONTEXT].
   * Defaults to true (#2006).
   */
  markContext?: boolean;
}

/**
 * Derives the set of new-side line numbers that were added or modified in the patch (#2006).
 */
export function changedLineNumbers(parsed: ParsedPatch): Set<number> {
  return new Set(addedLines(parsed).map((l) => l.number));
}

/**
 * Renders diff lines with a configurable number of unchanged context lines (#2006).
 * Changed lines are marked with `[CHANGED]` and unchanged lines with `[UNCHANGED CONTEXT]`.
 * Capped between 0 and 20 context lines.
 */
export function renderNumberedLinesWithContext(
  parsed: ParsedPatch,
  options?: RenderDiffOptions,
): string {
  const rawContext = options?.contextLines;
  const maxContext =
    typeof rawContext === "number" && Number.isFinite(rawContext)
      ? Math.max(0, Math.min(20, Math.floor(rawContext)))
      : 5;
  const markContext = options?.markContext !== false;

  const added = parsed.lines.filter((l) => l.kind === "added");
  if (added.length === 0) return "";

  if (options?.fullContent !== undefined) {
    const fileLines = options.fullContent.split("\n");
    const intervals: Array<{ start: number; end: number }> = [];
    let currentStart = added[0].number;
    let currentEnd = added[0].number;

    for (let i = 1; i < added.length; i++) {
      const num = added[i].number;
      if (num === currentEnd + 1) {
        currentEnd = num;
      } else {
        intervals.push({ start: currentStart, end: currentEnd });
        currentStart = num;
        currentEnd = num;
      }
    }
    intervals.push({ start: currentStart, end: currentEnd });

    const expandedRanges: Array<{ start: number; end: number }> = [];
    for (const interval of intervals) {
      const start = Math.max(1, interval.start - maxContext);
      const end = Math.min(fileLines.length, interval.end + maxContext);
      expandedRanges.push({ start, end });
    }

    const mergedRanges: Array<{ start: number; end: number }> = [];
    for (const range of expandedRanges) {
      if (mergedRanges.length === 0) {
        mergedRanges.push({ ...range });
      } else {
        const last = mergedRanges[mergedRanges.length - 1];
        if (range.start <= last.end + 1) {
          last.end = Math.max(last.end, range.end);
        } else {
          mergedRanges.push({ ...range });
        }
      }
    }

    const addedMap = new Map<number, string>();
    for (const l of added) {
      addedMap.set(l.number, l.content);
    }

    const resultLines: string[] = [];
    for (const range of mergedRanges) {
      for (let lineNum = range.start; lineNum <= range.end; lineNum++) {
        const isAdded = addedMap.has(lineNum);
        const content = isAdded ? addedMap.get(lineNum)! : (fileLines[lineNum - 1] ?? "");
        if (markContext) {
          resultLines.push(
            `${lineNum}: ${isAdded ? "[CHANGED]" : "[UNCHANGED CONTEXT]"} ${content}`,
          );
        } else {
          resultLines.push(`${lineNum}: ${content}`);
        }
      }
    }
    return resultLines.join("\n");
  }

  const lines = parsed.lines;
  const addedIndices: number[] = [];
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].kind === "added") addedIndices.push(i);
  }

  if (maxContext === 0) {
    return lines
      .filter((l) => l.kind === "added")
      .map((l) =>
        markContext ? `${l.number}: [CHANGED] ${l.content}` : `${l.number}: ${l.content}`,
      )
      .join("\n");
  }

  const keepIndices = new Set<number>();
  for (const addedIdx of addedIndices) {
    keepIndices.add(addedIdx);
    for (let c = 1; c <= maxContext; c++) {
      const before = addedIdx - c;
      if (before >= 0 && lines[before].kind === "context") {
        keepIndices.add(before);
      } else if (before >= 0 && lines[before].kind === "added") {
        // another added line, continue
      } else {
        break;
      }
    }
    for (let c = 1; c <= maxContext; c++) {
      const after = addedIdx + c;
      if (after < lines.length && lines[after].kind === "context") {
        keepIndices.add(after);
      } else if (after < lines.length && lines[after].kind === "added") {
        // another added line, continue
      } else {
        break;
      }
    }
  }

  const sortedIndices = Array.from(keepIndices).sort((a, b) => a - b);
  return sortedIndices
    .map((idx) => {
      const l = lines[idx];
      if (markContext) {
        return `${l.number}: ${l.kind === "added" ? "[CHANGED]" : "[UNCHANGED CONTEXT]"} ${l.content}`;
      }
      return `${l.number}: ${l.content}`;
    })
    .join("\n");
}

/**
 * Parses a patch and renders numbered lines with context (#2006).
 */
export function renderDiffWithContext(patch: string, options?: RenderDiffOptions): string {
  if (!patch) return "";
  const parsed = parseUnifiedPatch(patch);
  return renderNumberedLinesWithContext(parsed, options);
}

/**
 * Estimates the token count for a diff hunk rendered with context lines (#2006).
 */
export function estimateDiffTokens(patch: string, options?: RenderDiffOptions): number {
  if (!patch) return 0;
  const rendered = renderDiffWithContext(patch, options);
  return Math.max(1, Math.ceil(rendered.length / 4));
}

/**
 * The new-side line numbers GitHub will accept an inline review comment on.
 *
 * GitHub only accepts a comment on a line that appears in the diff. Anchoring
 * anywhere else fails the `pulls.createReview` call — and because the review is
 * posted as a single request with every comment in it, one bad anchor loses the
 * whole batch, not just the offending comment.
 *
 * Derived from the same walk as {@link renderNumberedLines}, so a number the
 * model was shown is a number that can be looked up here.
 */
export function commentableLineNumbers(parsed: ParsedPatch): Set<number> {
  return new Set(parsed.lines.map((line) => line.number));
}

/**
 * Only the lines the pull request adds.
 *
 * Not used by the scan prompt, which wants context too, but useful for callers
 * that need to reason about what the author actually wrote.
 */
export function addedLines(parsed: ParsedPatch): DiffLine[] {
  return parsed.lines.filter((line) => line.kind === "added");
}

/**
 * Look up the text at a new-side line number, or null when the patch does not
 * describe that line. Lets a caller confirm that a model-reported line is the
 * one it thinks it is before anchoring a comment on it.
 */
export function lineAt(parsed: ParsedPatch, number: number): DiffLine | null {
  return parsed.lines.find((line) => line.number === number) ?? null;
}

import {
  extractPatchHunkHashes,
  compareHunkHashes,
  type HashedDiffHunk,
  type IncrementalDiffPlan,
} from "./hunk-cache";

export { extractPatchHunkHashes, compareHunkHashes, type HashedDiffHunk, type IncrementalDiffPlan };

export function buildIncrementalDiffPlan(
  files: ReadonlyArray<{ filename: string; patch: string }>,
  previousHashesByFile:
    ReadonlyMap<string, readonly string[]> | Readonly<Record<string, readonly string[]>>,
): IncrementalDiffPlan {
  const allHunks = files.flatMap((f) => extractPatchHunkHashes(f.filename, f.patch));
  return compareHunkHashes(allHunks, previousHashesByFile);
}
