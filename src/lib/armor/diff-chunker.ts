import {
  parseUnifiedPatch,
  renderDiffWithContext,
  renderNumberedLinesWithContext,
  splitPatchIntoHunks,
} from "./diff";

const HUNK_LINE_OVERLAP = 4;

/**
 * Rough token estimate (~4 chars per token) consistent with `estimateDiffTokens`.
 */
export function estimateTextTokens(text: string): number {
  if (!text) return 0;
  return Math.ceil(text.length / 4);
}

export interface PlannedDiffChunk {
  content: string;
  files: string[];
}

export interface SplitFileBlocksInput {
  filename: string;
  patch: string;
  content?: string;
  contextLines: number;
  language: string;
  framework?: string;
  fileContext: string;
  contextHeader: string;
  /** Redacted, token-capped helper context marked as [UNCHANGED CONTEXT] (#3276). */
  helperContext?: string;
  maxChunkChars: number;
  maxChunkTokens: number;
  sanitizeAndMask: (rawRendered: string) => string;
}

export interface SplitFileBlocksResult {
  blocks: string[];
  truncated: boolean;
  truncationReason?: string;
}

function wrapFileBlock(
  filename: string,
  language: string,
  framework: string | undefined,
  fileContext: string,
  contextHeader: string,
  body: string,
  part?: { index: number; total: number },
): string {
  const fwAttr = framework ? ` framework="${framework}"` : "";
  const ctxAttr = fileContext ? ` context_warning="${fileContext}"` : "";
  const partAttr = part ? ` part="${part.index}/${part.total}"` : "";
  return `<file name="${filename}" language="${language}"${fwAttr}${ctxAttr}${partAttr}>\n${contextHeader}\n${body}\n</file>\n\n`;
}

function fitsChunkBudget(text: string, maxChars: number, maxTokens: number): boolean {
  return text.length <= maxChars && estimateTextTokens(text) <= maxTokens;
}

function splitLinesIntoOverlappingWindows(
  renderedText: string,
  maxBodyChars: number,
  maxBodyTokens: number,
  overlapLines: number = HUNK_LINE_OVERLAP,
): { windows: string[]; truncated: boolean } {
  const lines = renderedText.split("\n");
  const windows: string[] = [];
  let truncated = false;
  let start = 0;

  while (start < lines.length) {
    let end = start;
    let current = "";

    while (end < lines.length) {
      const candidate = current ? `${current}\n${lines[end]}` : lines[end];
      if (!fitsChunkBudget(candidate, maxBodyChars, maxBodyTokens)) {
        break;
      }
      current = candidate;
      end++;
    }

    if (end === start) {
      // Single line itself exceeds maxBodyChars or maxBodyTokens — safely bound it and record truncation.
      const budgetChars = Math.max(32, Math.min(maxBodyChars, maxBodyTokens * 4) - 32);
      const lineSlice = lines[start].slice(0, budgetChars);
      windows.push(`${lineSlice}\n...[TRUNCATED FOR SIZE]...`);
      truncated = true;
      start += 1;
      continue;
    }

    windows.push(current);
    if (end >= lines.length) break;

    const advance = Math.max(1, end - start - overlapLines);
    start += advance;
  }

  return { windows, truncated };
}

/**
 * Renders a file diff and splits it by hunk (and overlapping line windows if a
 * single hunk exceeds the budget) so no trailing hunks are silently dropped (#2359).
 */
export function splitFileIntoBudgetBlocks(input: SplitFileBlocksInput): SplitFileBlocksResult {
  const parsed = parseUnifiedPatch(input.patch);
  const fullRendered = input.sanitizeAndMask(
    renderNumberedLinesWithContext(parsed, {
      contextLines: input.contextLines,
      fullContent: input.content,
      markContext: true,
    }),
  );

  if (!fullRendered || !fullRendered.trim()) {
    return { blocks: [], truncated: false };
  }

  const renderedWithHelpers =
    input.helperContext && input.helperContext.trim().length > 0
      ? `${fullRendered}\n${input.helperContext}`
      : fullRendered;

  const fullBlock = wrapFileBlock(
    input.filename,
    input.language,
    input.framework,
    input.fileContext,
    input.contextHeader,
    renderedWithHelpers,
  );

  if (fitsChunkBudget(fullBlock, input.maxChunkChars, input.maxChunkTokens)) {
    return { blocks: [fullBlock], truncated: false };
  }

  // Fallback without helper context when diff alone fits the chunk budget
  if (renderedWithHelpers !== fullRendered) {
    const diffOnlyBlock = wrapFileBlock(
      input.filename,
      input.language,
      input.framework,
      input.fileContext,
      input.contextHeader,
      fullRendered,
    );
    if (fitsChunkBudget(diffOnlyBlock, input.maxChunkChars, input.maxChunkTokens)) {
      return { blocks: [diffOnlyBlock], truncated: false };
    }
  }

  const wrapperShell = wrapFileBlock(
    input.filename,
    input.language,
    input.framework,
    input.fileContext,
    input.contextHeader,
    "",
    { index: 99, total: 99 },
  );
  const maxBodyChars = Math.max(64, input.maxChunkChars - wrapperShell.length);
  const maxBodyTokens = Math.max(16, input.maxChunkTokens - estimateTextTokens(wrapperShell));

  const hunks = splitPatchIntoHunks(input.patch);
  const renderedUnits: string[] = [];
  let truncated = false;

  const hunkBodies =
    hunks.length > 0
      ? hunks
          .map((h) =>
            input.sanitizeAndMask(
              renderDiffWithContext(h.rawPatch, {
                contextLines: input.contextLines,
                fullContent: input.content,
                markContext: true,
              }),
            ),
          )
          .filter((text) => text.trim().length > 0)
      : [fullRendered];

  for (const unitBody of hunkBodies) {
    if (fitsChunkBudget(unitBody, maxBodyChars, maxBodyTokens)) {
      renderedUnits.push(unitBody);
    } else {
      const split = splitLinesIntoOverlappingWindows(unitBody, maxBodyChars, maxBodyTokens);
      renderedUnits.push(...split.windows);
      if (split.truncated) truncated = true;
    }
  }

  // Pack consecutive hunk units belonging to the same file into combined file segments
  // when multiple small hunks fit together inside one chunk budget.
  const bodyGroups: string[] = [];
  let currentGroup = "";

  for (const unit of renderedUnits) {
    const candidate = currentGroup ? `${currentGroup}\n...\n${unit}` : unit;
    if (currentGroup && !fitsChunkBudget(candidate, maxBodyChars, maxBodyTokens)) {
      bodyGroups.push(currentGroup);
      currentGroup = unit;
    } else {
      currentGroup = candidate;
    }
  }
  if (currentGroup) {
    bodyGroups.push(currentGroup);
  }

  const blocks = bodyGroups.map((body, idx) =>
    wrapFileBlock(
      input.filename,
      input.language,
      input.framework,
      input.fileContext,
      input.contextHeader,
      body,
      bodyGroups.length > 1 ? { index: idx + 1, total: bodyGroups.length } : undefined,
    ),
  );

  return {
    blocks,
    truncated,
    ...(truncated
      ? { truncationReason: "oversized single diff line truncated to fit budget" }
      : {}),
  };
}

/**
 * Greedily packs file/hunk `<file>` blocks into LLM request chunks under both
 * character and estimated token limits.
 */
export function packFileBlocksIntoChunks(
  entries: ReadonlyArray<{ filename: string; blocks: readonly string[] }>,
  maxChunkChars: number,
  maxChunkTokens: number,
): PlannedDiffChunk[] {
  const chunks: PlannedDiffChunk[] = [];
  let currentContent = "";
  let currentFiles = new Set<string>();

  const flush = () => {
    if (currentContent.length === 0) return;
    chunks.push({
      content: currentContent,
      files: Array.from(currentFiles),
    });
    currentContent = "";
    currentFiles = new Set<string>();
  };

  for (const entry of entries) {
    for (const block of entry.blocks) {
      if (!block) continue;
      const combined = currentContent + block;
      if (currentContent.length > 0 && !fitsChunkBudget(combined, maxChunkChars, maxChunkTokens)) {
        flush();
      }
      currentContent += block;
      currentFiles.add(entry.filename);
    }
  }

  flush();
  return chunks;
}

export interface RunWithConcurrencyOptions {
  /** Optional external abort signal to cancel pending/in-flight work early. */
  signal?: AbortSignal;
}

/**
 * Executes async tasks with a strict concurrency cap, preserving input index order
 * in the returned result array and aborting remaining queued work early if a task throws.
 */
export async function runWithConcurrency<T>(
  tasks: ReadonlyArray<(signal: AbortSignal) => Promise<T>>,
  concurrency: number,
  options?: RunWithConcurrencyOptions,
): Promise<T[]> {
  if (tasks.length === 0) return [];
  const limit = Math.max(1, Math.floor(concurrency));
  const results = new Array<T>(tasks.length);
  const controller = new AbortController();
  let nextIndex = 0;
  let stopped = false;
  let firstError: unknown = null;

  const externalSignal = options?.signal;
  const onExternalAbort = () => {
    stopped = true;
    firstError ??= externalSignal?.reason ?? new Error("Operation aborted");
    controller.abort(firstError);
  };

  if (externalSignal) {
    if (externalSignal.aborted) {
      onExternalAbort();
      throw firstError;
    }
    externalSignal.addEventListener("abort", onExternalAbort, { once: true });
  }

  async function worker() {
    for (;;) {
      if (stopped || controller.signal.aborted) return;
      const idx = nextIndex++;
      if (idx >= tasks.length) return;
      try {
        results[idx] = await tasks[idx](controller.signal);
      } catch (err) {
        if (!stopped) {
          stopped = true;
          firstError = err;
          controller.abort(err);
        }
        return;
      }
    }
  }

  try {
    const workerCount = Math.min(limit, tasks.length);
    await Promise.all(Array.from({ length: workerCount }, () => worker()));
  } finally {
    externalSignal?.removeEventListener("abort", onExternalAbort);
  }

  if (stopped && firstError !== null) {
    throw firstError;
  }

  return results;
}

const SEVERITY_RANK: Record<string, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  NONE: 0,
};

const CONFIDENCE_RANK: Record<string, number> = {
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

export interface DeduplicatableFinding {
  type: string;
  severity: string;
  confidence?: string;
  description: string;
  fileLocation: string;
  codeSnippet: string;
  lineStart?: number;
  lineEnd?: number;
  dynamicFingerprint?: string;
  remediation?: string;
}

function normalizeSnippet(snippet: string): string {
  return (snippet || "").replace(/\s+/g, " ").trim().toLowerCase();
}

function findingsAreDuplicate(a: DeduplicatableFinding, b: DeduplicatableFinding): boolean {
  if (a.fileLocation !== b.fileLocation) return false;
  if (a.type.toLowerCase() !== b.type.toLowerCase()) return false;

  if (
    a.dynamicFingerprint &&
    b.dynamicFingerprint &&
    a.dynamicFingerprint === b.dynamicFingerprint
  ) {
    return true;
  }

  const snipA = normalizeSnippet(a.codeSnippet);
  const snipB = normalizeSnippet(b.codeSnippet);

  if (typeof a.lineStart === "number" && typeof b.lineStart === "number") {
    if (a.lineStart !== b.lineStart) return false;
    if (!snipA || !snipB || snipA === snipB || snipA.includes(snipB) || snipB.includes(snipA)) {
      return true;
    }
    return a.description.trim().toLowerCase() === b.description.trim().toLowerCase();
  }

  if (snipA && snipB && snipA === snipB) {
    return true;
  }

  return a.description.trim().toLowerCase() === b.description.trim().toLowerCase();
}

function pickRicherFinding<T extends DeduplicatableFinding>(a: T, b: T): T {
  const sevDiff = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
  if (sevDiff !== 0) return sevDiff > 0 ? b : a;

  const confDiff =
    (CONFIDENCE_RANK[b.confidence ?? ""] ?? 0) - (CONFIDENCE_RANK[a.confidence ?? ""] ?? 0);
  if (confDiff !== 0) return confDiff > 0 ? b : a;

  const remDiff = (b.remediation?.length ?? 0) - (a.remediation?.length ?? 0);
  if (remDiff > 0) return b;

  return a;
}

/**
 * Merges and deduplicates findings produced across overlapping or split diff chunks (#2359).
 */
export function dedupeScanFindings<T extends DeduplicatableFinding>(findings: readonly T[]): T[] {
  const unique: T[] = [];

  for (const candidate of findings) {
    const existingIdx = unique.findIndex((existing) => findingsAreDuplicate(existing, candidate));
    if (existingIdx === -1) {
      unique.push(candidate);
    } else {
      unique[existingIdx] = pickRicherFinding(unique[existingIdx], candidate);
    }
  }

  return unique;
}
