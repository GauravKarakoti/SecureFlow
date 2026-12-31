export interface PlannedCodemodSpanEdit {
  findingId: string;
  startOffset: number;
  endOffset: number;
  replacement: string;
  priority?: number;
}

export interface SkippedCodemodEdit {
  findingId: string;
  startOffset: number;
  endOffset: number;
  reason: "OVERLAPPING_CODEMOD_SKIPPED" | "INVALID_SPAN";
  overlapsWithFindingId?: string;
}

export interface CodemodBatchPlanResult {
  patchedContent: string;
  appliedFindingIds: string[];
  skippedEdits: SkippedCodemodEdit[];
  removedDuplicateImports: string[];
}

export interface DelimiterMismatchDiagnostic {
  reason: "UNEXPECTED_CLOSING" | "MISMATCHED_CLOSING" | "UNCLOSED_OPENING" | "UNCLOSED_STRING";
  expected?: string;
  found?: string;
  offset: number;
}

export interface SyntaxIntegrityResult {
  valid: boolean;
  balanced: boolean;
  unclosedCount: number;
  mismatchCount: number;
  duplicateImports: string[];
  diagnostics: DelimiterMismatchDiagnostic[];
  reason?: string;
}

const IMPORT_LINE_RE =
  /^(?:import\s+(?:type\s+)?[\s\S]+?\s+from\s+["'][^"']+["']\s*;?|import\s+["'][^"']+["']\s*;?|import\s+[a-zA-Z_][a-zA-Z0-9_.]*|from\s+[a-zA-Z_][a-zA-Z0-9_.]*\s+import\s+.+)$/;

/**
 * Removes duplicate identical single-line ES/Python import declarations while
 * preserving order and first-occurrence placement.
 */
export function deduplicateModuleImports(content: string): {
  content: string;
  removedDuplicateImports: string[];
} {
  const hasTrailingNewline = content.endsWith("\n");
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  if (hasTrailingNewline) {
    lines.pop();
  }

  const seen = new Set<string>();
  const kept: string[] = [];
  const removedDuplicateImports: string[] = [];

  for (const line of lines) {
    const trimmed = line.trim();
    if (IMPORT_LINE_RE.test(trimmed)) {
      const normalized = trimmed.replace(/;+$/, "").replace(/\s+/g, " ");
      if (seen.has(normalized)) {
        removedDuplicateImports.push(trimmed);
        continue;
      }
      seen.add(normalized);
    }
    kept.push(line);
  }

  const rebuilt = kept.join("\n") + (hasTrailingNewline && kept.length > 0 ? "\n" : "");
  return {
    content: rebuilt,
    removedDuplicateImports,
  };
}

/**
 * Orders non-overlapping codemod span edits by `(startOffset asc, priority desc)`,
 * rejects conflicting overlapping spans cleanly, applies surviving edits from bottom
 * to top so offsets never drift, and deduplicates injected imports.
 */
export function planNonOverlappingCodemodEdits(
  source: string,
  edits: readonly PlannedCodemodSpanEdit[],
): CodemodBatchPlanResult {
  const validCandidates: Array<PlannedCodemodSpanEdit & { normalizedPriority: number }> = [];
  const skippedEdits: SkippedCodemodEdit[] = [];

  for (const edit of edits) {
    if (
      !Number.isInteger(edit.startOffset) ||
      !Number.isInteger(edit.endOffset) ||
      edit.startOffset < 0 ||
      edit.endOffset < edit.startOffset ||
      edit.endOffset > source.length
    ) {
      skippedEdits.push({
        findingId: edit.findingId,
        startOffset: edit.startOffset,
        endOffset: edit.endOffset,
        reason: "INVALID_SPAN",
      });
      continue;
    }
    validCandidates.push({
      ...edit,
      normalizedPriority:
        typeof edit.priority === "number" && Number.isFinite(edit.priority) ? edit.priority : 0,
    });
  }

  validCandidates.sort(
    (a, b) =>
      a.startOffset - b.startOffset ||
      b.normalizedPriority - a.normalizedPriority ||
      a.endOffset - b.endOffset ||
      a.findingId.localeCompare(b.findingId),
  );

  const accepted: Array<PlannedCodemodSpanEdit & { normalizedPriority: number }> = [];
  for (const candidate of validCandidates) {
    const prev = accepted[accepted.length - 1];
    if (prev && candidate.startOffset < prev.endOffset) {
      if (candidate.normalizedPriority > prev.normalizedPriority) {
        // Replace strictly lower-priority overlapping span only if non-colliding with earlier accepted span
        const beforePrev = accepted[accepted.length - 2];
        if (!beforePrev || candidate.startOffset >= beforePrev.endOffset) {
          accepted.pop();
          skippedEdits.push({
            findingId: prev.findingId,
            startOffset: prev.startOffset,
            endOffset: prev.endOffset,
            reason: "OVERLAPPING_CODEMOD_SKIPPED",
            overlapsWithFindingId: candidate.findingId,
          });
          accepted.push(candidate);
          continue;
        }
      }

      skippedEdits.push({
        findingId: candidate.findingId,
        startOffset: candidate.startOffset,
        endOffset: candidate.endOffset,
        reason: "OVERLAPPING_CODEMOD_SKIPPED",
        overlapsWithFindingId: prev.findingId,
      });
      continue;
    }
    accepted.push(candidate);
  }

  // Apply bottom-up (`startOffset desc`) so earlier character offsets remain invariant.
  const descending = [...accepted].sort((a, b) => b.startOffset - a.startOffset);
  let patched = source;
  for (const edit of descending) {
    patched = patched.slice(0, edit.startOffset) + edit.replacement + patched.slice(edit.endOffset);
  }

  const deduped = deduplicateModuleImports(patched);
  return {
    patchedContent: deduped.content,
    appliedFindingIds: accepted.map((e) => e.findingId),
    skippedEdits,
    removedDuplicateImports: deduped.removedDuplicateImports,
  };
}

function inspectDelimiterBalance(
  source: string,
  isPython: boolean,
): {
  balanced: boolean;
  unclosedCount: number;
  mismatchCount: number;
  diagnostics: DelimiterMismatchDiagnostic[];
} {
  const stack: Array<{ ch: string; expected: string; offset: number }> = [];
  const diagnostics: DelimiterMismatchDiagnostic[] = [];
  const pairs: Record<string, string> = { "{": "}", "(": ")", "[": "]" };
  const closingToOpening: Record<string, string> = { "}": "{", ")": "(", "]": "[" };

  let mode:
    "code" | "single" | "double" | "template" | "line_comment" | "block_comment" | "py_triple" =
    "code";
  let pyTripleDelim = "";
  const templateBraceDepths: number[] = [];

  for (let i = 0; i < source.length; i += 1) {
    const ch = source[i]!;
    const next = source[i + 1] ?? "";

    if (mode === "line_comment") {
      if (ch === "\n") mode = "code";
      continue;
    }
    if (mode === "block_comment") {
      if (ch === "*" && next === "/") {
        mode = "code";
        i += 1;
      }
      continue;
    }
    if (mode === "py_triple") {
      if (source.slice(i, i + 3) === pyTripleDelim) {
        mode = "code";
        i += 2;
      }
      continue;
    }
    if (mode === "single" || mode === "double") {
      if (ch === "\\") {
        i += 1;
        continue;
      }
      const quote = mode === "single" ? "'" : '"';
      if (ch === quote || ch === "\n") {
        if (ch === "\n") {
          diagnostics.push({ reason: "UNCLOSED_STRING", offset: i });
        }
        mode = "code";
      }
      continue;
    }
    if (mode === "template") {
      if (ch === "\\") {
        i += 1;
        continue;
      }
      if (ch === "`") {
        mode = "code";
        continue;
      }
      if (ch === "$" && next === "{") {
        templateBraceDepths.push(stack.length);
        stack.push({ ch: "{", expected: "}", offset: i + 1 });
        mode = "code";
        i += 1;
      }
      continue;
    }

    // Code state
    if (!isPython && ch === "/" && next === "/") {
      mode = "line_comment";
      i += 1;
      continue;
    }
    if (!isPython && ch === "/" && next === "*") {
      mode = "block_comment";
      i += 1;
      continue;
    }
    if (isPython && ch === "#") {
      mode = "line_comment";
      continue;
    }
    if (isPython && (source.slice(i, i + 3) === '"""' || source.slice(i, i + 3) === "'''")) {
      pyTripleDelim = source.slice(i, i + 3);
      mode = "py_triple";
      i += 2;
      continue;
    }
    if (ch === "'") {
      mode = "single";
      continue;
    }
    if (ch === '"') {
      mode = "double";
      continue;
    }
    if (!isPython && ch === "`") {
      mode = "template";
      continue;
    }

    if (pairs[ch]) {
      stack.push({ ch, expected: pairs[ch]!, offset: i });
      continue;
    }

    if (closingToOpening[ch]) {
      const top = stack[stack.length - 1];
      if (!top) {
        diagnostics.push({ reason: "UNEXPECTED_CLOSING", found: ch, offset: i });
      } else if (top.expected !== ch) {
        diagnostics.push({
          reason: "MISMATCHED_CLOSING",
          expected: top.expected,
          found: ch,
          offset: i,
        });
      } else {
        stack.pop();
        if (
          ch === "}" &&
          templateBraceDepths.length > 0 &&
          stack.length === templateBraceDepths[templateBraceDepths.length - 1]
        ) {
          templateBraceDepths.pop();
          mode = "template";
        }
      }
    }
  }

  if (mode === "single" || mode === "double" || mode === "template" || mode === "py_triple") {
    diagnostics.push({ reason: "UNCLOSED_STRING", offset: source.length });
  }
  for (const unclosed of stack) {
    diagnostics.push({
      reason: "UNCLOSED_OPENING",
      expected: unclosed.expected,
      found: unclosed.ch,
      offset: unclosed.offset,
    });
  }

  const mismatchCount = diagnostics.filter(
    (d) =>
      d.reason === "UNEXPECTED_CLOSING" ||
      d.reason === "MISMATCHED_CLOSING" ||
      d.reason === "UNCLOSED_STRING",
  ).length;

  return {
    balanced: diagnostics.length === 0,
    unclosedCount: stack.length,
    mismatchCount,
    diagnostics,
  };
}

/**
 * Verifies post-codemod syntax delimiter balance across `{ }`, `( )`, `[ ]`
 * (ignoring braces inside strings, templates, and comments) and checks for
 * duplicate injected imports prior to committing an autofix branch.
 */
export function verifyPatchedSyntaxIntegrity(
  beforeContent: string,
  afterContent: string,
  filePath: string,
): SyntaxIntegrityResult {
  const isPython = /\.pyw?$/i.test(filePath.trim());
  const beforeCheck = inspectDelimiterBalance(beforeContent, isPython);
  const afterCheck = inspectDelimiterBalance(afterContent, isPython);

  // Detect duplicate imports without modifying content
  const dedupInspect = deduplicateModuleImports(afterContent);
  const introducedRegression =
    !afterCheck.balanced &&
    (beforeCheck.balanced ||
      afterCheck.unclosedCount > beforeCheck.unclosedCount ||
      afterCheck.mismatchCount > beforeCheck.mismatchCount);

  return {
    valid: !introducedRegression,
    balanced: afterCheck.balanced,
    unclosedCount: afterCheck.unclosedCount,
    mismatchCount: afterCheck.mismatchCount,
    duplicateImports: dedupInspect.removedDuplicateImports,
    diagnostics: afterCheck.diagnostics,
    reason: introducedRegression
      ? `Patched file '${filePath}' introduced syntax delimiter corruption (${afterCheck.diagnostics[0]?.reason ?? "UNBALANCED"}).`
      : undefined,
  };
}
