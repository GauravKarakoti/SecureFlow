export interface MinifiedBundleAnalysis {
  likelyMinified: boolean;
  maxLineLength: number;
  avgLineLength: number;
  punctuationDensity: number;
  reason: string;
}

const MINIFIED_FILENAME_RE = /(?:\.min\.(?:js|mjs|cjs|css)|\.bundle\.(?:js|css)|(?:^|\/)dist\/)/i;

/**
 * Classifies whether a file/patch looks like a minified or machine-generated bundle
 * based on filename hints, line lengths, and punctuation density.
 */
export function detectMinifiedBundleCharacteristics(
  content: string,
  filename: string = "",
): MinifiedBundleAnalysis {
  if (!content) {
    return {
      likelyMinified: MINIFIED_FILENAME_RE.test(filename),
      maxLineLength: 0,
      avgLineLength: 0,
      punctuationDensity: 0,
      reason: "Empty content.",
    };
  }

  const lines = content
    .replace(/\r\n/g, "\n")
    .split("\n")
    .filter((l) => l.length > 0);
  if (lines.length === 0) {
    return {
      likelyMinified: false,
      maxLineLength: 0,
      avgLineLength: 0,
      punctuationDensity: 0,
      reason: "No non-empty lines.",
    };
  }

  let totalLen = 0;
  let maxLineLength = 0;
  let punctCount = 0;

  for (const line of lines) {
    totalLen += line.length;
    if (line.length > maxLineLength) maxLineLength = line.length;
    const sample = line.slice(0, 4000);
    const matches = sample.match(/[;{},()]/g);
    if (matches) punctCount += matches.length;
  }

  const sampledChars = Math.min(totalLen, lines.length * 4000);
  const avgLineLength = Math.round(totalLen / lines.length);
  const punctuationDensity = sampledChars > 0 ? Number((punctCount / sampledChars).toFixed(4)) : 0;

  const isMinifiedExt = MINIFIED_FILENAME_RE.test(filename);
  const hasExtremeLine = maxLineLength >= 1_500;
  const denseSingleLine = maxLineLength >= 500 && punctuationDensity >= 0.06;

  const likelyMinified = isMinifiedExt || hasExtremeLine || denseSingleLine;
  const reason = hasExtremeLine
    ? `Extreme line length (${maxLineLength} chars) matches minified/generated code.`
    : denseSingleLine
      ? `Long lines (${maxLineLength} chars) with high delimiter density (${punctuationDensity}) indicate minification.`
      : isMinifiedExt
        ? `Filename "${filename}" matches minified/bundle artifact pattern.`
        : "Normal human-authored source formatting.";

  return {
    likelyMinified,
    maxLineLength,
    avgLineLength,
    punctuationDensity,
    reason,
  };
}

/**
 * Slices an oversized single line cleanly on delimiter boundaries (`;`, `}`, `,`, `)`)
 * into bounded segments so regex/preview passes never exceed length caps.
 */
export function sliceOversizedCodeLine(
  line: string,
  maxSliceLength: number = 512,
  maxSlices: number = 8,
): string[] {
  const limit = Math.max(32, Math.floor(maxSliceLength));
  const sliceCap = Math.max(1, Math.floor(maxSlices));
  if (!line) return [];
  if (line.length <= limit) return [line];

  const slices: string[] = [];
  let cursor = 0;

  while (cursor < line.length && slices.length < sliceCap) {
    if (line.length - cursor <= limit) {
      slices.push(line.slice(cursor));
      break;
    }

    const window = line.slice(cursor, cursor + limit);
    let splitAt = -1;
    for (let i = window.length - 1; i >= Math.floor(limit * 0.5); i--) {
      const ch = window[i];
      if (ch === ";" || ch === "}" || ch === "," || ch === ")") {
        splitAt = i + 1;
        break;
      }
    }

    const takeLen = splitAt > 0 ? splitAt : limit;
    slices.push(line.slice(cursor, cursor + takeLen));
    cursor += takeLen;
  }

  return slices;
}

/**
 * Truncates a multi-line code hunk within `maxChars` while preferring syntactically
 * balanced brace boundaries (`braceDepth === 0`) or complete line breaks.
 */
export function extractAstBalancedSubHunk(
  content: string,
  maxChars: number,
): { content: string; truncated: boolean; balancedBoundary: boolean } {
  const budget = Math.max(1, Math.floor(maxChars));
  if (content.length <= budget) {
    return { content, truncated: false, balancedBoundary: true };
  }

  const lines = content.split("\n");
  let braceDepth = 0;
  let inSingle = false;
  let inDouble = false;
  let inBacktick = false;
  let accumulatedLen = 0;
  let lastLineEndIdx = -1;
  let lastBalancedLineIdx = -1;

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const line = lines[lineIdx]!;
    const addedLen = line.length + (lineIdx > 0 ? 1 : 0);
    if (accumulatedLen + addedLen > budget) {
      break;
    }

    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      const prev = i > 0 ? line[i - 1] : "";
      if (prev === "\\") continue;

      if (ch === "'" && !inDouble && !inBacktick) inSingle = !inSingle;
      else if (ch === '"' && !inSingle && !inBacktick) inDouble = !inDouble;
      else if (ch === "`" && !inSingle && !inDouble) inBacktick = !inBacktick;
      else if (!inSingle && !inDouble && !inBacktick) {
        if (ch === "{") braceDepth += 1;
        else if (ch === "}") braceDepth = Math.max(0, braceDepth - 1);
      }
    }

    accumulatedLen += addedLen;
    lastLineEndIdx = lineIdx;
    if (braceDepth === 0 && !inSingle && !inDouble && !inBacktick) {
      lastBalancedLineIdx = lineIdx;
    }
  }

  if (lastBalancedLineIdx >= 0) {
    return {
      content: lines.slice(0, lastBalancedLineIdx + 1).join("\n"),
      truncated: true,
      balancedBoundary: true,
    };
  }

  if (lastLineEndIdx >= 0) {
    return {
      content: lines.slice(0, lastLineEndIdx + 1).join("\n"),
      truncated: true,
      balancedBoundary: false,
    };
  }

  const slices = sliceOversizedCodeLine(content, budget, 1);
  return {
    content: slices[0] ?? content.slice(0, budget),
    truncated: true,
    balancedBoundary: false,
  };
}
