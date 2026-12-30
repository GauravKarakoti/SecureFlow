/**
 * Multi-chunk GitHub Check Run annotation batcher with diff-hunk line clamping
 * and overflow summary builder (#2783).
 */

export type CheckAnnotationLevel = "notice" | "warning" | "failure";

export interface CheckRunAnnotationItem {
  path: string;
  start_line: number;
  end_line: number;
  annotation_level: CheckAnnotationLevel;
  message: string;
  title?: string;
  raw_details?: string;
}

export interface ChunkCheckRunAnnotationsOptions {
  batchSize?: number;
  maxTotalAnnotations?: number;
  hunkRangesByFile?: ReadonlyMap<string, ReadonlyArray<{ start: number; end: number }>>;
}

export interface ChunkedCheckRunAnnotations {
  batches: CheckRunAnnotationItem[][];
  totalIncluded: number;
  overflowCount: number;
  overflowSummary: string | null;
}

const LEVEL_PRIORITY: Record<CheckAnnotationLevel, number> = {
  failure: 3,
  warning: 2,
  notice: 1,
};

export function clampAnnotationLineRange<T extends CheckRunAnnotationItem>(
  annotation: T,
  hunkRanges?: ReadonlyArray<{ start: number; end: number }>,
): T | null {
  const path = annotation.path?.trim().replace(/\\/g, "/");
  if (!path) return null;

  let startLine = Math.max(
    1,
    Math.floor(Number.isFinite(annotation.start_line) ? annotation.start_line : 1),
  );
  let endLine = Math.max(
    startLine,
    Math.floor(Number.isFinite(annotation.end_line) ? annotation.end_line : startLine),
  );

  if (hunkRanges && hunkRanges.length > 0) {
    // Pick nearest hunk containing or closest to startLine
    let best = hunkRanges[0]!;
    let bestDist = Infinity;
    for (const r of hunkRanges) {
      if (startLine >= r.start && startLine <= r.end) {
        best = r;
        bestDist = 0;
        break;
      }
      const dist = Math.min(Math.abs(startLine - r.start), Math.abs(startLine - r.end));
      if (dist < bestDist) {
        bestDist = dist;
        best = r;
      }
    }
    startLine = Math.min(Math.max(startLine, best.start), best.end);
    endLine = Math.min(Math.max(endLine, startLine), best.end);
  }

  return {
    ...annotation,
    path,
    start_line: startLine,
    end_line: endLine,
  };
}

export function chunkCheckRunAnnotations<T extends CheckRunAnnotationItem>(
  annotations: readonly T[],
  options: ChunkCheckRunAnnotationsOptions = {},
): ChunkedCheckRunAnnotations {
  const batchSize = Math.max(1, Math.min(50, Math.floor(options.batchSize ?? 50)));
  const maxTotal =
    typeof options.maxTotalAnnotations === "number" && options.maxTotalAnnotations > 0
      ? Math.floor(options.maxTotalAnnotations)
      : Infinity;

  const clamped: T[] = [];
  for (const item of annotations) {
    const ranges = options.hunkRangesByFile?.get(item.path);
    const fixed = clampAnnotationLineRange(item, ranges);
    if (fixed) clamped.push(fixed);
  }

  clamped.sort((a, b) => LEVEL_PRIORITY[b.annotation_level] - LEVEL_PRIORITY[a.annotation_level]);

  const included = Number.isFinite(maxTotal) ? clamped.slice(0, maxTotal) : clamped;
  const overflow = Number.isFinite(maxTotal) ? clamped.slice(maxTotal) : [];

  const batches: T[][] = [];
  for (let i = 0; i < included.length; i += batchSize) {
    batches.push(included.slice(i, i + batchSize));
  }

  let overflowSummary: string | null = null;
  if (overflow.length > 0) {
    const counts = { failure: 0, warning: 0, notice: 0 };
    for (const o of overflow) counts[o.annotation_level] += 1;
    overflowSummary = `⚠️ ${overflow.length} additional annotation(s) omitted due to Check Run limit (${counts.failure} failure, ${counts.warning} warning, ${counts.notice} notice).`;
  }

  return {
    batches,
    totalIncluded: included.length,
    overflowCount: overflow.length,
    overflowSummary,
  };
}
