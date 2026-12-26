import { maskFindingText } from "@/lib/armor/secret-masking";
import type { CheckAnnotation } from "@/lib/scanner/check-run";
import { sanitizeModelCommentMarkdown } from "./sanitize-comment-markdown";

export const GITHUB_MAX_ANNOTATIONS_PER_BATCH = 50;
export const GITHUB_MAX_SUMMARY_BYTES = 65_535;

export interface BatchedAnnotationsResult {
  batches: CheckAnnotation[][];
  totalAnnotations: number;
  overflowCount: number;
  overflowNotice: string | null;
}

const LEVEL_PRIORITY: Record<CheckAnnotation["annotation_level"], number> = {
  failure: 0,
  warning: 1,
  notice: 2,
};

export function maskAnnotationText(text: string): string {
  return maskFindingText(text).replace(
    /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b/g,
    (m) => `${m.slice(0, 4)}...[MASKED]`,
  );
}

export function sanitizeCheckAnnotation(raw: CheckAnnotation): CheckAnnotation {
  const cleanPath =
    raw.path
      .replace(/\\/g, "/")
      .replace(/^(?:\.\/|\/)+/, "")
      .trim() || "unknown";
  const startLine = Math.max(1, Math.floor(raw.start_line || 1));
  const endLine = Math.max(startLine, Math.floor(raw.end_line || startLine));

  return {
    ...raw,
    path: cleanPath,
    start_line: startLine,
    end_line: endLine,
    message: maskAnnotationText(raw.message || "Security finding detected"),
    ...(raw.title ? { title: maskAnnotationText(raw.title).slice(0, 255) } : {}),
  };
}

export function batchCheckAnnotations(
  annotations: readonly CheckAnnotation[],
  options: { maxBatchSize?: number; maxTotalAnnotations?: number } = {},
): BatchedAnnotationsResult {
  if (!Array.isArray(annotations) || annotations.length === 0) {
    return {
      batches: [],
      totalAnnotations: 0,
      overflowCount: 0,
      overflowNotice: null,
    };
  }

  const maxBatchSize = Math.max(
    1,
    Math.min(50, Math.floor(options.maxBatchSize ?? GITHUB_MAX_ANNOTATIONS_PER_BATCH)),
  );
  const maxTotal =
    typeof options.maxTotalAnnotations === "number"
      ? Math.max(1, Math.floor(options.maxTotalAnnotations))
      : annotations.length;

  const sorted = annotations.map(sanitizeCheckAnnotation).sort((a, b) => {
    return LEVEL_PRIORITY[a.annotation_level] - LEVEL_PRIORITY[b.annotation_level];
  });

  const kept = sorted.slice(0, maxTotal);
  const overflowCount = Math.max(0, sorted.length - kept.length);

  const batches: CheckAnnotation[][] = [];
  for (let i = 0; i < kept.length; i += maxBatchSize) {
    batches.push(kept.slice(i, i + maxBatchSize));
  }

  return {
    batches,
    totalAnnotations: kept.length,
    overflowCount,
    overflowNotice:
      overflowCount > 0
        ? `${overflowCount} lower-priority annotation(s) omitted due to GitHub Check Run limits.`
        : null,
  };
}

export function truncateSummaryToBudget(
  summary: string,
  maxBytes: number = GITHUB_MAX_SUMMARY_BYTES,
): string {
  if (Buffer.byteLength(summary, "utf8") <= maxBytes) return summary;
  const suffix = "\n\n*...summary truncated to fit GitHub Check Run 64KB limit.*";
  const budget = Math.max(0, maxBytes - Buffer.byteLength(suffix, "utf8"));
  let cut = summary.slice(0, budget);
  while (Buffer.byteLength(cut, "utf8") > budget && cut.length > 0) {
    cut = cut.slice(0, -1);
  }
  return cut + suffix;
}

export function partitionCheckAnnotationsWithBudget(
  annotations: readonly CheckAnnotation[],
  options: { maxBatchSize?: number; maxTotalAnnotations?: number } = {},
): BatchedAnnotationsResult {
  const sanitized = annotations.map((a) => ({
    ...a,
    message: sanitizeModelCommentMarkdown(a.message),
    ...(a.title ? { title: sanitizeModelCommentMarkdown(a.title) } : {}),
  }));
  return batchCheckAnnotations(sanitized, options);
}
