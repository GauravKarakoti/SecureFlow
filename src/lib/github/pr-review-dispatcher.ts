import type { CheckAnnotation } from "@/lib/github/code-scanning";
import { severityRank } from "@/lib/severity";
import {
  batchCheckAnnotations,
  type BatchedAnnotationsResult,
} from "./check-annotation-batcher";
import {
  routeSecurityReviewers,
  type ReviewerRoutingResult,
} from "./reviewer-router";

export interface DispatchableFinding {
  path: string;
  line: number;
  endLine?: number;
  severity: string;
  title: string;
  message: string;
  confidence?: number;
}

export interface PrepareCheckRunAndReviewerInput {
  findings: readonly DispatchableFinding[];
  changedPaths?: readonly string[];
  codeOwnersText?: string;
  excludeAuthor?: string;
  fallbackReviewers?: readonly string[];
  maxTotalAnnotations?: number;
  maxBatchSize?: number;
  maxReviewers?: number;
}

export interface CheckRunAndReviewerPlan {
  annotations: BatchedAnnotationsResult;
  reviewerRouting: ReviewerRoutingResult;
  prioritizedFindingsCount: number;
}

function toAnnotationLevel(severity: string): CheckAnnotation["annotation_level"] {
  const upper = severity.trim().toUpperCase();
  if (upper === "CRITICAL" || upper === "HIGH") return "failure";
  if (upper === "MEDIUM") return "warning";
  return "notice";
}

/**
 * Prioritizes findings by severity and confidence, chunks Check Run annotations
 * into <=50-item GitHub API batches, and routes deduplicated CODEOWNERS
 * security reviewers excluding the PR author.
 */
export function prepareCheckRunAndReviewerPlan(
  input: PrepareCheckRunAndReviewerInput,
): CheckRunAndReviewerPlan {
  const sortedFindings = [...input.findings].sort((a, b) => {
    const rankDiff = severityRank(a.severity) - severityRank(b.severity);
    if (rankDiff !== 0) return rankDiff;
    return (b.confidence ?? 0) - (a.confidence ?? 0);
  });

  const rawAnnotations: CheckAnnotation[] = sortedFindings.map((f) => ({
    path: f.path,
    start_line: Math.max(1, f.line),
    end_line: Math.max(Math.max(1, f.line), f.endLine ?? f.line),
    annotation_level: toAnnotationLevel(f.severity),
    title: `[${f.severity.toUpperCase()}] ${f.title}`,
    message: f.message,
  }));

  const annotations = batchCheckAnnotations(rawAnnotations, {
    maxBatchSize: input.maxBatchSize,
    maxTotalAnnotations: input.maxTotalAnnotations,
  });

  const paths = Array.from(
    new Set([
      ...(input.changedPaths ?? []),
      ...sortedFindings.map((f) => f.path),
    ].filter(Boolean)),
  );

  const reviewerRouting = routeSecurityReviewers({
    filePaths: paths,
    codeOwnersText: input.codeOwnersText,
    excludeAuthor: input.excludeAuthor,
    fallbackReviewers: input.fallbackReviewers,
    maxReviewers: input.maxReviewers,
  });

  return {
    annotations,
    reviewerRouting,
    prioritizedFindingsCount: sortedFindings.length,
  };
}
