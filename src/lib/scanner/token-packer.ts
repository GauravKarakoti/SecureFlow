/**
 * Deterministic LLM token-budget estimator and adaptive hunk-priority packer (#2696).
 */

export interface DiffHunkInput {
  file: string;
  startLine: number;
  content: string;
  isNewFile?: boolean;
}

export interface ScoredDiffHunk extends DiffHunkInput {
  estimatedTokens: number;
  relevanceScore: number;
}

export interface TokenPackOptions {
  maxTokens: number;
  reserveTokens?: number;
}

export interface TokenPackResult {
  packed: ScoredDiffHunk[];
  skipped: ScoredDiffHunk[];
  totalTokensUsed: number;
  availableTokens: number;
  truncated: boolean;
}

const HIGH_RISK_PATH_RE =
  /(?:auth|login|session|token|jwt|crypto|secret|key|sql|db|query|exec|shell|admin|middleware|permission|rbac|webhook)/i;

const HIGH_RISK_CODE_RE =
  /(?:eval\s*\(|exec(?:Sync)?\s*\(|spawn(?:Sync)?\s*\(|innerHTML|dangerouslySetInnerHTML|SELECT\s+.*\s+FROM|password|secret|private[_-]?key|jwt\.verify|createCipher|Math\.random)/i;

const LOW_SIGNAL_PATH_RE =
  /(?:\.test\.|\.spec\.|__tests__|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|\.md$)/i;

export function estimateTokenCount(text: string): number {
  if (!text) return 0;
  // Deterministic 4-char heuristic + small framing overhead per chunk
  return Math.max(1, Math.ceil(text.length / 4));
}

export function scoreHunkSecurityRelevance(
  file: string,
  content: string,
  isNewFile = false,
): number {
  let score = 10;

  if (HIGH_RISK_PATH_RE.test(file)) score += 35;
  if (HIGH_RISK_CODE_RE.test(content)) score += 40;
  if (isNewFile) score += 5;
  if (LOW_SIGNAL_PATH_RE.test(file)) score -= 8;

  return Math.max(1, score);
}

export function packDiffHunksWithinBudget(
  hunks: DiffHunkInput[],
  options: TokenPackOptions,
): TokenPackResult {
  const maxTokens = Math.max(0, Math.floor(options.maxTokens));
  const reserveTokens = Math.max(0, Math.floor(options.reserveTokens ?? 0));
  const availableTokens = Math.max(0, maxTokens - reserveTokens);

  const scored: ScoredDiffHunk[] = hunks.map((h) => ({
    ...h,
    estimatedTokens: estimateTokenCount(h.content) + estimateTokenCount(h.file) + 6,
    relevanceScore: scoreHunkSecurityRelevance(h.file, h.content, h.isNewFile),
  }));

  scored.sort(
    (a, b) =>
      b.relevanceScore - a.relevanceScore ||
      a.file.localeCompare(b.file) ||
      a.startLine - b.startLine,
  );

  const packed: ScoredDiffHunk[] = [];
  const skipped: ScoredDiffHunk[] = [];
  let totalTokensUsed = 0;

  for (const hunk of scored) {
    if (totalTokensUsed + hunk.estimatedTokens <= availableTokens) {
      packed.push(hunk);
      totalTokensUsed += hunk.estimatedTokens;
    } else {
      skipped.push(hunk);
    }
  }

  return {
    packed,
    skipped,
    totalTokensUsed,
    availableTokens,
    truncated: skipped.length > 0,
  };
}
