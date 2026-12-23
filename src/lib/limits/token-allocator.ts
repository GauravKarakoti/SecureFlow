export type FileRiskTier = "HIGH_RISK" | "STANDARD" | "LOW_PRIORITY";

export interface CandidateDiffFile {
  filePath: string;
  estimatedTokens: number;
}

export interface AllocatedDiffFile extends CandidateDiffFile {
  riskTier: FileRiskTier;
  riskWeight: number;
  allocatedTokens: number;
  truncated: boolean;
}

export interface DeferredDiffFile extends CandidateDiffFile {
  riskTier: FileRiskTier;
  reason: "EXCEEDS_EFFECTIVE_BUDGET" | "ZERO_BUDGET";
}

export interface TokenAllocationPlan {
  effectiveBudget: number;
  reservedTokens: number;
  remainingAfterAllocation: number;
  nearQuotaWarning: boolean;
  includedFiles: AllocatedDiffFile[];
  deferredFiles: DeferredDiffFile[];
}

const HIGH_RISK_PATH_RE =
  /(?:^|\/)(?:auth|security|crypto|iam|jwt|oauth|webhook|payment|billing|db|sql|api|middleware)(?:\/|\.|_|-|$)/i;
const LOW_PRIORITY_PATH_RE =
  /(?:\.test\.|\.spec\.|__tests__|__snapshots__|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|\.md$|\.txt$|docs\/)/i;

export function classifyFileRiskWeight(filePath: string): {
  riskTier: FileRiskTier;
  riskWeight: number;
} {
  const normalized = filePath.replace(/\\/g, "/");
  if (LOW_PRIORITY_PATH_RE.test(normalized)) {
    return { riskTier: "LOW_PRIORITY", riskWeight: 10 };
  }
  if (HIGH_RISK_PATH_RE.test(normalized)) {
    return { riskTier: "HIGH_RISK", riskWeight: 100 };
  }
  return { riskTier: "STANDARD", riskWeight: 50 };
}

/**
 * Allocates LLM diff tokens across candidate files weighted by path security
 * sensitivity within `min(modelContextLimit, remainingTenantBudget)`,
 * truncating oversized high-risk files and deferring low-priority files.
 */
export function planRiskWeightedTokenAllocation(input: {
  files: readonly CandidateDiffFile[];
  modelContextLimit: number;
  remainingTenantBudget: number;
  warningRatio?: number;
  minTruncatedTokens?: number;
}): TokenAllocationPlan {
  const effectiveBudget = Math.max(
    0,
    Math.min(Math.floor(input.modelContextLimit), Math.floor(input.remainingTenantBudget)),
  );
  const warningRatio = Math.min(1, Math.max(0.1, input.warningRatio ?? 0.85));
  const minTruncatedTokens = Math.max(50, input.minTruncatedTokens ?? 200);

  if (input.files.length === 0) {
    return {
      effectiveBudget,
      reservedTokens: 0,
      remainingAfterAllocation: effectiveBudget,
      nearQuotaWarning: false,
      includedFiles: [],
      deferredFiles: [],
    };
  }

  const scored = input.files
    .map((f) => {
      const tokens = Math.max(0, Math.floor(f.estimatedTokens));
      const { riskTier, riskWeight } = classifyFileRiskWeight(f.filePath);
      return {
        filePath: f.filePath,
        estimatedTokens: tokens,
        riskTier,
        riskWeight,
      };
    })
    .sort(
      (a, b) =>
        b.riskWeight - a.riskWeight ||
        a.estimatedTokens - b.estimatedTokens ||
        a.filePath.localeCompare(b.filePath),
    );

  let remaining = effectiveBudget;
  let reservedTokens = 0;
  const includedFiles: AllocatedDiffFile[] = [];
  const deferredFiles: DeferredDiffFile[] = [];

  for (const file of scored) {
    if (effectiveBudget === 0 || remaining <= 0) {
      deferredFiles.push({
        filePath: file.filePath,
        estimatedTokens: file.estimatedTokens,
        riskTier: file.riskTier,
        reason: effectiveBudget === 0 ? "ZERO_BUDGET" : "EXCEEDS_EFFECTIVE_BUDGET",
      });
      continue;
    }

    if (file.estimatedTokens <= remaining) {
      includedFiles.push({
        ...file,
        allocatedTokens: file.estimatedTokens,
        truncated: false,
      });
      reservedTokens += file.estimatedTokens;
      remaining -= file.estimatedTokens;
    } else if (file.riskTier === "HIGH_RISK" && remaining >= minTruncatedTokens) {
      includedFiles.push({
        ...file,
        allocatedTokens: remaining,
        truncated: true,
      });
      reservedTokens += remaining;
      remaining = 0;
    } else {
      deferredFiles.push({
        filePath: file.filePath,
        estimatedTokens: file.estimatedTokens,
        riskTier: file.riskTier,
        reason: "EXCEEDS_EFFECTIVE_BUDGET",
      });
    }
  }

  const nearQuotaWarning =
    effectiveBudget > 0 && reservedTokens / effectiveBudget >= warningRatio;

  return {
    effectiveBudget,
    reservedTokens,
    remainingAfterAllocation: remaining,
    nearQuotaWarning,
    includedFiles,
    deferredFiles,
  };
}
