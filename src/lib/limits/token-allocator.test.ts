import { describe, expect, it } from "vitest";
import { allocateScanTokenBudget } from "./token-budget";

describe("token-allocator", () => {
  it("prioritizes security-sensitive files over tests/docs under tight budgets and sets nearQuotaWarning", () => {
    const plan = allocateScanTokenBudget({
      modelContextLimit: 1200,
      remainingTenantBudget: 1000,
      files: [
        { filePath: "docs/README.md", estimatedTokens: 400 },
        { filePath: "src/lib/auth/session.test.ts", estimatedTokens: 400 },
        { filePath: "src/lib/auth/login.ts", estimatedTokens: 500 },
        { filePath: "src/app/api/webhooks/route.ts", estimatedTokens: 400 },
      ],
    });

    expect(plan.effectiveBudget).toBe(1000);
    expect(plan.reservedTokens).toBe(900);
    expect(plan.nearQuotaWarning).toBe(true); // 900/1000 = 90% >= 85%
    expect(plan.includedFiles.map((f) => f.filePath)).toEqual([
      "src/app/api/webhooks/route.ts",
      "src/lib/auth/login.ts",
    ]);
    expect(plan.deferredFiles.map((f) => f.filePath)).toEqual([
      "docs/README.md",
      "src/lib/auth/session.test.ts",
    ]);
  });

  it("truncates oversized HIGH_RISK files cleanly and handles empty diffs", () => {
    const truncated = allocateScanTokenBudget({
      modelContextLimit: 600,
      remainingTenantBudget: 1000,
      files: [{ filePath: "src/lib/security/jwt.ts", estimatedTokens: 2000 }],
    });

    expect(truncated.includedFiles).toHaveLength(1);
    expect(truncated.includedFiles[0].truncated).toBe(true);
    expect(truncated.includedFiles[0].allocatedTokens).toBe(600);

    const empty = allocateScanTokenBudget({
      modelContextLimit: 4000,
      remainingTenantBudget: 4000,
      files: [],
    });
    expect(empty.reservedTokens).toBe(0);
    expect(empty.nearQuotaWarning).toBe(false);
  });
});
