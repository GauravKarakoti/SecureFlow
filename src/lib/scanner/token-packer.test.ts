import { describe, expect, it } from "vitest";
import {
  estimateTokenCount,
  packDiffHunksWithinBudget,
  scoreHunkSecurityRelevance,
} from "./token-packer";
import {
  allocateScanPhaseBudget,
  planLlmTokenBudget,
} from "./budget-planner";

describe("token-packer (#2696)", () => {
  it("estimates tokens deterministically", () => {
    expect(estimateTokenCount("")).toBe(0);
    expect(estimateTokenCount("abcd")).toBe(1);
    expect(estimateTokenCount("123456789")).toBe(3);
  });

  it("prioritizes security-sensitive hunks over tests/docs under tight token budgets", () => {
    const authScore = scoreHunkSecurityRelevance(
      "src/lib/auth/jwt.ts",
      "const res = eval(userInput);",
    );
    const docsScore = scoreHunkSecurityRelevance(
      "README.md",
      "Updated installation instructions.",
    );
    expect(authScore).toBeGreaterThan(docsScore);

    const hunks = [
      {
        file: "README.md",
        startLine: 1,
        content: "x".repeat(400),
      },
      {
        file: "src/lib/auth/session.ts",
        startLine: 10,
        content: "const token = jwt.verify(raw, secret);",
      },
    ];

    const result = packDiffHunksWithinBudget(hunks, {
      maxTokens: 50,
      reserveTokens: 10,
    });

    expect(result.availableTokens).toBe(40);
    expect(result.packed.map((h) => h.file)).toEqual(["src/lib/auth/session.ts"]);
    expect(result.skipped.map((h) => h.file)).toEqual(["README.md"]);
    expect(result.truncated).toBe(true);
    expect(result.totalTokensUsed).toBeLessThanOrEqual(40);
  });

  it("integrates with budget-planner via planLlmTokenBudget", () => {
    const allocation = allocateScanPhaseBudget({
      totalBudgetMs: 30_000,
      fileCount: 10,
    });

    const plan = planLlmTokenBudget({
      allocation,
      hunks: [
        {
          file: "src/api/query.ts",
          startLine: 5,
          content: "db.query('SELECT * FROM users WHERE id=' + id);",
        },
      ],
      maxTokens: 4000,
    });

    expect(plan.packed).toHaveLength(1);
    expect(plan.truncated).toBe(false);
  });
});
