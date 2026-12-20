import { describe, expect, it } from "vitest";
import {
  prepareCheckRunAndReviewerPlan,
  type DispatchableFinding,
} from "./pr-review-dispatcher";
import { preparePullRequestSecurityDispatch } from "./pull-request-review";

describe("pr-review-dispatcher", () => {
  it("preserves CRITICAL and HIGH annotations first when batching >50 findings into <=50 chunks", () => {
    const findings: DispatchableFinding[] = [
      ...Array.from({ length: 55 }, (_, i) => ({
        path: `src/low-${i}.ts`,
        line: i + 1,
        severity: "LOW",
        title: `Low issue ${i}`,
        message: "Minor issue",
      })),
      {
        path: "src/auth/login.ts",
        line: 14,
        severity: "CRITICAL",
        title: "SQL Injection",
        message: "Unsanitized query",
        confidence: 0.99,
      },
      {
        path: "src/api/token.ts",
        line: 22,
        severity: "HIGH",
        title: "Hardcoded secret",
        message: "API token exposed",
        confidence: 0.95,
      },
    ];

    const plan = prepareCheckRunAndReviewerPlan({
      findings,
      maxTotalAnnotations: 50,
      maxBatchSize: 50,
    });

    expect(plan.annotations.batches).toHaveLength(1);
    expect(plan.annotations.batches[0]).toHaveLength(50);
    expect(plan.annotations.overflowCount).toBe(7);
    expect(plan.annotations.batches[0][0].title).toContain("[CRITICAL]");
    expect(plan.annotations.batches[0][1].title).toContain("[HIGH]");
  });

  it("matches CODEOWNERS paths, excludes PR author, and wires into pull-request-review", () => {
    const codeOwnersText = [
      "* @org/default-sec",
      "src/auth/** @alice @bob @org/auth-sec",
      "src/api/** @bob @charlie",
    ].join("\n");

    const plan = preparePullRequestSecurityDispatch({
      findings: [
        {
          path: "src/auth/session.ts",
          line: 5,
          severity: "CRITICAL",
          title: "Session bypass",
          message: "Check token validation",
        },
        {
          path: "src/api/users.ts",
          line: 9,
          severity: "HIGH",
          title: "IDOR",
          message: "Missing ownership check",
        },
      ],
      codeOwnersText,
      excludeAuthor: "alice",
    });

    expect(plan.reviewerRouting.reviewers).not.toContain("alice");
    expect(plan.reviewerRouting.reviewers).toContain("bob");
    expect(plan.reviewerRouting.reviewers).toContain("charlie");
    expect(plan.reviewerRouting.teamReviewers).toContain("auth-sec");
  });
});
