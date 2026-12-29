import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { parseEvalRulesArgs, runEvalRulesCli } from "./eval-rules";
import {
  DEFAULT_APPROVAL_LABEL,
  RULE_REGRESSION_COMMENT_MARKER,
  type RuleRegressionSnapshot,
} from "../src/lib/rules/rule-regression";

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sf-eval-rules-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("scripts/eval-rules CLI (#3274)", () => {
  it("parses comparison, threshold, label, and collection flags", () => {
    const parsed = parseEvalRulesArgs([
      "--base=origin/main",
      "--head=pr-123",
      "--post-comment",
      "--approval-label=custom-approved",
      "--pr-labels=rules,custom-approved",
      "--max-added=4",
      "--max-removed=2",
      "--max-total-delta=6",
      "--json",
    ]);

    expect(parsed).toMatchObject({
      mode: "compare",
      baseRef: "origin/main",
      headRef: "pr-123",
      postComment: true,
      approvalLabel: "custom-approved",
      prLabels: ["rules", "custom-approved"],
      maxAdded: 4,
      maxRemoved: 2,
      maxTotalDelta: 6,
      json: true,
    });
  });

  it("refuses git history collection unless --opt-in is passed", async () => {
    await expect(runEvalRulesCli(["--collect"], {})).rejects.toThrow(/--opt-in/i);
  });

  it("gates large rule changes unless approval label is present and posts PR comment", async () => {
    const dir = createTempDir();
    const baselinePath = path.join(dir, "baseline.json");
    const candidatePath = path.join(dir, "candidate.json");
    const summaryPath = path.join(dir, "step-summary.md");

    const baseline: RuleRegressionSnapshot = {
      ref: "main",
      corpusCount: 24,
      findings: [],
    };
    const candidate: RuleRegressionSnapshot = {
      ref: "pr-branch",
      corpusCount: 24,
      findings: Array.from({ length: 7 }, (_, i) => ({
        sampleId: `hist-00${i + 1}`,
        ruleId: "SEC_TEST_BROAD_RULE",
        runnerId: "pattern-rules",
        runnerName: "Pattern Rules",
        matchKey: `hist-00${i + 1}::SEC_TEST_BROAD_RULE::app.ts::${i + 1}#0`,
        severity: "HIGH",
        type: "Pattern",
        fileLocation: `repos/typescript/file-${i}.ts`,
        lineStart: i + 1,
        lineEnd: i + 1,
        maskedSnippet: "dangerousCall()",
        description: "Broad rule hit",
      })),
    };

    fs.writeFileSync(baselinePath, JSON.stringify(baseline), "utf8");
    fs.writeFileSync(candidatePath, JSON.stringify(candidate), "utf8");

    const mockFetch = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => [],
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => [],
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 201,
        json: async () => ({ id: 901 }),
      });

    const blocked = await runEvalRulesCli(
      [`--baseline-json=${baselinePath}`, `--candidate-json=${candidatePath}`, "--post-comment"],
      {
        GITHUB_TOKEN: "ghs_test",
        GITHUB_REPOSITORY: "GauravKarakoti/SecureFlow",
        PR_NUMBER: "42",
        GITHUB_STEP_SUMMARY: summaryPath,
      },
      { fetchImpl: mockFetch as unknown as typeof fetch },
    );

    expect(blocked.exitCode).toBe(1);
    expect(blocked.report?.gate.requiresApproval).toBe(true);
    expect(blocked.report?.gate.approved).toBe(false);
    expect(mockFetch).toHaveBeenCalledTimes(3);
    const postedBody = JSON.parse(String(mockFetch.mock.calls[2]?.[1]?.body)) as { body: string };
    expect(postedBody.body).toContain(RULE_REGRESSION_COMMENT_MARKER);
    expect(postedBody.body).toContain(DEFAULT_APPROVAL_LABEL);
    expect(fs.readFileSync(summaryPath, "utf8")).toContain("SEC_TEST_BROAD_RULE");

    const approved = await runEvalRulesCli(
      [
        `--baseline-json=${baselinePath}`,
        `--candidate-json=${candidatePath}`,
        `--pr-labels=${DEFAULT_APPROVAL_LABEL}`,
      ],
      {},
    );

    expect(approved.exitCode).toBe(0);
    expect(approved.report?.gate.requiresApproval).toBe(true);
    expect(approved.report?.gate.approved).toBe(true);
  });
});
