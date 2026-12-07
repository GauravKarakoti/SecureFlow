import { describe, it, expect } from "vitest";
import { PROMPT_REGRESSION_SAMPLES } from "./__fixtures__";
import {
  createRecordedFindingsResolver,
  formatPromptEvalTable,
  isRealGroqApiKey,
  scorePromptEvaluation,
  validateDatasetSyntheticSecrets,
} from "./prompt-eval";

describe("Prompt evaluation precision & recall scoring (#2552)", () => {
  it("dataset covers secrets, SQL injection, misconfigurations, and clean code with synthetic secrets only", () => {
    const ids = PROMPT_REGRESSION_SAMPLES.map((s) => s.id);
    expect(ids).toContain("hardcoded-secret");
    expect(ids).toContain("sql-injection");
    expect(ids).toContain("wildcard-cors");
    expect(ids).toContain("safe-code");

    const validation = validateDatasetSyntheticSecrets(PROMPT_REGRESSION_SAMPLES);
    expect(validation.valid).toBe(true);
    expect(validation.violations).toEqual([]);
  });

  it("flags live credential prefixes if accidentally introduced into samples", () => {
    const fakeToken = ["ghp", "1234567890abcdef1234567890abcdef"].join("_");
    const result = validateDatasetSyntheticSecrets([
      {
        ...PROMPT_REGRESSION_SAMPLES[0],
        id: "accidental-live-secret",
        code: `export const token = "${fakeToken}";`,
        patch: `+export const token = "${fakeToken}";`,
      },
    ]);

    expect(result.valid).toBe(false);
    expect(result.violations[0]).toContain("accidental-live-secret");
  });

  it("scores deterministic recorded responses with precision, recall, and per-category breakdown", async () => {
    const report = await scorePromptEvaluation(
      PROMPT_REGRESSION_SAMPLES,
      createRecordedFindingsResolver(),
      { mode: "recorded", model: "recorded-fixtures" },
    );

    expect(report.mode).toBe("recorded");
    expect(report.totalSamples).toBe(PROMPT_REGRESSION_SAMPLES.length);
    expect(report.failedSamples).toBe(0);
    expect(report.overall.precision).toBe(1);
    expect(report.overall.recall).toBe(1);
    expect(report.overall.f1).toBe(1);

    const categoryNames = report.categories.map((c) => c.category);
    expect(categoryNames).toEqual(["SECRET", "VULNERABILITY", "MISCONFIG", "CLEAN_CODE"]);

    const formatted = formatPromptEvalTable(report);
    expect(formatted).toContain("Overall Precision: 100.0% | Recall: 100.0%");
    expect(formatted).toContain("SECRET");
    expect(formatted).toContain("VULNERABILITY");
    expect(formatted).toContain("MISCONFIG");
    expect(formatted).toContain("CLEAN_CODE");
  });

  it("computes precision, recall, and per-category attribution accurately when FPs and FNs occur", async () => {
    const subset = PROMPT_REGRESSION_SAMPLES.filter((s) =>
      ["hardcoded-secret", "sql-injection", "wildcard-cors", "safe-code"].includes(s.id),
    );

    const report = await scorePromptEvaluation(subset, (sample) => {
      if (sample.id === "hardcoded-secret") {
        return [
          {
            type: "SECRET",
            severity: "CRITICAL",
            confidence: "HIGH",
            description: "Hardcoded AWS secret",
            fileLocation: sample.filename,
            codeSnippet: "accessKeyId",
          },
        ];
      }
      if (sample.id === "sql-injection") {
        // Missed vulnerability -> FN in VULNERABILITY
        return [];
      }
      if (sample.id === "wildcard-cors") {
        return [
          {
            type: "MISCONFIG",
            severity: "MEDIUM",
            confidence: "HIGH",
            description: "Wildcard CORS",
            fileLocation: sample.filename,
            codeSnippet: "*",
          },
        ];
      }
      // Clean code falsely flagged as SECRET -> FP overall + FP in SECRET & CLEAN_CODE
      return [
        {
          type: "SECRET",
          severity: "HIGH",
          confidence: "MEDIUM",
          description: "False positive secret",
          fileLocation: sample.filename,
          codeSnippet: "discount",
        },
      ];
    });

    expect(report.overall).toEqual({
      tp: 2,
      fp: 1,
      tn: 0,
      fn: 1,
      precision: 2 / 3,
      recall: 2 / 3,
      f1: 2 / 3,
      accuracy: 0.5,
    });

    const secretRow = report.categories.find((c) => c.category === "SECRET")!;
    expect(secretRow.tp).toBe(1);
    expect(secretRow.fp).toBe(1);
    expect(secretRow.precision).toBe(0.5);

    const vulnRow = report.categories.find((c) => c.category === "VULNERABILITY")!;
    expect(vulnRow.fn).toBe(1);
    expect(vulnRow.recall).toBe(0);
  });

  it("rejects placeholder/test keys in live-mode guard", () => {
    expect(isRealGroqApiKey(undefined)).toBe(false);
    expect(isRealGroqApiKey("test-key")).toBe(false);
    expect(isRealGroqApiKey("ci-dummy-key")).toBe(false);
    expect(isRealGroqApiKey("mock_api_key")).toBe(false);
    expect(isRealGroqApiKey("gsk_real_live_key_abc")).toBe(true);
  });
});
