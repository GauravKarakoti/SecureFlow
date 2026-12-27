import { parseFindingType } from "@/lib/finding-taxonomy";
import { parseSeverity } from "@/lib/severity";
import {
  normalizePromptVersion,
  SCANNER_PROMPT_VERSION,
  UNKNOWN_PROMPT_VERSION,
} from "@/ai/prompt-registry";
import { verifyPromptRegistryLock, type PromptIntegrityStatus } from "@/ai/prompt-integrity";
import type { ScanFinding } from "./scanner";
import {
  PROMPT_REGRESSION_SAMPLES,
  evaluateSampleMatch,
  getRecordedResponse,
  type PromptRegressionSample,
  type RecordedLlmResponse,
} from "./__fixtures__";

export type EvalMode = "recorded" | "live";

export type EvalCategory = "SECRET" | "VULNERABILITY" | "MISCONFIG" | "CLEAN_CODE";

export interface SampleEvalOutcome {
  sampleId: string;
  sampleName: string;
  promptVersion: string;
  expectedCategory: EvalCategory;
  shouldDetect: boolean;
  passed: boolean;
  classification: "TP" | "FP" | "TN" | "FN";
  actualCategories: string[];
  findingsCount: number;
  reason: string;
}

export interface CategoryMetrics {
  category: EvalCategory;
  samples: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  specificity: number | null;
}

export interface PromptVersionMetrics {
  promptVersion: string;
  samples: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  specificity: number | null;
}

export interface OverallMetrics {
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  precision: number;
  recall: number;
  f1: number;
  accuracy: number;
}

export interface PromptEvalReport {
  mode: EvalMode;
  model: string;
  promptVersion: string;
  promptIntegrity?: PromptIntegrityStatus;
  timestamp: string;
  totalSamples: number;
  passedSamples: number;
  failedSamples: number;
  overall: OverallMetrics;
  categories: CategoryMetrics[];
  promptVersions: PromptVersionMetrics[];
  results: SampleEvalOutcome[];
}

type ConfidenceScore = NonNullable<ScanFinding["confidence"]>;
const VALID_CONFIDENCE = new Set<ConfidenceScore>(["HIGH", "MEDIUM", "LOW"]);

const REAL_SECRET_PREFIXES: Array<{ name: string; pattern: RegExp }> = [
  { name: "GitHub Personal Access Token", pattern: /ghp_[A-Za-z0-9]{20,}/ },
  { name: "GitHub OAuth Token", pattern: /gho_[A-Za-z0-9]{20,}/ },
  { name: "Stripe Live Secret Key", pattern: /sk_live_[A-Za-z0-9]{16,}/ },
  { name: "Stripe Live Restricted Key", pattern: /rk_live_[A-Za-z0-9]{16,}/ },
  { name: "Slack Bot/User Token", pattern: /xox[baprs]-[0-9]{8,}-[A-Za-z0-9-]+/ },
  { name: "Groq Live Key", pattern: /gsk_[A-Za-z0-9]{20,}/ },
  { name: "Google API Key", pattern: /AIza[0-9A-Za-z\-_]{35}/ },
  { name: "GitLab Token", pattern: /glpat-[A-Za-z0-9\-_]{20,}/ },
];

export function validateDatasetSyntheticSecrets(
  samples: readonly PromptRegressionSample[] = PROMPT_REGRESSION_SAMPLES,
): { valid: boolean; violations: string[] } {
  const violations: string[] = [];

  for (const sample of samples) {
    for (const { name, pattern } of REAL_SECRET_PREFIXES) {
      if (pattern.test(sample.code) || pattern.test(sample.patch)) {
        violations.push(`${sample.id}: matched live credential pattern (${name})`);
      }
    }

    if (
      sample.expected.category === "SECRET" &&
      sample.code.includes("BEGIN RSA PRIVATE KEY") &&
      !/Synthetic|Dummy|Placeholder|Test/i.test(sample.code)
    ) {
      violations.push(
        `${sample.id}: PEM private key does not clearly indicate synthetic test payload`,
      );
    }
  }

  return { valid: violations.length === 0, violations };
}

export function isRealGroqApiKey(apiKey: string | undefined): boolean {
  if (!apiKey) return false;
  const trimmed = apiKey.trim();
  if (!trimmed) return false;
  const lower = trimmed.toLowerCase();
  if (
    trimmed === "dummy-key-for-build" ||
    trimmed === "test-key" ||
    trimmed === "ci-dummy-key" ||
    trimmed === "mock_api_key" ||
    lower.includes("mock") ||
    lower.includes("dummy") ||
    lower.includes("test") ||
    lower.includes("placeholder")
  ) {
    return false;
  }
  return true;
}

export function normalizeRecordedFindings(
  recorded: RecordedLlmResponse,
  sample: PromptRegressionSample,
): ScanFinding[] {
  if (!recorded || !Array.isArray(recorded.findings)) {
    return [];
  }

  const isFixturePath = /fixture|mock|test/i.test(sample.filename);

  return recorded.findings.map((f) => {
    const rawConf = typeof f.confidence === "string" ? f.confidence.toUpperCase() : "";
    const confidence: ConfidenceScore = VALID_CONFIDENCE.has(rawConf as ConfidenceScore)
      ? (rawConf as ConfidenceScore)
      : isFixturePath
        ? "LOW"
        : "HIGH";

    return {
      type: parseFindingType(f.type) ?? "OTHER",
      severity: parseSeverity(f.severity) ?? "MEDIUM",
      confidence,
      confidenceReason: f.confidenceReason,
      description: f.description,
      fileLocation: f.fileLocation || sample.filename,
      codeSnippet: f.codeSnippet || "",
      lineStart: f.lineStart,
      lineEnd: f.lineEnd,
      reasoning: f.reasoning,
    };
  });
}

function resolveExpectedCategory(sample: PromptRegressionSample): EvalCategory {
  if (!sample.expected.shouldDetect) return "CLEAN_CODE";
  if (sample.expected.category === "SECRET") return "SECRET";
  if (sample.expected.category === "MISCONFIG") return "MISCONFIG";
  return "VULNERABILITY";
}

function safeDivide(numerator: number, denominator: number): number | null {
  if (denominator <= 0) return null;
  return numerator / denominator;
}

export type SampleFindingsResolver = (
  sample: PromptRegressionSample,
) => Promise<ScanFinding[]> | ScanFinding[];

export function createRecordedFindingsResolver(): SampleFindingsResolver {
  return (sample: PromptRegressionSample) => {
    const recorded = getRecordedResponse(sample.id);
    return normalizeRecordedFindings(recorded, sample);
  };
}

export async function scorePromptEvaluation(
  samples: readonly PromptRegressionSample[],
  resolveFindings: SampleFindingsResolver,
  options: {
    mode?: EvalMode;
    model?: string;
    timestamp?: string;
    promptVersion?: string | null;
  } = {},
): Promise<PromptEvalReport> {
  const mode = options.mode ?? "recorded";
  const model = options.model ?? (mode === "recorded" ? "recorded-fixtures" : "groq-live");
  const timestamp = options.timestamp ?? new Date().toISOString();
  const runPromptVersion =
    options.promptVersion !== undefined
      ? normalizePromptVersion(options.promptVersion)
      : mode === "live"
        ? SCANNER_PROMPT_VERSION
        : UNKNOWN_PROMPT_VERSION;

  const categoryBuckets: Record<
    EvalCategory,
    { samples: number; tp: number; fp: number; tn: number; fn: number }
  > = {
    SECRET: { samples: 0, tp: 0, fp: 0, tn: 0, fn: 0 },
    VULNERABILITY: { samples: 0, tp: 0, fp: 0, tn: 0, fn: 0 },
    MISCONFIG: { samples: 0, tp: 0, fp: 0, tn: 0, fn: 0 },
    CLEAN_CODE: { samples: 0, tp: 0, fp: 0, tn: 0, fn: 0 },
  };
  const versionBuckets = new Map<
    string,
    { samples: number; tp: number; fp: number; tn: number; fn: number }
  >();

  const results: SampleEvalOutcome[] = [];
  let overallTp = 0;
  let overallFp = 0;
  let overallTn = 0;
  let overallFn = 0;

  for (const sample of samples) {
    const samplePromptVersion =
      sample.promptVersion !== undefined
        ? normalizePromptVersion(sample.promptVersion)
        : runPromptVersion;
    let versionBucket = versionBuckets.get(samplePromptVersion);
    if (!versionBucket) {
      versionBucket = { samples: 0, tp: 0, fp: 0, tn: 0, fn: 0 };
      versionBuckets.set(samplePromptVersion, versionBucket);
    }
    versionBucket.samples += 1;

    const findings = await resolveFindings(sample);
    const evalMatch = evaluateSampleMatch(sample, findings);
    const expectedCategory = resolveExpectedCategory(sample);
    categoryBuckets[expectedCategory].samples += 1;

    const actualCategories = Array.from(
      new Set(findings.map((f) => parseFindingType(f.type) || "OTHER")),
    );

    let classification: "TP" | "FP" | "TN" | "FN";

    if (sample.expected.shouldDetect) {
      if (evalMatch.passed) {
        classification = "TP";
        overallTp += 1;
        categoryBuckets[expectedCategory].tp += 1;
        versionBucket.tp += 1;
      } else {
        classification = "FN";
        overallFn += 1;
        categoryBuckets[expectedCategory].fn += 1;
        versionBucket.fn += 1;
        for (const cat of actualCategories) {
          if (cat !== expectedCategory && cat in categoryBuckets) {
            categoryBuckets[cat as EvalCategory].fp += 1;
          }
        }
      }
    } else if (evalMatch.passed) {
      classification = "TN";
      overallTn += 1;
      categoryBuckets.CLEAN_CODE.tn += 1;
      versionBucket.tn += 1;
    } else {
      classification = "FP";
      overallFp += 1;
      categoryBuckets.CLEAN_CODE.fp += 1;
      versionBucket.fp += 1;
      for (const cat of actualCategories) {
        if (cat !== "OTHER") {
          categoryBuckets[cat].fp += 1;
        }
      }
    }

    results.push({
      sampleId: sample.id,
      sampleName: sample.name,
      promptVersion: samplePromptVersion,
      expectedCategory,
      shouldDetect: sample.expected.shouldDetect,
      passed: evalMatch.passed,
      classification,
      actualCategories,
      findingsCount: findings.length,
      reason: evalMatch.reason,
    });
  }

  const precision =
    overallTp + overallFp > 0 ? overallTp / (overallTp + overallFp) : overallFn === 0 ? 1 : 0;
  const recall = overallTp + overallFn > 0 ? overallTp / (overallTp + overallFn) : 1;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const accuracy = samples.length > 0 ? (overallTp + overallTn) / samples.length : 1;

  const categories: CategoryMetrics[] = (
    ["SECRET", "VULNERABILITY", "MISCONFIG", "CLEAN_CODE"] as EvalCategory[]
  ).map((cat) => {
    const b = categoryBuckets[cat];
    const catPrecision = safeDivide(b.tp, b.tp + b.fp);
    const catRecall = safeDivide(b.tp, b.tp + b.fn);
    const catF1 =
      catPrecision !== null && catRecall !== null && catPrecision + catRecall > 0
        ? (2 * catPrecision * catRecall) / (catPrecision + catRecall)
        : catPrecision === 0 && catRecall === 0
          ? 0
          : null;
    const catSpecificity = safeDivide(b.tn, b.tn + b.fp);

    return {
      category: cat,
      samples: b.samples,
      tp: b.tp,
      fp: b.fp,
      tn: b.tn,
      fn: b.fn,
      precision: catPrecision,
      recall: catRecall,
      f1: catF1,
      specificity: catSpecificity,
    };
  });

  const promptVersions: PromptVersionMetrics[] = Array.from(versionBuckets.entries())
    .sort(([a], [b]) => {
      if (a === UNKNOWN_PROMPT_VERSION && b !== UNKNOWN_PROMPT_VERSION) return 1;
      if (b === UNKNOWN_PROMPT_VERSION && a !== UNKNOWN_PROMPT_VERSION) return -1;
      return b.localeCompare(a);
    })
    .map(([promptVersion, b]) => {
      const verPrecision = safeDivide(b.tp, b.tp + b.fp);
      const verRecall = safeDivide(b.tp, b.tp + b.fn);
      const verF1 =
        verPrecision !== null && verRecall !== null && verPrecision + verRecall > 0
          ? (2 * verPrecision * verRecall) / (verPrecision + verRecall)
          : verPrecision === 0 && verRecall === 0
            ? 0
            : null;
      const verSpecificity = safeDivide(b.tn, b.tn + b.fp);

      return {
        promptVersion,
        samples: b.samples,
        tp: b.tp,
        fp: b.fp,
        tn: b.tn,
        fn: b.fn,
        precision: verPrecision,
        recall: verRecall,
        f1: verF1,
        specificity: verSpecificity,
      };
    });

  const passedSamples = results.filter((r) => r.passed).length;
  const promptIntegrity = verifyPromptRegistryLock();

  return {
    mode,
    model,
    promptVersion: runPromptVersion,
    promptIntegrity,
    timestamp,
    totalSamples: samples.length,
    passedSamples,
    failedSamples: samples.length - passedSamples,
    overall: {
      tp: overallTp,
      fp: overallFp,
      tn: overallTn,
      fn: overallFn,
      precision,
      recall,
      f1,
      accuracy,
    },
    categories,
    promptVersions,
    results,
  };
}

function fmtPct(value: number | null): string {
  if (value === null) return "N/A";
  return `${(value * 100).toFixed(1)}%`;
}

export function formatPromptEvalTable(report: PromptEvalReport): string {
  const lines: string[] = [];

  lines.push("SecureFlow Prompt Evaluation Report");
  lines.push(
    `Mode: ${report.mode} | Model: ${report.model} | Prompt Version: ${report.promptVersion} | Samples: ${report.totalSamples}`,
  );
  lines.push(
    `Overall Precision: ${fmtPct(report.overall.precision)} | Recall: ${fmtPct(report.overall.recall)} | F1: ${fmtPct(report.overall.f1)} | Accuracy: ${fmtPct(report.overall.accuracy)}`,
  );
  lines.push(
    `Confusion Matrix: TP=${report.overall.tp} FP=${report.overall.fp} TN=${report.overall.tn} FN=${report.overall.fn}`,
  );
  lines.push("");
  lines.push(
    "| Category       | Samples | TP  | FP  | TN  | FN  | Precision | Recall  | F1      | Spec    |",
  );
  lines.push(
    "| :------------- | ------: | --: | --: | --: | --: | --------: | ------: | ------: | ------: |",
  );

  for (const row of report.categories) {
    lines.push(
      `| ${row.category.padEnd(14)} | ${String(row.samples).padStart(7)} | ${String(row.tp).padStart(3)} | ${String(row.fp).padStart(3)} | ${String(row.tn).padStart(3)} | ${String(row.fn).padStart(3)} | ${fmtPct(row.precision).padStart(9)} | ${fmtPct(row.recall).padStart(7)} | ${fmtPct(row.f1).padStart(7)} | ${fmtPct(row.specificity).padStart(7)} |`,
    );
  }

  if (report.promptVersions.length > 0) {
    lines.push("");
    lines.push(
      "| Prompt Version   | Samples | TP  | FP  | TN  | FN  | Precision | Recall  | F1      | Spec    |",
    );
    lines.push(
      "| :--------------- | ------: | --: | --: | --: | --: | --------: | ------: | ------: | ------: |",
    );

    for (const row of report.promptVersions) {
      lines.push(
        `| ${row.promptVersion.padEnd(16)} | ${String(row.samples).padStart(7)} | ${String(row.tp).padStart(3)} | ${String(row.fp).padStart(3)} | ${String(row.tn).padStart(3)} | ${String(row.fn).padStart(3)} | ${fmtPct(row.precision).padStart(9)} | ${fmtPct(row.recall).padStart(7)} | ${fmtPct(row.f1).padStart(7)} | ${fmtPct(row.specificity).padStart(7)} |`,
      );
    }
  }

  return lines.join("\n");
}
