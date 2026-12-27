#!/usr/bin/env tsx
/**
 * SecureFlow Prompt Evaluation & Precision/Recall Suite (#2552)
 *
 * Evaluates precision, recall, F1, and per-category metrics over labelled diffs
 * (secrets, SQL injection / vulnerabilities, misconfigurations, and clean code).
 *
 * Modes:
 *   --recorded (default): Deterministic offline evaluation using recorded fixture JSONs. Safe for CI.
 *   --live:               Live manual evaluation against Groq API (requires real GROQ_API_KEY).
 *
 * Usage:
 *   npm run eval:prompts
 *   npx tsx scripts/eval-prompts.ts --recorded --min-precision=0.9 --min-recall=0.9
 *   GROQ_API_KEY=gsk_... npm run eval:prompts:live
 *   GROQ_API_KEY=gsk_... npx tsx scripts/eval-prompts.ts --live --update
 */

import fs from "node:fs";
import {
  PROMPT_REGRESSION_SAMPLES,
  saveRecordedResponse,
  type PromptRegressionSample,
  type RecordedLlmResponse,
} from "../src/lib/armor/__fixtures__";
import {
  createRecordedFindingsResolver,
  formatPromptEvalTable,
  isRealGroqApiKey,
  scorePromptEvaluation,
  validateDatasetSyntheticSecrets,
  type EvalMode,
  type PromptEvalReport,
} from "../src/lib/armor/prompt-eval";

export interface EvalCliOptions {
  mode: EvalMode;
  update?: boolean;
  sampleId?: string;
  model?: string;
  promptVersion?: string;
  minPrecision?: number;
  minRecall?: number;
  json?: boolean;
  help?: boolean;
}

export function parseEvalArgs(args: string[]): EvalCliOptions {
  const options: EvalCliOptions = {
    mode: "recorded",
  };

  for (const arg of args) {
    if (arg === "--live") {
      options.mode = "live";
    } else if (arg === "--recorded") {
      options.mode = "recorded";
    } else if (arg === "--update" || arg === "-u") {
      options.update = true;
    } else if (arg.startsWith("--sample=")) {
      options.sampleId = arg.slice("--sample=".length);
    } else if (arg.startsWith("--model=")) {
      options.model = arg.slice("--model=".length);
    } else if (arg.startsWith("--prompt-version=")) {
      options.promptVersion = arg.slice("--prompt-version=".length);
    } else if (arg.startsWith("--min-precision=")) {
      const val = Number(arg.slice("--min-precision=".length));
      if (!Number.isNaN(val) && val >= 0 && val <= 1) options.minPrecision = val;
    } else if (arg.startsWith("--min-recall=")) {
      const val = Number(arg.slice("--min-recall=".length));
      if (!Number.isNaN(val) && val >= 0 && val <= 1) options.minRecall = val;
    } else if (arg === "--json") {
      options.json = true;
    } else if (arg === "--help" || arg === "-h") {
      options.help = true;
    }
  }

  return options;
}

async function createLiveFindingsResolver(options: {
  apiKey: string;
  model?: string;
  update?: boolean;
}) {
  const [{ default: Groq }, { ArmorIQScanner, resolveScanModel }, { buildBatchPrompt }] =
    await Promise.all([
      import("groq-sdk"),
      import("../src/lib/armor/scanner"),
      import("./test-prompts-live"),
    ]);

  const resolvedModel = options.model || resolveScanModel();
  const groq = new Groq({ apiKey: options.apiKey });
  const scanner = new ArmorIQScanner();

  return {
    model: resolvedModel,
    resolve: async (sample: PromptRegressionSample) => {
      if (options.update) {
        const prompt = buildBatchPrompt(sample.filename, sample.patch, sample.policies);
        const completion = await groq.chat.completions.create({
          messages: [
            {
              role: "system",
              content:
                "You are an authorized defensive security auditing tool. Output ONLY valid JSON with a top-level `findings` array.",
            },
            { role: "user", content: prompt },
          ],
          model: resolvedModel,
          temperature: 0.1,
          max_tokens: 3000,
        });

        const responseText = completion.choices[0]?.message?.content || '{"findings": []}';
        const cleanJson =
          responseText
            .replace(/<think>[\s\S]*?(<\/think>|$)/gi, "")
            .match(/[\{\[][\s\S]*[\}\]]/)?.[0] || '{"findings": []}';
        const parsedRaw = JSON.parse(cleanJson) as
          RecordedLlmResponse | RecordedLlmResponse["findings"];
        const liveRecorded: RecordedLlmResponse = {
          findings: Array.isArray(parsedRaw)
            ? parsedRaw
            : Array.isArray(parsedRaw.findings)
              ? parsedRaw.findings
              : [],
        };
        saveRecordedResponse(sample.id, liveRecorded);
      }

      return scanner.scanPullRequest(
        [{ filename: sample.filename, patch: sample.patch }],
        sample.policies,
      );
    },
  };
}

export async function runPromptEvalCli(
  argv: string[] = process.argv.slice(2),
  env: Record<string, string | undefined> = process.env,
): Promise<{ report: PromptEvalReport | null; exitCode: number }> {
  const options = parseEvalArgs(argv);

  if (options.help) {
    console.log(`SecureFlow Prompt Evaluation Suite (#2552)

Usage:
  npm run eval:prompts [options]

Options:
  --recorded             Deterministic CI evaluation against recorded responses (default)
  --live                 Manual evaluation against live Groq API (requires real GROQ_API_KEY)
  --update, -u           With --live, update recorded response fixture JSON files
  --sample=<id>          Evaluate a single dataset sample by ID
  --model=<model>        Model identifier (live mode defaults to GROQ_MODEL / scanner default)
  --prompt-version=<v>   Attribute unversioned samples to prompt version (default: current in live, unknown in recorded)
  --min-precision=<0-1>  Fail with exit code 1 if overall precision is below threshold
  --min-recall=<0-1>     Fail with exit code 1 if overall recall is below threshold
  --json                 Print full JSON report instead of formatted text table
  --help, -h             Show help`);
    return { report: null, exitCode: 0 };
  }

  const secretValidation = validateDatasetSyntheticSecrets(PROMPT_REGRESSION_SAMPLES);
  if (!secretValidation.valid) {
    console.error(
      `Dataset contains non-synthetic secret patterns:\n- ${secretValidation.violations.join("\n- ")}`,
    );
    return { report: null, exitCode: 1 };
  }

  const samples = options.sampleId
    ? PROMPT_REGRESSION_SAMPLES.filter((s) => s.id === options.sampleId)
    : PROMPT_REGRESSION_SAMPLES;

  if (samples.length === 0) {
    console.error(`No evaluation sample found with id '${options.sampleId}'.`);
    return { report: null, exitCode: 1 };
  }

  if (options.mode === "live" && !isRealGroqApiKey(env.GROQ_API_KEY)) {
    console.error(
      "Live prompt evaluation requires a real GROQ_API_KEY environment variable (e.g. GROQ_API_KEY=gsk_... npm run eval:prompts:live).",
    );
    return { report: null, exitCode: 1 };
  }

  let model = "recorded-fixtures";
  let resolver = createRecordedFindingsResolver();

  if (options.mode === "live") {
    const live = await createLiveFindingsResolver({
      apiKey: env.GROQ_API_KEY!,
      model: options.model,
      update: options.update,
    });
    model = live.model;
    resolver = live.resolve;
  }

  const report = await scorePromptEvaluation(samples, resolver, {
    mode: options.mode,
    model,
    promptVersion: options.promptVersion,
  });

  const formatted = formatPromptEvalTable(report);

  if (options.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(formatted);
    if (report.failedSamples > 0) {
      console.log("\nMismatched samples:");
      for (const item of report.results.filter((r) => !r.passed)) {
        console.log(`- [${item.classification}] ${item.sampleId}: ${item.reason}`);
      }
    }
  }

  if (env.GITHUB_STEP_SUMMARY) {
    try {
      fs.appendFileSync(env.GITHUB_STEP_SUMMARY, `\n${formatted}\n`, "utf-8");
    } catch {
      // Ignore summary write errors outside CI writeable paths
    }
  }

  const belowPrecision =
    options.minPrecision !== undefined && report.overall.precision < options.minPrecision;
  const belowRecall = options.minRecall !== undefined && report.overall.recall < options.minRecall;

  return {
    report,
    exitCode: belowPrecision || belowRecall ? 1 : 0,
  };
}

if (process.argv[1] && process.argv[1].replace(/\\/g, "/").includes("eval-prompts")) {
  runPromptEvalCli()
    .then(({ exitCode }) => {
      process.exit(exitCode);
    })
    .catch((err) => {
      console.error("Fatal error running prompt evaluation:", err);
      process.exit(1);
    });
}
