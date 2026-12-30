#!/usr/bin/env tsx
/**
 * SecureFlow Historical Rule Regression Evaluator (#3274)
 *
 * Compares baseline (old) vs candidate (new) deterministic rule versions across
 * the anonymized, opt-in/synthetic historical diff corpus and reports added,
 * removed, and changed findings per rule with masked examples.
 *
 * Also supports opt-in collection of anonymized historical diffs from git history
 * (`--collect --opt-in --commit-range=HEAD~10..HEAD`) and GitHub PR reporting
 * + large-change approval-label gating in CI.
 *
 * Usage:
 *   npm run eval:rules -- --base=HEAD~1
 *   npx tsx scripts/eval-rules.ts --base=origin/main --markdown
 *   npx tsx scripts/eval-rules.ts --baseline-json=base.json --candidate-json=head.json
 *   npx tsx scripts/eval-rules.ts --collect --opt-in --since=10 --out=src/data/rule-regression-corpus.json
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  anonymizeHistoricalDiff,
  DEFAULT_HISTORICAL_CORPUS_PATH,
  loadHistoricalCorpus,
  validateHistoricalCorpus,
  type HistoricalCorpusFile,
  type HistoricalDiffSample,
} from "../src/lib/rules/historical-corpus";
import {
  compareRuleSnapshots,
  DEFAULT_APPROVAL_LABEL,
  DEFAULT_REGRESSION_THRESHOLDS,
  fetchPullRequestLabels,
  formatRuleRegressionMarkdown,
  runCorpusEvaluation,
  upsertRuleRegressionComment,
  type RuleRegressionReport,
  type RuleRegressionSnapshot,
  type RuleRegressionThresholds,
} from "../src/lib/rules/rule-regression";

export interface EvalRulesCliOptions {
  mode: "compare" | "snapshot" | "collect";
  baseRef: string;
  headRef: string;
  corpusPath: string;
  baselineJson?: string;
  candidateJson?: string;
  outPath?: string;
  json: boolean;
  markdown: boolean;
  postComment: boolean;
  optIn: boolean;
  commitRange?: string;
  sinceCommits: number;
  maxAdded?: number;
  maxRemoved?: number;
  maxChanged?: number;
  maxTotalDelta?: number;
  approvalLabel?: string;
  prLabels?: string[];
  failOnLargeChange: boolean;
  help: boolean;
}

export function parseEvalRulesArgs(args: string[]): EvalRulesCliOptions {
  const options: EvalRulesCliOptions = {
    mode: "compare",
    baseRef: "HEAD~1",
    headRef: "HEAD",
    corpusPath: DEFAULT_HISTORICAL_CORPUS_PATH,
    json: false,
    markdown: false,
    postComment: false,
    optIn: false,
    sinceCommits: 5,
    failOnLargeChange: true,
    help: false,
  };

  for (const arg of args) {
    if (arg === "--help" || arg === "-h") {
      options.help = true;
    } else if (arg === "--snapshot") {
      options.mode = "snapshot";
    } else if (arg === "--collect") {
      options.mode = "collect";
    } else if (arg === "--opt-in") {
      options.optIn = true;
    } else if (arg === "--json") {
      options.json = true;
    } else if (arg === "--markdown") {
      options.markdown = true;
    } else if (arg === "--post-comment") {
      options.postComment = true;
    } else if (arg === "--no-gate") {
      options.failOnLargeChange = false;
    } else if (arg.startsWith("--base=")) {
      options.baseRef = arg.slice("--base=".length).trim() || "HEAD~1";
    } else if (arg.startsWith("--head=")) {
      options.headRef = arg.slice("--head=".length).trim() || "HEAD";
    } else if (arg.startsWith("--corpus=")) {
      options.corpusPath = path.resolve(arg.slice("--corpus=".length).trim());
    } else if (arg.startsWith("--baseline-json=")) {
      options.baselineJson = path.resolve(arg.slice("--baseline-json=".length).trim());
    } else if (arg.startsWith("--candidate-json=")) {
      options.candidateJson = path.resolve(arg.slice("--candidate-json=".length).trim());
    } else if (arg.startsWith("--out=")) {
      options.outPath = path.resolve(arg.slice("--out=".length).trim());
    } else if (arg.startsWith("--commit-range=")) {
      options.commitRange = arg.slice("--commit-range=".length).trim();
    } else if (arg.startsWith("--since=")) {
      const n = Number.parseInt(arg.slice("--since=".length), 10);
      if (Number.isFinite(n) && n > 0) options.sinceCommits = n;
    } else if (arg.startsWith("--max-added=")) {
      const n = Number.parseInt(arg.slice("--max-added=".length), 10);
      if (Number.isFinite(n) && n >= 0) options.maxAdded = n;
    } else if (arg.startsWith("--max-removed=")) {
      const n = Number.parseInt(arg.slice("--max-removed=".length), 10);
      if (Number.isFinite(n) && n >= 0) options.maxRemoved = n;
    } else if (arg.startsWith("--max-changed=")) {
      const n = Number.parseInt(arg.slice("--max-changed=".length), 10);
      if (Number.isFinite(n) && n >= 0) options.maxChanged = n;
    } else if (arg.startsWith("--max-total-delta=")) {
      const n = Number.parseInt(arg.slice("--max-total-delta=".length), 10);
      if (Number.isFinite(n) && n >= 0) options.maxTotalDelta = n;
    } else if (arg.startsWith("--approval-label=")) {
      options.approvalLabel = arg.slice("--approval-label=".length).trim();
    } else if (arg.startsWith("--pr-labels=")) {
      options.prLabels = arg
        .slice("--pr-labels=".length)
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
    }
  }

  return options;
}

function readGitEventPayload(env: Record<string, string | undefined>): {
  prNumber?: string;
  repository?: string;
  isFork?: boolean;
  baseSha?: string;
  headSha?: string;
  labels?: string[];
} {
  const eventPath = env.GITHUB_EVENT_PATH;
  if (!eventPath) return {};
  try {
    const raw = JSON.parse(fs.readFileSync(eventPath, "utf8")) as {
      pull_request?: {
        number?: number;
        base?: { sha?: string };
        head?: { sha?: string; repo?: { fork?: boolean } };
        labels?: Array<{ name?: string }>;
      };
      repository?: { full_name?: string };
    };
    const pr = raw.pull_request;
    return {
      prNumber: typeof pr?.number === "number" ? String(pr.number) : undefined,
      repository: raw.repository?.full_name,
      isFork: Boolean(pr?.head?.repo?.fork),
      baseSha: pr?.base?.sha,
      headSha: pr?.head?.sha,
      labels: Array.isArray(pr?.labels)
        ? pr.labels.map((l) => (typeof l?.name === "string" ? l.name.trim() : "")).filter(Boolean)
        : undefined,
    };
  } catch {
    return {};
  }
}

/**
 * Executes `runCorpusEvaluation` against a baseline git ref by spinning up an
 * isolated temporary detached worktree and invoking tsx in that tree.
 */
export function runBaselineInGitWorktree(params: {
  repoRoot: string;
  baseRef: string;
  corpusSamples: readonly HistoricalDiffSample[];
}): RuleRegressionSnapshot {
  const { repoRoot, baseRef, corpusSamples } = params;
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "sf-rule-base-"));
  const worktreeDir = path.join(tempRoot, "wt");
  const samplesFile = path.join(tempRoot, "corpus.json");
  const outFile = path.join(tempRoot, "snapshot.json");

  fs.writeFileSync(samplesFile, JSON.stringify({ version: 1, samples: corpusSamples }), "utf8");

  try {
    execFileSync("git", ["worktree", "add", "--detach", worktreeDir, baseRef], {
      cwd: repoRoot,
      stdio: ["ignore", "pipe", "pipe"],
    });

    const sourceNodeModules = path.join(repoRoot, "node_modules");
    const targetNodeModules = path.join(worktreeDir, "node_modules");
    if (fs.existsSync(sourceNodeModules) && !fs.existsSync(targetNodeModules)) {
      fs.symlinkSync(sourceNodeModules, targetNodeModules, "dir");
    }

    const registryPath = path.join(worktreeDir, "src", "lib", "rules", "registry.ts");
    if (!fs.existsSync(registryPath)) {
      // Base ref predates src/lib/rules/registry.ts; baseline finding count is 0.
      return { ref: baseRef, corpusCount: corpusSamples.length, findings: [] };
    }

    const runnerScriptPath = path.join(worktreeDir, ".rule-regression-runner.tmp.ts");
    fs.writeFileSync(
      runnerScriptPath,
      `import fs from "node:fs";
import { maskFindingText } from "./src/lib/armor/secret-masking";
import { runAllRegisteredRules } from "./src/lib/rules/registry";

const inputPath = process.argv[2];
const outputPath = process.argv[3];
const raw = JSON.parse(fs.readFileSync(inputPath, "utf8"));
const records = [];
for (const sample of raw.samples) {
  const executions = runAllRegisteredRules(
    [{ filename: sample.filename, patch: sample.patch }],
    { repositoryId: "regression-" + sample.category },
  );
  const counts = new Map<string, number>();
  for (const entry of executions) {
    const f = entry.finding;
    const sig = Array.isArray(f.matchedSignatures)
      ? f.matchedSignatures.find((s: unknown) => typeof s === "string" && s.trim().length > 0)
      : undefined;
    const ruleId = (sig && sig.trim()) || (typeof f.policyName === "string" && f.policyName.trim()) || entry.runnerId;
    const lineStart = typeof f.lineStart === "number" && f.lineStart > 0 ? f.lineStart : 1;
    const lineEnd = typeof f.lineEnd === "number" && f.lineEnd >= lineStart ? f.lineEnd : lineStart;
    const baseKey = sample.id + "::" + ruleId + "::" + (f.fileLocation || sample.filename) + "::" + lineStart;
    const occ = counts.get(baseKey) ?? 0;
    counts.set(baseKey, occ + 1);
    records.push({
      sampleId: sample.id,
      ruleId,
      runnerId: entry.runnerId,
      runnerName: entry.runnerName,
      matchKey: baseKey + "#" + occ,
      severity: String(f.severity || "MEDIUM").toUpperCase(),
      type: String(f.type || "Security Issue"),
      cwe: f.cwe,
      confidence: f.confidence,
      fileLocation: f.fileLocation || sample.filename,
      lineStart,
      lineEnd,
      maskedSnippet: maskFindingText(String(f.codeSnippet || "")).slice(0, 180),
      description: maskFindingText(String(f.description || "")).slice(0, 220),
    });
  }
}
fs.writeFileSync(outputPath, JSON.stringify({ ref: ${JSON.stringify(baseRef)}, corpusCount: raw.samples.length, findings: records }));
`,
      "utf8",
    );

    const tsxBin = path.join(repoRoot, "node_modules", ".bin", "tsx");
    const cmd = fs.existsSync(tsxBin) ? tsxBin : "npx";
    const cmdArgs = fs.existsSync(tsxBin)
      ? [runnerScriptPath, samplesFile, outFile]
      : ["tsx", runnerScriptPath, samplesFile, outFile];

    execFileSync(cmd, cmdArgs, {
      cwd: worktreeDir,
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env, GROQ_API_KEY: process.env.GROQ_API_KEY || "test-key" },
    });

    const parsed = JSON.parse(fs.readFileSync(outFile, "utf8")) as RuleRegressionSnapshot;
    return parsed;
  } finally {
    try {
      execFileSync("git", ["worktree", "remove", "--force", worktreeDir], {
        cwd: repoRoot,
        stdio: ["ignore", "pipe", "pipe"],
      });
    } catch {
      // ignore cleanup error if worktree was not created
    }
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
}

/**
 * Collects opt-in, strictly anonymized and redacted diffs from git history.
 */
export function collectAnonymizedGitDiffs(params: {
  repoRoot: string;
  commitRange?: string;
  sinceCommits?: number;
  optIn: boolean;
}): HistoricalDiffSample[] {
  if (!params.optIn) {
    throw new Error(
      "Collecting historical diffs from git requires explicit --opt-in confirmation.",
    );
  }

  const rangeArgs = params.commitRange
    ? ["log", params.commitRange, "-p", "--no-renames"]
    : ["log", "-n", String(params.sinceCommits ?? 5), "-p", "--no-renames"];

  const logOutput = execFileSync("git", [...rangeArgs, "--format=COMMIT_SPLIT:%H"], {
    cwd: params.repoRoot,
    encoding: "utf8",
    maxBuffer: 10 * 1024 * 1024,
    stdio: ["ignore", "pipe", "pipe"],
  });

  const collected: HistoricalDiffSample[] = [];
  const sections = logOutput.split(/diff --git /).slice(1);
  let idx = 1;

  for (const section of sections) {
    const lines = section.split(/\r?\n/);
    const header = lines[0] ?? "";
    const fileMatch = header.match(/b\/(.+)$/);
    const filename = fileMatch?.[1]?.trim();
    if (!filename || filename.endsWith(".json") || filename.endsWith(".lock")) continue;

    const hunkIdx = lines.findIndex((l) => l.startsWith("@@"));
    if (hunkIdx < 0) continue;

    const patchBody = lines
      .slice(hunkIdx, hunkIdx + 30)
      .join("\n")
      .trim();
    if (!patchBody) continue;

    const ext = path.extname(filename).toLowerCase();
    const language =
      ext === ".py"
        ? "python"
        : ext === ".sh"
          ? "shell"
          : ext === ".yml" || ext === ".yaml"
            ? "yaml"
            : "typescript";

    const sample = anonymizeHistoricalDiff({
      id: `hist-optin-${String(idx).padStart(3, "0")}`,
      filename,
      patch: patchBody,
      category: language === "yaml" ? "ci" : language,
      language,
      description: `Opt-in anonymized historical diff (${language})`,
      origin: "opt-in-redacted",
      optIn: true,
    });

    collected.push(sample);
    idx += 1;
    if (collected.length >= 20) break;
  }

  return collected;
}

function buildHelpText(): string {
  return `SecureFlow Historical Rule Regression Evaluator (#3274)

Usage:
  npm run eval:rules [options]

Options:
  --base=<git-ref>          Baseline git ref for old rules (default: HEAD~1)
  --head=<label>            Label for candidate ref (default: HEAD)
  --corpus=<path>           Path to anonymized corpus JSON (default: src/data/rule-regression-corpus.json)
  --snapshot                Evaluate current rules on corpus and output snapshot JSON
  --baseline-json=<path>    Load precomputed baseline snapshot JSON instead of running git worktree
  --candidate-json=<path>   Load precomputed candidate snapshot JSON instead of running current rules
  --collect --opt-in        Collect opt-in anonymized diffs from git history (requires --opt-in)
  --commit-range=<range>    Git commit range for --collect (default: last --since commits)
  --since=<n>               Number of recent commits to sample for --collect (default: 5)
  --out=<path>              Write JSON/Markdown output or updated corpus file
  --markdown                Print Markdown PR report
  --json                    Print JSON report
  --post-comment            Upsert report comment on PR via GitHub REST API
  --approval-label=<name>   Required label for large changes (default: ${DEFAULT_APPROVAL_LABEL})
  --pr-labels=<a,b>         Comma-separated PR labels (overrides env/event payload)
  --max-added=<n>           Threshold for added findings (default: ${DEFAULT_REGRESSION_THRESHOLDS.maxAdded})
  --max-removed=<n>         Threshold for removed findings (default: ${DEFAULT_REGRESSION_THRESHOLDS.maxRemoved})
  --max-changed=<n>         Threshold for modified findings (default: ${DEFAULT_REGRESSION_THRESHOLDS.maxChanged})
  --max-total-delta=<n>     Threshold for total finding delta (default: ${DEFAULT_REGRESSION_THRESHOLDS.maxTotalDelta})
  --no-gate                 Exit 0 even if large change lacks approval label
  --help, -h                Show help`;
}

export async function runEvalRulesCli(
  argv: string[] = process.argv.slice(2),
  env: Record<string, string | undefined> = process.env,
  deps: {
    repoRoot?: string;
    runBaselineFn?: (params: {
      repoRoot: string;
      baseRef: string;
      corpusSamples: readonly HistoricalDiffSample[];
    }) => RuleRegressionSnapshot;
    fetchImpl?: typeof fetch;
  } = {},
): Promise<{ report: RuleRegressionReport | null; exitCode: number }> {
  const options = parseEvalRulesArgs(argv);
  const repoRoot = deps.repoRoot ?? process.cwd();

  if (options.help) {
    console.log(buildHelpText());
    return { report: null, exitCode: 0 };
  }

  if (options.mode === "collect") {
    const newSamples = collectAnonymizedGitDiffs({
      repoRoot,
      commitRange: options.commitRange,
      sinceCommits: options.sinceCommits,
      optIn: options.optIn,
    });
    const validation = validateHistoricalCorpus(newSamples);
    if (!validation.valid) {
      console.error(
        `Collected corpus failed privacy validation: ${validation.violations.join("; ")}`,
      );
      return { report: null, exitCode: 1 };
    }
    const payload: HistoricalCorpusFile = {
      version: 1,
      description:
        "Anonymized, redacted, and synthetic historical diffs for rule regression testing (#3274).",
      samples: newSamples,
    };
    if (options.outPath) {
      fs.writeFileSync(options.outPath, `${JSON.stringify(payload, null, 2)}\n`, "utf8");
    } else {
      console.log(JSON.stringify(payload, null, 2));
    }
    return { report: null, exitCode: 0 };
  }

  const corpusSamples = loadHistoricalCorpus(options.corpusPath);

  if (options.mode === "snapshot") {
    const snapshot = runCorpusEvaluation(corpusSamples, { ref: options.headRef });
    const serialized = `${JSON.stringify(snapshot, null, 2)}\n`;
    if (options.outPath) {
      fs.writeFileSync(options.outPath, serialized, "utf8");
    } else {
      console.log(serialized);
    }
    return { report: null, exitCode: 0 };
  }

  const eventMeta = readGitEventPayload(env);
  const effectiveBaseRef =
    options.baseRef === "HEAD~1" && eventMeta.baseSha ? eventMeta.baseSha : options.baseRef;

  const baselineSnapshot = options.baselineJson
    ? (JSON.parse(fs.readFileSync(options.baselineJson, "utf8")) as RuleRegressionSnapshot)
    : (deps.runBaselineFn ?? runBaselineInGitWorktree)({
        repoRoot,
        baseRef: effectiveBaseRef,
        corpusSamples,
      });

  const candidateSnapshot = options.candidateJson
    ? (JSON.parse(fs.readFileSync(options.candidateJson, "utf8")) as RuleRegressionSnapshot)
    : runCorpusEvaluation(corpusSamples, { ref: options.headRef });

  let prLabels = options.prLabels ?? eventMeta.labels ?? [];
  if (prLabels.length === 0 && typeof env.PR_LABELS === "string" && env.PR_LABELS.trim()) {
    prLabels = env.PR_LABELS.split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  }

  const repository = env.GITHUB_REPOSITORY || eventMeta.repository || "";
  const prNumber = env.PR_NUMBER || eventMeta.prNumber || "";
  const token = env.GITHUB_TOKEN || "";

  if (prLabels.length === 0 && token && repository && prNumber) {
    prLabels = await fetchPullRequestLabels({
      repository,
      prNumber,
      token,
      fetchImpl: deps.fetchImpl,
    });
  }

  const thresholds: Partial<RuleRegressionThresholds> = {
    ...(options.maxAdded !== undefined ? { maxAdded: options.maxAdded } : {}),
    ...(options.maxRemoved !== undefined ? { maxRemoved: options.maxRemoved } : {}),
    ...(options.maxChanged !== undefined ? { maxChanged: options.maxChanged } : {}),
    ...(options.maxTotalDelta !== undefined ? { maxTotalDelta: options.maxTotalDelta } : {}),
    ...(options.approvalLabel ? { approvalLabel: options.approvalLabel } : {}),
  };

  const report = compareRuleSnapshots({
    baseline: baselineSnapshot,
    candidate: candidateSnapshot,
    thresholds,
    prLabels,
  });

  const markdownReport = formatRuleRegressionMarkdown(report);

  if (options.outPath) {
    const outContent = options.json
      ? `${JSON.stringify(report, null, 2)}\n`
      : `${markdownReport}\n`;
    fs.writeFileSync(options.outPath, outContent, "utf8");
  }

  if (options.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(markdownReport);
  }

  if (env.GITHUB_STEP_SUMMARY) {
    try {
      fs.appendFileSync(env.GITHUB_STEP_SUMMARY, `\n${markdownReport}\n`, "utf8");
    } catch {
      // Ignore outside writable CI summary file
    }
  }

  if (options.postComment) {
    const commentOutcome = await upsertRuleRegressionComment({
      repository,
      prNumber,
      token,
      isFork: env.PR_IS_FORK === "true" || eventMeta.isFork,
      commentBody: markdownReport,
      fetchImpl: deps.fetchImpl,
    });
    if (commentOutcome.action === "error") {
      console.error(`Warning: could not post PR comment (${commentOutcome.reason})`);
    }
  }

  if (options.failOnLargeChange && report.gate.requiresApproval && !report.gate.approved) {
    console.error(
      `::error::Large rule regression delta requires explicit approval label "${report.gate.approvalLabel}".`,
    );
    return { report, exitCode: 1 };
  }

  return { report, exitCode: 0 };
}

if (
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))
) {
  runEvalRulesCli()
    .then(({ exitCode }) => {
      process.exit(exitCode);
    })
    .catch((err) => {
      console.error("Fatal error running rule regression evaluator:", err);
      process.exit(1);
    });
}
