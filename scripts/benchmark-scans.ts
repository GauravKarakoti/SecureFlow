#!/usr/bin/env tsx
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
  buildUpdatedBenchmarkBaseline,
  evaluateBenchmarkAgainstBaseline,
  formatBenchmarkReportMarkdown,
  loadBenchmarkBaseline,
  runScanBenchmark,
  verifyBaselineUpdateCommitPolicy,
} from "../src/lib/rules/scan-benchmark";

export interface BenchmarkCliArgs {
  iterations: number;
  warmup: number;
  check: boolean;
  updateBaseline: boolean;
  checkBaselinePolicy: boolean;
  reason: string;
  baselinePath: string;
  jsonOut?: string;
  baseRef: string;
  help: boolean;
}

export function parseBenchmarkCliArgs(
  argv: readonly string[],
  cwd: string = process.cwd(),
): BenchmarkCliArgs {
  const out: BenchmarkCliArgs = {
    iterations: 5,
    warmup: 2,
    check: false,
    updateBaseline: false,
    checkBaselinePolicy: false,
    reason: "",
    baselinePath: path.resolve(cwd, "scripts/benchmarks/scan-benchmark-baseline.json"),
    baseRef: "origin/main",
    help: false,
  };

  for (const arg of argv) {
    if (arg === "--check") out.check = true;
    else if (arg === "--update-baseline") out.updateBaseline = true;
    else if (arg === "--check-baseline-policy") out.checkBaselinePolicy = true;
    else if (arg === "--help" || arg === "-h") out.help = true;
    else if (arg.startsWith("--iterations=")) {
      const n = Number.parseInt(arg.slice("--iterations=".length), 10);
      if (Number.isFinite(n) && n >= 1) out.iterations = n;
    } else if (arg.startsWith("--warmup=")) {
      const n = Number.parseInt(arg.slice("--warmup=".length), 10);
      if (Number.isFinite(n) && n >= 0) out.warmup = n;
    } else if (arg.startsWith("--reason=")) {
      out.reason = arg.slice("--reason=".length);
    } else if (arg.startsWith("--baseline=")) {
      out.baselinePath = path.resolve(cwd, arg.slice("--baseline=".length));
    } else if (arg.startsWith("--json-out=")) {
      out.jsonOut = path.resolve(cwd, arg.slice("--json-out=".length));
    } else if (arg.startsWith("--base-ref=")) {
      out.baseRef = arg.slice("--base-ref=".length);
    }
  }

  return out;
}

function tryReadGitFile(ref: string, repoRelPath: string): string | null {
  try {
    return execFileSync("git", ["show", `${ref}:${repoRelPath}`], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
  } catch {
    return null;
  }
}

function tryReadGitCommitSha(): string {
  try {
    return execFileSync("git", ["rev-parse", "--short", "HEAD"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
  } catch {
    return "local";
  }
}

function tryReadRecentCommitMessages(baseRef: string): string[] {
  try {
    const raw = execFileSync("git", ["log", `${baseRef}..HEAD`, "--format=%s%n%b"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
    return raw
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
  } catch {
    return [];
  }
}

function printHelp(): void {
  console.log(`SecureFlow Scan Performance & Memory Benchmark (#3268)

Usage:
  tsx scripts/benchmark-scans.ts [options]

Options:
  --check                  Compare benchmark results against stored baseline; exit 1 on regression
  --check-baseline-policy  Verify baseline updates include an explicit reason and commit/PR context
  --update-baseline        Write new baseline JSON (requires --reason="<explanation>")
  --reason="<text>"        Required explanation when updating the stored baseline
  --iterations=<n>         Measured iterations per run (default: 5)
  --warmup=<n>             Warmup runs before measurement (default: 2)
  --baseline=<path>        Custom baseline JSON path
  --json-out=<path>        Optional output path for structured JSON benchmark report
  --base-ref=<git-ref>     Git ref to compare baseline updates against (default: origin/main)
  -h, --help               Show this help message
`);
}

export async function runBenchmarkCli(
  argv: readonly string[] = process.argv.slice(2),
): Promise<number> {
  const args = parseBenchmarkCliArgs(argv);
  if (args.help) {
    printHelp();
    return 0;
  }

  if (args.checkBaselinePolicy) {
    const relPath = path.relative(process.cwd(), args.baselinePath).replace(/\\/g, "/");
    if (!fs.existsSync(args.baselinePath)) {
      console.error(`Baseline file not found: ${args.baselinePath}`);
      return 1;
    }
    const headJsonRaw = fs.readFileSync(args.baselinePath, "utf8");
    const baseJsonRaw =
      tryReadGitFile(args.baseRef, relPath) ?? tryReadGitFile("upstream/main", relPath);
    const commitMessages = tryReadRecentCommitMessages(args.baseRef);
    const policyCheck = verifyBaselineUpdateCommitPolicy({
      baseJsonRaw,
      headJsonRaw,
      commitMessages,
      prBody: process.env.PR_BODY,
    });
    if (!policyCheck.ok) {
      for (const err of policyCheck.errors) {
        console.error(`Baseline policy error: ${err}`);
      }
      return 1;
    }
    console.log("Baseline update policy verified.");
  }

  const report = runScanBenchmark({
    warmupIterations: args.warmup,
    iterations: args.iterations,
  });

  if (args.jsonOut) {
    fs.mkdirSync(path.dirname(args.jsonOut), { recursive: true });
    fs.writeFileSync(args.jsonOut, JSON.stringify(report, null, 2) + "\n", "utf8");
  }

  if (args.updateBaseline) {
    const nextBaseline = buildUpdatedBenchmarkBaseline(report, {
      reason: args.reason,
      commitSha: tryReadGitCommitSha(),
    });
    fs.mkdirSync(path.dirname(args.baselinePath), { recursive: true });
    fs.writeFileSync(args.baselinePath, JSON.stringify(nextBaseline, null, 2) + "\n", "utf8");
    console.log(`Updated benchmark baseline at ${args.baselinePath}`);
    console.log(formatBenchmarkReportMarkdown(report));
    return 0;
  }

  if (args.check) {
    if (!fs.existsSync(args.baselinePath)) {
      console.error(`Baseline file missing at ${args.baselinePath}. Run --update-baseline first.`);
      return 1;
    }
    const baseline = loadBenchmarkBaseline(args.baselinePath);
    const comparison = evaluateBenchmarkAgainstBaseline(report, baseline);
    const markdown = formatBenchmarkReportMarkdown(report, comparison);
    console.log(markdown);

    if (process.env.GITHUB_STEP_SUMMARY) {
      fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${markdown}\n\n`, "utf8");
    }

    if (!comparison.passed) {
      console.error("\nScan benchmark regression gate FAILED.");
      return 1;
    }
    console.log("\nScan benchmark regression gate PASSED.");
    return 0;
  }

  console.log(formatBenchmarkReportMarkdown(report));
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  runBenchmarkCli().then(
    (code) => process.exit(code),
    (err) => {
      console.error(err instanceof Error ? err.message : String(err));
      process.exit(1);
    },
  );
}
