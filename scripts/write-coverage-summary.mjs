#!/usr/bin/env node

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const METRICS = ["lines", "statements", "functions", "branches"];

/**
 * Extracts numeric coverage thresholds from a Vitest config file so
 * vitest.config.ts and packages/cli/vitest.config.ts remain the single source of truth.
 * @param {string} configPath
 * @returns {Record<string, number>}
 */
export function readThresholdsFromConfig(configPath) {
  const source = fs.readFileSync(configPath, "utf8");
  const blockMatch = source.match(/thresholds\s*:\s*\{([\s\S]*?)\}/);
  if (!blockMatch) {
    throw new Error(`No coverage thresholds block found in ${configPath}`);
  }

  const block = blockMatch[1];
  /** @type {Record<string, number>} */
  const thresholds = {};
  for (const metric of METRICS) {
    const metricMatch = block.match(new RegExp(`${metric}\\s*:\\s*(\\d+(?:\\.\\d+)?)`));
    if (!metricMatch) {
      throw new Error(`Missing '${metric}' coverage threshold in ${configPath}`);
    }
    thresholds[metric] = Number(metricMatch[1]);
  }
  return thresholds;
}

/**
 * Normalizes either a full Vitest coverage-summary.json payload or its `total` object.
 */
export function parseCoverageTotal(raw) {
  if (!raw || typeof raw !== "string" || raw.trim() === "" || raw.trim() === "null") {
    return null;
  }
  const parsed = JSON.parse(raw);
  const total = parsed?.total ?? parsed;
  if (!total || typeof total !== "object") return null;

  for (const metric of METRICS) {
    if (typeof total[metric]?.pct !== "number") {
      return null;
    }
  }
  return total;
}

/**
 * Evaluates a package's measured coverage metrics against configured thresholds.
 * @param {{ name: string; configPath?: string; summaryTotal: Record<string, { pct: number }> | null; thresholds?: Record<string, number> }} input
 */
export function evaluatePackageCoverage({ name, configPath, summaryTotal, thresholds }) {
  const resolvedThresholds =
    thresholds ??
    readThresholdsFromConfig(
      (() => {
        if (!configPath) throw new Error("Missing configPath when thresholds are omitted");
        return configPath;
      })(),
    );
  if (!summaryTotal) {
    return {
      name,
      available: false,
      passed: false,
      thresholds: resolvedThresholds,
      metrics: null,
    };
  }

  /** @type {Record<string, { pct: number; min: number; ok: boolean }>} */
  const metrics = {};
  let passed = true;
  for (const metric of METRICS) {
    const pct = Number(summaryTotal[metric]?.pct ?? 0);
    const min = resolvedThresholds[metric];
    const ok = pct >= min;
    if (!ok) passed = false;
    metrics[metric] = { pct, min, ok };
  }

  return {
    name,
    available: true,
    passed,
    thresholds: resolvedThresholds,
    metrics,
  };
}

function formatMetricCell(entry) {
  if (!entry) return "N/A";
  const icon = entry.ok ? "✅" : "❌";
  return `${entry.pct.toFixed(2)}% (min ${entry.min}%) ${icon}`;
}

/**
 * Formats a concise per-package Markdown coverage summary suitable for GitHub Job Summaries.
 */
export function formatCoverageSummaryMarkdown(packages) {
  const lines = [
    "## Test Coverage Summary",
    "",
    "| Package | Lines | Statements | Functions | Branches | Status |",
    "| :--- | :--- | :--- | :--- | :--- | :--- |",
  ];

  for (const pkg of packages) {
    if (!pkg.available || !pkg.metrics) {
      lines.push(
        `| \`${pkg.name}\` | — (min ${pkg.thresholds.lines}%) | — (min ${pkg.thresholds.statements}%) | — (min ${pkg.thresholds.functions}%) | — (min ${pkg.thresholds.branches}%) | ⚠️ Unavailable |`,
      );
      continue;
    }

    const status = pkg.passed ? "✅ Passed" : "❌ Below threshold";
    lines.push(
      `| \`${pkg.name}\` | ${formatMetricCell(pkg.metrics.lines)} | ${formatMetricCell(pkg.metrics.statements)} | ${formatMetricCell(pkg.metrics.functions)} | ${formatMetricCell(pkg.metrics.branches)} | ${status} |`,
    );
  }

  lines.push(
    "",
    "Thresholds are configured in `vitest.config.ts` (root app) and `packages/cli/vitest.config.ts` (CLI).",
  );
  return `${lines.join("\n")}\n`;
}

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg?.startsWith("--")) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        args[key] = next;
        i += 1;
      } else {
        args[key] = "true";
      }
    }
  }
  return args;
}

function loadSummaryTotal({ jsonArg, fileArg }) {
  if (jsonArg !== undefined) {
    return parseCoverageTotal(jsonArg);
  }
  if (fileArg && fs.existsSync(fileArg)) {
    return parseCoverageTotal(fs.readFileSync(fileArg, "utf8"));
  }
  return null;
}

export function main(argv = process.argv.slice(2), cwd = process.cwd()) {
  const args = parseArgs(argv);
  const rootConfig = path.resolve(cwd, args["root-config"] || "vitest.config.ts");
  const cliConfig = path.resolve(cwd, args["cli-config"] || "packages/cli/vitest.config.ts");

  const rootTotal = loadSummaryTotal({
    jsonArg: args["root-json"],
    fileArg: path.resolve(cwd, args["root-summary"] || "coverage/coverage-summary.json"),
  });
  const cliTotal = loadSummaryTotal({
    jsonArg: args["cli-json"],
    fileArg: path.resolve(
      cwd,
      args["cli-summary"] || "packages/cli/coverage/coverage-summary.json",
    ),
  });

  const results = [
    evaluatePackageCoverage({
      name: "secureflow (root)",
      configPath: rootConfig,
      summaryTotal: rootTotal,
    }),
    evaluatePackageCoverage({
      name: "packages/cli",
      configPath: cliConfig,
      summaryTotal: cliTotal,
    }),
  ];

  const markdown = formatCoverageSummaryMarkdown(results);
  process.stdout.write(markdown);

  if (process.env.GITHUB_STEP_SUMMARY) {
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${markdown}\n`);
  }

  return results;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
