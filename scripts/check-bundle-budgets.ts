import fs from "node:fs";
import path from "node:path";

export interface RouteBudgetEntry {
  budgetKb: number;
  baselineKb?: number;
  description?: string;
}

export interface BundleBudgetSettings {
  maxRouteGrowthPercent: number;
  maxRouteGrowthKb: number;
  unit?: string;
}

export interface BundleBudgetConfig {
  name?: string;
  version?: number;
  description?: string;
  settings: BundleBudgetSettings;
  routes: Record<string, RouteBudgetEntry>;
}

export interface RouteEvaluation {
  route: string;
  actualKb: number;
  baselineKb?: number;
  budgetKb: number;
  growthPercent?: number;
  growthKb?: number;
  measured: boolean;
  passed: boolean;
  status: "PASS" | "EXCEEDED_BUDGET" | "EXCEEDED_GROWTH" | "MISSING_ROUTE";
  message?: string;
}

export interface BudgetEvaluationResult {
  passed: boolean;
  totalRoutes: number;
  passedRoutes: number;
  failedRoutes: number;
  evaluations: RouteEvaluation[];
}

export interface EvaluateBudgetOptions {
  /** Fail when a route configured in `bundle-budget.json` is missing from build manifests. */
  requireMeasured?: boolean;
}

/**
 * Load bundle budget configuration from disk.
 */
export function loadBudgetConfig(
  configPath: string = path.resolve(process.cwd(), "bundle-budget.json"),
): BundleBudgetConfig {
  if (!fs.existsSync(configPath)) {
    throw new Error(`Budget configuration file not found at: ${configPath}`);
  }
  const content = fs.readFileSync(configPath, "utf-8");
  return JSON.parse(content) as BundleBudgetConfig;
}

function isJsChunk(chunk: string): boolean {
  const clean = chunk.split("?")[0] ?? chunk;
  return clean.endsWith(".js") || clean.endsWith(".mjs");
}

function resolveChunkPath(nextDir: string, chunk: string): string {
  const clean = (chunk.split("?")[0] ?? chunk).replace(/^\/?_next\//, "");
  return path.join(nextDir, clean);
}

function normalizeAppRoute(appRoute: string): string {
  // Strip App Router route groups like /(app)/dashboard/page -> /dashboard
  let normalized = appRoute.replace(/\/\([^/]+\)/g, "").replace(/\/page$/, "");
  if (normalized === "") normalized = "/";
  return normalized;
}

function sumChunkSizesBytes(
  nextDir: string,
  chunks: readonly string[],
  seenFiles?: Set<string>,
): number {
  const countedFiles = seenFiles ?? new Set<string>();
  let totalBytes = 0;

  for (const chunk of chunks) {
    if (!isJsChunk(chunk)) continue;
    const normalizedKey = (chunk.split("?")[0] ?? chunk).replace(/^\/?_next\//, "");
    if (countedFiles.has(normalizedKey)) continue;
    countedFiles.add(normalizedKey);

    const chunkPath = resolveChunkPath(nextDir, chunk);
    if (fs.existsSync(chunkPath)) {
      totalBytes += fs.statSync(chunkPath).size;
    }
  }

  return totalBytes;
}

/**
 * Parse per-route first-load JavaScript bundle sizes (in kB) from Next.js build manifests.
 */
export function parseRouteSizesFromManifest(
  nextDir: string = path.resolve(process.cwd(), ".next"),
): Record<string, number> {
  const appBuildManifestPath = path.join(nextDir, "app-build-manifest.json");
  const buildManifestPath = path.join(nextDir, "build-manifest.json");

  const hasAppManifest = fs.existsSync(appBuildManifestPath);
  const hasBuildManifest = fs.existsSync(buildManifestPath);

  if (!hasAppManifest && !hasBuildManifest) {
    throw new Error(
      `Next.js build manifests not found in ${nextDir}. Run "npm run build" before checking bundle budgets.`,
    );
  }

  const routeSizes: Record<string, number> = {};
  let buildManifest: {
    pages?: Record<string, string[]>;
    rootMainFiles?: string[];
    polyfillFiles?: string[];
  } = {};

  if (hasBuildManifest) {
    buildManifest = JSON.parse(fs.readFileSync(buildManifestPath, "utf-8"));
  }

  const sharedRuntimeChunks: string[] = [
    ...(Array.isArray(buildManifest.rootMainFiles) ? buildManifest.rootMainFiles : []),
    ...(Array.isArray(buildManifest.polyfillFiles) ? buildManifest.polyfillFiles : []),
  ];

  // App router manifest parsing
  if (hasAppManifest) {
    const appManifest = JSON.parse(fs.readFileSync(appBuildManifestPath, "utf-8"));
    const pages = appManifest.pages || {};

    for (const [appRoute, chunks] of Object.entries(pages)) {
      const normalizedRoute = normalizeAppRoute(appRoute);
      const chunkList = [
        ...sharedRuntimeChunks,
        ...(Array.isArray(chunks) ? (chunks as string[]) : []),
      ];
      const totalBytes = sumChunkSizesBytes(nextDir, chunkList);
      const sizeKb = Math.round((totalBytes / 1024) * 10) / 10;
      routeSizes[normalizedRoute] = sizeKb;
    }
  }

  // Fallback or supplementary Pages router manifest parsing
  if (hasBuildManifest) {
    const pages = buildManifest.pages || {};
    for (const [pageRoute, chunks] of Object.entries(pages)) {
      if (routeSizes[pageRoute] === undefined) {
        const chunkList = [
          ...sharedRuntimeChunks,
          ...(Array.isArray(chunks) ? (chunks as string[]) : []),
        ];
        const totalBytes = sumChunkSizesBytes(nextDir, chunkList);
        routeSizes[pageRoute] = Math.round((totalBytes / 1024) * 10) / 10;
      }
    }
  }

  return routeSizes;
}

/**
 * Evaluates measured route sizes against stored budgets and growth thresholds.
 */
export function evaluateRouteBudgets(
  routeSizes: Record<string, number>,
  config: BundleBudgetConfig,
  options: EvaluateBudgetOptions = {},
): BudgetEvaluationResult {
  const evaluations: RouteEvaluation[] = [];
  const { maxRouteGrowthPercent, maxRouteGrowthKb } = config.settings;

  for (const [route, entry] of Object.entries(config.routes)) {
    const measured = routeSizes[route] !== undefined;
    // If route was measured, use actual size; otherwise fall back to baseline when optional
    const actualKb = routeSizes[route] ?? entry.baselineKb ?? 0;
    const baselineKb = entry.baselineKb;
    const budgetKb = entry.budgetKb;

    let growthKb: number | undefined;
    let growthPercent: number | undefined;

    if (typeof baselineKb === "number" && baselineKb > 0) {
      growthKb = Math.round((actualKb - baselineKb) * 10) / 10;
      growthPercent = Math.round(((actualKb - baselineKb) / baselineKb) * 1000) / 10;
    }

    let status: RouteEvaluation["status"] = "PASS";
    let message: string | undefined;

    if (!measured && options.requireMeasured) {
      status = "MISSING_ROUTE";
      message = `Route "${route}" was not found in Next.js build manifests (verify route path in bundle-budget.json).`;
    } else if (actualKb > budgetKb) {
      status = "EXCEEDED_BUDGET";
      const overKb = (actualKb - budgetKb).toFixed(1);
      message = `Exceeded max budget: ${actualKb.toFixed(1)} kB > ${budgetKb} kB (+${overKb} kB)`;
    } else if (
      typeof growthKb === "number" &&
      typeof growthPercent === "number" &&
      growthKb > maxRouteGrowthKb &&
      growthPercent > maxRouteGrowthPercent
    ) {
      status = "EXCEEDED_GROWTH";
      message = `Exceeded growth threshold: +${growthKb.toFixed(1)} kB (+${growthPercent.toFixed(1)}% > ${maxRouteGrowthPercent}%)`;
    }

    evaluations.push({
      route,
      actualKb,
      baselineKb,
      budgetKb,
      growthKb,
      growthPercent,
      measured,
      passed: status === "PASS",
      status,
      message,
    });
  }

  const passedRoutes = evaluations.filter((e) => e.passed).length;
  const failedRoutes = evaluations.filter((e) => !e.passed).length;

  return {
    passed: failedRoutes === 0,
    totalRoutes: evaluations.length,
    passedRoutes,
    failedRoutes,
    evaluations,
  };
}

/**
 * Format the evaluation report into an aligned ASCII table for CI job logs.
 */
export function formatBudgetReportTable(result: BudgetEvaluationResult): string {
  const routeWidth = Math.max(24, ...result.evaluations.map((e) => e.route.length));
  const actualWidth = 11;
  const baselineWidth = 12;
  const budgetWidth = 11;
  const statusWidth = 19;

  const h = (len: number) => "═".repeat(len + 2);
  const topBorder = `╔${h(routeWidth)}╦${h(actualWidth)}╦${h(baselineWidth)}╦${h(budgetWidth)}╦${h(statusWidth)}╗`;
  const midBorder = `╠${h(routeWidth)}╬${h(actualWidth)}╬${h(baselineWidth)}╬${h(budgetWidth)}╬${h(statusWidth)}╣`;
  const botBorder = `╚${h(routeWidth)}╩${h(actualWidth)}╩${h(baselineWidth)}╩${h(budgetWidth)}╩${h(statusWidth)}╝`;

  const lines: string[] = [
    topBorder,
    `║ ${"Route".padEnd(routeWidth)} ║ ${"Actual (kB)".padEnd(actualWidth)} ║ ${"Baseline(kB)".padEnd(baselineWidth)} ║ ${"Budget (kB)".padEnd(budgetWidth)} ║ ${"Status".padEnd(statusWidth)} ║`,
    midBorder,
  ];

  const innerContentWidth =
    routeWidth + actualWidth + baselineWidth + budgetWidth + statusWidth + 12;

  for (const evalItem of result.evaluations) {
    const routeCol = evalItem.route.padEnd(routeWidth);
    const actualCol = `${evalItem.actualKb.toFixed(1)} kB`.padEnd(actualWidth);
    const baselineCol = (
      typeof evalItem.baselineKb === "number" ? `${evalItem.baselineKb.toFixed(1)} kB` : "N/A"
    ).padEnd(baselineWidth);
    const budgetCol = `${evalItem.budgetKb.toFixed(1)} kB`.padEnd(budgetWidth);
    const statusLabel = evalItem.passed ? "✅ PASS" : "❌ FAIL";
    const statusCol = statusLabel.padEnd(statusWidth);

    lines.push(`║ ${routeCol} ║ ${actualCol} ║ ${baselineCol} ║ ${budgetCol} ║ ${statusCol} ║`);

    if (!evalItem.passed && evalItem.message) {
      const detail = `  ↳ ${evalItem.message}`;
      lines.push(`║ ${detail.padEnd(innerContentWidth)} ║`);
    }
  }

  lines.push(botBorder);
  return lines.join("\n");
}

/**
 * Format a Markdown summary table for GitHub Actions `$GITHUB_STEP_SUMMARY`.
 */
export function formatBudgetSummaryMarkdown(result: BudgetEvaluationResult): string {
  const lines: string[] = [
    "### JavaScript First-Load Bundle Budgets",
    "",
    "| Route | Actual (kB) | Baseline (kB) | Budget (kB) | Status |",
    "| :--- | ---: | ---: | ---: | :--- |",
  ];

  for (const evalItem of result.evaluations) {
    const baseline =
      typeof evalItem.baselineKb === "number" ? `${evalItem.baselineKb.toFixed(1)} kB` : "N/A";
    const status = evalItem.passed
      ? "PASS"
      : `FAIL${evalItem.message ? ` (${evalItem.message})` : ""}`;
    lines.push(
      `| \`${evalItem.route}\` | ${evalItem.actualKb.toFixed(1)} kB | ${baseline} | ${evalItem.budgetKb.toFixed(1)} kB | ${status} |`,
    );
  }

  lines.push("");
  lines.push(
    result.passed
      ? `All ${result.passedRoutes} configured routes are within first-load JS budgets.`
      : `${result.failedRoutes} of ${result.totalRoutes} routes exceeded JavaScript size budgets.`,
  );
  lines.push("");
  return lines.join("\n");
}

export function runBundleBudgetCheck(configPath?: string, nextDir?: string): boolean {
  console.log(
    "🔍 Checking first-load JavaScript bundle size budgets against bundle-budget.json...",
  );

  try {
    const config = loadBudgetConfig(configPath);
    const routeSizes = parseRouteSizesFromManifest(nextDir);
    const result = evaluateRouteBudgets(routeSizes, config, { requireMeasured: true });

    console.log("\n" + formatBudgetReportTable(result) + "\n");

    const stepSummaryPath = process.env.GITHUB_STEP_SUMMARY;
    if (stepSummaryPath) {
      try {
        fs.appendFileSync(stepSummaryPath, formatBudgetSummaryMarkdown(result), "utf-8");
      } catch (summaryErr) {
        console.warn("Warning: Could not write GITHUB_STEP_SUMMARY:", summaryErr);
      }
    }

    if (!result.passed) {
      console.error(
        `❌ BUNDLE BUDGET FAILED: ${result.failedRoutes} of ${result.totalRoutes} routes exceeded first-load JavaScript size budgets.\n`,
      );
      for (const failure of result.evaluations.filter((e) => !e.passed)) {
        console.error(
          `  - ${failure.route}: ${failure.actualKb.toFixed(1)} kB vs ${failure.budgetKb.toFixed(1)} kB budget (${failure.message})`,
        );
      }
      console.error("\nRemediation guidance:");
      console.error("  1. Inspect large client chunks locally with `npm run analyze`.");
      console.error(
        "  2. Lazy-load non-critical client widgets with `next/dynamic` or move logic to Server Components.",
      );
      console.error(
        "  3. If the increase is intentional, update `bundle-budget.json` and document justification per `CONTRIBUTING.md`.",
      );
      return false;
    }

    console.log(
      `✅ BUNDLE BUDGET PASSED: All ${result.passedRoutes} routes are within acceptable first-load JavaScript size limits.`,
    );
    return true;
  } catch (error) {
    console.error("❌ Error executing bundle budget check:", error);
    return false;
  }
}

// Direct execution entrypoint
if (process.argv[1] && process.argv[1].endsWith("check-bundle-budgets.ts")) {
  const success = runBundleBudgetCheck();
  if (!success) {
    process.exit(1);
  }
}
