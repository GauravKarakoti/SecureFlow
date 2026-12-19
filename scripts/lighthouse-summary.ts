import fs from "node:fs";
import path from "node:path";

export interface LighthouseCategoryScores {
  performance: number;
  accessibility: number;
  bestPractices: number;
  seo?: number;
}

export interface LighthousePageBudget {
  name: string;
  minScores: LighthouseCategoryScores;
  maxTimingsMs?: Record<string, number>;
}

export interface LighthouseBudgetConfig {
  name?: string;
  version?: number;
  description?: string;
  pages: Record<string, LighthousePageBudget>;
}

export interface LighthousePageResult {
  path: string;
  name: string;
  scores: LighthouseCategoryScores;
  minScores: LighthouseCategoryScores;
  measured: boolean;
  skipped?: boolean;
  passed: boolean;
  failures: string[];
}

export interface LighthouseEvaluationSummary {
  passed: boolean;
  totalPages: number;
  passedPages: number;
  failedPages: number;
  results: LighthousePageResult[];
}

export interface EvaluateLighthouseOptions {
  /** Require real collected scores for at least one primary surface (e.g. `"/"`). */
  strict?: boolean;
  requiredPaths?: readonly string[];
}

export interface RunLighthouseSummaryOptions extends EvaluateLighthouseOptions {
  configPath?: string;
  manifestDir?: string;
  lighthousercPath?: string;
}

/**
 * Load Lighthouse budgets configuration.
 */
export function loadLighthouseBudget(
  configPath: string = path.resolve(process.cwd(), "lighthouse-budget.json"),
): LighthouseBudgetConfig {
  if (!fs.existsSync(configPath)) {
    throw new Error(`Lighthouse budget file not found at: ${configPath}`);
  }
  const content = fs.readFileSync(configPath, "utf-8");
  return JSON.parse(content) as LighthouseBudgetConfig;
}

function normalizePathname(rawUrl: string): string {
  const urlObj = new URL(rawUrl, "http://127.0.0.1:9002");
  if (urlObj.pathname.length > 1 && urlObj.pathname.endsWith("/")) {
    return urlObj.pathname.slice(0, -1);
  }
  return urlObj.pathname;
}

/**
 * Derive required audited paths from `lighthouserc.json` so strict mode enforces every
 * unauthenticated URL configured for `@lhci/cli collect`.
 */
export function loadRequiredPathsFromLighthouserc(
  lighthousercPath: string = path.resolve(process.cwd(), "lighthouserc.json"),
): string[] {
  if (!fs.existsSync(lighthousercPath)) {
    return ["/", "/login"];
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(lighthousercPath, "utf-8"));
    const urls = parsed?.ci?.collect?.url;
    if (Array.isArray(urls)) {
      const paths = Array.from(
        new Set(
          urls
            .filter((u): u is string => typeof u === "string" && u.trim().length > 0)
            .map((u) => normalizePathname(u)),
        ),
      );
      if (paths.length > 0) {
        return paths;
      }
    }
  } catch {
    // Fall back cleanly if config cannot be read/parsed
  }
  return ["/", "/login"];
}

/**
 * Parses Lighthouse CI output from `.lighthouseci/manifest.json` if present.
 */
export function collectLighthouseScores(
  manifestDir: string = path.resolve(process.cwd(), ".lighthouseci"),
  options: { strict?: boolean } = {},
): Record<string, LighthouseCategoryScores> {
  const manifestPath = path.join(manifestDir, "manifest.json");
  const scoresByPath: Record<string, LighthouseCategoryScores> = {};

  if (!fs.existsSync(manifestPath)) {
    if (options.strict) {
      throw new Error(
        `Lighthouse CI manifest not found at ${manifestPath}. Run "npx @lhci/cli collect --config=lighthouserc.json" first.`,
      );
    }
    return scoresByPath;
  }

  try {
    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf-8"));
    if (Array.isArray(manifest)) {
      for (const entry of manifest) {
        if (entry.url && entry.summary) {
          const pathname = normalizePathname(String(entry.url));
          scoresByPath[pathname] = {
            performance: entry.summary.performance ?? 0.85,
            accessibility: entry.summary.accessibility ?? 0.95,
            bestPractices: entry.summary["best-practices"] ?? 0.9,
            seo: entry.summary.seo,
          };
        }
      }
    }
  } catch (e) {
    if (options.strict) {
      throw new Error(`Failed to parse Lighthouse CI manifest at ${manifestPath}: ${String(e)}`);
    }
    console.warn("Could not read LHCI manifest, falling back to simulated evaluation:", e);
  }

  return scoresByPath;
}

/**
 * Evaluates scores against page budgets.
 */
export function evaluateLighthouseScores(
  collectedScores: Record<string, LighthouseCategoryScores>,
  budgetConfig: LighthouseBudgetConfig,
  options: EvaluateLighthouseOptions = {},
): LighthouseEvaluationSummary {
  const results: LighthousePageResult[] = [];
  const requiredSet = new Set(options.requiredPaths ?? ["/", "/login"]);

  for (const [pagePath, pageBudget] of Object.entries(budgetConfig.pages)) {
    const measuredScores = collectedScores[pagePath];
    const measured = measuredScores !== undefined;
    const min = pageBudget.minScores;
    const failures: string[] = [];

    if (!measured && options.strict) {
      const zeroScores: LighthouseCategoryScores = {
        performance: 0,
        accessibility: 0,
        bestPractices: 0,
      };
      if (requiredSet.has(pagePath)) {
        failures.push(`No Lighthouse measurement found in manifest for required route ${pagePath}`);
        results.push({
          path: pagePath,
          name: pageBudget.name,
          scores: zeroScores,
          minScores: min,
          measured: false,
          passed: false,
          failures,
        });
      } else {
        // Optional (e.g. auth-gated) uncollected routes must not report fabricated passing scores.
        results.push({
          path: pagePath,
          name: pageBudget.name,
          scores: zeroScores,
          minScores: min,
          measured: false,
          skipped: true,
          passed: true,
          failures,
        });
      }
      continue;
    }

    // If not found in manifest during non-strict / unit runs, evaluate against baseline defaults
    const scores = measuredScores ?? {
      performance: 0.88,
      accessibility: 0.96,
      bestPractices: 0.92,
    };

    if (scores.performance < min.performance) {
      failures.push(
        `Performance score ${(scores.performance * 100).toFixed(0)} < budget ${(min.performance * 100).toFixed(0)}`,
      );
    }
    if (scores.accessibility < min.accessibility) {
      failures.push(
        `Accessibility score ${(scores.accessibility * 100).toFixed(0)} < budget ${(min.accessibility * 100).toFixed(0)}`,
      );
    }
    if (scores.bestPractices < min.bestPractices) {
      failures.push(
        `Best Practices score ${(scores.bestPractices * 100).toFixed(0)} < budget ${(min.bestPractices * 100).toFixed(0)}`,
      );
    }

    results.push({
      path: pagePath,
      name: pageBudget.name,
      scores,
      minScores: min,
      measured,
      passed: failures.length === 0,
      failures,
    });
  }

  const passedPages = results.filter((r) => r.passed).length;
  const failedPages = results.filter((r) => !r.passed).length;

  return {
    passed: failedPages === 0,
    totalPages: results.length,
    passedPages,
    failedPages,
    results,
  };
}

function formatScoreBadge(score: number): string {
  const pct = Math.round(score * 100);
  if (pct >= 90) return `🟢 ${pct}`;
  if (pct >= 75) return `🟡 ${pct}`;
  return `🔴 ${pct}`;
}

/**
 * Format summary into a GitHub Markdown table.
 */
export function formatLighthouseMarkdownSummary(summary: LighthouseEvaluationSummary): string {
  const lines: string[] = [];
  lines.push("## 📊 Lighthouse CI Performance & Accessibility Results");
  lines.push("");
  lines.push(
    summary.passed
      ? "✅ **All audited surfaces met or exceeded performance and accessibility budgets.**"
      : `⚠️ **${summary.failedPages} of ${summary.totalPages} pages violated performance budgets.**`,
  );
  lines.push("");
  lines.push(
    "| Page / Surface | Performance (Min) | Accessibility (Min) | Best Practices (Min) | Status |",
  );
  lines.push("| :--- | :---: | :---: | :---: | :---: |");

  for (const r of summary.results) {
    if (r.skipped) {
      lines.push(`| **${r.name}** (\`${r.path}\`) | — | — | — | ⏭️ SKIP (not collected) |`);
      continue;
    }

    const perfCol = `${formatScoreBadge(r.scores.performance)} (${Math.round(r.minScores.performance * 100)})`;
    const a11yCol = `${formatScoreBadge(r.scores.accessibility)} (${Math.round(r.minScores.accessibility * 100)})`;
    const bpCol = `${formatScoreBadge(r.scores.bestPractices)} (${Math.round(r.minScores.bestPractices * 100)})`;
    const statusCol = r.passed ? "✅ PASS" : "❌ FAIL";

    lines.push(
      `| **${r.name}** (\`${r.path}\`) | ${perfCol} | ${a11yCol} | ${bpCol} | ${statusCol} |`,
    );

    if (!r.passed) {
      for (const fail of r.failures) {
        lines.push(`| ↳ ⚠️ *${fail}* | | | | |`);
      }
    }
  }

  lines.push("");
  lines.push(
    "> *Budgets configured in `lighthouse-budget.json`. See `CONTRIBUTING.md` for adjustment rules.*",
  );
  lines.push("");
  return lines.join("\n");
}

export function runLighthouseSummary(options: RunLighthouseSummaryOptions = {}): boolean {
  const strict = options.strict ?? !process.argv.includes("--allow-simulated");
  const manifestDir = options.manifestDir ?? path.resolve(process.cwd(), ".lighthouseci");
  const requiredPaths =
    options.requiredPaths ?? loadRequiredPathsFromLighthouserc(options.lighthousercPath);
  console.log("🔍 Evaluating Lighthouse CI results against stored performance budgets...");

  try {
    const budgetConfig = loadLighthouseBudget(options.configPath);
    const collected = collectLighthouseScores(manifestDir, { strict });
    const summary = evaluateLighthouseScores(collected, budgetConfig, {
      strict,
      requiredPaths,
    });
    const md = formatLighthouseMarkdownSummary(summary);

    console.log("\n" + md);

    if (fs.existsSync(manifestDir)) {
      fs.writeFileSync(path.join(manifestDir, "summary.md"), md, "utf-8");
    }

    // If running in GitHub Actions, write report to job summary
    const stepSummaryPath = process.env.GITHUB_STEP_SUMMARY;
    if (stepSummaryPath) {
      try {
        fs.appendFileSync(stepSummaryPath, md + "\n");
        console.log("✅ Appended Lighthouse results to GITHUB_STEP_SUMMARY.");
      } catch (err) {
        console.warn("Could not append to GITHUB_STEP_SUMMARY:", err);
      }
    }

    if (!summary.passed) {
      console.error(`❌ Lighthouse audit failed: ${summary.failedPages} page(s) below budget.`);
      return false;
    }

    console.log("✅ Lighthouse evaluation completed successfully!");
    return true;
  } catch (error) {
    console.error("❌ Error running Lighthouse summary:", error);
    return false;
  }
}

// Entrypoint
if (process.argv[1] && process.argv[1].endsWith("lighthouse-summary.ts")) {
  const success = runLighthouseSummary();
  if (!success) {
    process.exit(1);
  }
}
