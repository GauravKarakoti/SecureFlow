import { describe, it, expect, vi, afterEach } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  loadBudgetConfig,
  evaluateRouteBudgets,
  formatBudgetReportTable,
  formatBudgetSummaryMarkdown,
  parseRouteSizesFromManifest,
  runBundleBudgetCheck,
  type BundleBudgetConfig,
} from "./check-bundle-budgets";

describe("check-bundle-budgets", () => {
  let tempDirs: string[] = [];

  const createTempDir = (): string => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bundle-budget-test-"));
    tempDirs.push(dir);
    return dir;
  };

  afterEach(() => {
    vi.restoreAllMocks();
    delete process.env.GITHUB_STEP_SUMMARY;
    for (const dir of tempDirs) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
    tempDirs = [];
  });

  const mockConfig: BundleBudgetConfig = {
    name: "Test Budgets",
    settings: {
      maxRouteGrowthPercent: 10,
      maxRouteGrowthKb: 20,
    },
    routes: {
      "/": { budgetKb: 100, baselineKb: 80 },
      "/dashboard": { budgetKb: 200, baselineKb: 150 },
      "/dashboard/findings": { budgetKb: 250, baselineKb: 200 },
    },
  };

  it("passes when all routes are within budget and growth thresholds", () => {
    const routeSizes = {
      "/": 85, // grew 5kb / 6.25% (under 20kb and under 10%)
      "/dashboard": 155, // grew 5kb
      "/dashboard/findings": 200,
    };

    const result = evaluateRouteBudgets(routeSizes, mockConfig);
    expect(result.passed).toBe(true);
    expect(result.failedRoutes).toBe(0);
    expect(result.passedRoutes).toBe(3);
  });

  it("fails when a route exceeds absolute budgetKb", () => {
    const routeSizes = {
      "/": 110, // Exceeds 100kb budget
      "/dashboard": 150,
      "/dashboard/findings": 200,
    };

    const result = evaluateRouteBudgets(routeSizes, mockConfig);
    expect(result.passed).toBe(false);
    expect(result.failedRoutes).toBe(1);

    const rootEval = result.evaluations.find((e) => e.route === "/");
    expect(rootEval?.passed).toBe(false);
    expect(rootEval?.status).toBe("EXCEEDED_BUDGET");
    expect(rootEval?.message).toContain("Exceeded max budget: 110.0 kB > 100 kB");
  });

  it("fails when a route exceeds growth percentage and absolute growth threshold", () => {
    const routeSizes = {
      "/": 80,
      "/dashboard": 180, // Grew 30kb (20%) - exceeds both 20kb and 10%
      "/dashboard/findings": 200,
    };

    const result = evaluateRouteBudgets(routeSizes, mockConfig);
    expect(result.passed).toBe(false);
    expect(result.failedRoutes).toBe(1);

    const dashEval = result.evaluations.find((e) => e.route === "/dashboard");
    expect(dashEval?.passed).toBe(false);
    expect(dashEval?.status).toBe("EXCEEDED_GROWTH");
    expect(dashEval?.message).toContain("Exceeded growth threshold");
  });

  it("allows growth exceeding percentage if absolute growth is below threshold", () => {
    const smallRouteConfig: BundleBudgetConfig = {
      settings: { maxRouteGrowthPercent: 10, maxRouteGrowthKb: 20 },
      routes: {
        "/small": { budgetKb: 100, baselineKb: 50 },
      },
    };

    const result = evaluateRouteBudgets({ "/small": 55 }, smallRouteConfig); // +5kb (+10%)
    expect(result.passed).toBe(true);
  });

  it("formats budget report table and Markdown summary with size vs budget columns", () => {
    const routeSizes = {
      "/": 115, // fails
      "/dashboard": 150, // passes
    };

    const result = evaluateRouteBudgets(routeSizes, mockConfig);
    const table = formatBudgetReportTable(result);

    expect(table).toContain("Route");
    expect(table).toContain("Actual (kB)");
    expect(table).toContain("Budget (kB)");
    expect(table).toContain("Status");
    expect(table).toContain("❌ FAIL");
    expect(table).toContain("✅ PASS");

    const md = formatBudgetSummaryMarkdown(result);
    expect(md).toContain("| `/` | 115.0 kB | 80.0 kB | 100.0 kB | FAIL");
    expect(md).toContain("| `/dashboard` | 150.0 kB | 150.0 kB | 200.0 kB | PASS |");
  });

  it("parses App Router and Pages manifests cleanly, deduplicating shared chunks and skipping CSS", () => {
    const nextDir = createTempDir();
    fs.mkdirSync(path.join(nextDir, "static", "chunks"), { recursive: true });
    fs.mkdirSync(path.join(nextDir, "static", "css"), { recursive: true });

    // Shared runtime: 10 kB, Home chunk: 20 kB, Dashboard chunk: 30 kB, CSS (ignored): 50 kB
    fs.writeFileSync(path.join(nextDir, "static", "chunks", "main.js"), Buffer.alloc(10 * 1024));
    fs.writeFileSync(path.join(nextDir, "static", "chunks", "home.js"), Buffer.alloc(20 * 1024));
    fs.writeFileSync(path.join(nextDir, "static", "chunks", "dash.js"), Buffer.alloc(30 * 1024));
    fs.writeFileSync(path.join(nextDir, "static", "css", "app.css"), Buffer.alloc(50 * 1024));

    fs.writeFileSync(
      path.join(nextDir, "build-manifest.json"),
      JSON.stringify({
        rootMainFiles: ["static/chunks/main.js"],
        pages: { "/legacy": ["static/chunks/home.js"] },
      }),
    );
    fs.writeFileSync(
      path.join(nextDir, "app-build-manifest.json"),
      JSON.stringify({
        pages: {
          "/page": ["static/chunks/main.js", "_next/static/chunks/home.js", "static/css/app.css"],
          "/(app)/dashboard/page": ["static/chunks/dash.js"],
        },
      }),
    );

    const sizes = parseRouteSizesFromManifest(nextDir);
    expect(sizes["/"]).toBe(30); // main (10) + home (20), css ignored, main not double-counted
    expect(sizes["/dashboard"]).toBe(40); // rootMainFiles (10) + dash (30)
    expect(sizes["/legacy"]).toBe(30);
  });

  it("throws actionable error when Next.js build manifests are missing", () => {
    const emptyDir = createTempDir();
    expect(() => parseRouteSizesFromManifest(emptyDir)).toThrow(/Run "npm run build"/);
  });

  it("runBundleBudgetCheck logs table, writes GITHUB_STEP_SUMMARY, and provides guidance on failure", () => {
    const workDir = createTempDir();
    const nextDir = path.join(workDir, ".next");
    fs.mkdirSync(path.join(nextDir, "static", "chunks"), { recursive: true });
    fs.writeFileSync(path.join(nextDir, "static", "chunks", "huge.js"), Buffer.alloc(150 * 1024));
    fs.writeFileSync(
      path.join(nextDir, "app-build-manifest.json"),
      JSON.stringify({
        pages: {
          "/page": ["static/chunks/huge.js"],
        },
      }),
    );

    const cfgPath = path.join(workDir, "bundle-budget.json");
    fs.writeFileSync(
      cfgPath,
      JSON.stringify({
        settings: { maxRouteGrowthPercent: 10, maxRouteGrowthKb: 20 },
        routes: { "/": { budgetKb: 100, baselineKb: 80 } },
      }),
    );

    const summaryPath = path.join(workDir, "summary.md");
    process.env.GITHUB_STEP_SUMMARY = summaryPath;

    const logs: string[] = [];
    const errors: string[] = [];
    vi.spyOn(console, "log").mockImplementation((...args) => logs.push(args.join(" ")));
    vi.spyOn(console, "error").mockImplementation((...args) => errors.push(args.join(" ")));

    const ok = runBundleBudgetCheck(cfgPath, nextDir);
    expect(ok).toBe(false);
    expect(logs.join("\n")).toContain("150.0 kB");
    expect(logs.join("\n")).toContain("100.0 kB");
    expect(errors.join("\n")).toContain("BUNDLE BUDGET FAILED");
    expect(errors.join("\n")).toContain("npm run analyze");
    expect(errors.join("\n")).toContain("CONTRIBUTING.md");
    expect(fs.readFileSync(summaryPath, "utf-8")).toContain("150.0 kB");
  });

  it("loads committed bundle-budget.json and maps routes to real App Router pages", () => {
    const config = loadBudgetConfig();
    expect(config.routes).toBeDefined();
    expect(config.routes["/"]).toBeDefined();
    expect(config.routes["/login"]).toBeDefined();
    expect(config.routes["/dashboard"]).toBeDefined();
    expect(config.settings.maxRouteGrowthPercent).toBeGreaterThan(0);

    for (const route of Object.keys(config.routes)) {
      const pagePath =
        route === "/"
          ? path.join(process.cwd(), "src", "app", "page.tsx")
          : path.join(process.cwd(), "src", "app", route.slice(1), "page.tsx");
      expect(fs.existsSync(pagePath), `Missing page.tsx for budgeted route ${route}`).toBe(true);
    }
  });
});
