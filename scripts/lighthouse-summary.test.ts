import { describe, it, expect, vi, afterEach } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import YAML from "yaml";
import {
  loadLighthouseBudget,
  collectLighthouseScores,
  evaluateLighthouseScores,
  formatLighthouseMarkdownSummary,
  runLighthouseSummary,
  type LighthouseBudgetConfig,
} from "./lighthouse-summary";

describe("lighthouse-summary", () => {
  let tempDirs: string[] = [];

  const createTempDir = (): string => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lhci-test-"));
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

  const mockBudget: LighthouseBudgetConfig = {
    pages: {
      "/": {
        name: "Landing Page",
        minScores: {
          performance: 0.75,
          accessibility: 0.9,
          bestPractices: 0.85,
        },
      },
      "/api/auth/signin": {
        name: "Sign-in Page",
        minScores: {
          performance: 0.7,
          accessibility: 0.85,
          bestPractices: 0.85,
        },
      },
      "/dashboard": {
        name: "Dashboard Page",
        minScores: {
          performance: 0.75,
          accessibility: 0.9,
          bestPractices: 0.85,
        },
      },
    },
  };

  it("passes when all page scores meet or exceed budget", () => {
    const scores = {
      "/": {
        performance: 0.9,
        accessibility: 0.96,
        bestPractices: 0.92,
      },
      "/api/auth/signin": {
        performance: 0.85,
        accessibility: 0.95,
        bestPractices: 0.9,
      },
      "/dashboard": {
        performance: 0.8,
        accessibility: 0.92,
        bestPractices: 0.88,
      },
    };

    const summary = evaluateLighthouseScores(scores, mockBudget);
    expect(summary.passed).toBe(true);
    expect(summary.failedPages).toBe(0);
    expect(summary.passedPages).toBe(3);
  });

  it("fails when any score falls below the budget threshold (including landing page)", () => {
    const scores = {
      "/": {
        performance: 0.62,
        accessibility: 0.8,
        bestPractices: 0.88,
      },
      "/api/auth/signin": {
        performance: 0.65,
        accessibility: 0.95,
        bestPractices: 0.9,
      },
      "/dashboard": {
        performance: 0.8,
        accessibility: 0.92,
        bestPractices: 0.88,
      },
    };

    const summary = evaluateLighthouseScores(scores, mockBudget);
    expect(summary.passed).toBe(false);
    expect(summary.failedPages).toBe(2);

    const landingResult = summary.results.find((r) => r.path === "/");
    expect(landingResult?.passed).toBe(false);
    expect(landingResult?.failures[0]).toContain("Performance score 62 < budget 75");
    expect(landingResult?.failures[1]).toContain("Accessibility score 80 < budget 90");

    const signinResult = summary.results.find((r) => r.path === "/api/auth/signin");
    expect(signinResult?.passed).toBe(false);
    expect(signinResult?.failures[0]).toContain("Performance score 65 < budget 70");
  });

  it("collects scores from .lighthouseci/manifest.json and enforces --strict mode (#2644)", () => {
    const lhciDir = createTempDir();
    expect(() => collectLighthouseScores(lhciDir, { strict: true })).toThrow(
      /Lighthouse CI manifest not found/,
    );

    fs.writeFileSync(
      path.join(lhciDir, "manifest.json"),
      JSON.stringify([
        {
          url: "http://127.0.0.1:9002/",
          summary: {
            performance: 0.86,
            accessibility: 0.94,
            "best-practices": 0.91,
          },
        },
        {
          url: "http://127.0.0.1:9002/dashboard",
          summary: {
            performance: 0.82,
            accessibility: 0.92,
            "best-practices": 0.9,
          },
        },
      ]),
    );

    const parsed = collectLighthouseScores(lhciDir, { strict: true });
    expect(parsed["/"]).toEqual({
      performance: 0.86,
      accessibility: 0.94,
      bestPractices: 0.91,
      seo: undefined,
    });
    expect(parsed["/dashboard"]?.performance).toBe(0.82);

    const summaryMissingLanding = evaluateLighthouseScores(
      { "/dashboard": { performance: 0.9, accessibility: 0.95, bestPractices: 0.9 } },
      mockBudget,
      { strict: true, requiredPaths: ["/"] },
    );
    expect(summaryMissingLanding.passed).toBe(false);
    expect(summaryMissingLanding.results.find((r) => r.path === "/")?.failures[0]).toContain(
      "No Lighthouse measurement found",
    );
  });

  it("runLighthouseSummary writes .lighthouseci/summary.md and GITHUB_STEP_SUMMARY", () => {
    const workDir = createTempDir();
    const lhciDir = path.join(workDir, ".lighthouseci");
    fs.mkdirSync(lhciDir, { recursive: true });
    fs.writeFileSync(
      path.join(lhciDir, "manifest.json"),
      JSON.stringify([
        {
          url: "http://127.0.0.1:9002/",
          summary: { performance: 0.9, accessibility: 0.96, "best-practices": 0.92 },
        },
      ]),
    );

    const budgetPath = path.join(workDir, "lighthouse-budget.json");
    fs.writeFileSync(
      budgetPath,
      JSON.stringify({
        pages: {
          "/": {
            name: "Landing Page",
            minScores: { performance: 0.75, accessibility: 0.9, bestPractices: 0.85 },
          },
        },
      }),
    );

    const stepSummaryPath = path.join(workDir, "step-summary.md");
    process.env.GITHUB_STEP_SUMMARY = stepSummaryPath;
    vi.spyOn(console, "log").mockImplementation(() => {});

    const ok = runLighthouseSummary({ configPath: budgetPath, manifestDir: lhciDir, strict: true });
    expect(ok).toBe(true);
    expect(fs.readFileSync(path.join(lhciDir, "summary.md"), "utf-8")).toContain("Landing Page");
    expect(fs.readFileSync(stepSummaryPath, "utf-8")).toContain("✅ PASS");
  });

  it("formats Markdown summary table with emoji badges", () => {
    const scores = {
      "/api/auth/signin": {
        performance: 0.92,
        accessibility: 0.95,
        bestPractices: 0.9,
      },
    };

    const summary = evaluateLighthouseScores(scores, mockBudget);
    const md = formatLighthouseMarkdownSummary(summary);

    expect(md).toContain("## 📊 Lighthouse CI Performance & Accessibility Results");
    expect(md).toContain(
      "| Page / Surface | Performance (Min) | Accessibility (Min) | Best Practices (Min) | Status |",
    );
    expect(md).toContain("Sign-in Page");
    expect(md).toContain("🟢 92");
    expect(md).toContain("✅ PASS");
  });

  it("loads committed lighthouse-budget.json correctly including landing page /", () => {
    const budget = loadLighthouseBudget();
    expect(budget.pages).toBeDefined();
    expect(budget.pages["/"]).toBeDefined();
    expect(budget.pages["/login"]).toBeDefined();
    expect(budget.pages["/dashboard"]).toBeDefined();
    expect(budget.pages["/api/auth/signin"]).toBeDefined();

    const lhciConfig = JSON.parse(
      fs.readFileSync(path.resolve(process.cwd(), "lighthouserc.json"), "utf-8"),
    );
    expect(lhciConfig.ci?.collect?.url).toContain("http://127.0.0.1:9002/");
  });

  it("configures Lighthouse CI workflow to run on web PRs, skip docs-only changes, and upload artifacts (#2644)", () => {
    const workflowPath = path.resolve(process.cwd(), ".github/workflows/lighthouse.yml");
    const workflow = YAML.parse(fs.readFileSync(workflowPath, "utf-8"));

    const prPaths: string[] = workflow.on?.pull_request?.paths ?? [];
    expect(prPaths).toContain("src/**");
    expect(prPaths).toContain("lighthouse-budget.json");
    expect(prPaths.some((p) => p.startsWith("docs/"))).toBe(false);
    expect(prPaths.some((p) => p === "*.md")).toBe(false);

    const steps: Array<{ uses?: string; run?: string }> = workflow.jobs?.lighthouse?.steps ?? [];
    expect(steps.some((s) => s.uses?.startsWith("actions/upload-artifact@"))).toBe(true);
    expect(steps.some((s) => s.run?.includes("lhci:audit -- --strict"))).toBe(true);
  });
});
